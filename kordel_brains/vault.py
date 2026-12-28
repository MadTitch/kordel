"""macOS 키체인 보관함과 이야기하는 쪽. 비밀값은 파일·장부·로그·명령줄 어디에도 쓰지 않는다.

배포 앱에서는 Kordel.app이 파이썬에게만 물려준 소켓(KORDEL_VAULT_FD) 너머에서 키체인을 다룬다.
개발 중에는 `kordel-vault` 도우미를 자식 프로세스로 띄운다.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

SERVICE = "app.kordel.credentials"


class VaultError(Exception):
    """code: notFound | locked | cancelled | badRequest | noUI | keychain | gone"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class Secret(str):
    """실수로 로그나 오류 글에 찍혀도 값이 나오지 않는 문자열. 값은 reveal()로만 꺼낸다."""

    def __repr__(self) -> str:
        return "[비밀]"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return "[비밀]"

    def reveal(self) -> str:
        return str.__add__(self, "")


def helper_path() -> Path:
    env = os.environ.get("KORDEL_VAULT_HELPER")
    here = Path(__file__).resolve()
    if env:
        return Path(env)
    for c in (here.parents[1] / "native" / "kordel-vault", here.parents[1] / "bin" / "kordel-vault"):
        if c.exists():
            return c
    return here.parents[1] / "native" / "kordel-vault"


class Vault:
    def __init__(self, *, fd: int | None = None, helper: Path | None = None) -> None:
        self._lock = threading.Lock()
        self._n = 0
        self._proc: subprocess.Popen[bytes] | None = None
        self._sock: socket.socket | None = None
        self._buf = b""
        self._helper = helper
        raw = fd if fd is not None else int(os.environ.get("KORDEL_VAULT_FD") or -1)
        if raw >= 0 and helper is None:
            self._sock = socket.socket(fileno=os.dup(raw))

    # ── 창구 ──

    def put(self, account: str, secret: str, *, label: str, kind: str, **meta: Any) -> None:
        s = secret.reveal() if isinstance(secret, Secret) else secret
        self._call({"op": "put", "account": account, "secret": s, "label": label, "meta": {"kind": kind, "created": int(time.time()), **meta}})

    def get(self, account: str) -> Secret:
        return Secret(self._call({"op": "get", "account": account}, timeout=120)["secret"])

    def delete(self, account: str) -> None:
        self._call({"op": "delete", "account": account})

    def items(self) -> list[dict[str, Any]]:
        """화면에 보여 줄 이름표. 비밀값은 들어 있지 않다."""
        return self._call({"op": "list"})["items"]

    def wipe(self) -> int:
        return int(self._call({"op": "wipe"})["removed"])

    def ask_key(self, account: str, *, title: str, help: str, page: str, prefix: str) -> dict[str, Any]:
        """네이티브 창에서 키를 받아 바로 키체인에 넣는다. 파이썬에는 끝 네 글자만 온다."""
        return self._call({"op": "connect", "account": account, "title": title, "help": help, "page": page, "prefix": prefix}, timeout=900)["meta"]

    def browse(self, url: str) -> None:
        """로그인 주소를 기본 브라우저로 연다. `open` 명령을 쓰면 주소가 프로세스 목록에 보인다."""
        self._call({"op": "browse", "url": url})

    # ── 전송 ──

    def _call(self, msg: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
        with self._lock:
            self._n += 1
            line = json.dumps({"id": self._n, **msg}, ensure_ascii=False).encode() + b"\n"
            try:
                raw = self._over_socket(line, timeout) if self._sock is not None else self._over_pipe(line, timeout)
                ans = json.loads(raw)
            except (OSError, ValueError) as exc:
                self.close()
                raise VaultError("gone", f"키체인 도우미와 연결이 끊겼습니다({type(exc).__name__}).") from None
        if not ans.get("ok"):
            raise VaultError(str(ans.get("code") or "keychain"), str(ans.get("message") or "키체인 오류"))
        return ans

    def _over_socket(self, line: bytes, timeout: float) -> bytes:
        assert self._sock is not None
        self._sock.settimeout(timeout)
        self._sock.sendall(line)
        while b"\n" not in self._buf:
            got = self._sock.recv(65536)
            if not got:
                raise OSError("closed")
            self._buf += got
        out, _, self._buf = self._buf.partition(b"\n")
        return out

    def _over_pipe(self, line: bytes, timeout: float) -> bytes:
        if self._proc is None or self._proc.poll() is not None:
            keep = {k: v for k, v in os.environ.items() if k in ("HOME", "USER", "TMPDIR", "KORDEL_VAULT_KEYCHAIN", "KORDEL_FAKE_KEY")}
            self._proc = subprocess.Popen([str(self._helper or helper_path())], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={**keep, "PATH": "/usr/bin:/bin"})
        assert self._proc.stdin and self._proc.stdout
        self._proc.stdin.write(line)
        self._proc.stdin.flush()
        timer = threading.Timer(timeout, self._proc.kill)
        timer.start()
        try:
            out = self._proc.stdout.readline()
        finally:
            timer.cancel()
        if not out:
            raise OSError("closed")
        return out

    def close(self) -> None:
        if self._proc is not None:
            for f in (self._proc.stdin, self._proc.stdout):
                try:
                    f.close()  # type: ignore[union-attr]
                except Exception:
                    pass
            self._proc.kill()
            self._proc.wait()
            self._proc = None
