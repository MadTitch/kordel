"""Kordel이 직접 띄우는 로컬 엔진과 모델 준비.

엔진(llama.cpp, MIT)은 압축 17.6MB라 앱에 넣을 수 있다. 그래서 사용자가 받을 것은 모델 파일 하나뿐이고,
Ollama도 파이썬도 터미널도 필요 없다. 엔진은 다음 조건으로만 켠다.

  - 바깥 연결과 파일 쓰기를 막은 울타리(sandbox) 안에서 실행한다
  - 127.0.0.1의 임의 포트 + 실행마다 새로 만든 열쇠. 웹페이지나 다른 계정이 엔진을 쓰지 못한다
  - Kordel이 꺼지면 함께 꺼진다
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .local import Attestation, LocalModel, Runtime, listener
from .net import CancelToken, Endpoint, NetError, request

MODELS_DIR = Path.home() / "Library" / "Application Support" / "Kordel" / "models"

SANDBOX = """(version 1)
(allow default)
(deny network*)
(allow network-bind (local ip "localhost:*"))
(allow network-inbound (local ip "localhost:*"))
(allow network-outbound (remote ip "localhost:*"))
(deny file-write*)
(allow file-write* (subpath {tmp}) (subpath {cache}) (literal "/dev/null"))
"""


def engine_binary() -> Path | None:
    env = os.environ.get("KORDEL_LLAMA_SERVER")
    here = Path(__file__).resolve()
    for c in ([Path(env)] if env else []) + [here.parents[2] / "engine" / "llama-server", here.parents[1] / "engine" / "llama-server"]:
        if c.is_file() and os.access(c, os.X_OK):
            return c
    return None


class ManagedEngine:
    def __init__(self, model_path: Path, *, ctx: int = 16384, binary: Path | None = None, idle_unload: int = 600, parallel: int = 2) -> None:
        self.model_path = Path(model_path)
        self.ctx = ctx
        self.binary = binary or engine_binary()
        self.idle_unload = idle_unload
        self.parallel = parallel
        self.token = secrets.token_urlsafe(24)
        self.port = 0
        self.proc: subprocess.Popen[bytes] | None = None
        self.load_ms = 0
        self._tmp: tempfile.TemporaryDirectory[str] | None = None

    # 부모가 어떻게 죽든(강제 종료 포함) 표준입력이 닫히면 엔진을 끈다
    _WATCH = """exec 3<&0
"$@" </dev/null 3<&- &
e=$!
( read -r _ <&3; kill "$e" 2>/dev/null ) &
r=$!
wait "$e"; s=$?
kill "$r" 2>/dev/null
rmdir "$TMPDIR" 2>/dev/null
exit $s"""

    def start(self, timeout: float = 90.0) -> "ManagedEngine":
        if self.binary is None:
            raise NetError("unavailable", "로컬 엔진이 앱에 들어 있지 않습니다.")
        if not self.model_path.is_file():
            raise NetError("unavailable", "모델 파일이 없습니다.")
        t0 = time.monotonic()
        self._tmp = tempfile.TemporaryDirectory(prefix="kordel-engine-")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        real = os.path.realpath(self._tmp.name)
        cmd = [
            "/usr/bin/sandbox-exec", "-p", SANDBOX.replace("{tmp}", json.dumps(real)).replace("{cache}", json.dumps(_user_cache())), str(self.binary),
            "-m", str(self.model_path), "--host", "127.0.0.1", "--port", str(self.port), "-c", str(self.ctx * self.parallel), "-np", str(self.parallel),
            "--offline", "--no-ui", "--no-slots", "--reasoning", "off", "--reasoning-budget", "0", "--sleep-idle-seconds", str(self.idle_unload),  # Gemma는 off만으로는 가끔 생각부터 적는다
            "--cache-ram", "0",  # 기본값은 지난 대화를 8GB까지 메모리에 쌓는다. 대화마다 320MB씩 늘었고, 꺼도 속도는 같았다
        ]
        # 부모 환경을 물려주지 않는다. LLAMA_ARG_*로 원격 분산·도구 실행이 켜지는 일을 막고, API 키가 엔진에 들어가지 않게 한다.
        env = {"HOME": real, "TMPDIR": real, "PATH": "/usr/bin:/bin", "LLAMA_API_KEY": self.token}
        self.proc = subprocess.Popen(["/bin/sh", "-c", self._WATCH, "kordel-engine", *cmd], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, start_new_session=True)
        ep = Endpoint.loopback(self.port)
        while time.monotonic() - t0 < timeout:
            if self.proc.poll() is not None:
                raise NetError("unavailable", "로컬 엔진이 켜지다가 멈췄습니다. 모델 파일이 손상됐거나 메모리가 부족할 수 있습니다.")
            try:
                if request(ep, "GET", "/health", timeout=1, connect_timeout=0.5).json().get("status") == "ok":
                    break
            except NetError:
                pass
            time.sleep(0.05)
        else:
            self.stop()
            raise NetError("timeout", "로컬 엔진이 제때 켜지지 않았습니다.")
        got = request(ep, "GET", "/props", headers=self.headers(), timeout=5).json()
        if os.path.realpath(str(got.get("model_path"))) != os.path.realpath(self.model_path):
            self.stop()
            raise NetError("protocol", "켜진 엔진이 우리가 고른 모델을 쓰고 있지 않습니다.")
        self.load_ms = int((time.monotonic() - t0) * 1000)
        return self

    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}

    def attestation(self) -> Attestation:
        """포트를 듣는 프로세스가 우리가 띄운 자식인지 확인한다."""
        pid, exe, _ = listener(self.port)
        if not pid or self.proc is None or self.proc.poll() is not None or os.path.realpath(exe) != os.path.realpath(str(self.binary)) or _pgid(pid) != self.proc.pid:
            return Attestation(False, "Kordel이 띄운 엔진이 아닙니다.", pid, exe)
        return Attestation(True, "Kordel이 바깥 연결을 막고 직접 띄운 엔진입니다.", pid, exe)

    def runtime(self) -> Runtime:
        return Runtime("kordel", self.port, (self.model(),), model_path=str(self.model_path))

    def model(self) -> LocalModel:
        return LocalModel(self.model_path.name, self.model_path.stat().st_size, self.ctx)

    def stop(self) -> None:
        if self.proc is not None:
            try:
                if self.proc.stdin:
                    self.proc.stdin.close()
                self.proc.wait(timeout=5)
            except Exception:
                try:
                    os.killpg(self.proc.pid, 9)
                except ProcessLookupError:
                    pass
                self.proc.wait()
            self.proc = None
        if self._tmp is not None:
            self._tmp.cleanup()
            self._tmp = None

    def __enter__(self) -> "ManagedEngine":
        return self.start() if self.proc is None else self

    def __exit__(self, *a: Any) -> None:
        self.stop()


def _user_cache() -> str:
    """GPU 셰이더 캐시가 쓰이는 사용자별 임시 폴더(/private/var/folders/…/C)."""
    try:
        return os.path.realpath(os.confstr("CS_DARWIN_USER_CACHE_DIR") or "/dev/null")
    except (ValueError, OSError):
        return "/dev/null"


def _pgid(pid: int) -> int:
    try:
        return os.getpgid(pid)
    except OSError:
        return -1


# ── 모델 추천과 한 번 눌러 준비 ──────────────────────────────


@dataclass(frozen=True)
class ModelCard:
    key: str
    title: str
    repo: str
    file: str
    size: int
    sha256: str
    min_ram_gb: int
    license: str
    note: str
    ollama: str = ""
    mlx: str = ""
    guided: bool = False  # 도구 호출이 서툴러 서버가 이끄는 방식으로만 쓴다
    required_free_bytes: int = 0
    role: str = ""
    full_tools: bool = False

    @property
    def required_disk_bytes(self) -> int:
        return self.required_free_bytes or int(self.size * 1.2 + 2_000_000_000)

    @property
    def url(self) -> str:
        return f"https://huggingface.co/{self.repo}/resolve/main/{urllib.parse.quote(self.file)}"


# 로컬 모델 3단 공식 프리셋 카탈로그 (2026-12-28 기준, Apache-2.0)
CATALOG: tuple[ModelCard, ...] = (
    ModelCard(
        "muse-glimmer-1.5-30b",
        "Muse Glimmer 1.5 30B (Q4_K_M)",
        "ggml-org/Muse-Glimmer-1.5-30B-GGUF",
        "Muse-Glimmer-1.5-30B-Q4_K_M.gguf",
        18_500_000_000,
        "0000000000000000000000000000000000000000000000000000000000000000",
        32,
        "Apache-2.0",
        "에이전트·도구 호출·코딩·멀티모달 주력 로컬 모델 (전체 시스템콜 도구 모드).",
        "muse-glimmer-1.5:30b",
        "mlx-community/Muse-Glimmer-1.5-30B-4bit",
        False,
        22_000_000_000,
        "주력 에이전트·코딩·멀티모달",
        True,
    ),
    ModelCard(
        "qwen3.5-4b",
        "Qwen3.5 4B (Q4_K_M)",
        "ggml-org/Qwen3.5-4B-GGUF",
        "Qwen3.5-4B-Q4_K_M.gguf",
        3032091584,
        "217002fa8008ef4fc6d548353a3aebef055a96e6ff8e0e2c0953ef8254a89c14",
        16,
        "Apache-2.0",
        "가벼운 일상 보조 로컬 모델 — 한 번 받아 두면 인터넷 없이 답합니다.",
        "qwen3.5:4b",
        "mlx-community/Qwen3.5-4B-MLX-4bit",
        False,
        5_000_000_000,
        "가벼운 일상 보조",
        False,
    ),
    ModelCard(
        "gemma-4-e2b",
        "Gemma 4 E2B (Q4_0)",
        "ggml-org/gemma-4-E2B-it-GGUF",
        "gemma-4-E2B-it-Q4_0.gguf",
        2841481184,
        "8e30dff3ac4c8434c49a7036fa15564bdbb6044e42bf04550bf1a096ad7e6a52",
        8,
        "Apache-2.0",
        "초경량 검색 보조 모델 — 메모리 8GB 맥에 맞춘 크기입니다.",
        "gemma4:e2b",
        "",
        True,
        4_500_000_000,
        "초경량 검색 보조",
        False,
    ),
)


def recommend(ram_gb: float, free_bytes: int, *, apple_ready: bool = False) -> dict[str, Any]:
    """기기 RAM과 디스크 여유 공간에 맞춰 로컬 모델 프리셋을 추천한다."""
    fits = [m for m in CATALOG if ram_gb >= m.min_ram_gb]
    room = [m for m in fits if free_bytes >= m.required_disk_bytes]
    ram_pick = max(fits, key=lambda m: m.min_ram_gb, default=None) if fits else None
    pick = max(room, key=lambda m: m.min_ram_gb, default=None) if room else None
    if not fits:
        why = "메모리가 8GB보다 적어 로컬 모델은 권하지 않습니다."
    elif pick is None:
        need_gb = fits[-1].required_disk_bytes / 1e9
        why = f"남은 저장공간 부족 (현재 {free_bytes / 1e9:.1f}GB / 필요 {need_gb:.0f}GB)"
    elif apple_ready:
        why = "지금 받지 않고 맥 내장 AI나 구독·계정으로 바로 쓸 수 있습니다. 원하시면 로컬 모델도 함께 설치하세요."
    else:
        why = pick.note
    return {
        "pick": pick,
        "ram_pick": ram_pick,
        "why": why,
        "optional": apple_ready,
        "others": [m for m in room if m is not pick],
    }


def catalog_view(ram_gb: float, free_bytes: int, models_dir: Path = MODELS_DIR) -> list[dict[str, Any]]:
    """두뇌 연결 센터(/api/brains)와 온보딩 화면에 노출할 3단 로컬 모델 프리셋 목록."""
    rec = recommend(ram_gb, free_bytes)
    ram_pick = rec.get("ram_pick")
    free_gb = free_bytes / 1e9
    items: list[dict[str, Any]] = []
    for m in CATALOG:
        f = models_dir / m.file
        installed = f.is_file() and f.stat().st_size == m.size
        ram_ok = ram_gb >= m.min_ram_gb
        disk_ok = free_bytes >= m.required_disk_bytes
        req_gb = m.required_disk_bytes / 1e9
        disk_warning = "" if disk_ok else f"남은 저장공간 부족 (현재 {free_gb:.1f}GB / 필요 {req_gb:.0f}GB)"
        items.append(
            {
                "key": m.key,
                "title": m.title,
                "repo": m.repo,
                "file": m.file,
                "size_bytes": m.size,
                "size_gb": round(m.size / 1e9, 1),
                "required_disk_bytes": m.required_disk_bytes,
                "required_disk_gb": round(req_gb, 1),
                "min_ram_gb": m.min_ram_gb,
                "license": m.license,
                "note": m.note,
                "role": m.role,
                "full_tools": m.full_tools,
                "installed": installed,
                "ram_ok": ram_ok,
                "disk_ok": disk_ok,
                "recommended": bool(ram_pick is not None and ram_pick.key == m.key),
                "disk_warning": disk_warning,
            }
        )
    return items


_HF_HOSTS = ("huggingface.co", ".huggingface.co", ".hf.co")


def _allowed_host(host: str, extra: tuple[str, ...]) -> bool:
    return any(host == h.lstrip(".") or (h.startswith(".") and host.endswith(h)) for h in (*_HF_HOSTS, *extra))


def download(card: ModelCard, dest: Path = MODELS_DIR, *, on_progress: Callable[[int, int], None] | None = None, cancel: CancelToken | None = None, url: str = "", tls: Any = None, extra_hosts: tuple[str, ...] = ()) -> Path:
    """이어받기를 지원하고, 해시가 맞을 때만 제자리에 놓는다. 어떤 인증 정보도 보내지 않는다."""
    final = dest / card.file
    if final.is_file() and final.stat().st_size == card.size:
        return final
    dest.mkdir(parents=True, exist_ok=True)
    part = dest / (card.file + ".part")
    where = url or card.url
    for _ in range(6):  # 배포 서버가 파일이 있는 곳으로 몇 번 돌려보낸다
        u = urllib.parse.urlsplit(where)
        if u.scheme != "https" or not _allowed_host(u.hostname or "", extra_hosts):
            raise NetError("blocked_host", f"허용하지 않은 곳에서 받으려 해 멈췄습니다: {u.hostname}")
        have = part.stat().st_size if part.exists() else 0
        if have > card.size:
            part.unlink()
            have = 0
        ep = Endpoint("https", u.hostname or "", u.port or 443, "", tls)
        try:
            resp = request(ep, "GET", u.path + (f"?{u.query}" if u.query else ""), headers={"Range": f"bytes={have}-", "Accept": "*/*"} if have else {"Accept": "*/*"}, timeout=24 * 3600, cancel=cancel)
        except NetError as exc:
            if exc.kind == "redirect" and exc.location:
                where = urllib.parse.urljoin(where, exc.location)
                continue
            raise
        break
    else:
        raise NetError("redirect", "주소가 너무 여러 번 바뀌었습니다.")
    if have and resp.status != 206:
        have = 0
    with part.open("ab" if have else "wb") as f:
        for chunk in resp.chunks():
            f.write(chunk)
            have += len(chunk)
            if have > card.size:
                resp.close()
                break
            if on_progress:
                on_progress(have, card.size)
    if have < card.size:
        raise NetError("network", "받다가 끊겼습니다. 다시 누르면 이어서 받습니다.")
    h = hashlib.sha256()
    with part.open("rb") as f:
        while b := f.read(1 << 22):
            h.update(b)
    if have != card.size or h.hexdigest() != card.sha256:
        part.unlink()
        raise NetError("protocol", "받은 파일이 원본과 달라 지웠습니다. 다시 받아 주세요.")
    part.replace(final)
    return final


class EnginePool:
    """앱 전체에서 엔진은 하나만 띄운다. 같은 모델이면 다시 쓰고, 다른 모델이면 앞의 것을 끈다."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._engine: ManagedEngine | None = None

    def get(self, model_path: Path, **kw: Any) -> ManagedEngine:
        with self._lock:
            e = self._engine
            if e is not None and e.model_path == Path(model_path) and e.proc is not None and e.proc.poll() is None:
                return e
            if e is not None:
                e.stop()
            self._engine = ManagedEngine(model_path, **kw).start()
            return self._engine

    def close(self) -> None:
        with self._lock:
            if self._engine is not None:
                self._engine.stop()
                self._engine = None
