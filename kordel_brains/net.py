"""표준 라이브러리만 쓰는 JSON/SSE HTTP 전송기.

`urllib`이 아니라 `http.client`를 쓰는 까닭:
  - urllib은 맥 시스템 프록시와 `HTTP_PROXY`를 자동으로 따라가서 127.0.0.1 요청도 밖으로 새거나
    비밀 헤더가 프록시 기록에 남을 수 있다.
  - urllib은 3xx를 따라가며 인증 헤더를 다른 주소로 옮길 수 있다. 여기서는 3xx를 오류로 친다.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Iterator, Mapping

MAX_RESPONSE_BYTES = 32 * 1024 * 1024
USER_AGENT = "kordel/0.3"


class NetError(Exception):
    """kind: auth | quota | rate | bad_request | unavailable | network | tls | timeout | cancelled | blocked_host | redirect | too_large | protocol"""

    def __init__(self, kind: str, message: str, *, status: int = 0, code: str = "", retry_after: float | None = None, request_id: str = "", location: str = "") -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.status = status
        self.code = code
        self.retry_after = retry_after
        self.request_id = request_id
        self.location = location  # 3xx일 때만. 따라갈지는 부른 쪽이 정한다

    @property
    def should_relay(self) -> bool:
        """같은 두뇌로 다시 해도 소용없어 다음 두뇌로 넘길 오류인가."""
        return self.kind in ("auth", "quota", "rate", "unavailable", "network", "tls", "timeout")


_SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9_\-]{6,}|xai-[A-Za-z0-9_\-]{6,}|AIza[0-9A-Za-z_\-]{8,}|ya29\.[0-9A-Za-z_\-\.]{8,}|eyJ[0-9A-Za-z_\-]{8,}\.[0-9A-Za-z_\-\.]{8,}|(?i:bearer)\s+[A-Za-z0-9._\-]{8,})"
)


def redact(text: str, secrets: tuple[str, ...] = ()) -> str:
    out = str(text)
    for s in secrets:
        if s and len(s) >= 6:
            out = out.replace(s, "[비밀]")
    return _SECRET_RE.sub("[비밀]", out)


class CancelToken:
    """'멈춤' 단추와 비밀 서랍 전환이 진행 중인 소켓을 바로 끊게 한다."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sock: Any = None
        self.reason = ""
        self._set = threading.Event()
        self._kids: list[CancelToken] = []

    def child(self) -> "CancelToken":
        """두뇌 하나의 실행에 쓰는 손잡이. 부모를 멈추면 함께 멈추지만, 이것만 멈춰도 부모는 그대로다."""
        c = CancelToken()
        with self._lock:
            self._kids.append(c)
            dead = self._set.is_set()
        if dead:
            c.cancel(self.reason)
        return c

    @property
    def cancelled(self) -> bool:
        return self._set.is_set()

    def attach(self, sock: Any) -> None:
        with self._lock:
            self._sock = sock
            dead = self._set.is_set()
        if dead:
            self._shut(sock)

    def cancel(self, reason: str = "사용자가 멈췄습니다.") -> None:
        with self._lock:
            self.reason = reason
            self._set.set()
            sock, kids = self._sock, list(self._kids)
        if sock is not None:
            self._shut(sock)
        for k in kids:
            k.cancel(reason)

    @staticmethod
    def _shut(sock: Any) -> None:
        for fn in (lambda: sock.shutdown(socket.SHUT_RDWR), sock.close):
            try:
                fn()
            except Exception:
                pass


class Killer:
    """소켓 대신 자식 프로세스를 끊어야 할 때 CancelToken에 붙인다."""

    def __init__(self, stop: Any) -> None:
        self.close = stop


def is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class Endpoint:
    """한 두뇌가 말을 걸 수 있는 단 하나의 주소."""

    scheme: str
    host: str
    port: int
    base: str = ""
    tls: ssl.SSLContext | None = field(default=None, compare=False, repr=False)

    def __post_init__(self) -> None:
        if self.scheme == "http":
            # 암호화 없는 연결은 이 맥 자신에게만 허용한다. 이름(localhost)은 hosts 파일로 바뀔 수 있어 숫자 주소만 받는다.
            if not is_loopback(self.host):
                raise NetError("blocked_host", f"암호화되지 않은 연결은 127.0.0.1에만 허용됩니다: {self.host}")
        elif self.scheme != "https":
            raise NetError("blocked_host", f"지원하지 않는 주소 형식: {self.scheme}")

    @classmethod
    def loopback(cls, port: int, base: str = "") -> "Endpoint":
        return cls("http", "127.0.0.1", int(port), base)


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    _raw: http.client.HTTPResponse
    _conn: http.client.HTTPConnection
    _cancel: CancelToken | None
    _deadline: float
    _secrets: tuple[str, ...]

    @property
    def is_stream(self) -> bool:
        ct = self.headers.get("content-type", "").lower()
        return "text/event-stream" in ct or "ndjson" in ct

    def json(self) -> Any:
        data = self.read_all()
        try:
            return json.loads(data.decode("utf-8", "replace"))
        except ValueError:
            raise NetError("protocol", "응답이 JSON이 아닙니다: " + redact(data[:160].decode("utf-8", "replace"), self._secrets)) from None

    def read_all(self) -> bytes:
        out = bytearray()
        while True:
            chunk = self._guard(lambda: self._raw.read1(65536))
            if not chunk:
                break
            out += chunk
            if len(out) > MAX_RESPONSE_BYTES:
                self.close()
                raise NetError("too_large", "응답이 너무 큽니다.")
        self.close()
        return bytes(out)

    def chunks(self, size: int = 1 << 20) -> Iterator[bytes]:
        """큰 파일용. 크기 제한은 받는 쪽이 건다."""
        while chunk := self._guard(lambda: self._raw.read1(size)):
            yield chunk
        self.close()

    def _lines(self) -> Iterator[bytes]:
        total = 0
        while True:
            line = self._guard(lambda: self._raw.readline(4 * 1024 * 1024))
            if not line:
                break
            total += len(line)
            if total > MAX_RESPONSE_BYTES:
                raise NetError("too_large", "응답이 너무 큽니다.")
            yield line
        self.close()

    def events(self) -> Iterator[tuple[str, Any]]:
        """SSE와 줄 단위 JSON(NDJSON)을 같은 모양 (이벤트 이름, 값)으로 돌려준다."""
        if "ndjson" in self.headers.get("content-type", "").lower():
            for line in self._lines():
                if line.strip():
                    yield "", self._parse(line)
            return
        name, data = "", []
        for raw in self._lines():
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if line == "":
                if data:
                    blob = "\n".join(data)
                    if blob.strip() == "[DONE]":
                        return
                    yield name, self._parse(blob)
                name, data = "", []
            elif line.startswith(":"):
                continue
            elif line.startswith("event:"):
                name = line[6:].strip()
            elif line.startswith("data:"):
                data.append(line[5:].lstrip(" "))
        if data and "\n".join(data).strip() != "[DONE]":
            yield name, self._parse("\n".join(data))

    def _parse(self, blob: str | bytes) -> Any:
        try:
            return json.loads(blob)
        except ValueError:
            raise NetError("protocol", "스트림 조각이 JSON이 아닙니다.") from None

    def _guard(self, fn: Any) -> bytes:
        if self._cancel is not None and self._cancel.cancelled:
            self.close()
            raise NetError("cancelled", self._cancel.reason or "멈췄습니다.")
        left = self._deadline - time.monotonic()
        if left <= 0:
            self.close()
            raise NetError("timeout", "정해 둔 시간을 넘겼습니다.")
        try:
            if self._conn.sock is not None:
                self._conn.sock.settimeout(left)
            return fn()
        except (TimeoutError, socket.timeout):
            self.close()
            raise NetError("timeout", "응답이 오지 않습니다.") from None
        except (OSError, http.client.HTTPException, ValueError, AttributeError) as exc:
            self.close()
            if self._cancel is not None and self._cancel.cancelled:
                raise NetError("cancelled", self._cancel.reason or "멈췄습니다.") from None
            raise NetError("network", f"연결이 중간에 끊겼습니다({type(exc).__name__}).") from None

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass


def request(
    ep: Endpoint,
    method: str,
    path: str,
    *,
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 120.0,
    connect_timeout: float = 10.0,
    cancel: CancelToken | None = None,
    secrets: tuple[str, ...] = (),
) -> Response:
    """한 번 보내고 2xx만 돌려준다. 나머지는 분류된 NetError."""
    deadline = time.monotonic() + timeout
    if ep.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(ep.host, ep.port, timeout=min(connect_timeout, timeout), context=ep.tls or ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(ep.host, ep.port, timeout=min(connect_timeout, timeout))
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json, text/event-stream"}
    if body is not None:
        hdrs["Content-Type"] = "application/json"
    hdrs.update(headers or {})
    try:
        if cancel is not None and cancel.cancelled:
            raise NetError("cancelled", cancel.reason or "멈췄습니다.")
        conn.connect()
        if ep.scheme == "http" and not is_loopback(conn.sock.getpeername()[0]):
            raise NetError("blocked_host", "연결된 상대가 이 맥이 아닙니다.")
        if cancel is not None:
            cancel.attach(conn.sock)
        conn.request(method, ep.base + path, body=body, headers=hdrs)
        conn.sock.settimeout(max(0.1, deadline - time.monotonic()))
        raw = conn.getresponse()
    except NetError:
        conn.close()
        raise
    except ssl.SSLCertVerificationError as exc:
        conn.close()
        raise NetError("tls", f"서버 인증서를 믿을 수 없어 연결하지 않았습니다: {exc.verify_message}") from None
    except (TimeoutError, socket.timeout):
        conn.close()
        raise NetError("timeout", "서버가 제때 답하지 않았습니다.") from None
    except (OSError, http.client.HTTPException) as exc:
        conn.close()
        if cancel is not None and cancel.cancelled:
            raise NetError("cancelled", cancel.reason or "멈췄습니다.") from None
        raise NetError("network", f"연결하지 못했습니다({type(exc).__name__}).") from None

    resp = Response(raw.status, {k.lower(): v for k, v in raw.getheaders()}, raw, conn, cancel, deadline, secrets)
    if 200 <= raw.status < 300:
        return resp
    if 300 <= raw.status < 400:
        resp.close()
        raise NetError("redirect", "서버가 다른 주소로 보내려 해서 멈췄습니다.", status=raw.status, location=resp.headers.get("location", ""))
    raise _classify(resp, secrets)


def _classify(resp: Response, secrets: tuple[str, ...]) -> NetError:
    try:
        data = resp.read_all()[:20000].decode("utf-8", "replace")
    except NetError:
        data = ""
    code = msg = ""
    try:
        obj = json.loads(data)
        if isinstance(obj, list) and obj:
            obj = obj[0]
        err = obj.get("error", obj) if isinstance(obj, dict) else {}
        if isinstance(err, dict):
            code = str(err.get("code") or err.get("type") or err.get("status") or "")
            if code.isdigit():
                code = str(err.get("status") or code)
            msg = str(err.get("message") or err.get("detail") or "")
        elif isinstance(err, str):
            # 로그인 서버(RFC 6749)는 {"error": "invalid_grant"}처럼 코드만, Ollama는 문장만 보낸다
            code = err if re.fullmatch(r"[a-z][a-z0-9_]{2,60}", err) else ""
            msg = str(obj.get("error_description") or err)
        if not msg and isinstance(obj, dict):
            msg = str(obj.get("detail") or obj.get("error_description") or "")
    except ValueError:
        msg = data[:200]
    st = resp.status
    low = f"{code} {msg}".lower()
    if st == 401 or code in ("authentication_error", "invalid_api_key", "UNAUTHENTICATED") or (st == 400 and "api key not valid" in low):
        kind = "auth"
    elif st == 402 or code in ("billing_error", "insufficient_quota", "subscription_sharing_usage_limit_exceeded"):
        kind = "quota"
    elif st == 403:
        kind = "auth"
    elif st == 429:
        kind = "quota" if "quota" in low or "billing" in low or "credit" in low else "rate"
    elif st in (408, 500, 502, 503, 504, 529):
        kind = "unavailable"
    else:
        kind = "bad_request"
    ra: float | None = None
    try:
        ra = float(resp.headers.get("retry-after", ""))
    except ValueError:
        pass
    rid = resp.headers.get("request-id") or resp.headers.get("x-request-id") or ""
    return NetError(kind, redact(msg or f"HTTP {st}", secrets)[:400], status=st, code=code, retry_after=ra, request_id=rid)
