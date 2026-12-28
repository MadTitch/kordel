"""브라우저 로그인(OAuth 2.0 인가 코드 + PKCE, 127.0.0.1 콜백)과 토큰 갱신.

RFC 8252(네이티브 앱)와 RFC 7636(PKCE)을 따른다. 앱 안의 웹 화면이 아니라 사용자의 기본 브라우저에서 로그인하고,
비밀번호는 Kordel을 지나가지 않는다. 받은 토큰은 키체인에만 둔다.

미리 넣어 둔 공급자
  - OpenAI "Sign in with ChatGPT": 공개 소스이거나 사용자 컴퓨터에서 도는 앱이 사용자의 ChatGPT 요금제를 쓰는 공식 경로
  - OpenRouter: 로그인하면 사용자 전용 키를 내준다
Anthropic은 Claude.ai 로그인을 다른 앱에 넣는 것을 허용하지 않으므로 여기 없다. API 키로만 연결한다.
"""

from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import hmac
import html
import json
import secrets
import socket
import threading
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Callable, Iterator

from .net import CancelToken, Endpoint, NetError, request
from .vault import Secret, Vault, VaultError

LOCK_DIR = Path.home() / "Library" / "Application Support" / "Kordel" / "locks"


class OAuthError(Exception):
    """code: denied | timeout | cancelled | state | token | id_token | no_plan_scope | reconnect | config"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class OAuthSpec:
    id: str
    title: str
    authorize_url: str
    token_url: str
    client_id: str = ""
    dynamic_client: bool = False  # 첫 로그인 때 공급자가 이 설치본의 client_id를 발급한다
    agent_name: str = ""
    scope: str = ""
    resource: str = ""
    issuer: str = ""
    jwks_url: str = ""
    revoke_url: str = ""
    needs_scope: str = ""  # 이 권한이 없으면 로그인은 됐어도 모델은 쓸 수 없다
    callback_path: str = "/auth/callback"
    key_exchange: bool = False  # 토큰 대신 API 키를 돌려주는 방식(OpenRouter)

    @property
    def account(self) -> str:
        return f"{self.id}:api_key" if self.key_exchange else f"{self.id}:oauth"


CHATGPT = OAuthSpec(
    id="chatgpt", title="ChatGPT", authorize_url="https://auth.openai.com/api/accounts/authorize", token_url="https://auth.openai.com/api/accounts/oauth/token",
    client_id="dynamic_agent_client", dynamic_client=True, agent_name="Kordel", scope="openid profile email offline_access resource.invoke chatgpt.tokens.use.direct",
    resource="https://api.openai.com/v1", issuer="https://auth.openai.com", jwks_url="https://auth.openai.com/.well-known/jwks.json",
    revoke_url="https://auth.openai.com/api/accounts/oauth/revoke", needs_scope="chatgpt.tokens.use.direct",
)
OPENROUTER = OAuthSpec(id="openrouter", title="OpenRouter", authorize_url="https://openrouter.ai/auth", token_url="https://openrouter.ai/api/v1/auth/keys", callback_path="/callback", key_exchange=True)

# 이 오류가 오면 저장된 갱신 토큰은 다시 쓸 수 없다. 통신 오류와는 다르게 다룬다.
DEAD_REFRESH = frozenset({"invalid_grant", "invalid_refresh_token", "token_expired", "refresh_token_expired", "refresh_token_invalidated", "refresh_token_reused"})


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def same(a: str, b: str) -> bool:
    """걸린 시간으로 답을 짐작하지 못하게 비교한다. 바이트로 바꿔야 한글이 섞인 가짜 값에도 오류가 나지 않는다."""
    return hmac.compare_digest(a.encode("utf-8", "surrogatepass"), b.encode("utf-8", "surrogatepass"))


def pkce() -> tuple[str, str]:
    verifier = b64u(secrets.token_bytes(48))
    return verifier, b64u(hashlib.sha256(verifier.encode("ascii")).digest())


# ── 콜백 받기 ────────────────────────────────────────────────


class Receiver:
    """127.0.0.1의 빈 포트에서 우리가 만든 state가 붙은 콜백 하나만 받는다."""

    def __init__(self, path: str, state: str, *, state_required_on_error: bool = True) -> None:
        self.path, self.state = path, state
        self.result: dict[str, str] | None = None
        self.done = threading.Event()
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:  # 주소줄에 코드가 있으므로 기록하지 않는다
                pass

            def do_GET(self) -> None:
                u = urllib.parse.urlsplit(self.path)
                q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
                host_ok = self.headers.get("Host") == f"127.0.0.1:{outer.port}"  # DNS 바꿔치기 방지
                if not host_ok or u.path != outer.path:
                    return self._page(404, "주소가 맞지 않습니다", "")
                good = same(q.get("state", ""), outer.state) or (not state_required_on_error and "error" in q and "code" not in q)
                if not good:
                    # 다른 웹페이지가 보낸 가짜 콜백일 수 있다. 무시하고 진짜를 계속 기다린다.
                    return self._page(400, "이 로그인 요청은 Kordel이 시작한 것이 아닙니다", "이 창을 닫아 주세요.")
                if outer.done.is_set():
                    return self._page(400, "이미 처리한 로그인입니다", "이 창을 닫아 주세요.")
                outer.result = q
                if "error" in q:
                    self._page(200, "연결하지 않았습니다", "Kordel로 돌아가 다른 방법을 고르세요.")
                else:
                    self._page(200, "확인하고 있습니다", "Kordel로 돌아가면 결과가 보입니다. 이 창은 닫아도 됩니다.")
                outer.done.set()

            def _page(self, status: int, title: str, body: str) -> None:
                raw = f"<!doctype html><html lang=ko><meta charset=utf-8><title>Kordel</title><body style='font:16px -apple-system;display:grid;place-items:center;height:90vh;color:#211f1b;background:#f4f2ec'><main><h1 style='font-size:22px'>{html.escape(title)}</h1><p>{html.escape(body)}</p></main>".encode()
                self.send_response(status)
                for k, v in (("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(raw))), ("Cache-Control", "no-store"), ("Referrer-Policy", "no-referrer"), ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'"), ("Connection", "close")):
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

        class S(HTTPServer):
            address_family = socket.AF_INET
            allow_reuse_address = False

        self.httpd = S(("127.0.0.1", 0), H)
        self.httpd.timeout = 0.2
        self.port = self.httpd.server_address[1]
        self.redirect_uri = f"http://127.0.0.1:{self.port}{path}"

    def wait(self, timeout: float, cancel: CancelToken | None = None) -> dict[str, str]:
        end = time.monotonic() + timeout
        try:
            while not self.done.is_set():
                if cancel is not None and cancel.cancelled:
                    raise OAuthError("cancelled", "로그인을 멈췄습니다.")
                if time.monotonic() > end:
                    raise OAuthError("timeout", "로그인이 끝나지 않았습니다. 다시 시도해 주세요.")
                self.httpd.handle_request()
        finally:
            self.httpd.server_close()
        assert self.result is not None
        return self.result


# ── 신원 토큰 확인 ───────────────────────────────────────────

_SHA256_DER = bytes.fromhex("3031300d060960864801650304020105000420")


def _rs256(signed: bytes, sig: bytes, jwk: dict[str, Any]) -> bool:
    """RSASSA-PKCS1-v1_5 + SHA-256 검증. 공개키로 확인만 하므로 표준 라이브러리로 충분하다."""
    n, e = int.from_bytes(unb64u(jwk["n"]), "big"), int.from_bytes(unb64u(jwk["e"]), "big")
    size = (n.bit_length() + 7) // 8
    if n.bit_length() < 2048 or len(sig) != size or int.from_bytes(sig, "big") >= n:
        return False
    tail = _SHA256_DER + hashlib.sha256(signed).digest()
    want = b"\x00\x01" + b"\xff" * (size - 3 - len(tail)) + b"\x00" + tail
    return hmac.compare_digest(pow(int.from_bytes(sig, "big"), e, n).to_bytes(size, "big"), want)


def verify_id_token(token: str, jwks: dict[str, Any], *, issuer: str, audience: str, nonce: str, now: float | None = None) -> dict[str, Any]:
    bad = lambda why: OAuthError("id_token", f"신원 토큰을 믿을 수 없습니다: {why}")  # noqa: E731
    now = time.time() if now is None else now
    try:
        h, p, s = token.split(".")
        head, claims, sig = json.loads(unb64u(h)), json.loads(unb64u(p)), unb64u(s)
    except (ValueError, TypeError):
        raise bad("모양") from None
    if head.get("alg") != "RS256":  # none·HS256으로 바꿔치기하는 공격을 막는다
        raise bad("서명 방식")
    keys = [k for k in jwks.get("keys") or [] if k.get("kty") == "RSA" and k.get("use", "sig") == "sig" and (not head.get("kid") or k.get("kid") == head["kid"])]
    if not any(_rs256(f"{h}.{p}".encode("ascii"), sig, k) for k in keys):
        raise bad("서명")
    aud = claims.get("aud")
    if claims.get("iss") != issuer:
        raise bad("발급자")
    if audience not in (aud if isinstance(aud, list) else [aud]):
        raise bad("받는 앱")
    if float(claims.get("exp") or 0) < now - 60 or float(claims.get("iat") or 0) > now + 300:
        raise bad("시각")
    if not same(str(claims.get("nonce") or ""), nonce):
        raise bad("nonce")
    if not claims.get("sub"):
        raise bad("계정")
    return claims


# ── 로그인 ───────────────────────────────────────────────────


@dataclass
class OAuthClient:
    spec: OAuthSpec
    vault: Vault
    open_browser: Callable[[str], None] | None = None  # 비우면 키체인 도우미가 기본 브라우저를 연다
    tls: Any = None
    clock: Callable[[], float] = time.time
    lock_dir: Path = field(default_factory=lambda: LOCK_DIR)

    def __post_init__(self) -> None:
        self._lock = threading.Lock()
        self._unsaved: dict[str, Any] | None = None

    # 발급받은 client_id와 이 맥의 식별자. 비밀은 아니지만 로그아웃 뒤에도 남겨 두어야 같은 연결로 다시 로그인한다.
    @property
    def _reg_account(self) -> str:
        return f"{self.spec.id}:client"

    def registration(self) -> dict[str, Any]:
        try:
            return json.loads(self.vault.get(self._reg_account).reveal())
        except VaultError as exc:
            if exc.code != "notFound":
                raise
            return {}

    def login(self, *, timeout: float = 300.0, cancel: CancelToken | None = None) -> dict[str, Any]:
        s = self.spec
        reg = self.registration() if s.dynamic_client else {}
        if s.dynamic_client and not reg.get("host_id"):
            reg = {"host_id": f"urn:uuid:{uuid.uuid4()}"}
            self._save_registration(reg)
        verifier, challenge = pkce()
        state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        rx = Receiver(s.callback_path, state, state_required_on_error=not s.key_exchange)
        client_id = reg.get("client_id") or s.client_id
        if s.key_exchange:
            q = {"callback_url": rx.redirect_uri + f"?state={state}", "code_challenge": challenge, "code_challenge_method": "S256"}
        else:
            q = {"response_type": "code", "client_id": client_id, "redirect_uri": rx.redirect_uri, "scope": s.scope, "state": state, "code_challenge": challenge, "code_challenge_method": "S256"}
            if s.issuer:
                q["nonce"] = nonce
            if s.resource:
                q["resource"] = s.resource
            if s.dynamic_client:
                q["ext_agent_host_id"] = reg["host_id"]
                if not reg.get("client_id"):
                    q["agent_name_hint"] = s.agent_name
        (self.open_browser or self.vault.browse)(s.authorize_url + "?" + urllib.parse.urlencode(q))
        got = rx.wait(timeout, cancel)
        if "error" in got:
            raise OAuthError("denied", "로그인 화면에서 연결을 허락하지 않았습니다.")
        if got.get("iss") and s.issuer and got["iss"] != s.issuer:
            raise OAuthError("state", "다른 곳에서 온 로그인 응답이라 버렸습니다.")
        issued = got.get("client_id") or ""
        if s.dynamic_client:
            if reg.get("client_id"):
                if issued and issued != reg["client_id"]:
                    raise OAuthError("state", "저장된 연결과 다른 등록 번호가 돌아와 버렸습니다.")
            elif not issued or issued == s.client_id:
                raise OAuthError("config", "공급자가 앱 등록 번호를 주지 않았습니다.")
            else:
                reg["client_id"] = issued
            client_id = reg["client_id"]
        if not got.get("code"):
            raise OAuthError("token", "로그인 응답에 코드가 없습니다.")
        if s.key_exchange:
            tok = self._post_json(s.token_url, {"code": got["code"], "code_verifier": verifier, "code_challenge_method": "S256"})
            key = str(tok.get("key") or "")
            if not key:
                raise OAuthError("token", "공급자가 키를 주지 않았습니다.")
            self.vault.put(s.account, key, label=f"Kordel · {s.title}", kind="api_key", last4=key[-4:], via="oauth")
            return {"account": s.account, "last4": key[-4:]}
        form = {"grant_type": "authorization_code", "client_id": client_id, "code": got["code"], "code_verifier": verifier, "redirect_uri": rx.redirect_uri}
        if s.resource:
            form["resource"] = s.resource
        try:
            tok = self._post_form(s.token_url, form)
        except NetError as exc:
            if s.dynamic_client and reg.get("client_id"):
                self._save_registration(reg)  # 다시 시도할 때 같은 등록을 쓴다
            raise OAuthError("token", f"토큰을 받지 못했습니다: {exc.message}") from None
        who: dict[str, Any] = {}
        if s.issuer:
            who = verify_id_token(str(tok.get("id_token") or ""), self._get_json(s.jwks_url), issuer=s.issuer, audience=client_id, nonce=nonce, now=self.clock())
            if reg.get("sub") and reg["sub"] != who["sub"]:
                raise OAuthError("id_token", "처음 연결한 계정과 다른 계정으로 로그인했습니다.")
        if s.dynamic_client:
            self._save_registration({**reg, "sub": who.get("sub", "")})
        rec = self._record(tok, {"client_id": client_id, "email": who.get("email", "")})
        self._save(rec)
        plan = not s.needs_scope or s.needs_scope in rec["scopes"]
        return {"account": s.account, "email": who.get("email", ""), "plan": plan}

    # ── 토큰 쓰기 ──

    def headers(self, force: bool = False) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.access_token(force).reveal()}"}

    def access_token(self, force: bool = False) -> Secret:
        """만료가 가까우면 새로 받는다. 갱신 토큰은 한 번만 쓸 수 있으므로 앱 전체에서 한 번에 하나만 갱신한다."""
        with self._lock:
            rec = self._load()
            before = rec["access_token"]
            if not force and rec["expires_at"] - self.clock() > 120:
                return Secret(before)
            with self._file_lock():
                rec = self._load()
                if rec["access_token"] != before and rec["expires_at"] - self.clock() > 120:
                    return Secret(rec["access_token"])  # 다른 프로세스가 방금 갱신했다
                return Secret(self._refresh(rec)["access_token"])

    def _refresh(self, rec: dict[str, Any]) -> dict[str, Any]:
        s = self.spec
        if not rec.get("refresh_token"):
            self.vault.delete(s.account)
            raise OAuthError("reconnect", f"{s.title} 연결이 끝났습니다. 다시 로그인해 주세요.")
        form = {"grant_type": "refresh_token", "client_id": rec["client_id"], "refresh_token": rec["refresh_token"]}
        if s.resource:
            form["resource"] = s.resource
        try:
            tok = self._post_form(s.token_url, form)
        except NetError as exc:
            if exc.code in DEAD_REFRESH:
                self.vault.delete(s.account)
                raise OAuthError("reconnect", f"{s.title} 연결이 끝났습니다. 다시 로그인해 주세요.") from None
            if exc.code == "invalid_client":
                raise OAuthError("config", "앱 등록 정보가 맞지 않습니다.") from None
            raise  # 통신 오류로는 토큰을 지우지 않는다
        new = self._record(tok, rec)
        self._unsaved = new  # 새 갱신 토큰을 받은 순간 옛것은 죽는다. 저장에 실패해도 잃어버리지 않게 먼저 들고 있는다
        self._save(new)
        return new

    def logout(self) -> bool:
        """원격 연결까지 끊었으면 True. 확인하지 못해도 이 맥의 토큰은 지운다."""
        s, ok = self.spec, False
        with self._lock:
            try:
                rec = self._load()
            except OAuthError:
                return True
            if s.revoke_url and rec.get("refresh_token"):
                for wait in (0.0, 0.5, 1.5):
                    time.sleep(wait)
                    try:
                        self._post_form(s.revoke_url, {"token": rec["refresh_token"], "token_type_hint": "refresh_token", "client_id": rec["client_id"]}, empty_ok=True)
                        ok = True
                        break
                    except NetError as exc:
                        if exc.kind not in ("network", "timeout", "unavailable"):
                            break
            self._unsaved = None
            self.vault.delete(s.account)
        return ok

    # ── 저장 ──

    def _record(self, tok: dict[str, Any], old: dict[str, Any]) -> dict[str, Any]:
        if not tok.get("access_token"):
            raise OAuthError("token", "공급자가 토큰을 주지 않았습니다.")
        return {
            "client_id": old.get("client_id", ""), "email": old.get("email", ""), "access_token": tok["access_token"], "refresh_token": tok.get("refresh_token") or old.get("refresh_token", ""),
            "expires_at": self.clock() + float(tok.get("expires_in") or 3600), "scopes": str(tok["scope"]).split() if tok.get("scope") else old.get("scopes", []),
        }

    def _load(self) -> dict[str, Any]:
        if self._unsaved is not None:
            self._save(self._unsaved)
        try:
            return json.loads(self.vault.get(self.spec.account).reveal())
        except VaultError as exc:
            if exc.code == "notFound":
                raise OAuthError("reconnect", f"{self.spec.title}에 연결되어 있지 않습니다.") from None
            raise

    def _save(self, rec: dict[str, Any]) -> None:
        plan = not self.spec.needs_scope or self.spec.needs_scope in rec["scopes"]
        self.vault.put(self.spec.account, json.dumps(rec), label=f"Kordel · {self.spec.title}", kind="oauth", who=rec.get("email", ""), plan=plan)
        self._unsaved = None

    def _save_registration(self, reg: dict[str, Any]) -> None:
        self.vault.put(self._reg_account, json.dumps(reg), label=f"Kordel · {self.spec.title} 앱 등록", kind="client")

    @contextlib.contextmanager
    def _file_lock(self) -> Iterator[None]:
        self.lock_dir.mkdir(parents=True, exist_ok=True)
        with (self.lock_dir / f"{self.spec.id}.lock").open("w") as f:  # 내용은 언제나 비어 있다
            fcntl.flock(f, fcntl.LOCK_EX)
            yield

    # ── 통신 ──

    def _url(self, url: str) -> tuple[Endpoint, str]:
        u = urllib.parse.urlsplit(url)
        return Endpoint(u.scheme, u.hostname or "", u.port or 443, "", self.tls), u.path + (f"?{u.query}" if u.query else "")

    def _post_form(self, url: str, form: dict[str, str], *, empty_ok: bool = False) -> dict[str, Any]:
        ep, path = self._url(url)
        hide = tuple(v for k, v in form.items() if k in ("code", "code_verifier", "refresh_token", "token"))
        r = request(ep, "POST", path, headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}, body=urllib.parse.urlencode(form).encode(), timeout=30, secrets=hide)
        raw = r.read_all()
        if empty_ok and not raw.strip():
            return {}
        try:
            obj = json.loads(raw)
        except ValueError:
            raise NetError("protocol", "토큰 응답이 JSON이 아닙니다.") from None
        return obj if isinstance(obj, dict) else {}

    def _post_json(self, url: str, obj: dict[str, str]) -> dict[str, Any]:
        ep, path = self._url(url)
        try:
            return request(ep, "POST", path, body=json.dumps(obj).encode(), timeout=30, secrets=(obj["code"], obj["code_verifier"])).json()
        except NetError as exc:
            raise OAuthError("token", f"키를 받지 못했습니다: {exc.message}") from None

    def _get_json(self, url: str) -> dict[str, Any]:
        ep, path = self._url(url)
        return request(ep, "GET", path, timeout=20).json()
