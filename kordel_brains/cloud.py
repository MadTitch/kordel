"""Tier 3: 앱 안에서 연결한 공식 클라우드 계정으로 도는 두뇌.

외부 CLI도 SDK도 없다. 키체인에서 꺼낸 자격증명으로 공급자 API에 직접 말을 걸고, 도구는 Kordel 안에서 실행한다.
비밀 서랍은 키체인을 열기도 전에 거절한다.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field, replace
from typing import Any, Callable

from sallim_os.ledger import Ledger

from .local import to_result
from .loop import Limits, run_agent
from .net import CancelToken, Endpoint, NetError, request
from .oauth import CHATGPT, OPENROUTER, OAuthClient, OAuthError, OAuthSpec
from .prompting import opening, steward_prompt
from .result import BrainRunResult
from .scope import ALL_TOOLS, Clearance, RunAborted, RunScope, ScopedDispatcher
from .texts import texts_for
from .vault import Vault, VaultError
from .wires import AnthropicWire, GeminiWire, OpenAIChatWire, OpenAIResponsesWire, Wire


@dataclass(frozen=True)
class Provider:
    id: str
    title: str
    host: str
    wire: Callable[..., Wire]
    base: str = ""
    header: str = "Authorization"  # Anthropic도 2026-10-21 규격부터 이것이 기본이고 x-api-key는 옛 방식이다
    models_path: str = "/v1/models"
    check_path: str = ""  # 모델 목록이 공개라 키 확인에 쓸 수 없는 곳만 따로 둔다
    prefer: tuple[str, ...] = ()  # 앞에 있는 것부터. 실제로 계정에 열려 있는 것만 고른다
    key_prefix: str = ""
    key_page: str = ""
    help: str = ""
    oauth: OAuthSpec | None = None
    wire_kw: dict[str, Any] = field(default_factory=dict, hash=False)

    @property
    def account(self) -> str:
        return self.oauth.account if self.oauth else f"{self.id}:api_key"

    def auth_header(self, key: str) -> dict[str, str]:
        return {self.header: f"Bearer {key}" if self.header == "Authorization" else key}


# 모델 이름은 2026-12-28에 각 공급자 공식 문서에서 옮겼다. 목록 조회로 계정에 열린 것만 쓰므로 이름이 바뀌어도 멈추지 않는다.
PROVIDERS: dict[str, Provider] = {
    p.id: p
    for p in (
        Provider("anthropic", "Anthropic Claude", "api.anthropic.com", AnthropicWire, prefer=("claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5"), key_prefix="sk-ant-", key_page="https://platform.claude.com/settings/keys", help="Claude Console에서 만든 API 키를 붙여 넣으세요. 쓴 만큼 요금이 나옵니다. Claude 구독(Pro·Max)과는 따로입니다."),
        Provider("openai", "OpenAI", "api.openai.com", OpenAIResponsesWire, base="/v1", prefer=("gpt-6.3-astra", "gpt-6.2-sol", "gpt-6-astra"), key_prefix="sk-", key_page="https://platform.openai.com/api-keys", help="OpenAI 플랫폼에서 만든 API 키를 붙여 넣으세요. 쓴 만큼 요금이 나옵니다."),
        Provider("google", "Google Gemini", "generativelanguage.googleapis.com", GeminiWire, header="x-goog-api-key", models_path="/v1/models?pageSize=1000", prefer=("gemini-4-carbon", "gemini-4-neon", "gemini-3.8-flash"), key_page="https://aistudio.google.com/apikey", help="Google AI Studio에서 만든 키를 붙여 넣으세요."),
        Provider("xai", "xAI Grok", "api.x.ai", OpenAIChatWire, base="/v1", models_path="/v1/models", prefer=("grok-4", "grok-4-fast", "grok-3"), key_prefix="xai-", key_page="https://console.x.ai/", wire_kw={"stream": False}, help="xAI Console에서 만든 API 키를 붙여 넣으세요."),
        Provider("chatgpt", "ChatGPT 요금제", "api.openai.com", OpenAIResponsesWire, base="/v1", prefer=("gpt-6.2-sol", "gpt-6.1-sol"), oauth=CHATGPT, wire_kw={"chatgpt_plan": True}, help="브라우저에서 ChatGPT 계정으로 로그인합니다. 사용량은 회원님의 ChatGPT 요금제에서 빠집니다."),
        Provider("openrouter", "OpenRouter", "openrouter.ai", OpenAIChatWire, base="/api/v1", models_path="/api/v1/models", check_path="/api/v1/key", prefer=("anthropic/claude-opus-5.6", "openai/gpt-6.2-sol"), oauth=OPENROUTER, wire_kw={"stream": False, "temperature": None, "echo_reasoning": True}, help="브라우저에서 로그인하면 여러 회사의 모델을 한 계정으로 씁니다."),
    )
}


@dataclass
class CloudLink:
    """한 공급자와의 연결. 연결·확인·끊기를 맡는다."""

    provider: Provider
    vault: Vault
    tls: Any = None
    port: int = 443
    host: str = ""  # 시험에서만 바꾼다
    oauth_kw: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        p = self.provider
        self.client = OAuthClient(p.oauth, self.vault, tls=self.tls, **self.oauth_kw) if p.oauth else None
        self._fetched: tuple[float, list[str]] | None = None

    def endpoint(self, base: str = "") -> Endpoint:
        return Endpoint("https", self.host or self.provider.host, self.port, base, self.tls)

    def auth(self, force: bool = False) -> dict[str, str]:
        """요청할 때마다 키체인에서 꺼낸다. 실행이 끝난 뒤까지 들고 있지 않는다."""
        if self.client is not None and not self.client.spec.key_exchange:
            return self.client.headers(force)
        if force:
            raise NetError("auth", "키가 맞지 않습니다. 다시 연결해 주세요.", status=401)
        return self.provider.auth_header(self.vault.get(self.provider.account).reveal())

    def connect(self, *, cancel: CancelToken | None = None) -> dict[str, Any]:
        """창(키) 또는 브라우저(로그인)로 연결하고, 실제로 되는지 확인한 뒤에만 '연결됨'이라고 한다."""
        p = self.provider
        if self.client is not None:
            meta = self.client.login(cancel=cancel)
            if meta.get("plan") is False:
                return {**meta, "ok": False, "code": "NO_PLAN_SCOPE", "message": "로그인은 됐지만 요금제 사용을 허락하지 않아 모델을 쓸 수 없습니다. 다시 연결하면서 허락하거나 API 키를 쓰세요."}
        else:
            meta = self.vault.ask_key(p.account, title=p.title, help=p.help, page=p.key_page, prefix=p.key_prefix)
        return {**meta, **self.check()}

    def check(self) -> dict[str, Any]:
        """대화 글은 보내지 않고 모델 목록만 받아 본다. 요금이 들지 않는다."""
        p = self.provider
        try:
            if p.check_path:
                request(self.endpoint(), "GET", p.check_path, headers=self.auth(), timeout=15).json()
            models = self.models(refresh=True)
        except (NetError, OAuthError, VaultError) as exc:
            kind = getattr(exc, "kind", "") or getattr(exc, "code", "")
            if kind == "auth":
                if self.client is None:
                    self.vault.delete(p.account)  # 틀린 키를 '연결됨'으로 남겨 두지 않는다
                return {"ok": False, "code": "BAD_KEY", "message": f"{p.title}이(가) 이 키를 받아 주지 않아 지웠습니다. 다시 확인해 주세요."}
            return {"ok": False, "code": str(kind).upper(), "message": f"저장했지만 아직 확인하지 못했습니다: {exc.message}"}
        if not models:
            return {"ok": False, "code": "NO_MODEL", "message": "이 계정에서 쓸 수 있는 모델이 없습니다."}
        return {"ok": True, "model": self.pick(models), "models": models[:60]}

    def models(self, *, refresh: bool = False) -> list[str]:
        if not refresh and self._fetched and time.monotonic() - self._fetched[0] < 3600:
            return self._fetched[1]
        obj = request(self.endpoint(), "GET", self.provider.models_path, headers={**self.auth(), **({"anthropic-version": AnthropicWire.VERSION} if self.provider.id == "anthropic" else {})}, timeout=15).json()
        out = []
        for m in obj.get("models") or obj.get("data") or []:
            if m.get("visibility") not in (None, "list") or ("supportedGenerationMethods" in m and "generateContent" not in m["supportedGenerationMethods"]):
                continue
            out.append(str(m.get("slug") or m.get("id") or m.get("name") or "").removeprefix("models/"))
        self._fetched = (time.monotonic(), [x for x in out if x])
        return self._fetched[1]

    def pick(self, models: list[str]) -> str:
        return next((m for m in self.provider.prefer if m in models), models[0] if models else (self.provider.prefer or ("",))[0])

    def disconnect(self) -> dict[str, Any]:
        """토큰·키를 바로 지운다. 로그인 연결이면 공급자 쪽도 끊는다."""
        if self.client is not None and not self.client.spec.key_exchange:
            ok = self.client.logout()
            return {"ok": True, "remote_revoked": ok, "message": "" if ok else f"이 맥에서는 지웠지만 {self.provider.title} 쪽 연결이 끊겼는지 확인하지 못했습니다. 계정 설정에서 한 번 확인해 주세요."}
        self.vault.delete(self.provider.account)
        return {"ok": True, "message": f"이 맥에서 지웠습니다. 키를 완전히 없애려면 {self.provider.title} 사이트에서도 지우세요."}


@dataclass
class KeychainCloudBrainAdapter:
    link: CloudLink
    model: str = ""
    prefix: str = "kordel"
    tools: tuple[str, ...] = ALL_TOOLS
    limits: Limits = field(default_factory=lambda: Limits(max_steps=20, timeout=240))
    name: str = "keychain_cloud"

    @property
    def model_label(self) -> str:
        return f"{self.link.provider.title}" + (f" · {self.model}" if self.model else "")

    def run_matter(self, ledger: Ledger, matter_id: str, prompt: str, *, run: dict[str, Any], timeout: float | None = None, on_event: Callable[[dict[str, Any]], None] | None = None, cancel: CancelToken | None = None) -> BrainRunResult:
        t0 = time.perf_counter()
        p = self.link.provider
        t = texts_for(prompt)

        def stopped(outcome: str, msg: str, code: str, relay: bool = False) -> BrainRunResult:
            return BrainRunResult(ok=False, adapter=self.name, model_label=self.model_label, output_text="", elapsed_ms=int((time.perf_counter() - t0) * 1000), quota_or_auth_issue=relay, error=msg, raw_meta={"code": code}, run_id=run["id"], outcome=outcome)

        def scope() -> RunScope:
            return RunScope(matter_id, run["id"], run["start_seq"], self.name, self.model_label, Clearance.REMOTE, self.tools, prefix=self.prefix, texts=t)

        try:
            ScopedDispatcher(ledger, scope())  # 비밀·잠긴 건이면 여기서 끝난다. 키체인도 네트워크도 아직 건드리지 않았다
            if not self.model:
                self.model = self.link.pick(self.link.models())
            d = ScopedDispatcher(ledger, scope(), request=prompt)
        except RunAborted as exc:
            return stopped("blocked", exc.message, exc.code)
        except (VaultError, OAuthError) as exc:
            return stopped("interrupted", exc.message, exc.code, relay=True)
        except NetError as exc:
            return stopped("interrupted", exc.message, exc.kind.upper(), relay=True)

        def auth(force: bool) -> dict[str, str]:
            try:
                return self.link.auth(force)
            except (VaultError, OAuthError) as exc:
                raise NetError("auth", exc.message, code=exc.code) from None

        wire = p.wire(self.model, steward_prompt(self.prefix), d.specs(), **p.wire_kw)
        loop = run_agent(
            ledger=ledger, dispatcher=d, wire=wire, endpoint=self.link.endpoint(p.base), auth=auth, prompt=opening(d, prompt, t=t),
            limits=replace(self.limits, timeout=timeout) if timeout else self.limits, on_event=on_event, cancel=cancel,
        )
        return to_result(self.name, self.model_label, run["id"], loop, t0, d, t, {"provider": p.id, "model": self.model})
