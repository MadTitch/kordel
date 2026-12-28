"""Tier 2: 이 맥에서 도는 오픈모델 두뇌.

두 갈래가 있다.
  - Kordel이 직접 띄운 엔진(`engine.ManagedEngine`): 바깥 연결을 막은 울타리 안의 llama-server
  - 사용자가 이미 켜 둔 서버: Ollama, llama-server, mlx_lm.server, LM Studio

주소가 127.0.0.1이라고 해서 글이 이 맥에 머무는 것은 아니다. Ollama는 클라우드 모델을 같은 주소로 중계하고,
8080에는 외부 API로 넘기는 프록시가 떠 있을 수 있다. 그래서 가중치가 이 맥에 있고 프로세스가 아는 엔진일 때만
온디바이스로 치고, 확인하지 못한 서버는 원격 두뇌와 똑같이 다룬다(비밀 서랍 금지).
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable

from sallim_os.ledger import Ledger

from .guided import Stopped, Work, close_run, digest, grounded, kind_of, lines_with, titled
from .loop import Limits, LoopResult, run_agent
from .net import CancelToken, Endpoint, NetError, request
from .prompting import opening, restate, small_prompt, steward_prompt
from .result import BrainRunResult
from .texts import KO, Texts, texts_for
from .scope import ALL_TOOLS, LOCAL_TOOLS, Clearance, RunAborted, RunScope, ScopedDispatcher, leave_handoff
from .words import mentions, other_script, same_facts, says_unknown, squash, telling_words
from .verify import ModelVerifier, cite
from .wires import OllamaWire, OpenAIChatWire, Wire

# llama-server는 최근 판부터 기본 포트가 9931이다. 8080은 이전 판과 mlx_lm.server가 쓴다.
PORTS: dict[int, str] = {11434: "ollama", 8080: "openai", 9931: "openai", 1234: "lmstudio"}
MIN_WEIGHTS = 50_000_000  # 이보다 작으면 이름표뿐인 원격 모델로 본다
BIG_MODEL = 10_000_000_000  # 파일 크기. 이보다 큰 모델은 재 보지 못해 어림으로 정했다


@dataclass(frozen=True)
class LocalModel:
    id: str
    size: int = 0
    ctx: int = 0
    remote: str = ""  # 비어 있지 않으면 글이 나가는 곳


@dataclass(frozen=True)
class Runtime:
    kind: str  # kordel | ollama | llama-server | mlx | lmstudio | unknown
    port: int
    models: tuple[LocalModel, ...] = ()
    version: str = ""
    model_path: str = ""
    needs_key: bool = False

    @property
    def usable(self) -> bool:
        return bool(self.models) and not self.needs_key


@dataclass(frozen=True)
class Attestation:
    on_device: bool
    why: str
    pid: int = 0
    exe: str = ""
    tools: bool = True  # 이 모델이 도구 호출을 할 줄 아는가(Ollama가 알려 준다)


# ── 찾기 (수십 ms) ───────────────────────────────────────────


def _get(port: int, path: str, timeout: float) -> Any:
    return request(Endpoint.loopback(port), "GET", path, timeout=timeout, connect_timeout=timeout).json()


def probe(port: int, hint: str = "", timeout: float = 0.15) -> Runtime | None:
    """한 포트에 무엇이 떠 있는지 본다. 주소록·문서·질문은 보내지 않고 GET만 한다."""
    hint = hint or PORTS.get(port, "openai")
    try:
        if hint == "ollama":
            tags = _get(port, "/api/tags", timeout)
            return Runtime("ollama", port, tuple(_ollama_model(m) for m in tags.get("models") or []))
        try:
            props = _get(port, "/props", timeout)
        except NetError as exc:
            if exc.kind in ("network", "timeout"):
                return None
            if exc.status == 401:
                return Runtime("llama-server", port, needs_key=True)
            props = {}
        if isinstance(props, dict) and props.get("model_path"):
            ctx = int(((props.get("default_generation_settings") or {}).get("n_ctx")) or 0)
            path = str(props["model_path"])
            size = Path(path).stat().st_size if Path(path).is_file() else 0
            return Runtime("llama-server", port, (LocalModel(str(props.get("model_alias") or path), size, ctx),), str(props.get("build_info") or ""), path)
        got = _get(port, "/v1/models", timeout)
        rows = got.get("data") if isinstance(got, dict) else None
        if not isinstance(rows, list):
            return None
        return Runtime("lmstudio" if hint == "lmstudio" else "unknown", port, tuple(LocalModel(str(m.get("id") or "")) for m in rows if isinstance(m, dict) and m.get("id")))
    except NetError as exc:
        return Runtime("unknown", port, needs_key=True) if exc.status == 401 else None
    except (ValueError, TypeError, AttributeError, OSError):
        return None


def _ollama_model(m: dict[str, Any]) -> LocalModel:
    name = str(m.get("model") or m.get("name") or "")
    remote = str(m.get("remote_host") or m.get("remote_model") or "")
    if not remote and re.search(r"[:-]cloud$", name):
        remote = "ollama.com"
    size = int(m.get("size") or 0)
    if not remote and size < MIN_WEIGHTS:
        remote = "가중치 없음"
    return LocalModel(name, size, remote=remote)


def scan_runtimes(ports: dict[int, str] | None = None, timeout: float = 0.15) -> list[Runtime]:
    todo = list((ports or PORTS).items())
    with ThreadPoolExecutor(len(todo)) as ex:
        return [r for r in ex.map(lambda x: probe(x[0], x[1], timeout), todo) if r is not None]


# ── 정말 이 맥에서 도는가 ────────────────────────────────────


def listener(port: int) -> tuple[int, str, str]:
    """이 포트를 듣고 있는 프로세스의 (번호, 실행 파일, 명령줄)."""
    try:
        r = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", f"-iTCP:{port}", "-sTCP:LISTEN", "-Fp"], capture_output=True, text=True, timeout=3)
        pid = next((int(x[1:]) for x in r.stdout.splitlines() if x.startswith("p")), 0)
        if not pid:
            return 0, "", ""
        exe = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "comm="], capture_output=True, text=True, timeout=3).stdout.strip()
        args = subprocess.run(["/bin/ps", "-ww", "-p", str(pid), "-o", "args="], capture_output=True, text=True, timeout=3).stdout.strip()
        return pid, exe, args
    except (OSError, ValueError, subprocess.SubprocessError):
        return 0, "", ""


def attest(rt: Runtime, model: LocalModel, *, who: Callable[[int], tuple[int, str, str]] = listener) -> Attestation:
    """글이 이 맥을 떠나지 않는다고 말할 수 있는가. 확인하지 못하면 '아니요'다."""
    if model.remote:
        return Attestation(False, f"이 모델은 이 맥이 아니라 {model.remote}에서 돕니다.")
    pid, exe, args = who(rt.port)
    name = Path(exe).name.lower()
    if not pid:
        return Attestation(False, "이 포트를 연 프로그램을 확인하지 못했습니다.")
    if rt.kind == "ollama":
        if name != "ollama":
            return Attestation(False, f"Ollama 주소를 다른 프로그램({name})이 쓰고 있습니다.", pid, exe)
        try:
            show = request(Endpoint.loopback(rt.port), "POST", "/api/show", body=('{"model":"%s"}' % model.id.replace("\\", "").replace('"', "")).encode(), timeout=2).json()
        except NetError:
            return Attestation(False, "모델 정보를 확인하지 못했습니다.", pid, exe)
        far = show.get("remote_host") or show.get("remote_model")
        if far:
            return Attestation(False, f"이 모델은 {far}로 글을 보냅니다.", pid, exe)
        if model.size < MIN_WEIGHTS:
            return Attestation(False, "이 맥에 모델 파일이 없습니다.", pid, exe)
        return Attestation(True, "모델 파일이 이 맥에 있고 Ollama가 직접 돌립니다.", pid, exe, "tools" in (show.get("capabilities") or ["tools"]))
    if rt.kind == "llama-server":
        if not name.startswith("llama"):
            return Attestation(False, f"llama-server로 보이지만 실제 프로그램은 {name}입니다.", pid, exe)
        if re.search(r"(^|\s)--(rpc|connect|agent|ui-mcp-proxy|webui-mcp-proxy)(\s|=|$)", args):
            return Attestation(False, "다른 컴퓨터와 나눠 도는 설정으로 켜져 있습니다.", pid, exe)
        if model.size < MIN_WEIGHTS:
            return Attestation(False, "이 맥에서 모델 파일을 찾지 못했습니다.", pid, exe)
        return Attestation(True, "모델 파일이 이 맥에 있고 llama-server가 직접 돌립니다.", pid, exe)
    if re.search(r"\bmlx_lm(\.|\s+)server\b", args):
        return Attestation(True, "mlx_lm이 이 맥에서 직접 돌립니다.", pid, exe)
    return Attestation(False, f"모르는 프로그램({name})이라 글이 어디로 가는지 확인할 수 없습니다.", pid, exe)


# ── 두뇌 ─────────────────────────────────────────────────────


_CHATTER = re.compile(r"(사실|결론|마감).{0,12}(등록|남기|남깁|마감)")


def tidy(text: str, proofs: list[str], t: Texts = KO) -> str:
    """작은 모델이 답에 섞는 '사실로 등록하고 결론을 남깁니다' 줄을 빼고, 검사를 통과한 근거 문장을 붙인다."""
    kept = "\n".join(x for x in text.splitlines() if re.search(r"\d", x) or not _CHATTER.search(x)).strip() or text
    return kept + "".join(f"\n{t.source}: {p}" for p in list(dict.fromkeys(proofs))[:3] if squash(p.partition("」 ")[2]) not in squash(kept))


def to_result(name: str, label: str, run_id: str, loop: LoopResult, t0: float, d: ScopedDispatcher, t: Texts, extra: dict[str, Any] | None = None) -> BrainRunResult:
    """루프 결과를 기존 라우터·마루가 쓰는 모양으로 바꾼다."""
    ok = loop.outcome in ("completed", "waiting_owner")
    odd = d.odd_numbers(loop.text) if ok else []
    if odd and d.verifier is not None:
        d.verified = False
    text = tidy(loop.text, list(d.proofs.values()), t) if ok and d.verifier is not None else loop.text
    if ok and d.unsummed:
        text = "\n".join([t.no_sum, *(f"{t.written}: {p}" for p in d.unsummed)])  # 단가를 합계처럼 말한 문장은 보여 주지 않는다
    elif ok and d.verified is False and not says_unknown(text):
        text = f"{t.odd_note.format(n=', '.join(odd)) if odd else t.unsure}\n{text}"
    return BrainRunResult(
        ok=ok, adapter=name, model_label=label, output_text=text, elapsed_ms=int((time.perf_counter() - t0) * 1000), quota_or_auth_issue=loop.relay, error=loop.error,
        raw_meta={"code": loop.code, "steps": loop.steps, "usage": loop.usage, "sent_bytes": loop.sent_bytes, "unsourced_numbers": odd, "fact_ids": list(d.fact_ids), "withheld_docs": d.withheld_docs, "verified": d.verified, "seen": d.unsummed[0] if d.unsummed else "", **(extra or {})},
        run_id=run_id, finish_receipt=ok, outcome=loop.outcome, tool_calls=[{"tool": c["tool"], "ok": c["ok"], "code": c["code"]} for c in loop.calls],
    )


class _ServerReader:
    """guided.Reader: 로컬 서버에 거는 부탁. 답은 정해진 틀로, 판정은 '예/아니요' 한 낱말로 받는다."""

    def __init__(self, a: "LocalOpenModelAdapter", d: ScopedDispatcher, t: Texts, cancel: CancelToken | None) -> None:
        self.a, self.d, self.cancel = a, d, cancel
        self.checker = ModelVerifier(a._ask_once, t)

    def ask(self, rule: str, text: str, schema: dict[str, Any], *, max_tokens: int, timeout: float) -> dict[str, Any]:
        self._alive()
        try:
            return self.a._ask_json(rule, text, schema, max_tokens, timeout, self.cancel)
        except NetError as exc:
            raise Stopped("timeout" if exc.kind == "timeout" else "exited", exc.message) from None

    def fits(self, question: str, name: str, anchor: str, text: str, timeout: float) -> bool:
        """'박시우 선생님 교실'을 물었는데 이 줄에는 없는 '박시우'가 다른 줄에 있으면, 모델이 맞다고 해도 답이 아니다."""
        self._alive()
        here = f"{text} {titled(name, anchor)}"
        if any(not mentions(here, k) and lines_with(self.d, k) for k in telling_words(question)):
            return False
        try:
            proof = cite(name, anchor, text)
            return self.checker.answer_ok(question, [proof]) and (" | " not in text or self.checker.row_ok(question, proof))
        except NetError as exc:
            raise Stopped("timeout" if exc.kind == "timeout" else "exited", exc.message) from None

    def seems(self, question: str, name: str, anchor: str, text: str, timeout: float) -> bool:
        return False  # fits가 이미 같은 것을 물었다

    def _alive(self) -> None:
        self.d.assert_live()
        if self.cancel is not None and self.cancel.cancelled:
            raise Stopped("exited", self.cancel.reason)


@dataclass
class LocalOpenModelAdapter:
    """외부 SDK 없이 로컬 서버의 도구 호출 규격만으로 Kordel 시스템콜을 돌리는 두뇌."""

    runtime: Runtime
    model: LocalModel
    engine: Any = None  # Kordel이 직접 띄운 엔진이면 ManagedEngine
    tools: tuple[str, ...] | None = None
    num_ctx: int = 16384
    prefix: str = "kordel"
    limits: Limits = field(default_factory=lambda: Limits(max_steps=12, timeout=180, result_chars=5000))
    attestor: Callable[[Runtime, LocalModel], Attestation] = attest
    verify: bool = True  # 등록할 사실과 결론을 새 대화에서 한 번 더 묻는다
    guided: bool = False  # 도구 호출이 서툰 모델이면 서버가 찾고 모델은 줄만 고른다(guided.py)
    name: str = "local_open_model"

    @property
    def model_label(self) -> str:
        short = Path(self.model.id).name.removesuffix(".gguf")
        return f"로컬 {short}"

    def attestation(self) -> Attestation:
        return self.engine.attestation() if self.engine is not None else self.attestor(self.runtime, self.model)

    def toolset(self) -> tuple[str, ...]:
        # 22개를 모두 싣는 것은 문맥도 크고 모델도 클 때뿐이다. 4B 모델에 다 주면 답은 맞아도 7초이던 것이 26초 걸렸다(같은 문항으로 잼).
        return self.tools or (ALL_TOOLS if self.num_ctx >= 32000 and self.model.size >= BIG_MODEL else LOCAL_TOOLS)

    def run_matter(self, ledger: Ledger, matter_id: str, prompt: str, *, run: dict[str, Any], timeout: float | None = None, on_event: Callable[[dict[str, Any]], None] | None = None, cancel: CancelToken | None = None) -> BrainRunResult:
        t0 = time.perf_counter()
        att = self.attestation()
        clearance = Clearance.DEVICE if att.on_device else Clearance.REMOTE
        if self.guided:
            return self._run_guided(ledger, matter_id, prompt, run, timeout, on_event, cancel, att, clearance, t0)
        tools = self.toolset()
        small = len(tools) <= len(LOCAL_TOOLS)
        t = texts_for(prompt)
        scope = RunScope(matter_id, run["id"], run["start_seq"], self.name, self.model_label, clearance, tools, "small" if small else "full", self.prefix, t)
        checker = ModelVerifier(self._ask_once, t) if self.verify else None
        try:
            d = ScopedDispatcher(ledger, scope, verifier=checker, request=prompt)
        except RunAborted as exc:
            return BrainRunResult(ok=False, adapter=self.name, model_label=self.model_label, output_text="", elapsed_ms=int((time.perf_counter() - t0) * 1000), error=f"{exc.message} {att.why}", raw_meta={"code": exc.code, "attestation": att.why}, run_id=run["id"], outcome="blocked")
        meaning = prompt
        if small:
            try:
                meaning = d.request = restate(lambda rule, text: self._ask_once(rule, text, 80), d, prompt, t)
            except NetError:
                pass
        length = 700 if small and kind_of(meaning) == "find" else 2048  # 작은 모델은 가끔 같은 말을 한도까지 되풀이한다(실측 73초)
        loop = run_agent(
            ledger=ledger, dispatcher=d, wire=self._wire(small_prompt(self.prefix, t) if small else steward_prompt(self.prefix), d.specs(), length), endpoint=self._endpoint(), auth=self._auth(),
            prompt=opening(d, prompt, presearch=small, t=t, meaning=meaning), limits=replace(self.limits, timeout=timeout) if timeout else self.limits, on_event=on_event, cancel=cancel,
        )
        if small and loop.outcome == "completed" and other_script(prompt, loop.text):
            loop.text = self._same_language(loop.text, d, t)
        res = to_result(self.name, self.model_label, run["id"], loop, t0, d, t, {"attestation": att.why, "on_device": att.on_device, "checks": checker.checks if checker else 0})
        return replace(res, output_text=f"{t.read_as.format(q=meaning)}\n{res.output_text}") if meaning != prompt and res.ok else res

    def _run_guided(self, ledger: Ledger, matter_id: str, prompt: str, run: dict[str, Any], timeout: float | None, on_event: Any, cancel: CancelToken | None, att: Attestation, clearance: Clearance, t0: float) -> BrainRunResult:
        t = texts_for(prompt)
        scope = RunScope(matter_id, run["id"], run["start_seq"], self.name, self.model_label, clearance, ("sallim_find", "sallim_open_batch", "sallim_read", "sallim_docs", "sallim_claim", "sallim_finish"), "full", self.prefix, t)
        d: ScopedDispatcher | None = None
        meta: dict[str, Any] = {"attestation": att.why, "on_device": att.on_device, "method": "guided"}

        def out(outcome: str, text: str = "", error: str = "", code: str = "", **more: Any) -> BrainRunResult:
            ok = outcome == "completed"
            return BrainRunResult(ok=ok, adapter=self.name, model_label=self.model_label, output_text=text, elapsed_ms=int((time.perf_counter() - t0) * 1000), error=error, raw_meta={**meta, "code": code, **more}, run_id=run["id"], finish_receipt=ok, outcome=outcome, tool_calls=[{"tool": c["tool"], "ok": c["ok"]} for c in d.calls] if d else [])

        try:
            d = ScopedDispatcher(ledger, scope)
            kind = kind_of(prompt)
            if kind == "make":
                return out("interrupted", error=t.cannot_make, code="NOT_SUPPORTED")
            w = Work(_ServerReader(self, d, t, cancel), d, prompt, on_event or (lambda e: None), time.monotonic() + (timeout or 90), t)
            if kind == "digest":
                text, found = digest(w)
            else:
                w.prompt = restate(w.reword, d, prompt, t)
                text, found = grounded(w)
            if w.prompt != prompt:
                text = f"{t.read_as.format(q=w.prompt)}\n{text}"
            text, receipt = close_run(ledger, scope, w, text, found, reason="onboard-model")
            more = {**w.meta, "grounded": found, "fact_ids": list(d.fact_ids)}
            return out("completed", text, **more) if receipt else out("interrupted", text, "마감 영수증이 없습니다.", "NO_RECEIPT", **more)
        except Stopped as exc:
            stopped = cancel is not None and cancel.cancelled
            if d is not None and not stopped:
                leave_handoff(ledger, scope, hypothesis="", fact_ids=d.fact_ids, reason=f"로컬 모델: {exc.code}")
            return out("interrupted", error=cancel.reason if stopped and cancel else f"로컬 모델이 멈췄습니다({exc.message or exc.code}).", code="CANCELLED" if stopped else exc.code)
        except RunAborted as exc:
            return out("blocked", error=exc.message, code=exc.code)

    def _wire(self, system: str, tools: Any, max_tokens: int, slot: int = 0) -> Wire:
        if self.runtime.kind == "ollama":
            return OllamaWire(self.model.id, system, tools, num_ctx=self.num_ctx, max_tokens=max_tokens)
        # 우리 엔진은 자리가 둘이다. 검사는 1번 자리에서 해야 본 대화의 캐시가 밀려나지 않는다.
        extra = {"id_slot": slot} if self.engine is not None and self.engine.parallel > 1 else {}
        return OpenAIChatWire(self.model.id, system, tools, max_tokens=max_tokens, extra=extra)

    def _endpoint(self) -> Endpoint:
        return Endpoint.loopback(self.runtime.port, "" if self.runtime.kind == "ollama" else "/v1")

    def _auth(self) -> Callable[[bool], dict[str, str]] | None:
        return (lambda force: self.engine.headers()) if self.engine is not None else None

    def _same_language(self, text: str, d: ScopedDispatcher, t: Texts) -> str:
        """질문과 다른 말로 나온 답을 옮긴다. 숫자나 부정이 달라졌으면 옮긴 글을 버리고 근거 문장만 보여 준다."""
        try:
            new = self._ask_once(t.rewrite, text, 400).strip()
        except NetError:
            new = ""
        if new and same_facts(text, new) and not other_script(t.request, new):
            return new
        if d.proofs:
            return "\n".join(f"{t.source}: {p}" for p in list(dict.fromkeys(d.proofs.values()))[:3])
        return t.unknown if says_unknown(text) else text

    def _ask_json(self, rule: str, text: str, schema: dict[str, Any], max_tokens: int, timeout: float, cancel: CancelToken | None = None) -> dict[str, Any]:
        """정해진 틀의 JSON으로만 답하게 한다. 틀은 서버가 강제하므로 도구 호출을 못 하는 모델도 할 수 있다."""
        shape = {k: v for k, v in schema.items() if not k.startswith("x-")} | {"additionalProperties": False}
        w = self._wire(rule, [], max_tokens)
        w.user(text)
        body = w.body()
        if self.runtime.kind == "ollama":
            body.update(format=shape, think=False)
        else:
            body.update(response_format={"type": "json_schema", "json_schema": {"name": "answer", "strict": True, "schema": shape}})
        auth = self._auth()
        resp = request(self._endpoint(), "POST", w.path(), headers=auth(False) if auth else {}, body=json.dumps(body, ensure_ascii=False).encode(), timeout=timeout, cancel=cancel)
        try:
            got = json.loads(w.consume(resp, lambda t: None).text)
        except ValueError:
            raise Stopped("decodingFailure", "정해진 틀로 답하지 못했습니다.") from None
        return got if isinstance(got, dict) else {}

    def _ask_once(self, system: str, text: str, max_tokens: int = 8) -> str:
        w = self._wire(system, [], max_tokens, slot=1)
        w.user(text)
        auth = self._auth()
        resp = request(self._endpoint(), "POST", w.path(), headers=auth(False) if auth else {}, body=json.dumps(w.body(), ensure_ascii=False).encode(), timeout=30)
        return w.consume(resp, lambda t: None).text
