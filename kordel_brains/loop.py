"""공급자 중립 에이전트 루프: 모델 ↔ 도구를 돌리고, 마감 영수증으로만 '완료'를 판정한다."""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from sallim_os.ledger import Ledger

from .net import CancelToken, Endpoint, NetError, redact, request
from .scope import PrivacyAbort, RunAborted, ScopedDispatcher, ToolOutcome, canonical_tool, leave_handoff, strict_receipt
from .wires import ToolCall, Turn, Wire

Event = Callable[[dict[str, Any]], None]


@dataclass(frozen=True)
class Limits:
    max_steps: int = 14  # 모델에게 말을 거는 횟수
    max_calls: int = 40  # 도구 호출 총 횟수
    timeout: float = 180.0  # 한 실행 전체 시간(초)
    result_chars: int = 9000  # 도구 결과 하나의 최대 글자
    same_call: int = 3  # 같은 인자로 같은 도구를 부를 수 있는 횟수
    nudges: int = 2  # 마감을 잊었을 때 알려 주는 횟수


@dataclass
class LoopResult:
    outcome: str  # completed | waiting_owner | interrupted | blocked | failed
    text: str = ""
    error: str = ""
    code: str = ""
    relay: bool = False  # 다음 두뇌로 넘길 일인가
    receipt: dict[str, Any] | None = None
    steps: int = 0
    calls: list[dict[str, Any]] = field(default_factory=list)
    usage: dict[str, int] = field(default_factory=lambda: {"in": 0, "out": 0})
    sent_bytes: int = 0


def run_agent(
    *,
    ledger: Ledger,
    dispatcher: ScopedDispatcher,
    wire: Wire,
    endpoint: Endpoint,
    auth: Callable[[bool], dict[str, str]] | None,
    prompt: str,
    limits: Limits = Limits(),
    on_event: Event | None = None,
    cancel: CancelToken | None = None,
) -> LoopResult:
    """auth(강제갱신) → 인증 헤더. 헤더 값은 기록·오류 글 어디에도 남기지 않는다."""

    scope = dispatcher.scope
    cancel = cancel or CancelToken()
    res = LoopResult("interrupted")
    deadline = time.monotonic() + limits.timeout
    say = scope.texts
    finish_name = dispatcher.public_name("sallim_finish")
    can_finish = "sallim_finish" in dispatcher.allowed
    seen: dict[str, int] = {}
    nudged = 0
    final_text = ""

    def emit(ev: dict[str, Any]) -> None:
        if on_event is not None:
            try:
                on_event(ev)
            except Exception:
                pass

    def stop(outcome: str, *, error: str = "", code: str = "", relay: bool = False) -> LoopResult:
        nonlocal final_text
        if outcome == "interrupted" and code != "CANCELLED" and (got := strict_receipt(ledger, scope)):
            # 마감 영수증을 남긴 뒤에 끊겼다면 일은 끝난 것이다. 마지막 인사말만 못 받았으니 결론을 대신 보여 준다.
            res.receipt = got
            final_text = final_text or str(got.get("hypothesis") or "")
            outcome, error, code, relay = ("waiting_owner" if got["status"] == "waiting_owner" else "completed"), "", "", False
        res.outcome, res.error, res.code, res.relay, res.text = outcome, error, code, relay, final_text or res.text
        res.calls = list(dispatcher.calls)
        if outcome in ("interrupted", "failed") and code != "HUSH_REMOTE_FORBIDDEN":
            leave_handoff(ledger, scope, hypothesis=final_text or res.text, fact_ids=dispatcher.fact_ids, reason=error or outcome, todos=dispatcher.unsettled())
        return res

    wire.user(prompt)
    watcher = _PrivacyWatch(dispatcher, cancel) if scope.remote else None
    if watcher:
        watcher.start()
    try:
        while res.steps < limits.max_steps:
            if time.monotonic() >= deadline:
                return stop("interrupted", error="정해 둔 시간을 넘겼습니다.", code="TIMEOUT", relay=True)
            res.steps += 1
            try:
                turn = _send(ledger, dispatcher, wire, endpoint, auth, deadline, cancel, emit, res)
            except NetError as exc:
                if exc.kind == "cancelled":
                    if watcher and watcher.tripped:
                        raise PrivacyAbort("비밀 서랍으로 바뀌어 원격 전송을 끊었습니다.") from None
                    return stop("interrupted", error=exc.message, code="CANCELLED")
                return stop("interrupted" if exc.should_relay else "failed", error=exc.message, code=exc.kind.upper(), relay=exc.should_relay or exc.kind == "bad_request")

            res.usage["in"] += turn.usage.get("in", 0)
            res.usage["out"] += turn.usage.get("out", 0)
            if turn.text.strip():  # 도구를 부르면서 빈 줄만 보내는 모델이 있다
                final_text = turn.text

            if turn.stop == "refusal":
                return stop("interrupted", error="이 두뇌가 답변을 거절했습니다.", code="MODEL_REFUSAL", relay=True)
            if turn.stop == "invalid":
                continue  # 규격에 어긋난 답은 기록에 넣지 않았으므로 같은 요청을 다시 보낸다
            if turn.stop == "pause":
                continue

            if turn.calls:
                pairs: list[tuple[ToolCall, ToolOutcome]] = []
                for call in turn.calls:
                    if len(dispatcher.calls) >= limits.max_calls:
                        return stop("interrupted", error="도구 호출이 너무 많아 멈췄습니다.", code="TOO_MANY_CALLS", relay=True)
                    broken = canonical_tool(call.name) == "sallim_finish" and any(not o.ok for _, o in pairs)
                    pairs.append((call, _hold_finish(dispatcher, call, emit) if broken else _run_call(dispatcher, call, seen, limits, emit)))
                wire.results(pairs, limit=limits.result_chars)
                if any(n > limits.same_call + 1 for n in seen.values()):
                    return stop("interrupted", error="같은 도구 호출을 되풀이해 멈췄습니다.", code="LOOPING", relay=True)
                if turn.text.strip() and strict_receipt(ledger, scope):
                    break  # 답과 마감을 한 번에 낸 경우 한 번 더 부르지 않는다
                if can_finish and res.steps == limits.max_steps - 2 and not strict_receipt(ledger, scope):
                    # 찾는 것이 없는 큰 서랍에서 끝없이 읽다가 빈손으로 끊기는 일을 막는다
                    wire.user(say.two_left.format(finish=finish_name))
                continue

            if turn.stop == "length" and not turn.text.strip():
                return stop("interrupted", error="답이 길이 제한에 걸렸습니다.", code="LENGTH", relay=True)
            if strict_receipt(ledger, scope) or not can_finish:
                break
            if nudged >= limits.nudges:
                return stop("interrupted", error="마감 영수증 없이 끝내려 했습니다.", code="NO_RECEIPT", relay=True)
            nudged += 1
            wire.user(say.nudge.format(finish=finish_name))
        else:
            if not strict_receipt(ledger, scope):
                return stop("interrupted", error="정해 둔 왕복 횟수를 넘겼습니다.", code="MAX_STEPS", relay=True)

        receipt = strict_receipt(ledger, scope)
        res.receipt = receipt
        if receipt is None:
            return stop("interrupted", error="마감 영수증이 없습니다.", code="NO_RECEIPT", relay=True)
        final_text = final_text or str(receipt.get("hypothesis") or "")
        return stop("waiting_owner" if receipt["status"] == "waiting_owner" else "completed")
    except PrivacyAbort as exc:
        return stop("blocked", error=exc.message, code=exc.code, relay=True)
    except RunAborted as exc:
        return stop("blocked", error=exc.message, code=exc.code)
    finally:
        if watcher:
            watcher.stop()


def _send(ledger: Ledger, dispatcher: ScopedDispatcher, wire: Wire, ep: Endpoint, auth: Any, deadline: float, cancel: CancelToken, emit: Event, res: LoopResult) -> Turn:
    body = json.dumps(wire.body(), ensure_ascii=False).encode("utf-8")
    refreshed = False
    attempt = 0
    while True:
        headers = dict(wire.headers())
        secrets: tuple[str, ...] = ()
        if auth is not None:
            got = auth(refreshed)
            headers.update(got)
            secrets = tuple(v.split(" ", 1)[-1] for v in got.values())
        # 보내기 바로 전에 다시 본다. 이 줄과 소켓 쓰기 사이에는 아무 일도 하지 않는다.
        dispatcher.assert_live()
        try:
            left = max(1.0, deadline - time.monotonic())
            resp = request(ep, "POST", wire.path(), headers=headers, body=body, timeout=left, cancel=cancel, secrets=secrets)
            res.sent_bytes += len(body)
            if dispatcher.scope.remote:
                dispatcher.record_egress(host=ep.host, sent_bytes=len(body), what="model_request")
            return wire.consume(resp, lambda t: emit({"type": "assistant_delta", "text": t}) if t else None)
        except NetError as exc:
            if exc.status == 401 and auth is not None and not refreshed:
                refreshed = True  # OAuth 토큰이면 한 번 새로 받아 다시 보낸다
                continue
            wait = exc.retry_after if exc.retry_after is not None else 0.6
            if attempt == 0 and exc.status and exc.kind in ("unavailable", "rate") and wait <= 8 and time.monotonic() + wait < deadline:
                attempt += 1
                emit({"type": "retry", "after": wait, "reason": exc.kind})
                time.sleep(wait)
                continue
            exc.message = redact(exc.message, secrets)
            raise


def _run_call(d: ScopedDispatcher, call: ToolCall, seen: dict[str, int], limits: Limits, emit: Event) -> ToolOutcome:
    say = d.scope.texts
    emit({"type": "tool_call", "tool": call.name, "args": call.args or {}})
    if call.error:
        out = ToolOutcome(False, call.name, {"ok": False, "code": "INVALID_ARGUMENT", "error": say.refused.get("INVALID_ARGUMENT", call.error), "fix_hint": say.bad_args_hint}, code="INVALID_ARGUMENT")
        d.calls.append({"tool": call.name, "ok": False, "code": out.code})
    else:
        key = f"{call.name}:{json.dumps(call.args, ensure_ascii=False, sort_keys=True)}"
        seen[key] = seen.get(key, 0) + 1
        if seen[key] > limits.same_call:
            out = ToolOutcome(False, call.name, {"ok": False, "code": "REPEATED_CALL", "error": say.repeated, "fix_hint": say.repeated_hint}, code="REPEATED_CALL")
            d.calls.append({"tool": call.name, "ok": False, "code": out.code})
        else:
            out = d.call(call.name, call.args)
    emit({"type": "tool_result", "tool": call.name, "ok": out.ok, "code": out.code})
    return out


def _hold_finish(d: ScopedDispatcher, call: ToolCall, emit: Event) -> ToolOutcome:
    """같은 차례의 앞 호출이 거절됐는데 함께 온 마감은 결과를 보기 전에 쓴 것이라 받지 않는다."""
    say = d.scope.texts
    out = ToolOutcome(False, call.name, {"ok": False, "code": "PRIOR_CALL_FAILED", "error": say.prior_failed, "fix_hint": say.prior_failed_hint}, code="PRIOR_CALL_FAILED")
    d.calls.append({"tool": "sallim_finish", "ok": False, "code": out.code})
    emit({"type": "tool_result", "tool": call.name, "ok": False, "code": out.code})
    return out


class _PrivacyWatch(threading.Thread):
    """원격 응답을 기다리는 동안 건이 비밀·잠금으로 바뀌면 소켓을 끊는다."""

    def __init__(self, d: ScopedDispatcher, cancel: CancelToken, every: float = 0.15) -> None:
        super().__init__(daemon=True)
        self.d, self.cancel, self.every = d, cancel, every
        self.done = threading.Event()
        self.tripped = False

    def run(self) -> None:
        while not self.done.wait(self.every):
            try:
                self.d.assert_live()
            except RunAborted:
                self.tripped = True
                self.cancel.cancel("비밀 서랍으로 바뀌었습니다.")
                return
            except Exception:
                continue

    def stop(self) -> None:
        self.done.set()
