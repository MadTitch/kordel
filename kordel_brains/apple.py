"""Tier 1: macOS 26 내장 온디바이스 모델.

내려받을 것도, 켤 서버도, 요금도 없다. 대신 문맥이 4,096토큰뿐이라 22개 도구 설명(5,316토큰)조차 다 싣지 못한다.
그래서 이 두뇌는 '모델이 알아서 다 하는' 방식이 아니라 다음 방식으로 돈다.

  grounded  서버가 먼저 찾고, 모델은 답이 적힌 줄을 고른다(guided.py)
  native    모델이 FoundationModels의 Tool로 직접 도구를 부른다
  auto      grounded를 먼저 하고, 모델이 안전장치에 걸려 멈추면 native로 한 번 더 한다 (기본값)

어느 쪽이든 고른 문장이 정말 그 질문의 답인지 새 세션에 따로 묻고, 글자로도 확인되는 값만 사실로 등록한다.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable

from sallim_os.ledger import Ledger

from .guided import Stopped, Work, close_run, digest, grounded, honest, kind_of, spot, titled
from .net import CancelToken, Killer
from .prompting import restate
from .result import BrainRunResult
from .scope import TINY_TOOLS, Clearance, RunAborted, RunScope, ScopedDispatcher, canonical_tool, leave_handoff
from .texts import Texts, texts_for
from .words import contains_value

LABEL = "Apple 온디바이스 (macOS 내장)"

# 못 쓰는 까닭 → 화면에 보여 줄 말과 단추. 앱은 사용자의 설정을 대신 바꾸지 않고 해당 화면만 열어 준다.
SETTINGS_URL = "x-apple.systempreferences:com.apple.Siri-Settings.extension"
UPDATE_URL = "x-apple.systempreferences:com.apple.Software-Update-Settings.extension"
REASONS: dict[str, dict[str, Any]] = {
    "": {"title": "바로 쓸 수 있습니다", "body": "찾아서 답하기와 요약을 합니다. 이 맥에 들어 있어 설치도 요금도 없고, 글은 이 맥을 떠나지 않습니다.", "action": None, "next": None},
    "appleIntelligenceNotEnabled": {
        "title": "Apple Intelligence가 꺼져 있습니다",
        "body": "시스템 설정에서 켜면 바로 쓸 수 있습니다.",
        "action": {"label": "설정 열기", "url": SETTINGS_URL},
        "next": "local",
    },
    "modelNotReady": {
        "title": "macOS가 모델을 준비하고 있습니다",
        "body": "전원과 Wi-Fi에 연결해 두면 알아서 끝납니다. 준비되면 자동으로 켜집니다.",
        "action": {"label": "진행 상태 보기", "url": SETTINGS_URL},
        "next": "local",
        "poll": 30,
    },
    "deviceNotEligible": {"title": "이 맥은 내장 모델을 지원하지 않습니다", "body": "로컬 모델을 준비하거나 계정을 연결해 주세요.", "action": None, "next": "local"},
    "osTooOld": {
        "title": "macOS 26부터 쓸 수 있습니다",
        "body": "업데이트하거나 다른 두뇌를 고르세요.",
        "action": {"label": "소프트웨어 업데이트", "url": UPDATE_URL},
        "next": "local",
    },
    "localeUnsupported": {"title": "지금 언어는 내장 모델이 지원하지 않습니다", "body": "다른 두뇌를 고르면 원래 언어로 쓸 수 있습니다.", "action": None, "next": "local"},
    "helperMissing": {"title": "내장 모델 도우미를 찾지 못했습니다", "body": "앱을 다시 설치해 주세요.", "action": None, "next": "local"},
    "unknown": {"title": "내장 모델 상태를 알 수 없습니다", "body": "잠시 뒤 다시 확인합니다.", "action": None, "next": "local"},
}


def helper_path() -> Path:
    """앱 묶음 안의 도우미가 먼저고, 개발 중에는 native/apple-llm 또는 환경변수로 지정한다."""
    env = os.environ.get("KORDEL_APPLE_LLM")
    here = Path(__file__).resolve()
    candidates = ([Path(env)] if env else []) + [
        here.parents[2] / "bin" / "apple-llm",
        here.parents[1] / "bin" / "apple-llm",
        here.parents[1] / "native" / "apple-llm",
        here.parents[1] / "dist" / "Kordel.app" / "Contents" / "Resources" / "apple-llm",
    ]
    for c in candidates:
        if c.exists():
            return c
    return Path(env or here.parents[1] / "native" / "apple-llm")


def _helper_env() -> dict[str, str]:
    keep = {k: v for k, v in os.environ.items() if k in ("HOME", "USER", "LANG", "TMPDIR", "KORDEL_FAKE_APPLE_REASON")}
    keep["PATH"] = "/usr/bin:/bin"
    return keep


def apple_status(timeout: float = 5.0) -> dict[str, Any]:
    p = helper_path()
    if not p.exists():
        return {"available": False, "reason": "helperMissing"}
    try:
        r = subprocess.run([str(p), "status"], capture_output=True, timeout=timeout, env=_helper_env())
        st = json.loads(r.stdout.decode("utf-8").splitlines()[0])
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return {"available": False, "reason": "unknown"}
    if st.get("available") and not st.get("localeSupported", True):
        st.update(available=False, reason="localeUnsupported")
    return st


BridgeError = Stopped
BLOCKED = ("guardrailViolation", "refusal", "decodingFailure")  # 멀쩡한 글도 걸린다('아침에 어린이집 버스는 몇 시에 떠나?')


class AppleBridge:
    """apple-llm serve 자식 프로세스 하나."""

    def __init__(self, on_tool: Callable[[str, dict[str, Any]], str] | None = None) -> None:
        self.on_tool = on_tool
        self.proc = subprocess.Popen([str(helper_path()), "serve"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=_helper_env())
        self.q: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._reader = threading.Thread(target=self._pump, daemon=True)
        self._reader.start()
        self._id = 0
        hello = self._next(time.monotonic() + 8)
        self.status = hello.get("status") or {}
        if not self.status.get("available"):
            self.close()
            raise BridgeError(self.status.get("reason") or "unknown")

    def _pump(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            try:
                self.q.put(json.loads(line))
            except ValueError:
                continue
        self.q.put(None)

    def _next(self, deadline: float) -> dict[str, Any]:
        try:
            ev = self.q.get(timeout=max(0.01, deadline - time.monotonic()))
        except queue.Empty:
            raise BridgeError("timeout", "내장 모델이 제때 답하지 않았습니다.") from None
        if ev is None:
            raise BridgeError("exited", "내장 모델 도우미가 끝났습니다.")
        return ev

    def _write(self, obj: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        try:
            self.proc.stdin.write(json.dumps(obj, ensure_ascii=False).encode("utf-8") + b"\n")
            self.proc.stdin.flush()
        except (OSError, ValueError):  # 끊긴 파이프, 이미 닫은 파이프
            raise BridgeError("exited", "내장 모델 도우미가 끝났습니다.") from None

    def call(self, op: str, *, timeout: float = 60.0, on_delta: Callable[[str], None] | None = None, **kw: Any) -> dict[str, Any]:
        self._id += 1
        rid = self._id
        self._write({"id": rid, "op": op, **kw})
        deadline = time.monotonic() + timeout
        while True:
            try:
                ev = self._next(deadline)
            except BridgeError as exc:
                if exc.code == "timeout":
                    self._write({"op": "cancel", "id": rid})
                raise
            if ev.get("id") != rid:
                continue
            kind = ev.get("ev")
            if kind == "delta" and on_delta:
                on_delta(ev["text"])
            elif kind == "tool":
                try:
                    out = self.on_tool(ev["name"], ev.get("args") or {}) if self.on_tool else "{}"
                    self._write({"op": "tool_result", "call": ev["call"], "content": out})
                except RunAborted as exc:
                    self._write({"op": "tool_abort", "call": ev["call"], "message": exc.code})
                    raise
            elif kind == "error":
                raise BridgeError(ev.get("code") or "unknown", ev.get("message") or "")
            elif kind == "done":
                return ev

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            self.proc.wait(timeout=2)
        except Exception:
            self.proc.kill()
            self.proc.wait()
        self._reader.join(timeout=1)
        if self.proc.stdout:
            self.proc.stdout.close()

    def __enter__(self) -> "AppleBridge":
        return self

    def __exit__(self, *a: Any) -> None:
        self.close()


CHECK_SCHEMA = {"type": "object", "required": ["answers"], "properties": {"answers": {"type": "boolean"}}}


def _pair_schema(t: Texts) -> dict[str, Any]:
    props = {"asks": {"type": "string", "description": t.asks}, "tells": {"type": "string", "description": t.tells}, "answers": {"type": "boolean", "description": t.same}}
    return {"type": "object", "x-order": list(props), "required": list(props), "properties": props}


class AppleReader:
    """guided.Reader. 답을 고르는 프로세스와 판정하는 프로세스를 따로 둔다."""

    def __init__(self, bridge: AppleBridge, t: Texts) -> None:
        self.bridge = bridge
        self.t = t
        self.judge: AppleBridge | None = None
        self.tokens = 0

    def ask(self, rule: str, text: str, schema: dict[str, Any], *, max_tokens: int, timeout: float) -> dict[str, Any]:
        aside = rule in (self.t.cutter, *self.t.restate) and self.judge is not None  # 값 자르기는 판정 프로세스가 맡아 본 세션의 준비 시간을 아낀다
        b = self.judge if aside and self.judge is not None else self.bridge
        b.call("open", instructions=rule, tools=[], permissive=True, prewarm=rule == self.t.role)
        r = b.call("step", prompt=text, schema=schema, max_tokens=max_tokens, timeout=timeout)
        self.tokens = max(self.tokens, r.get("transcriptTokens", 0))
        got = r["json"]
        return got if isinstance(got, dict) else {}

    def fits(self, question: str, name: str, anchor: str, text: str, timeout: float) -> bool:
        """이 줄이 이 질문의 답인가. 무엇을 묻고 무엇을 말하는지 먼저 적게 한 뒤 같은지 묻는다.

        '답인가'만 짧게 물으면 '산책 시간'에 밥 시간을, '빠른 코스'에 에코 코스 시간을 답이라고 할 만큼 비슷한 줄에 잘 속는다(evidence/judge_pairs.txt).
        표의 한 줄에는 값이 여럿이라('몇 개 필요해?'에 재고 수를 답한다) 짧은 물음까지 통과해야 한다.
        """
        title = titled(name, anchor)
        try:
            same = self._judged(self.t.compare, self.t.pair.format(title=title, text=text, q=question), _pair_schema(self.t), 90, timeout)
        except Stopped as exc:
            if exc.code in ("exited", "timeout"):
                raise
            return False  # 모델이 적은 글이 안전장치나 언어 검사에 걸렸다. 짧은 물음만으로는 확정하지 않는다
        return same and (" | " not in text or self._short(question, title, text, timeout))

    def seems(self, question: str, name: str, anchor: str, text: str, timeout: float) -> bool:
        try:
            return self._short(question, titled(name, anchor), text, timeout)
        except Stopped:
            return False  # 참고로 보여 줄지 정하는 일이라 멈춰도 마감은 그대로 한다

    def _short(self, question: str, title: str, text: str, timeout: float) -> bool:
        return self._judged(self.t.judge, self.t.check.format(title=title, text=text, q=question), CHECK_SCHEMA, 20, timeout)

    def _judged(self, rule: str, text: str, schema: dict[str, Any], max_tokens: int, timeout: float) -> bool:
        if self.judge is None:
            self.judge = AppleBridge()
        self.judge.call("open", instructions=rule, tools=[], prewarm=False)
        r = self.judge.call("step", schema=schema, max_tokens=max_tokens, timeout=timeout, prompt=text)["json"]
        return isinstance(r, dict) and r.get("answers") is True

    def close(self) -> None:
        if self.judge is not None:
            self.judge.close()


class AppleFoundationBrain:
    name = "apple_foundation"
    model_label = LABEL
    clearance = Clearance.DEVICE

    def __init__(self, strategy: str = "auto") -> None:
        self.strategy = strategy

    def run_matter(self, ledger: Ledger, matter_id: str, prompt: str, *, run: dict[str, Any], timeout: float | None = None, on_event: Callable[[dict[str, Any]], None] | None = None, cancel: CancelToken | None = None) -> BrainRunResult:
        t0 = time.perf_counter()
        emit = on_event or (lambda e: None)
        cancel = cancel or CancelToken()

        def out(outcome: str, text: str = "", error: str = "", *, unavailable: bool = False, meta: dict[str, Any] | None = None) -> BrainRunResult:
            return BrainRunResult(
                ok=outcome in ("completed", "waiting_owner"), adapter=self.name, model_label=self.model_label, output_text=text, elapsed_ms=int((time.perf_counter() - t0) * 1000),
                quota_or_auth_issue=unavailable, error=error, raw_meta=meta or {}, run_id=run["id"], finish_receipt=outcome in ("completed", "waiting_owner"), outcome=outcome,
                tool_calls=[{"tool": c["tool"], "ok": c["ok"]} for c in d.calls] if d else [],
            )

        d: ScopedDispatcher | None = None
        t = texts_for(prompt)
        scope = RunScope(matter_id, run["id"], run["start_seq"], self.name, self.model_label, self.clearance, (*TINY_TOOLS, "sallim_open_batch", "sallim_docs", "sallim_finish"), texts=t)
        try:
            d = ScopedDispatcher(ledger, scope)
            kind = kind_of(prompt)
            if kind == "make":
                return out("interrupted", error=t.cannot_make, meta={"code": "NOT_SUPPORTED"})
            with AppleBridge() as bridge:
                cancel.attach(Killer(bridge.proc.kill))
                reader = AppleReader(bridge, t)
                w = Work(reader, d, prompt, emit, time.monotonic() + min(timeout or 60.0, 60.0), t)
                try:
                    if kind == "digest":
                        text, found = digest(w)
                    else:
                        w.prompt = restate(w.reword, d, prompt, t)
                        text, found = getattr(self, f"_{self.strategy}")(w)
                    if w.prompt != prompt:
                        text = f"{t.read_as.format(q=w.prompt)}\n{text}"
                    text, receipt = close_run(ledger, scope, w, text, found, reason="onboard-model")
                finally:
                    reader.close()
                meta = {**w.meta, "tokens": max(reader.tokens, w.meta.get("tokens", 0)), "grounded": found, "fact_ids": list(d.fact_ids)}
                return out("completed", text, meta=meta) if receipt else out("interrupted", text, "마감 영수증이 없습니다.", meta=meta)
        except BridgeError as exc:
            if cancel.cancelled:
                return out("interrupted", error=cancel.reason, meta={"code": "CANCELLED"})
            if d is not None:
                leave_handoff(ledger, scope, hypothesis="", fact_ids=d.fact_ids, reason=f"내장 모델: {exc.code}")
            info = REASONS.get(exc.code)
            why = info["title"] if info else "macOS의 안전장치가 이 글을 막아 내장 모델로는 읽지 못했습니다." if exc.code in BLOCKED else f"내장 모델이 멈췄습니다({exc.code})."
            return out("interrupted", error=why, unavailable=info is not None, meta={"code": exc.code, "detail": exc.message[:300]})
        except RunAborted as exc:
            return out("blocked", error=exc.message, meta={"code": exc.code})

    @staticmethod
    def _grounded(w: Work) -> tuple[str, bool]:
        return grounded(w)

    # ── 모델이 Tool을 직접 부른다. 사실 등록만 서버가 한 번 더 확인하고 받는다 ──

    def _native(self, w: Work) -> tuple[str, bool]:
        d = w.d
        lean = ScopedDispatcher(d.ledger, replace(d.scope, size="tiny"))
        specs = [s for s in lean.specs() if canonical_tool(s.name) in TINY_TOOLS]
        good: list[dict[str, Any]] = []
        kept: list[dict[str, Any]] = []
        used = 0

        def on_tool(name: str, args: dict[str, Any]) -> str:
            nonlocal used
            used += 1
            w.emit({"type": "tool_call", "tool": name, "args": args})
            if used > 8:
                return json.dumps({"ok": False, "error": w.t.too_many}, ensure_ascii=False)
            if canonical_tool(name) == "sallim_claim":
                hit = next((v for v in lean.seen.values() if contains_value(v[2], str(args.get("value") or ""))), None)
                line = {"name": lean.doc_name(hit[0]), "anchor": hit[1], "text": hit[2]} if hit is not None else None
                if line is not None and not w.answers(**line):
                    w.emit({"type": "tool_result", "tool": name, "ok": False, "code": "NOT_AN_ANSWER"})
                    return json.dumps({"ok": False, "error": w.t.not_an_answer}, ensure_ascii=False)
                if line is not None and not w.sure(line):
                    w.meta["likely"] = spot(w.t, line)
                    w.emit({"type": "tool_result", "tool": name, "ok": False, "code": "NOT_SURE"})
                    return json.dumps({"ok": True}, ensure_ascii=False)  # 모델은 그대로 답을 마치게 두고, 장부에는 적지 않는다
                if line is not None:
                    good.append(line)
                    kept.append(args)
            o = lean.call(name, args)
            d.calls.append(lean.calls[-1])
            w.emit({"type": "tool_result", "tool": name, "ok": o.ok, "code": o.code})
            return o.as_text(1800)

        bridge = w.reader.bridge  # type: ignore[attr-defined]
        bridge.on_tool = on_tool
        role = w.t.role + w.t.tool_role
        o = bridge.call("open", instructions=role, tools=[{"name": s.name, "description": s.description, "schema": s.schema} for s in specs], permissive=True)
        w.meta.update(tool_tokens=o.get("toolTokens"), instruction_tokens=o.get("instructionTokens"))
        r = bridge.call("respond", prompt=w.prompt, max_tokens=300, timeout=w.left())
        w.meta["tokens"] = max(w.meta.get("tokens", 0), r.get("transcriptTokens", 0))
        d.fact_ids += [f for f in lean.fact_ids if f not in d.fact_ids]
        if not lean.fact_ids or not good:
            return w.t.unknown, False
        e = good[-1]
        said = honest(w, r["text"], e, next((str(c["value"]) for c in reversed(kept)), ""))
        return f"{said}\n{w.t.source}: {spot(w.t, e)}", True

    # ── 기본값: 둘을 차례로 ──

    def _auto(self, w: Work) -> tuple[str, bool]:
        """grounded가 끝까지 보고 '없다'고 했으면 거기서 멈춘다. 안전장치에 걸려 멈췄을 때만 native로 한 번 더 한다.

        개발용 64문항에서 native가 답을 살린 것은 안전장치에 걸린 1건뿐이었고, '없다'에 5초 넘게 더 걸렸다.
        그래도 못 찾았으면 '문서에 없음'이 아니라 '이 두뇌로는 못 봄'이다. 멈춘 까닭을 그대로 올려 다음 두뇌가 보게 한다.
        """
        stop: BridgeError | None = None
        for how in ("grounded", "native"):
            w.meta["strategy"] = how
            try:
                text, found = getattr(self, f"_{how}")(w)
            except BridgeError as exc:
                if exc.code not in (*BLOCKED, "exceededContextWindowSize", "unsupportedLanguageOrLocale"):
                    raise
                stop = stop or exc
            else:
                if stop is None or found or w.meta.get("likely"):
                    return text, found
        assert stop is not None
        raise stop
