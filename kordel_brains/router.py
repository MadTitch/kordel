"""네 계층 두뇌 가운데 무엇을 쓸지 정하고, 멈추면 다음 두뇌로 넘기는 라우터.

고르는 규칙은 `plan()` 하나에 모아 두었다. 모델도 네트워크도 쓰지 않는 순수 함수라 모든 경우를 시험할 수 있다.

  1. 비밀 서랍(hush=1)은 글이 이 맥을 떠나지 않는 두뇌로만 처리한다. 사용자가 Claude를 골랐어도 그렇다.
  2. 이 맥의 두뇌를 고른 사람의 글을 라우터가 알아서 밖으로 넓혀 보내지 않는다.
  3. 쓴 만큼 돈이 나가는 두뇌는 고르거나 허락한 경우에만 쓴다. 다른 두뇌가 멈췄다고 몰래 넘기지 않는다.
  4. 쓸 두뇌가 없으면 모델 없이 찾은 원문을 보여 준다.

이 규칙이 틀리더라도 글은 새지 않는다. 장부를 여는 `ScopedDispatcher`가 같은 조건을 따로 한 번 더 검사한다.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Iterable

from sallim_os.brain import OfflineNoModelAdapter
from sallim_os.errors import DomainRefusal
from sallim_os.ledger import Ledger
from sallim_os.search import build_doc_handles, search_blocks

from .net import CancelToken, NetError
from .result import BrainRunResult
from .scope import Clearance, RunScope, strict_receipt
from .texts import texts_for
from .words import HANDLE, named_docs

PREFS_PATH = Path.home() / "Library" / "Application Support" / "Kordel" / "brains.json"
Event = Callable[[dict[str, Any]], None]


@dataclass(frozen=True)
class Slot:
    """두뇌 하나. 연결 센터의 카드이면서 라우터의 후보다."""

    id: str  # apple | local | chatgpt | anthropic | openai | google | openrouter | claude | codex
    tier: int
    title: str
    where: str  # device: 글이 이 맥을 떠나지 않는다 | remote | unknown: 아직 확인하지 못했다
    cost: str  # free | plan: 이미 내는 요금제 안에서 | metered: 쓴 만큼
    ready: bool
    why: str = ""
    action: dict[str, Any] | None = None
    make: Callable[[], Any] | None = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class Prefs:
    """사용자가 고른 것. 비밀값은 들어 있지 않다."""

    default: str = "auto"
    metered_ok: tuple[str, ...] = ()  # 자동으로 써도 된다고 허락한 종량제 두뇌
    device_only: bool = False  # 모든 건을 이 맥에서만 처리한다
    local_model: str = ""  # 켜 둔 로컬 서버에서 고른 모델

    @classmethod
    def load(cls, path: Path = PREFS_PATH) -> "Prefs":
        try:
            d = json.loads(path.read_text(encoding="utf-8"))
            return cls(str(d.get("default") or "auto"), tuple(str(x) for x in d.get("metered_ok") or ()), bool(d.get("device_only")), str(d.get("local_model") or ""))
        except (OSError, ValueError, AttributeError, TypeError):
            return cls()

    def save(self, path: Path = PREFS_PATH) -> "Prefs":
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".brains-")  # mkstemp는 0600으로 만든다
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"default": self.default, "metered_ok": list(self.metered_ok), "device_only": self.device_only, "local_model": self.local_model}, f, ensure_ascii=False)
        os.replace(tmp, path)
        return self


@dataclass(frozen=True)
class Plan:
    order: list[Slot]
    skipped: list[dict[str, str]]
    note: str = ""  # 사용자가 고른 것과 다르게 처리할 때만 하는 말


WHY_HUSH = "비밀 서랍의 글은 이 맥 밖으로 보내지 않습니다."
WHY_DEVICE_ONLY = "'이 맥에서만'으로 설정하셨습니다."
WHY_DEVICE_PICK = "이 맥의 두뇌를 고르셔서 밖으로 보내지 않습니다."
WHY_METERED = "쓴 만큼 요금이 나와서, 고르거나 허락하기 전에는 쓰지 않습니다."
WHY_RESTING = "조금 전에 한도나 로그인 문제로 멈춰서 잠시 쉽니다."

# 한 문장을 찾는 일이 아니라 글을 만들거나 여러 곳을 견주는 일
_WRITING = re.compile(r"써\s?줘|써\s?주|작성|정리|비교|요약|번역|초안|만들|고쳐|분석|검토|목록|전부|모두|각각|\b(?:summar|write|rewrite|draft|compar|translat|analy[sz]|list\b|all\b)", re.I)


def is_writing(prompt: str) -> bool:
    return bool(_WRITING.search(prompt)) or len(prompt) > 200


def plan(slots: Iterable[Slot], *, hush: bool, prompt: str = "", mode: str = "auto", prefs: Prefs = Prefs(), resting: Iterable[str] = ()) -> Plan:
    slots = list(slots)
    pick = mode if mode != "auto" else prefs.default
    if pick == "offline":
        return Plan([], [])
    chosen = next((s for s in slots if s.id == pick), None)
    home = WHY_HUSH if hush else WHY_DEVICE_ONLY if prefs.device_only else WHY_DEVICE_PICK if chosen and chosen.where == "device" else ""
    resting = set(resting)
    order: list[Slot] = []
    skipped: list[dict[str, str]] = []
    for s in slots:
        if home and s.where != "device":
            why = home
        elif not s.ready:
            why = s.why or "아직 쓸 수 없습니다."
        elif s.where == "unknown":
            why = "글이 이 맥에 머무는지 확인하지 못했습니다."
        elif s.cost == "metered" and s.id != pick and s.id not in prefs.metered_ok:
            why = WHY_METERED
        elif s.id in resting and s.id != pick:
            why = WHY_RESTING
        else:
            order.append(s)
            continue
        skipped.append({"id": s.id, "title": s.title, "why": why})
    first_local = is_writing(prompt)
    _relay_order = {"claude": 0, "chatgpt": 1, "codex": 2, "gemini": 3, "grok": 4}

    def rank(s: Slot) -> tuple[int, ...]:
        if s.id == pick:
            return (0,)
        if s.where != "device":
            if s.cost != "metered":
                return (1, _relay_order.get(s.id, 99))
            return (2, _relay_order.get(s.id, 99))
        return (3, 0 if (s.id == "local") == first_local else 1)

    order.sort(key=rank)
    note = f"{home} 고르신 {chosen.title} 대신 이 맥에서 처리합니다." if home and chosen and chosen.where != "device" else ""
    return Plan(order, skipped, note)


# 다시 걸어도 곧바로 풀리지 않는 까닭. 이 두뇌는 잠시 건너뛴다
_REST_CODES = {"AUTH", "QUOTA", "RATE", "QUOTA_OR_AUTH", "NOTFOUND", "RECONNECT", "NO_PLAN_SCOPE"}


def confirmed(r: BrainRunResult) -> bool:
    """마감 영수증이 있고, 근거 검사를 하는 두뇌라면 그 검사도 통과했는가."""
    m = r.raw_meta or {}
    return bool(r.ok and r.finish_receipt) and m.get("grounded") is not False and m.get("verified") is not False


def seen(r: BrainRunResult) -> str:
    """확정하지는 못했지만 찾아서 보여 준 문장."""
    return str((r.raw_meta or {}).get("seen") or "") if r.ok else ""


class BrainRouter:
    """기존 `QuotaRelayOrchestrator.ask`와 같은 모양으로 부르고 같은 모양으로 받는다."""

    REST_SECONDS = 600.0

    def __init__(self, ledger: Ledger, slots: Callable[[], list[Slot]], *, prefs: Callable[[], Prefs] = Prefs.load, resting: dict[str, float] | None = None) -> None:
        self.ledger = ledger
        self.slots = slots
        self.prefs = prefs
        self._rest = resting if resting is not None else {}
        self.offline = OfflineNoModelAdapter()

    def ask(self, matter_id: str, prompt: str, mode: str = "auto", timeout: int = 90, on_event: Event | None = None, *, preferred: str | None = None, cancel: CancelToken | None = None) -> dict[str, Any]:
        mode = preferred or mode
        cancel = cancel or CancelToken()

        def emit(ev: dict[str, Any]) -> None:
            if on_event is not None:
                try:
                    on_event(ev)
                except Exception:
                    pass

        hush = self._matter(matter_id)["hush"]
        emit({"type": "job_started", "matter_id": matter_id, "mode": mode})
        slots = [] if mode == "offline" else self.slots()
        prefs = self.prefs()
        chain: list[BrainRunResult] = []
        tried: set[str] = set()
        best: BrainRunResult | None = None
        final: BrainRunResult | None = None
        now = plan(slots, hush=bool(hush), prompt=prompt, mode=mode, prefs=prefs, resting=self._resting())
        while not cancel.cancelled:
            slot = next((s for s in now.order if s.id not in tried), None)
            if slot is None:
                break
            tried.add(slot.id)
            if chain:
                self._handoff(emit, chain[-1], slot.title)
            emit({"type": "brain_selected", "brain": slot.id, "title": slot.title, "where": slot.where, "note": now.note})
            res = self._run(slot, matter_id, prompt, timeout, emit, cancel)
            chain.append(res)
            if str((res.raw_meta or {}).get("code") or "").upper() in _REST_CODES:
                self._rest[slot.id] = time.monotonic() + self.REST_SECONDS
            if confirmed(res):
                final = res
                break
            if res.ok and best is None:
                best = res  # 근거를 확정하지 못한 답. 더 나은 두뇌가 없으면 이것을 '미확인'으로 보여 준다
            # 그사이 비밀로 바뀌었을 수 있다. 다음 두뇌는 지금 상태로 다시 고른다
            hush = self._matter(matter_id)["hush"]
            now = plan(slots, hush=bool(hush), prompt=prompt, mode=mode, prefs=prefs, resting=self._resting() - tried)
        final = final or best
        line = next(filter(None, map(seen, chain)), "")
        if line and final is not None and not seen(final) and not (final.raw_meta or {}).get("fact_ids", True):
            # 이 두뇌는 '문서에 없다'고 했지만 다른 두뇌가 찾은 문장이 있다. 어느 쪽이 맞는지 주인이 보고 정하게 함께 보여 준다
            final = replace(final, output_text=f"{final.output_text}\n{texts_for(prompt).near}: {line}")
        if final is None and cancel.cancelled:
            return self._done(emit, matter_id, chain, chain[-1] if chain else None, now, bool(hush), "interrupted", error=cancel.reason)
        if final is not None:
            return self._done(emit, matter_id, chain, final, now, bool(hush), final.outcome)
        if chain:
            self._handoff(emit, chain[-1], "모델 없이 찾기")
        off = self.offline.run(self.ledger, matter_id, prompt)
        cannot = next((r.error for r in chain if (r.raw_meta or {}).get("code") == "NOT_SUPPORTED"), "")
        if cannot:  # '초안 써 줘'에 검색 결과만 내밀지 않고, 왜 못 하는지부터 말한다
            off = replace(off, output_text=f"{cannot}\n\n{off.output_text}")
        chain.append(off)
        return self._done(emit, matter_id, chain, off, now, bool(hush), "degraded_offline")

    # ── 안쪽 ──

    def _matter(self, matter_id: str) -> dict[str, Any]:
        m = self.ledger.get_matter(matter_id, include_locked=False)
        if m is None:
            raise DomainRefusal("NOT_VISIBLE", "건을 찾을 수 없거나 잠긴 서랍입니다.")
        return m

    def _resting(self) -> set[str]:
        t = time.monotonic()
        return {k for k, until in self._rest.items() if until > t}

    def _run(self, slot: Slot, matter_id: str, prompt: str, timeout: float, emit: Event, cancel: CancelToken) -> BrainRunResult:
        t0 = time.perf_counter()

        def broke(msg: str, code: str) -> BrainRunResult:
            return BrainRunResult(ok=False, adapter=slot.id, model_label=slot.title, output_text="", elapsed_ms=int((time.perf_counter() - t0) * 1000), quota_or_auth_issue=True, error=msg, raw_meta={"code": code}, run_id=run["id"] if run else "", outcome="failed")

        run: dict[str, Any] | None = None
        try:
            assert slot.make is not None
            brain = slot.make()  # 로컬 엔진은 여기서 켜진다
            run = self.ledger.start_brain_run(matter_id, brain.name, model_label=brain.model_label)
            self.ledger.record_run_step(run["id"], "request", "ok", detail={"text": prompt[:500]})  # '그럼 일요반은?'을 알아들으려면 앞 질문이 있어야 한다
            res = brain.run_matter(self.ledger, matter_id, prompt, run=run, timeout=timeout, on_event=emit, cancel=cancel.child())
        except NetError as exc:
            res = broke(exc.message, exc.kind.upper())
        except Exception as exc:  # 두뇌 하나가 고장 나도 다음 두뇌와 무모델 결과는 나와야 한다
            res = broke(f"두뇌가 멈췄습니다({type(exc).__name__}).", "CRASHED")
        if run is not None:
            scope = RunScope(matter_id, run["id"], int(run["start_seq"]), res.adapter, res.model_label, Clearance.DEVICE)
            got = strict_receipt(self.ledger, scope)
            if res.ok and got is None:  # 어댑터의 말을 믿지 않고 장부를 본다
                res = replace(res, ok=False, finish_receipt=False, outcome="interrupted", error=res.error or "마감 영수증이 없습니다.")
            self.ledger.complete_brain_run(run["id"], res.outcome, reason=(res.error or "finish_receipt_verified")[:200], finished_seq=int(got["event_seq"]) if got else None)
        return replace(res, output_text=self._named(matter_id, prompt, res.output_text)) if res.ok else res

    def _named(self, matter_id: str, prompt: str, text: str) -> str:
        """두뇌끼리 쓰는 문서 번호(D2)를 파일 이름으로 바꾼다. 질문이나 문서에 실제로 나오는 글자면 그대로 둔다."""
        used = set(HANDLE.findall(text)) - set(HANDLE.findall(prompt))
        if not used:
            return text
        docs = build_doc_handles(self.ledger, matter_id=matter_id)[1]
        written = {h for h in used for hit in search_blocks(self.ledger, h, matter_id=matter_id, limit=10, max_chars=600).get("hits") or [] if h in HANDLE.findall(str(hit.get("text") or ""))}
        return named_docs(text, {h: Path(str(docs[h]["path"])).name for h in sorted(used - written) if h in docs})

    @staticmethod
    def _handoff(emit: Event, last: BrainRunResult, to: str) -> None:
        why = "근거를 확정하지 못해 한 번 더 확인합니다." if last.ok else last.error[:160]
        if seen(last):
            why = f"{last.output_text} 한 번 더 확인합니다."  # 다음 두뇌를 기다리는 동안 찾은 문장부터 보여 준다
        emit({"type": "relay_handoff", "from": last.model_label, "to": to, "from_model": last.model_label, "to_model": to, "reason": why})

    @staticmethod
    def _done(emit: Event, matter_id: str, chain: list[BrainRunResult], final: BrainRunResult | None, p: Plan, hush: bool, outcome: str, error: str = "") -> dict[str, Any]:
        offline = outcome == "degraded_offline"
        emit({"type": "job_completed", "matter_id": matter_id, "outcome": outcome, "model": final.model_label if final else ""})
        out: dict[str, Any] = {
            "ok": bool(final and final.ok) or offline, "outcome": outcome, "chain": [r.__dict__ for r in chain], "final": final.__dict__ if final else None,
            "hush": hush, "note": p.note, "skipped": p.skipped, "confirmed": bool(final) and not offline and confirmed(final),
        }
        if offline:
            out["degraded_to_offline"] = True
        if error:
            out["error"] = error
        return out
