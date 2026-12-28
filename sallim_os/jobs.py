"""비동기 두뇌 작업 엔진 (BrainJobManager) & SSE 실시간 이벤트 스트리밍.

특징:
  - /api/ask 요청을 즉시 202(job_id)로 반환하고 백그라운드 스레드에서 구독 두뇌를 실행
  - stage2-core의 `orch.ask(..., on_event=...)` 스트리밍 콜백을 자동 감지해 연결하고,
    미지원(병합 전) 환경에서도 단계별 진행 이벤트 및 오프라인 폴백을 100% 제공
  - 진행 중 취소(cancel), 완료 후 새로 생긴 ask/artifact 자동 감지 이벤트 송출
  - 자연어 '말로 고치기' 발화 정제기(parse_natural_voice_edit) 포함
"""

from __future__ import annotations

import inspect
import json
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

from kordel_brains.net import CancelToken

from .brain import QuotaRelayOrchestrator
from .ledger import Ledger, now_ts

TERMINAL_EVENT_TYPES = frozenset({"job_completed", "job_error", "job_cancelled"})


def parse_natural_voice_edit(text: str, default_path: str = "안내문구") -> tuple[str, str]:
    """자연어 구어체 수정 발화를 (대상 필드 path, 정제된 문구)로 변환한다.

    예:
      "이번 주 토요반 숙제는 1번만 풀어 오라고 고쳐 줘"
        -> ("안내문구", "이번 주 토요반 숙제는 1번만 풀어 오세요.")
      "강의실을 402호로 바꿔 줘"
        -> ("강의실", "402호")
    """
    raw = (text or "").strip()
    if not raw:
        return default_path, ""

    path = default_path or "안내문구"
    cleaned = raw

    # 대상 필드 감지
    field_patterns = (
        ("강의실", r"^(?:강의실|교실)(?:은|는|을|를|이|가)?\s*(.+)$"),
        ("수업시각", r"^(?:수업\s*시각|수업\s*시간|시간표)(?:은|는|을|를|이|가)?\s*(.+)$"),
        ("수업료", r"^(?:수업료|학원비|정산\s*금액)(?:은|는|을|를|이|가)?\s*(.+)$"),
        ("안내문구", r"^(?:안내\s*문구|공지\s*문구|안내문)(?:은|는|을|를|이|가)?\s*(.+)$"),
    )
    for target_field, pat in field_patterns:
        m = re.match(pat, cleaned)
        if m:
            path = target_field
            cleaned = m.group(1).strip()
            break

    # 뒤쪽 지시 어미 제거 ("~고쳐 줘", "~바꿔 줘", "~수정해 주세요", "~해 줘" 등)
    cleaned = re.sub(
        r"\s*(?:고쳐\s*줘요?|고쳐\s*주세요|고쳐\s*줘|고쳐라?|바꿔\s*줘요?|바꿔\s*주세요|바꿔\s*줘|바꿔라?|"
        r"수정해\s*줘요?|수정해\s*주세요|수정해\s*줘|수정해|변경해\s*줘요?|변경해\s*주세요|변경해\s*줘|변경해|"
        r"적어\s*줘요?|적어\s*주세요|적어\s*줘|써\s*줘요?|써\s*주세요|써\s*줘|넣어\s*줘요?|넣어\s*주세요|넣어\s*줘)[.!?]*$",
        "",
        cleaned,
    ).strip()

    # 간접 인용 어미 정제 ("~라고" / "~으라고" / "~으로" / "~로")
    if re.search(r"오라고$", cleaned):
        cleaned = re.sub(r"오라고$", "오세요.", cleaned)
    elif re.search(r"하라고$", cleaned):
        cleaned = re.sub(r"하라고$", "하세요.", cleaned)
    elif re.search(r"가라고$", cleaned):
        cleaned = re.sub(r"가라고$", "가세요.", cleaned)
    elif re.search(r"(?:으)?라고$", cleaned):
        cleaned = re.sub(r"(?:으)?라고$", ".", cleaned)
    elif path in ("강의실", "수업시각", "수업료"):
        cleaned = re.sub(r"(?:으)?로$", "", cleaned).strip()
    else:
        cleaned = re.sub(r"(?:으)?로$", "", cleaned).strip()

    cleaned = cleaned.strip(" \"'“”‘’")
    if not cleaned:
        cleaned = raw
    return path, cleaned


@dataclass
class BrainJob:
    id: str
    matter_id: str
    prompt: str
    mode: str
    status: str = "queued"
    created_at: int = field(default_factory=now_ts)
    started_at: int | None = None
    finished_at: int | None = None
    model_label: str = ""
    output_text: str = ""
    error: str = ""
    degraded_to_offline: bool = False
    reply_to_ask_id: str | None = None
    routing: dict[str, Any] | None = None
    roundtable: dict[str, Any] | None = None
    result: dict[str, Any] | None = None
    events: list[dict[str, Any]] = field(default_factory=list)
    _cancel_flag: threading.Event = field(default_factory=threading.Event, repr=False)
    _stop: Callable[[], None] | None = field(default=None, repr=False)
    _cond: threading.Condition = field(default_factory=threading.Condition, repr=False)

    def emit(self, event_type: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._cond:
            seq = len(self.events) + 1
            ev = {
                "seq": seq,
                "ts": round(time.time(), 3),
                "type": event_type,
                "job_id": self.id,
                **(payload or {}),
            }
            self.events.append(ev)
            self._cond.notify_all()
            return ev

    def is_terminal(self) -> bool:
        return self.status in ("completed", "error", "cancelled")

    def summary_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.id,
            "matter_id": self.matter_id,
            "prompt": self.prompt,
            "mode": self.mode,
            "status": self.status,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "model_label": self.model_label,
            "output_text": self.output_text,
            "error": self.error,
            "degraded_to_offline": self.degraded_to_offline,
            "reply_to_ask_id": self.reply_to_ask_id,
            "routing": self.routing,
            "roundtable": self.roundtable,
            "event_count": len(self.events),
            "events": list(self.events[-20:]),
        }


class BrainJobManager:
    """비동기 두뇌 실행·취소·SSE 스트리밍 관리자."""

    def __init__(self, ledger: Ledger, *, max_history: int = 100, router: Callable[[], Any] | None = None) -> None:
        self.ledger = ledger
        self.router = router or (lambda: QuotaRelayOrchestrator(ledger))
        self.max_history = max_history
        self._lock = threading.Lock()
        self._jobs: dict[str, BrainJob] = {}
        self._order: list[str] = []
        self._threads: list[threading.Thread] = []
        self._shutdown = False

    def submit(
        self,
        matter_id: str,
        prompt: str,
        *,
        mode: str = "auto",
        timeout: int = 90,
        reply_to_ask_id: str | None = None,
        runner_override: Callable[[BrainJob, Callable[[dict[str, Any]], None]], dict[str, Any]] | None = None,
    ) -> BrainJob:
        job_id = f"job:{secrets.token_hex(6)}"
        job = BrainJob(
            id=job_id,
            matter_id=matter_id,
            prompt=prompt,
            mode=mode or "auto",
            reply_to_ask_id=reply_to_ask_id,
        )
        with self._lock:
            self._jobs[job_id] = job
            self._order.append(job_id)
            while len(self._order) > self.max_history:
                old_id = self._order.pop(0)
                old_job = self._jobs.get(old_id)
                if old_job and old_job.is_terminal():
                    self._jobs.pop(old_id, None)

        t = threading.Thread(
            target=self._run_job,
            args=(job, timeout, runner_override),
            name=f"sallim-job-{job_id}",
            daemon=True,
        )
        with self._lock:
            self._threads.append(t)
        t.start()
        return job

    def get(self, job_id: str) -> BrainJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def list_jobs(self, matter_id: str | None = None, *, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            ids = list(reversed(self._order))
            out: list[dict[str, Any]] = []
            for jid in ids:
                j = self._jobs.get(jid)
                if j is None:
                    continue
                if matter_id and j.matter_id != matter_id:
                    continue
                out.append(j.summary_dict())
                if len(out) >= limit:
                    break
            return out

    def cancel(self, job_id: str) -> dict[str, Any]:
        job = self.get(job_id)
        if job is None:
            return {"ok": False, "error": "job_not_found"}
        if job.is_terminal():
            return {"ok": True, "job_id": job_id, "status": job.status, "already_finished": True}
        job._cancel_flag.set()
        if job._stop is not None:
            job._stop()
        job.status = "cancelled"
        job.finished_at = now_ts()
        try:
            self.ledger.save_wake(
                job.matter_id,
                hypothesis=f"사용자가 진행 중 작업({job_id})을 중단했습니다: {job.prompt[:80]}",
                verified_fact_ids=[],
                open_proposals=[job.prompt],
                last_model=job.model_label or job.mode,
                handoff_reason="cancelled_by_owner",
                actor="owner",
            )
        except Exception:
            pass
        job.emit("job_cancelled", {"reason": "cancelled_by_owner"})
        return {"ok": True, "job_id": job_id, "status": "cancelled"}

    def shutdown(self) -> None:
        self._shutdown = True
        with self._lock:
            jobs = list(self._jobs.values())
            threads = list(self._threads)
        for j in jobs:
            if not j.is_terminal():
                j._cancel_flag.set()
                if j._stop is not None:
                    j._stop()
                j.status = "cancelled"
                j.finished_at = now_ts()
                j.emit("job_cancelled", {"reason": "server_shutdown"})
        for t in threads:
            if t.is_alive():
                t.join(timeout=1.5)

    def iter_sse(self, job_id: str, *, last_seq: int = 0, heartbeat_sec: float = 12.0) -> Iterator[bytes]:
        """SSE 바이트 스트림 생성기. 완료 이벤트 송출 후 자동 종료."""
        job = self.get(job_id)
        if job is None:
            yield self._format_sse(0, "job_error", {"ok": False, "error": "job_not_found", "job_id": job_id})
            return

        cursor = max(0, int(last_seq))
        while True:
            pending: list[dict[str, Any]] = []
            terminal_seen = False
            with job._cond:
                if cursor < len(job.events):
                    pending = list(job.events[cursor:])
                    cursor = len(job.events)
                elif job.is_terminal():
                    terminal_seen = True
                else:
                    job._cond.wait(timeout=heartbeat_sec)
                    if cursor < len(job.events):
                        pending = list(job.events[cursor:])
                        cursor = len(job.events)
                    elif job.is_terminal():
                        terminal_seen = True

            if pending:
                for ev in pending:
                    yield self._format_sse(ev["seq"], ev["type"], ev)
                    if ev["type"] in TERMINAL_EVENT_TYPES:
                        return
            elif terminal_seen:
                return
            else:
                yield b": heartbeat\n\n"

    @staticmethod
    def _format_sse(seq: int, event_type: str, payload: dict[str, Any]) -> bytes:
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        return f"id: {seq}\nevent: {event_type}\ndata: {data}\n\n".encode("utf-8")

    def _snapshot_ids(self, matter_id: str) -> tuple[set[str], dict[str, int]]:
        try:
            with self.ledger.connect() as conn:
                asks = {
                    r["id"]
                    for r in conn.execute(
                        "SELECT id FROM ask WHERE matter_id = ? AND state = 'queued'", (matter_id,)
                    ).fetchall()
                }
                arts = {
                    r["id"]: int(r["updated_at"])
                    for r in conn.execute(
                        "SELECT id, updated_at FROM artifact WHERE matter_id = ?", (matter_id,)
                    ).fetchall()
                }
            return asks, arts
        except Exception:
            return set(), {}

    def _run_job(
        self,
        job: BrainJob,
        timeout: int,
        runner_override: Callable[[BrainJob, Callable[[dict[str, Any]], None]], dict[str, Any]] | None,
    ) -> None:
        t0 = time.perf_counter()
        job.status = "running"
        job.started_at = now_ts()
        job.emit(
            "job_started",
            {"matter_id": job.matter_id, "mode": job.mode, "prompt": job.prompt},
        )

        before_asks, before_arts = self._snapshot_ids(job.matter_id)

        def on_event(ev: dict[str, Any]) -> None:
            if job._cancel_flag.is_set():
                return
            etype = str(ev.get("type") or "status")
            # _run_job이 job_started와 최종 job_completed/job_error(output_text·ask_created·artifact_created 포함)를
            # 책임지고 송출하므로, 내부 오케스트레이터의 중복 시작/조기 종료 이벤트는 흡수한다.
            if etype in ("job_started", "job_completed", "job_error"):
                if ev.get("model"):
                    job.model_label = str(ev["model"])
                return
            payload = {k: v for k, v in ev.items() if k != "type"}
            if etype == "assistant_delta" and isinstance(ev.get("text"), str):
                job.output_text += ev["text"]
            elif etype == "relay_handoff":
                frm = str(payload.get("from_model") or payload.get("from") or "")
                to = str(payload.get("to_model") or payload.get("to") or "")
                if frm:
                    payload.setdefault("from_model", frm)
                    payload.setdefault("from", frm)
                if to:
                    payload.setdefault("to_model", to)
                    payload.setdefault("to", to)
                    job.model_label = to
            elif etype == "brain_selected":
                job.model_label = str(payload.get("title") or "")
            job.emit(etype, payload)

        try:
            if runner_override is not None:
                res = runner_override(job, on_event)
            else:
                res = self._invoke_orchestrator(job, timeout, on_event)

            if job._cancel_flag.is_set() or job.status == "cancelled":
                return

            final = res.get("final") if isinstance(res, dict) else None
            if isinstance(final, dict):
                job.model_label = str(final.get("model_label") or job.mode)
                final_text = str(final.get("output_text") or "")
                if final_text and not job.output_text:
                    job.output_text = final_text
                    job.emit("assistant_delta", {"text": final_text})
                elif final_text:
                    job.output_text = final_text
            else:
                job.model_label = job.model_label or job.mode
                if not job.output_text:
                    job.output_text = json.dumps(res, ensure_ascii=False)

            job.degraded_to_offline = bool(isinstance(res, dict) and res.get("degraded_to_offline"))
            if isinstance(res, dict):
                if isinstance(res.get("routing"), dict):
                    job.routing = res["routing"]
                if isinstance(res.get("roundtable"), dict):
                    job.roundtable = res["roundtable"]
            job.result = res if isinstance(res, dict) else {"ok": True, "raw": res}

            # 새로 생긴 ask / artifact 감지 이벤트 송출
            after_asks, after_arts = self._snapshot_ids(job.matter_id)
            new_ask_ids = sorted(after_asks - before_asks)
            if new_ask_ids:
                with self.ledger.connect() as conn:
                    for aid in new_ask_ids:
                        arow = conn.execute("SELECT * FROM ask WHERE id = ?", (aid,)).fetchone()
                        if arow:
                            job.emit(
                                "ask_created",
                                {
                                    "ask_id": arow["id"],
                                    "about": arow["about"],
                                    "question": arow["question"],
                                    "options": json.loads(arow["options_json"]),
                                },
                            )
            changed_art_ids = [aid for aid, ts in after_arts.items() if before_arts.get(aid) != ts]
            if changed_art_ids:
                with self.ledger.connect() as conn:
                    for aid in changed_art_ids:
                        art = conn.execute("SELECT id, title, kind FROM artifact WHERE id = ?", (aid,)).fetchone()
                        if art:
                            job.emit(
                                "artifact_created",
                                {"artifact_id": art["id"], "title": art["title"], "kind": art["kind"]},
                            )

            elapsed_ms = int((time.perf_counter() - t0) * 1000)
            job.status = "completed"
            job.finished_at = now_ts()
            job.emit(
                "job_completed",
                {
                    "ok": bool(job.result.get("ok", True)),
                    "model_label": job.model_label,
                    "output_text": job.output_text,
                    "elapsed_ms": elapsed_ms,
                    "degraded_to_offline": job.degraded_to_offline,
                },
            )
        except Exception as exc:
            if job._cancel_flag.is_set() or job.status == "cancelled":
                return
            job.status = "error"
            job.error = str(exc)
            job.finished_at = now_ts()
            job.emit("job_error", {"ok": False, "error": str(exc)})

    def _invoke_orchestrator(
        self,
        job: BrainJob,
        timeout: int,
        on_event: Callable[[dict[str, Any]], None],
    ) -> dict[str, Any]:
        from .lounge import KordelMediaLounge, is_lounge_prompt
        from .multi_brain import parse_prompt_directives

        if is_lounge_prompt(job.prompt) and job.mode != "roundtable":
            lounge_txt = KordelMediaLounge(self.ledger).format_chat_digest()
            on_event({"type": "assistant_delta", "text": lounge_txt})
            return {
                "ok": True,
                "outcome": "completed",
                "final": {
                    "ok": True,
                    "adapter": "kordel_media_lounge",
                    "model_label": "Kordel 라운지",
                    "output_text": lounge_txt,
                },
            }

        directives = parse_prompt_directives(job.prompt)
        if job.mode == "roundtable" or directives["roundtable_requested"]:
            return QuotaRelayOrchestrator(self.ledger).ask(
                job.matter_id,
                job.prompt,
                mode="roundtable",
                timeout=timeout,
                on_event=on_event,
            )
        if directives["pinned_provider"] and job.mode in ("auto", "smart"):
            pin = directives["pinned_provider"]
            job.mode = "codex" if pin == "gpt" else pin
            job.prompt = directives["cleaned_prompt"]
        orch = self.router()
        sig = inspect.signature(orch.ask)
        params = sig.parameters
        kwargs: dict[str, Any] = {"timeout": timeout}
        if "cancel" in params:
            token = CancelToken()
            job._stop = token.cancel
            if job._cancel_flag.is_set():
                token.cancel()
            kwargs["cancel"] = token
        if "mode" in params:
            kwargs["mode"] = job.mode
        elif "preferred" in params:
            kwargs["preferred"] = job.mode

        if "on_event" in params:
            kwargs["on_event"] = on_event
            if job.mode == "offline":
                on_event({"type": "tool_call", "tool": "sallim_find", "summary": f"장부 검색 중: {job.prompt[:40]}"})
                res = orch.ask(job.matter_id, job.prompt, **kwargs)
                on_event({"type": "tool_result", "tool": "sallim_find", "ok": True, "summary": "오프라인 검색·사실 대조 완료"})
                return res
            return orch.ask(job.matter_id, job.prompt, **kwargs)

        # stage2-core 병합 전 호환 경로: 단계 이벤트 송출 + brain.py model_label 버그 방어
        if job.mode == "offline":
            on_event({"type": "tool_call", "tool": "sallim_find", "summary": f"장부 검색 중: {job.prompt[:40]}"})
            res = orch.ask(job.matter_id, job.prompt, **kwargs)
            on_event({"type": "tool_result", "tool": "sallim_find", "ok": True, "summary": "오프라인 검색·사실 대조 완료"})
            return res

        on_event({"type": "tool_call", "tool": "brain_dispatch", "summary": f"구독 두뇌({job.mode}) 호출 중…"})
        try:
            res = orch.ask(job.matter_id, job.prompt, **kwargs)
            chain = res.get("chain") or []
            if len(chain) >= 2:
                on_event(
                    {
                        "type": "relay_handoff",
                        "from_model": chain[0].get("model_label", "claude-sub"),
                        "to_model": chain[-1].get("model_label", "codex-sub"),
                        "reason": "quota_or_error_relay",
                    }
                )
            return res
        except AttributeError as exc:
            # 병합 전 brain.py:397의 adapter.model_label 버그 방어 -> 안전 이어달리기/오프라인 폴백
            if "model_label" not in str(exc):
                raise
            on_event(
                {
                    "type": "relay_handoff",
                    "from_model": job.mode,
                    "to_model": "offline-zero-model",
                    "reason": "legacy_relay_fallback",
                }
            )
            off = orch.offline.run(self.ledger, job.matter_id, job.prompt)
            return {"ok": True, "degraded_to_offline": True, "chain": [off.__dict__], "final": off.__dict__}
