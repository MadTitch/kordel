"""3-Mode Multi-Subscription Fluid Orchestration (v3).

4대 구독(Claude · GPT · Gemini · Grok)을 단순 장애 대비용이 아니라
하나의 SQLite 장부(Ledger + wake v2) 위에서 자유롭게 오가며 활용하는 3종 엔진:

  1. SubscriptionQuotaPacer — 남은 사용량(%) & 갱신(리셋)까지 남은 일수 기반 일일 여유 점수
     `pacing_score = remaining_pct / max(reset_in_days, 0.25)`
  2. TaskAffinityRouter — 작업 성격별 최적 모델 자동 가중치(`affinity_weight × pacing_score`)
     및 채팅 중 `@claude` / `@gpt` / `@gemini` / `@grok` / `@토론` 즉시 전환
  3. MultiModelRoundtable — Round 1 병렬 발제 → Round 2 교차 비평 → Round 3 합의 종합
     (비밀 서랍 `hush=1` 건에서는 원격 모델 호출 0건, 온디바이스/로컬 전용 헌법 강제)
"""

from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .errors import DomainRefusal
from .ledger import Ledger, now_ts

CANONICAL_PROVIDERS: tuple[str, ...] = ("claude", "gpt", "gemini", "grok")

PROVIDER_LABELS: dict[str, str] = {
    "claude": "Claude",
    "gpt": "GPT",
    "gemini": "Gemini",
    "grok": "Grok",
}

PROVIDER_ALIASES: dict[str, str] = {
    "claude": "claude",
    "claude-sub": "claude",
    "claude_subscription": "claude",
    "anthropic": "claude",
    "클로드": "claude",
    "gpt": "gpt",
    "codex": "gpt",
    "codex-sub": "gpt",
    "codex_subscription": "gpt",
    "chatgpt": "gpt",
    "openai": "gpt",
    "지피티": "gpt",
    "gemini": "gemini",
    "gemini-sub": "gemini",
    "gemini_subscription": "gemini",
    "google": "gemini",
    "제미나이": "gemini",
    "grok": "grok",
    "grok-sub": "grok",
    "grok_subscription": "grok",
    "xai": "grok",
    "그록": "grok",
}

DEFAULT_PACING: dict[str, tuple[float, float]] = {
    # (remaining_pct, reset_in_days)
    "claude": (85.0, 2.5),
    "gpt": (80.0, 3.0),
    "gemini": (90.0, 4.0),
    "grok": (85.0, 4.5),
}

DOMAIN_LABELS: dict[str, str] = {
    "writing_structure": "글쓰기·문서 정리",
    "logic_verification": "정산·검산·설계",
    "multimodal_long_docs": "대량 문서·시각 탐색",
    "brainstorm_redteam": "아이디어·반론 비평",
}

DOMAIN_AFFINITY: dict[str, dict[str, float]] = {
    "writing_structure": {"claude": 1.65, "gpt": 1.0, "gemini": 0.95, "grok": 0.9},
    "logic_verification": {"gpt": 1.65, "claude": 1.1, "gemini": 0.95, "grok": 0.85},
    "multimodal_long_docs": {"gemini": 1.7, "claude": 1.0, "gpt": 1.0, "grok": 0.85},
    "brainstorm_redteam": {"grok": 1.7, "claude": 1.05, "gpt": 1.0, "gemini": 0.95},
}

_MENTION_RE = re.compile(
    r"(?:^|\s)@(claude|gpt|codex|chatgpt|gemini|grok|클로드|지피티|제미나이|그록|토론|논의|roundtable)\b",
    re.I,
)
_ROUNDTABLE_PHRASE_RE = re.compile(r"모델끼리\s*(?:서로\s*)?(?:논의|토론)|합동\s*(?:논의|토론)|라운드테이블", re.I)

_DOMAIN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "logic_verification",
        re.compile(
            r"정산|검산|수식|예산|금액|합계|아키텍처|백엔드|시스템\s*설계|규격|검증|버그|디버그|SQL|스키마|계산|"
            r"\b(?:verify|audit|architecture|backend|schema|formula|math|budget|debug|sql)\b",
            re.I,
        ),
    ),
    (
        "multimodal_long_docs",
        re.compile(
            r"스캔|이미지|사진|스크린샷|PDF\s*시각|대량|전체\s*문서|모든\s*파일|광역|교차\s*탐색|OCR|"
            r"\b(?:ocr|scan|screenshot|visual|multimodal|image|all\s+docs|long\s+doc)\b",
            re.I,
        ),
    ),
    (
        "brainstorm_redteam",
        re.compile(
            r"아이디어|브레인스토밍|반론|허점|맹점|비평|레드팀|트렌드|최신\s*동향|대안\s*발산|비판|"
            r"\b(?:brainstorm|redteam|red-team|critique|counterargument|trend|ideate)\b",
            re.I,
        ),
    ),
    (
        "writing_structure",
        re.compile(
            r"초안|글쓰기|다듬|안내문|이메일|메일\s*작성|번역|리팩터|문장|정리해|요약|보고서|작성|"
            r"\b(?:draft|write|rewrite|refactor|translate|polish|summarize|letter|copy)\b",
            re.I,
        ),
    ),
)


def normalize_provider(name: str) -> str:
    return PROVIDER_ALIASES.get((name or "").strip().lower(), "")


@dataclass(frozen=True)
class QuotaSlotState:
    provider: str
    remaining_pct: float
    reset_in_days: float
    cooldown_until: int
    cost_per_call_pct: float
    total_calls: int
    pacing_score: float
    in_cooldown: bool
    used_5h_pct: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        used_week = round(max(0.0, min(100.0, 100.0 - self.remaining_pct)), 1)
        return {
            "provider": self.provider,
            "label": PROVIDER_LABELS.get(self.provider, self.provider),
            "remaining_pct": round(self.remaining_pct, 1),
            "used_week_pct": used_week,
            "used_5h_pct": round(max(0.0, min(100.0, self.used_5h_pct)), 1),
            "reset_in_days": round(self.reset_in_days, 2),
            "cooldown_until": self.cooldown_until,
            "cost_per_call_pct": round(self.cost_per_call_pct, 2),
            "total_calls": self.total_calls,
            "pacing_score": round(self.pacing_score, 2),
            "in_cooldown": self.in_cooldown,
        }


class SubscriptionQuotaPacer:
    """남은 사용량(%)과 리셋 남은 일수 기반 4대 구독 스마트 페이서 (SQLite 영속)."""

    def __init__(self, ledger: Ledger, *, default_cost_pct: float = 4.0) -> None:
        self.ledger = ledger
        self.default_cost_pct = float(default_cost_pct)
        self._ensure_table()

    def _ensure_table(self) -> None:
        now = now_ts()
        with self.ledger.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS subscription_pacing (
                    provider TEXT PRIMARY KEY,
                    remaining_pct REAL NOT NULL DEFAULT 100.0,
                    reset_in_days REAL NOT NULL DEFAULT 7.0,
                    cooldown_until INTEGER NOT NULL DEFAULT 0,
                    cost_per_call_pct REAL NOT NULL DEFAULT 4.0,
                    total_calls INTEGER NOT NULL DEFAULT 0,
                    used_5h_pct REAL NOT NULL DEFAULT 0.0,
                    updated_at INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            cols = {r[1] for r in conn.execute("PRAGMA table_info(subscription_pacing)").fetchall()}
            if "used_5h_pct" not in cols:
                conn.execute("ALTER TABLE subscription_pacing ADD COLUMN used_5h_pct REAL NOT NULL DEFAULT 0.0")
            default_5h = {"claude": 6.0, "gpt": 5.0, "gemini": 3.0, "grok": 8.0}
            for prov, (rem, days) in DEFAULT_PACING.items():
                conn.execute(
                    """
                    INSERT OR IGNORE INTO subscription_pacing
                    (provider, remaining_pct, reset_in_days, cooldown_until, cost_per_call_pct, total_calls, used_5h_pct, updated_at)
                    VALUES (?, ?, ?, 0, ?, 0, ?, ?)
                    """,
                    (prov, rem, days, self.default_cost_pct, default_5h.get(prov, 4.0), now),
                )
            conn.commit()

    @staticmethod
    def compute_score(remaining_pct: float, reset_in_days: float, *, in_cooldown: bool = False) -> float:
        if in_cooldown or remaining_pct <= 0.0:
            return 0.0
        return float(remaining_pct) / max(float(reset_in_days), 0.25)

    def _row_to_state(self, row: Any, now: int) -> QuotaSlotState:
        rem = max(0.0, min(100.0, float(row["remaining_pct"])))
        days = max(0.25, float(row["reset_in_days"]))
        cd = int(row["cooldown_until"] or 0)
        in_cd = cd > now
        score = self.compute_score(rem, days, in_cooldown=in_cd)
        u5 = float(row["used_5h_pct"]) if "used_5h_pct" in row.keys() else 0.0
        return QuotaSlotState(
            provider=str(row["provider"]),
            remaining_pct=rem,
            reset_in_days=days,
            cooldown_until=cd,
            cost_per_call_pct=float(row["cost_per_call_pct"] or self.default_cost_pct),
            total_calls=int(row["total_calls"] or 0),
            pacing_score=score,
            in_cooldown=in_cd,
            used_5h_pct=max(0.0, min(100.0, u5)),
        )

    def get_state(self, provider: str) -> QuotaSlotState:
        prov = normalize_provider(provider) or provider
        now = now_ts()
        with self.ledger.connect() as conn:
            row = conn.execute("SELECT * FROM subscription_pacing WHERE provider = ?", (prov,)).fetchone()
        if row is None:
            rem, days = DEFAULT_PACING.get(prov, (80.0, 5.0))
            return QuotaSlotState(
                provider=prov,
                remaining_pct=rem,
                reset_in_days=days,
                cooldown_until=0,
                cost_per_call_pct=self.default_cost_pct,
                total_calls=0,
                pacing_score=self.compute_score(rem, days),
                in_cooldown=False,
            )
        return self._row_to_state(row, now)

    def list_states(self) -> dict[str, dict[str, Any]]:
        now = now_ts()
        with self.ledger.connect() as conn:
            rows = conn.execute("SELECT * FROM subscription_pacing").fetchall()
        by_p = {str(r["provider"]): self._row_to_state(r, now).to_dict() for r in rows}
        return {p: by_p.get(p, self.get_state(p).to_dict()) for p in CANONICAL_PROVIDERS}

    def update(
        self,
        provider: str,
        *,
        remaining_pct: float | None = None,
        reset_in_days: float | None = None,
        cost_per_call_pct: float | None = None,
        clear_cooldown: bool = False,
    ) -> dict[str, Any]:
        prov = normalize_provider(provider)
        if prov not in CANONICAL_PROVIDERS:
            raise ValueError(f"unsupported provider: {provider}")
        cur = self.get_state(prov)
        new_rem = cur.remaining_pct if remaining_pct is None else max(0.0, min(100.0, float(remaining_pct)))
        new_days = cur.reset_in_days if reset_in_days is None else max(0.25, float(reset_in_days))
        new_cost = cur.cost_per_call_pct if cost_per_call_pct is None else max(0.1, min(50.0, float(cost_per_call_pct)))
        new_cd = 0 if clear_cooldown or (remaining_pct is not None and new_rem > 0) else cur.cooldown_until
        with self.ledger.connect() as conn:
            conn.execute(
                """
                UPDATE subscription_pacing
                SET remaining_pct = ?, reset_in_days = ?, cost_per_call_pct = ?, cooldown_until = ?, updated_at = ?
                WHERE provider = ?
                """,
                (new_rem, new_days, new_cost, new_cd, now_ts(), prov),
            )
            conn.commit()
        return self.get_state(prov).to_dict()

    def record_usage(self, provider: str, *, amount_pct: float | None = None) -> dict[str, Any]:
        prov = normalize_provider(provider)
        if prov not in CANONICAL_PROVIDERS:
            return {}
        cur = self.get_state(prov)
        step = cur.cost_per_call_pct if amount_pct is None else max(0.0, float(amount_pct))
        new_rem = max(0.0, cur.remaining_pct - step)
        new_5h = min(100.0, cur.used_5h_pct + max(1.0, step * 0.75))
        with self.ledger.connect() as conn:
            conn.execute(
                """
                UPDATE subscription_pacing
                SET remaining_pct = ?, used_5h_pct = ?, total_calls = total_calls + 1, updated_at = ?
                WHERE provider = ?
                """,
                (new_rem, new_5h, now_ts(), prov),
            )
            conn.commit()
        return self.get_state(prov).to_dict()

    def mark_rate_limited(self, provider: str, *, cooldown_seconds: int = 600) -> dict[str, Any]:
        prov = normalize_provider(provider)
        if prov not in CANONICAL_PROVIDERS:
            return {}
        now = now_ts()
        with self.ledger.connect() as conn:
            conn.execute(
                """
                UPDATE subscription_pacing
                SET remaining_pct = 0.0, cooldown_until = ?, updated_at = ?
                WHERE provider = ?
                """,
                (now + max(30, int(cooldown_seconds)), now, prov),
            )
            conn.commit()
        return self.get_state(prov).to_dict()

    def rank_by_pacing(self, providers: tuple[str, ...] | list[str] = CANONICAL_PROVIDERS) -> list[tuple[str, float]]:
        states = [self.get_state(p) for p in providers]
        states.sort(key=lambda s: (-s.pacing_score, CANONICAL_PROVIDERS.index(s.provider) if s.provider in CANONICAL_PROVIDERS else 99))
        return [(s.provider, round(s.pacing_score, 3)) for s in states]


def classify_task_domain(prompt: str, *, has_visual: bool = False, doc_count: int = 0) -> str:
    """결정론 작업 성격 분류기 (writing_structure | logic_verification | multimodal_long_docs | brainstorm_redteam)."""
    text = (prompt or "").strip()
    if has_visual or int(doc_count) >= 4:
        return "multimodal_long_docs"
    for domain, pat in _DOMAIN_PATTERNS:
        if pat.search(text):
            return domain
    return "writing_structure"


def parse_prompt_directives(prompt: str) -> dict[str, Any]:
    """채팅 메시지의 `@claude/@gpt/@gemini/@grok/@토론` 지시자를 분리한다."""
    raw = (prompt or "").strip()
    pinned = ""
    roundtable = bool(_ROUNDTABLE_PHRASE_RE.search(raw))
    matches = list(_MENTION_RE.finditer(raw))
    for m in matches:
        tok = m.group(1).lower()
        if tok in ("토론", "논의", "roundtable"):
            roundtable = True
        else:
            norm = normalize_provider(tok)
            if norm and not pinned:
                pinned = norm
    cleaned = _MENTION_RE.sub(" ", raw).strip()
    cleaned = re.sub(r"\s{2,}", " ", cleaned) or raw
    return {
        "pinned_provider": pinned,
        "roundtable_requested": roundtable,
        "cleaned_prompt": cleaned,
    }


class TaskAffinityRouter:
    """작업 성격별 친화도(`affinity_weight`) × 남은 한도·리셋일 여유(`pacing_score`) 결합 라우터."""

    def __init__(self, pacer: SubscriptionQuotaPacer) -> None:
        self.pacer = pacer

    def rank_providers(
        self,
        prompt: str,
        *,
        available: list[str] | tuple[str, ...] = CANONICAL_PROVIDERS,
        has_visual: bool = False,
        doc_count: int = 0,
    ) -> dict[str, Any]:
        directives = parse_prompt_directives(prompt)
        cleaned = directives["cleaned_prompt"]
        domain = classify_task_domain(cleaned, has_visual=has_visual, doc_count=doc_count)
        weights = DOMAIN_AFFINITY[domain]
        pinned = directives["pinned_provider"]

        avail_norm: list[str] = []
        for a in available:
            n = normalize_provider(a)
            if n and n not in avail_norm:
                avail_norm.append(n)
        if not avail_norm:
            avail_norm = list(CANONICAL_PROVIDERS)

        scored: list[dict[str, Any]] = []
        for prov in avail_norm:
            st = self.pacer.get_state(prov)
            aff = float(weights.get(prov, 1.0))
            combined = round(aff * st.pacing_score, 4)
            scored.append(
                {
                    "provider": prov,
                    "label": PROVIDER_LABELS[prov],
                    "affinity_weight": aff,
                    "pacing_score": round(st.pacing_score, 3),
                    "combined_score": combined,
                    "remaining_pct": round(st.remaining_pct, 1),
                    "reset_in_days": round(st.reset_in_days, 2),
                    "in_cooldown": st.in_cooldown,
                    "pinned": prov == pinned,
                }
            )

        scored.sort(
            key=lambda x: (
                0 if x["pinned"] else 1,
                -x["combined_score"],
                -x["affinity_weight"],
                CANONICAL_PROVIDERS.index(x["provider"]),
            )
        )
        return {
            "domain": domain,
            "domain_label": DOMAIN_LABELS[domain],
            "pinned_provider": pinned,
            "roundtable_requested": directives["roundtable_requested"],
            "cleaned_prompt": cleaned,
            "selected": scored[0]["provider"] if scored else "claude",
            "ranked": scored,
        }


class MultiModelRoundtable:
    """Round 1 병렬 발제 → Round 2 교차 비평 → Round 3 합의 종합 라운드테이블 엔진."""

    def __init__(
        self,
        ledger: Ledger,
        pacer: SubscriptionQuotaPacer,
        *,
        provider_invoker: Callable[[str, str, str, int], dict[str, Any]] | None = None,
        local_invoker: Callable[[str, str], dict[str, Any]] | None = None,
    ) -> None:
        self.ledger = ledger
        self.pacer = pacer
        self._invoke_provider = provider_invoker
        self._invoke_local = local_invoker

    def _matter_context(self, matter_id: str) -> str:
        facts = [
            f
            for f in self.ledger.list_facts(matter_id, include_locked=False)
            if int(f.get("grade", 0)) >= 2 and not f.get("encrypted")
        ]
        wake = self.ledger.load_wake(matter_id, include_locked=False)
        parts: list[str] = []
        if facts:
            parts.append("[검증된 근거 사실]\n" + "\n".join(f"- {f['key']}: {f['value']} ({f['anchor']})" for f in facts[:8]))
        if wake and wake.get("hypothesis"):
            parts.append(f"[직전 인수인계 ({wake.get('last_model', '')})]\n{wake['hypothesis']}")
        return "\n\n".join(parts)

    def _call_one(self, provider: str, matter_id: str, prompt: str, timeout: int) -> dict[str, Any]:
        if self._invoke_provider is None:
            return {"ok": False, "provider": provider, "text": "", "error": "no_invoker"}
        t0 = time.perf_counter()
        try:
            res = self._invoke_provider(provider, matter_id, prompt, timeout)
        except Exception as exc:
            return {
                "ok": False,
                "provider": provider,
                "label": PROVIDER_LABELS.get(provider, provider),
                "text": "",
                "error": str(exc)[:240],
                "elapsed_ms": int((time.perf_counter() - t0) * 1000),
            }
        ok = bool(res.get("ok"))
        if ok:
            self.pacer.record_usage(provider)
        elif res.get("quota_or_auth_issue"):
            self.pacer.mark_rate_limited(provider)
        return {
            "ok": ok,
            "provider": provider,
            "label": PROVIDER_LABELS.get(provider, provider),
            "text": str(res.get("output_text") or res.get("text") or "").strip(),
            "error": str(res.get("error") or "")[:240],
            "elapsed_ms": int(res.get("elapsed_ms") or int((time.perf_counter() - t0) * 1000)),
        }

    def run(
        self,
        matter_id: str,
        prompt: str,
        *,
        participants: list[str] | tuple[str, ...] | None = None,
        chair: str | None = None,
        timeout: int = 60,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        matter = self.ledger.get_matter(matter_id, include_locked=False)
        if matter is None:
            raise DomainRefusal("NOT_VISIBLE", "건을 찾을 수 없거나 잠긴 서랍입니다.")

        def emit(ev: dict[str, Any]) -> None:
            if on_event is not None:
                try:
                    on_event(ev)
                except Exception:
                    pass

        cleaned = parse_prompt_directives(prompt)["cleaned_prompt"]
        ctx = self._matter_context(matter_id)

        # 비밀 서랍(hush=1) 헌법: 원격 구독 모델 호출 0건, 온디바이스/로컬 전용!
        if matter["hush"]:
            emit({"type": "roundtable_hush_local", "matter_id": matter_id})
            local_text = ""
            if self._invoke_local is not None:
                lres = self._invoke_local(matter_id, cleaned)
                local_text = str(lres.get("output_text") or lres.get("text") or "").strip()
            if not local_text:
                local_text = f"비밀 서랍 건이므로 원격 구독 모델(Claude·GPT·Gemini·Grok)로 보내지 않고 이 맥에서만 정리했습니다.\n{ctx or cleaned}"
            self.ledger.save_wake(
                matter_id,
                hypothesis=f"비밀 서랍 로컬 전용 정리 완료: {local_text[:180]}",
                verified_fact_ids=[],
                open_proposals=[],
                last_model="local-on-device",
                handoff_reason="hush_roundtable_local_only",
                actor="steward",
                status="completed",
            )
            return {
                "ok": True,
                "matter_id": matter_id,
                "hush_protected": True,
                "remote_calls": 0,
                "participants": ["local-on-device"],
                "chair": "local-on-device",
                "consensus_text": local_text,
                "rounds": {
                    "round1": [{"provider": "local-on-device", "label": "맥 내장 AI", "ok": True, "text": local_text}],
                    "round2": [],
                    "round3": {"chair": "local-on-device", "text": local_text},
                },
                "pacer": self.pacer.list_states(),
            }

        router = TaskAffinityRouter(self.pacer)
        ranked = router.rank_providers(cleaned, available=list(participants or CANONICAL_PROVIDERS))
        chosen = [r["provider"] for r in ranked["ranked"] if not r["in_cooldown"] and r["remaining_pct"] > 0][:4]
        if not chosen:
            chosen = [r["provider"] for r in ranked["ranked"]][:4]

        emit({"type": "roundtable_started", "participants": chosen, "domain": ranked["domain"]})

        # ── Round 1: 병렬 발제 ──
        r1_prompt = (
            f"{ctx}\n\n"
            f"[합동 논의 1라운드 · 독립 발제]\n"
            f"다른 모델의 영향을 받지 않고 핵심 결론과 근거를 3~4줄로 간결하게 제안하세요.\n"
            f"안건: {cleaned}"
        ).strip()
        r1_map: dict[str, dict[str, Any]] = {}
        with ThreadPoolExecutor(max_workers=max(1, len(chosen)), thread_name_prefix="kordel-rt-r1") as ex:
            futs = {ex.submit(self._call_one, p, matter_id, r1_prompt, timeout): p for p in chosen}
            for fut in as_completed(futs):
                rec = fut.result()
                r1_map[rec["provider"]] = rec
        round1 = [r1_map[p] for p in chosen if p in r1_map]
        responders = [r for r in round1 if r["ok"] and r["text"]]
        emit({"type": "roundtable_round1_done", "count": len(responders)})

        if not responders:
            local_text = ""
            if self._invoke_local is not None:
                lres = self._invoke_local(matter_id, cleaned)
                local_text = str(lres.get("output_text") or lres.get("text") or "").strip()
            fallback_msg = local_text or "연결된 구독 모델에서 응답을 받지 못해 이 맥의 장부 근거만 정리했습니다."
            return {
                "ok": False,
                "matter_id": matter_id,
                "hush_protected": False,
                "remote_calls": len(round1),
                "participants": chosen,
                "chair": "",
                "consensus_text": fallback_msg,
                "rounds": {"round1": round1, "round2": [], "round3": {"chair": "", "text": fallback_msg}},
                "pacer": self.pacer.list_states(),
            }

        # ── Round 2: 교차 비평 (병렬) ──
        r2_map: dict[str, dict[str, Any]] = {}
        if len(responders) >= 2:
            with ThreadPoolExecutor(max_workers=len(responders), thread_name_prefix="kordel-rt-r2") as ex:
                futs2 = {}
                for r in responders:
                    peers = "\n".join(
                        f"- {o['label']}: {o['text'][:360]}"
                        for o in responders
                        if o["provider"] != r["provider"]
                    )
                    r2_prompt = (
                        f"[합동 논의 2라운드 · 교차 비평]\n"
                        f"원래 안건: {cleaned}\n"
                        f"다른 모델들의 1라운드 제안:\n{peers}\n\n"
                        f"놓친 맹점, 반론, 보완할 점을 2~3줄로 날카롭게 짚어 주세요."
                    )
                    futs2[ex.submit(self._call_one, r["provider"], matter_id, r2_prompt, timeout)] = r["provider"]
                for fut in as_completed(futs2):
                    rec = fut.result()
                    r2_map[rec["provider"]] = rec
        round2 = [r2_map[r["provider"]] for r in responders if r["provider"] in r2_map]
        emit({"type": "roundtable_round2_done", "count": sum(1 for r in round2 if r["ok"])})

        # ── Round 3: 의장 합의 종합 ──
        responder_ids = [r["provider"] for r in responders]
        chair_id = normalize_provider(chair or "")
        if chair_id not in responder_ids:
            chair_id = responder_ids[0]

        r1_digest = "\n".join(f"- {r['label']} (1라운드): {r['text'][:320]}" for r in responders)
        r2_digest = "\n".join(f"- {r['label']} (교차 비평): {r['text'][:280]}" for r in round2 if r["ok"] and r["text"])
        r3_prompt = (
            f"[합동 논의 3라운드 · 의장 최종 합의 종합]\n"
            f"안건: {cleaned}\n\n"
            f"[1라운드 발제]\n{r1_digest}\n\n"
            f"[2라운드 교차 비평]\n{r2_digest or '(단일 모델 응답)'}\n\n"
            f"위 논의를 종합해 ① 합의된 결론 ② 모델별 주요 의견 차이 ③ 바로 실행할 계획을 간결하게 정리하세요."
        )
        r3_res = self._call_one(chair_id, matter_id, r3_prompt, timeout)
        if r3_res["ok"] and r3_res["text"]:
            consensus = r3_res["text"]
        else:
            consensus = "\n".join(f"- {r['label']}: {r['text']}" for r in responders)

        active_labels = [r["label"] for r in responders]
        facts = [f["id"] for f in self.ledger.list_facts(matter_id, include_locked=False) if int(f.get("grade", 0)) >= 2][:10]
        self.ledger.save_wake(
            matter_id,
            hypothesis=f"[합동 논의 합의 · {' · '.join(active_labels)}] {consensus[:260]}",
            verified_fact_ids=facts,
            open_proposals=[],
            last_model=f"roundtable:{'+'.join(responder_ids)}",
            handoff_reason="roundtable_consensus",
            actor="steward",
            status="completed",
        )
        emit({"type": "roundtable_completed", "chair": chair_id, "participants": responder_ids})

        return {
            "ok": True,
            "matter_id": matter_id,
            "hush_protected": False,
            "remote_calls": len(round1) + len(round2) + 1,
            "participants": responder_ids,
            "participant_labels": active_labels,
            "chair": chair_id,
            "chair_label": PROVIDER_LABELS.get(chair_id, chair_id),
            "domain": ranked["domain"],
            "domain_label": ranked["domain_label"],
            "consensus_text": consensus,
            "rounds": {
                "round1": round1,
                "round2": round2,
                "round3": {
                    "chair": chair_id,
                    "label": PROVIDER_LABELS.get(chair_id, chair_id),
                    "ok": r3_res["ok"],
                    "text": consensus,
                },
            },
            "pacer": self.pacer.list_states(),
        }
