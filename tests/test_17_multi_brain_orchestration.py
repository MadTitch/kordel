"""졸업 시험 17: 4대 구독 3-모드 지능형 오케스트레이션 (남은 한도·리셋일 페이싱 · 작업별 친화도 & @멘션 전환 · 3라운드 합동 논의 & hush=1 차단)."""

from __future__ import annotations

import http.cookiejar
import json
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

from kordel_brains.center import BrainCenter
from kordel_brains.scan import BrainScanner
from sallim_os.brain import BrainOrchestrator, BrainRunResult
from sallim_os.ingest import ingest_path
from sallim_os.ledger import Ledger
from sallim_os.maru import MaruServer, seed_maru_demo
from sallim_os.mcp_server import SallimMCPDispatcher
from sallim_os.multi_brain import (
    MultiModelRoundtable,
    SubscriptionQuotaPacer,
    TaskAffinityRouter,
    classify_task_domain,
    parse_prompt_directives,
)


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def run_suite_17() -> dict:
    checks: list[tuple[str, bool, str]] = []

    with tempfile.TemporaryDirectory(prefix="kordel-test-s17-") as tmpdir:
        tmp = Path(tmpdir).resolve()
        ledger = Ledger(tmp / "s17.db")
        ledger.create_matter("m:fluid", "리스본 출장 및 분기 전략")
        ledger.create_matter("m:hush", "세무 및 건강 비밀 서랍", hush=True)
        doc = tmp / "budget.md"
        doc.write_text("리스본 출장 예산은 2,480,000원이며 항공권 KE921 출발은 1월 9일 오전 10:30입니다.", encoding="utf-8")
        ingest_path(ledger, doc, matter_id="m:fluid")
        fid = ledger.add_fact("m:fluid", "예산", "2,480,000원", grade=3, anchor="예산!C2", actor="maker")

        # ── 1. 남은 사용량 & 리셋 남은 일수 스마트 페이싱 검증 ──
        pacer = SubscriptionQuotaPacer(ledger, default_cost_pct=5.0)
        pacer.update("claude", remaining_pct=30.0, reset_in_days=6.0)  # score = 5.0
        pacer.update("gpt", remaining_pct=80.0, reset_in_days=1.0)     # score = 80.0 (최우선!)
        pacer.update("gemini", remaining_pct=50.0, reset_in_days=5.0)  # score = 10.0
        pacer.update("grok", remaining_pct=40.0, reset_in_days=2.0)    # score = 20.0

        ranked_1 = pacer.rank_by_pacing()
        pacer.record_usage("gpt")  # 80 -> 75
        pacer_reloaded = SubscriptionQuotaPacer(ledger)
        gpt_after = pacer_reloaded.get_state("gpt")

        # 한도 소진(rate-limit) 시 즉시 0% + 쿨다운 -> 다음 구독(grok)으로 자동 순환
        pacer.mark_rate_limited("gpt")
        ranked_2 = pacer.rank_by_pacing()

        pacing_ok = (
            [p for p, _ in ranked_1] == ["gpt", "grok", "gemini", "claude"]
            and ranked_1[0][1] == 80.0
            and ranked_1[-1][1] == 5.0
            and gpt_after.remaining_pct == 75.0
            and gpt_after.total_calls == 1
            and ranked_2[0][0] == "grok"
            and pacer.get_state("gpt").in_cooldown is True
            and pacer.get_state("gpt").pacing_score == 0.0
        )
        checks.append(
            (
                "남은 사용량·리셋일 스마트 페이싱 (80%/1일 > 30%/6일 · SQLite 영속 차감 · 한도 소진 시 자동 순환)",
                pacing_ok,
                f"before={[p for p, _ in ranked_1]}, after_limit={[p for p, _ in ranked_2]}, gpt_after={gpt_after.remaining_pct}%",
            )
        )

        # ── 2. 작업 성격별 최적 모델 자동 배정 & @claude/@gpt/@gemini/@grok 대화 중 무손실 전환 ──
        for p in ("claude", "gpt", "gemini", "grok"):
            pacer.update(p, remaining_pct=80.0, reset_in_days=4.0, clear_cooldown=True)
        router = TaskAffinityRouter(pacer)

        r_write = router.rank_providers("고객에게 보낼 안내문 초안을 정중하게 다듬어 줘")
        r_logic = router.rank_providers("정산 금액 수식을 검산하고 백엔드 아키텍처를 검증해 줘")
        r_multi = router.rank_providers("스캔된 PDF 이미지와 전체 문서를 광역 교차 탐색해 줘", has_visual=True)
        r_red = router.rank_providers("이 기획안의 허점을 레드팀 반론으로 비평하고 아이디어를 발산해 줘")

        # 친화도 × 페이싱 결합: Claude 한도가 빠듯할 때(10%, 6일 남음) 글쓰기 작업도 건강한 차선 모델로 분산!
        pacer.update("claude", remaining_pct=10.0, reset_in_days=6.0)
        r_write_low_claude = router.rank_providers("안내문 초안을 작성해 줘")
        pacer.update("claude", remaining_pct=80.0, reset_in_days=4.0)

        # 같은 건(m:fluid) 위에서 @claude → @gpt → @gemini → @grok 순차 전환하며 wake v2 문맥 100% 유지
        orch = BrainOrchestrator(ledger)
        seen_wakes: list[tuple[str, str]] = []

        class _StatefulAdapter:
            def __init__(self, key: str, label: str) -> None:
                self.name = f"{key}_subscription"
                self.model_label = label
                self._key = key

            def run(self, db_path: Path, prompt: str, *, timeout: int = 90, run_id: str = "", on_event=None) -> BrainRunResult:
                prev = ledger.load_wake("m:fluid")
                seen_wakes.append((self._key, prev["last_model"] if prev else "none"))
                ledger.save_wake(
                    "m:fluid",
                    hypothesis=f"{self._key} 단계 처리 완료 (이전={prev['last_model'] if prev else 'none'})",
                    verified_fact_ids=[fid],
                    open_proposals=[],
                    last_model=self.model_label,
                    handoff_reason=f"step_{self._key}",
                    actor="steward",
                    run_id=run_id,
                    status="completed",
                )
                return BrainRunResult(
                    ok=True,
                    adapter=self.name,
                    model_label=self.model_label,
                    output_text=f"{self.model_label} 응답 완료",
                    elapsed_ms=8,
                    run_id=run_id,
                )

        orch.claude = _StatefulAdapter("claude", "claude-sub")  # type: ignore[assignment]
        orch.codex = _StatefulAdapter("gpt", "codex-sub")  # type: ignore[assignment]
        orch.gemini = _StatefulAdapter("gemini", "gemini-sub")  # type: ignore[assignment]
        orch.grok = _StatefulAdapter("grok", "grok-sub")  # type: ignore[assignment]

        s1 = orch.ask("m:fluid", "@claude 1차 초안 작성해 줘", mode="auto")
        s2 = orch.ask("m:fluid", "@gpt 방금 초안의 수식을 검산해 줘", mode="auto")
        s3 = orch.ask("m:fluid", "@gemini 전체 PDF와 대조해 줘", mode="auto")
        s4 = orch.ask("m:fluid", "@grok 마지막으로 허점을 비평해 줘", mode="auto")
        final_wake_fluid = ledger.load_wake("m:fluid")

        affinity_ok = (
            classify_task_domain("안내문 초안 작성") == "writing_structure"
            and r_write["selected"] == "claude"
            and r_logic["selected"] == "gpt"
            and r_multi["selected"] == "gemini"
            and r_red["selected"] == "grok"
            and r_write_low_claude["selected"] != "claude"
            and all(x["ok"] for x in (s1, s2, s3, s4))
            and seen_wakes == [("claude", "none"), ("gpt", "claude-sub"), ("gemini", "codex-sub"), ("grok", "gemini-sub")]
            and final_wake_fluid is not None
            and final_wake_fluid["last_model"] == "grok-sub"
            and fid in final_wake_fluid["verified_fact_ids"]
            and parse_prompt_directives("@토론 이 안건 정리")["roundtable_requested"] is True
        )
        checks.append(
            (
                "작업 성격별 최적 배정 (affinity × pacing) & @claude→@gpt→@gemini→@grok 장부 문맥 무손실 전환",
                affinity_ok,
                f"domains=({r_write['selected']},{r_logic['selected']},{r_multi['selected']},{r_red['selected']}), baton={seen_wakes}",
            )
        )

        # ── 3. 멀티모델 3라운드 합동 논의 (병렬 발제 → 교차 비평 → 의장 합의) & hush=1 비밀 서랍 차단 ──
        rt_calls: list[tuple[str, str]] = []

        def mock_rt_invoker(prov: str, mid: str, prompt_txt: str, timeout: int) -> dict[str, Any]:
            rt_calls.append((prov, prompt_txt))
            if "[합동 논의 3라운드" in prompt_txt:
                return {"ok": True, "output_text": "① 합의 결론: 2,480,000원 예산 내 예비비 10% 확보\n② 관점 차이: 숙소 위치 vs 식비 비중\n③ 실행 계획: 도장 후 확정"}
            if "[합동 논의 2라운드" in prompt_txt:
                return {"ok": True, "output_text": f"[{prov} 2라운드 비평] 동료 제안의 환율 변동 예비비 10%를 추가해야 합니다."}
            return {"ok": True, "output_text": f"[{prov} 1라운드 발제] 리스본 예산 2,480,000원 기준 숙소·식비 균형안."}

        rt_engine = MultiModelRoundtable(ledger, pacer, provider_invoker=mock_rt_invoker)
        rt_res = rt_engine.run("m:fluid", "@토론 리스본 출장 예산과 숙소 전략을 논의해 줘")

        # 2라운드 프롬프트에 다른 모델의 1라운드 발언이 실제 교차 주입되었는지 확인
        r2_prompts = [txt for _, txt in rt_calls if "[합동 논의 2라운드" in txt]
        cross_seen = len(r2_prompts) == 4 and all("1라운드 발제" in p for p in r2_prompts)

        # hush=1 비밀 서랍에서는 원격 모델 호출 0건!
        calls_before_hush = len(rt_calls)
        rt_hush = rt_engine.run("m:hush", "세무 신고 전략을 모델끼리 논의해 줘")
        calls_after_hush = len(rt_calls)

        rt_wake = ledger.load_wake("m:fluid")
        roundtable_ok = (
            rt_res["ok"] is True
            and rt_res["hush_protected"] is False
            and len(rt_res["rounds"]["round1"]) == 4
            and len(rt_res["rounds"]["round2"]) == 4
            and cross_seen
            and "합의 결론" in rt_res["consensus_text"]
            and rt_wake is not None
            and str(rt_wake["last_model"]).startswith("roundtable:")
            and rt_hush["ok"] is True
            and rt_hush["hush_protected"] is True
            and rt_hush["remote_calls"] == 0
            and calls_before_hush == calls_after_hush
        )
        checks.append(
            (
                "3라운드 합동 논의 (Round 1 병렬 발제 → Round 2 교차 비평 → Round 3 합의) & hush=1 원격 유출 0건",
                roundtable_ok,
                f"r1={len(rt_res['rounds']['round1'])}, r2={len(rt_res['rounds']['round2'])}, hush_remote={rt_hush['remote_calls']}",
            )
        )

        # ── 4. 29번째 MCP 도구(kordel_roundtable) · HTTP API(/api/pacing · /api/roundtable) · 미니멀 UI 배선 ──
        disp = SallimMCPDispatcher(ledger)
        rpc_tools = disp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tool_names = {t["name"] for t in rpc_tools["result"]["tools"]}
        mcp_hush_rt = disp.call_tool("kordel_roundtable", {"matter_id": "m:hush", "prompt": "비밀 세무 정리"})

        scanner = BrainScanner(
            apple=lambda: {"available": True, "reason": "", "contextSize": 4096, "localeSupported": True},
            find=lambda n: Path("/usr/local/bin/claude") if n == "claude" else None,
            specs=lambda: (32.0, 140_000_000_000),
            ports={},
        )
        center = BrainCenter(scanner, prefs_path=tmp / "prefs_s17.json")
        seed_maru_demo(ledger, matter_id="m:ui17", force=True)
        srv = MaruServer(ledger, matter_id="m:ui17", port=0, center=center, mobile_bind_host="127.0.0.1", mobile_port=0)
        srv.start(background=True)
        try:
            op = _opener()
            main_html = op.open(srv.url, timeout=5).read().decode("utf-8")
            csrf_hdr = {"X-Kordel-CSRF": srv.csrf_token, "Content-Type": "application/json"}

            # /api/pacing 업데이트 -> /api/brains subscriptions 반영 확인
            with op.open(
                urllib.request.Request(
                    f"{srv.base_url}/api/pacing",
                    data=json.dumps({"provider": "gemini", "remaining_pct": 92, "reset_in_days": 1.5}).encode("utf-8"),
                    headers=csrf_hdr,
                    method="POST",
                ),
                timeout=5,
            ) as pr:
                pacing_api = json.loads(pr.read().decode("utf-8"))

            brains_api = json.loads(op.open(f"{srv.base_url}/api/brains", timeout=5).read().decode("utf-8"))
            gem_sub = next((s for s in brains_api.get("subscriptions") or [] if s["id"] == "gemini"), {})

            # /api/roundtable 202 비동기 접수 확인
            with op.open(
                urllib.request.Request(
                    f"{srv.base_url}/api/roundtable",
                    data=json.dumps({"matter_id": "m:hush", "prompt": "비밀 서랍 합동 정리", "sync": True}).encode("utf-8"),
                    headers=csrf_hdr,
                    method="POST",
                ),
                timeout=5,
            ) as rtr:
                rt_http = json.loads(rtr.read().decode("utf-8"))
        finally:
            srv.stop()

        wire_ok = (
            len(tool_names) >= 29
            and "kordel_roundtable" in tool_names
            and mcp_hush_rt.get("ok") is True
            and mcp_hush_rt.get("hush_protected") is True
            and mcp_hush_rt.get("remote_calls") == 0
            and pacing_api.get("ok") is True
            and gem_sub.get("remaining_pct") == 92.0
            and gem_sub.get("reset_in_days") == 1.5
            and rt_http.get("ok") is True
            and rt_http.get("hush_protected") is True
            and 'id="btnMention"' in main_html
            and "합동 대화" in main_html
            and "trace-toggle" in main_html
            and 'id="brainCapacityBox"' in main_html
        )
        checks.append(
            (
                "29번째 MCP kordel_roundtable · /api/pacing ↔ /api/brains 동기화 · /api/roundtable · 미니멀 UI 배선",
                wire_ok,
                f"tools={len(tool_names)}, gem=({gem_sub.get('remaining_pct')}%,{gem_sub.get('reset_in_days')}d), rt_hush={rt_http.get('hush_protected')}",
            )
        )

    passed = sum(1 for _, ok, _ in checks if ok)
    return {
        "suite": "17. 4대 구독 3-모드 오케스트레이션 (페이싱 · 작업별 배정 · 3라운드 합동 논의)",
        "passed": passed,
        "total": len(checks),
        "checks": checks,
    }


if __name__ == "__main__":
    r = run_suite_17()
    print(json.dumps(r, ensure_ascii=False, indent=2))
    raise SystemExit(0 if r["passed"] == r["total"] else 1)
