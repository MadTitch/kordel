"""Kordel 19대 통합 졸업 검증 러너 (`test_1` ~ `test_19`)."""

from __future__ import annotations

import time
from typing import Any

from tests.test_1_ledger import run_suite_1
from tests.test_2_gate import run_suite_2
from tests.test_3_sigkill import run_suite_3
from tests.test_4_ingest_search import run_suite_4
from tests.test_5_recipe_lens import run_suite_5
from tests.test_6_mcp_relay import run_suite_6
from tests.test_7_maru import run_suite_7
from tests.test_8_core_m2_m4 import run_suite_8
from tests.test_9_mobile_app import run_suite_9
from tests.test_10_browser_agent import run_suite_10
from tests.test_11_stage3_regressions import run_suite_11
from tests.test_12_plugins_channels import run_suite_12
from tests.test_13_zero_cli_brains import run_suite_13
from tests.test_14_phase3_systems_and_kordel_app import run_suite_14
from tests.test_15_voice_messenger import run_suite_15
from tests.test_16_four_subscriptions_and_minimal_ui import run_suite_16
from tests.test_17_multi_brain_orchestration import run_suite_17
from tests.test_18_media_lounge import run_suite_18
from tests.test_19_unified_messenger import run_suite_19


def run_all_tests(*, skip_live_cli: bool = False) -> int:
    t0 = time.perf_counter()
    print("=" * 78)
    print("Kordel 19대 통합 졸업 검증 시험 (Stage 1~3 + Phase 3~5 + v3 4대 구독·오케스트레이션·미니멀 UI·라운지·통합 메신저)")
    print("=" * 78)

    runners: list[tuple[int, Any]] = [
        (1, run_suite_1),
        (2, run_suite_2),
        (3, run_suite_3),
        (4, run_suite_4),
        (5, run_suite_5),
        (6, lambda: run_suite_6(skip_live_cli=skip_live_cli)),
        (7, run_suite_7),
        (8, lambda: run_suite_8(skip_live_cli=skip_live_cli)),
        (9, run_suite_9),
        (10, run_suite_10),
        (11, run_suite_11),
        (12, run_suite_12),
        (13, run_suite_13),
        (14, run_suite_14),
        (15, run_suite_15),
        (16, run_suite_16),
        (17, run_suite_17),
        (18, run_suite_18),
        (19, run_suite_19),
    ]

    total_passed = 0
    total_checks = 0
    suite_failures = 0
    summary_rows: list[tuple[int, str, str, int, int, float]] = []

    for idx, fn in runners:
        st = time.perf_counter()
        res = fn()
        sec = round(time.perf_counter() - st, 2)
        ok_all = res["passed"] == res["total"]
        if not ok_all:
            suite_failures += 1
        total_passed += res["passed"]
        total_checks += res["total"]
        mark = "PASS" if ok_all else "FAIL"
        summary_rows.append((idx, mark, res["suite"], res["passed"], res["total"], sec))
        print(f"\n[{mark}] {res['suite']} ({res['passed']}/{res['total']}, {sec}s)")
        for name, ok, detail in res["checks"]:
            icon = "  ✓" if ok else "  ✗"
            print(f"{icon} {name}" + (f" — {detail}" if detail else ""))

    elapsed = round(time.perf_counter() - t0, 2)
    print("\n" + "=" * 78)
    print("19대 졸업 검증 정량 요약표")
    print("-" * 78)
    print(f"{'#':>2} | {'상태':^4} | {'통과':^7} | {'시간':>6} | 스위트")
    print("-" * 78)
    for idx, mark, suite_name, passed, total, sec in summary_rows:
        print(f"{idx:>2} | {mark:^4} | {passed:>2}/{total:<4} | {sec:>5.2f}s | {suite_name}")
    print("=" * 78)
    print(
        f"총 결과: {total_passed}/{total_checks} 통과 · 19대 스위트 중 {len(summary_rows) - suite_failures}/{len(summary_rows)} 통과 · 실패 {suite_failures}건 · 총 소요 {elapsed}s"
    )
    print("=" * 78)
    return 0 if suite_failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run_all_tests())
