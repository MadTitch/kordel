"""졸업 시험 4: 7대 포맷 실파일 무파괴 색인 & 한국어 검색 50문항 벤치마크."""

from __future__ import annotations

import tempfile
from pathlib import Path

from sallim_os.ingest import file_sha256, ingest_path
from sallim_os.ledger import Ledger
from sallim_os.search import search_blocks
from tests.fixtures import build_seven_format_corpus

# (검색어, 기대 파일 확장자 또는 파일명 키워드) — 총 50문항 (2글자 명사 + 조사 결합형 포함)
BENCHMARK_50: list[tuple[str, str]] = [
    # .hwp (복자여고2_기출분석.hwp)
    ("복자", ".hwp"),
    ("복자여고", ".hwp"),
    ("복자여고2", ".hwp"),
    ("기출", ".hwp"),
    ("빈칸", ".hwp"),
    ("빈칸을", ".hwp"),
    ("순서삽입", ".hwp"),
    ("순서삽입이", ".hwp"),
    ("서술형", ".hwp"),
    ("오답노트", ".hwp"),
    ("분사구문", ".hwp"),
    ("천안", ".hwp"),
    # .hwpx (가정통신문_휴관안내.hwpx)
    ("휴관", ".hwpx"),
    ("휴관을", ".hwpx"),
    ("보강", ".hwpx"),
    ("보강을", ".hwpx"),
    ("출결", ".hwpx"),
    ("연휴", ".hwpx"),
    ("지각", ".hwpx"),
    # .xlsx (토요반_시간표_정산표.xlsx)
    ("시간표", ".xlsx"),
    ("시간표가", ".xlsx"),
    ("수업료", ".xlsx"),
    ("수업료는", ".xlsx"),
    ("정산", ".xlsx"),
    ("정산을", ".xlsx"),
    ("강의실", ".xlsx"),
    ("심화반", ".xlsx"),
    ("교재비", ".xlsx"),
    # .docx (생활_보험_병원기록.docx)
    ("보험", ".docx"),
    ("보험을", ".docx"),
    ("병원", ".docx"),
    ("병원에서", ".docx"),
    ("진단서", ".docx"),
    ("자동차", ".docx"),
    ("스케일링", ".docx"),
    ("생신", ".docx"),
    ("솔밭한정식", ".docx"),
    # .pdf (수능어법_핵심정리.pdf — Swift PDFKit)
    ("어법", ".pdf"),
    ("어법을", ".pdf"),
    ("도치", ".pdf"),
    ("수일치", ".pdf"),
    ("듣기", ".pdf"),
    ("마킹", ".pdf"),
    # .png (영수증_처방전_스캔.png — Swift Vision OCR)
    ("영수증", ".png"),
    ("처방전", ".png"),
    ("혈압약", ".png"),
    ("한빛내과", ".png"),
    # .md (살림_메모_체크리스트.md)
    ("관리비", ".md"),
    ("전기요금", ".md"),
    ("가계부", ".md"),
]
assert len(BENCHMARK_50) == 50


def run_suite_4() -> dict:
    checks: list[tuple[str, bool, str]] = []
    with tempfile.TemporaryDirectory(prefix="sallim-test-s4-") as tmpdir:
        tmp = Path(tmpdir)
        corpus_dir = tmp / "corpus"
        files = build_seven_format_corpus(corpus_dir)

        before_hashes = {k: (file_sha256(p), p.stat().st_mtime_ns) for k, p in files.items()}

        ledger = Ledger(tmp / "ledger.db")
        ing = ingest_path(ledger, corpus_dir, matter_id="m:corpus", matter_title="7대 포맷 실파일 코퍼스")

        after_hashes = {k: (file_sha256(p), p.stat().st_mtime_ns) for k, p in files.items()}
        unmodified = before_hashes == after_hashes
        checks.append(
            (
                "7대 포맷 무파괴 색인 (원본 SHA-256·mtime 100% 보존)",
                ing["files_indexed"] == 7 and unmodified,
                f"indexed={ing['files_indexed']}/7, blocks={ing['total_blocks']}, unmodified={unmodified}",
            )
        )

        # 포맷별 실제 추출 검증 (특히 HWP 5.0 바이너리, PDFKit, Vision OCR)
        per_ext_blocks = {}
        for rec in ing["files"]:
            ext = Path(rec["path"]).suffix.lower()
            per_ext_blocks[ext] = rec["blocks"]
        all_7_extracted = all(per_ext_blocks.get(ext, 0) > 0 for ext in (".hwp", ".hwpx", ".xlsx", ".docx", ".pdf", ".png", ".md"))
        checks.append(
            (
                "HWP5 바이너리·PDFKit·Vision OCR 포함 7포맷 블록 추출",
                all_7_extracted,
                ", ".join(f"{k}:{v}" for k, v in sorted(per_ext_blocks.items())),
            )
        )

        # 한국어 50문항 검색 벤치마크 (Top-5 명중 >= 45/50, 평균 < 50ms)
        hits_top5 = 0
        latencies: list[float] = []
        misses: list[str] = []
        for q, expected_ext in BENCHMARK_50:
            res = search_blocks(ledger, q, limit=5)
            latencies.append(res["elapsed_ms"])
            top_exts = [Path(h["file_path"]).suffix.lower() for h in res["hits"]]
            if expected_ext in top_exts:
                hits_top5 += 1
            else:
                misses.append(f"{q}(기대:{expected_ext}, 실제:{top_exts})")

        avg_ms = round(sum(latencies) / len(latencies), 2)
        max_ms = round(max(latencies), 2)
        checks.append(
            (
                "한국어 50문항 Top-5 적중률 (>=45/50)",
                hits_top5 >= 45,
                f"{hits_top5}/50 명중" + (f" (미스: {', '.join(misses[:5])})" if misses else ""),
            )
        )
        checks.append(
            (
                "한국어 검색 평균 지연 (<50ms)",
                avg_ms < 50.0,
                f"avg={avg_ms}ms, max={max_ms}ms",
            )
        )

    passed = sum(1 for _, ok, _ in checks if ok)
    return {
        "suite": "4. 7대 포맷 무파괴 색인 & 한국어 검색 50문항",
        "passed": passed,
        "total": len(checks),
        "checks": checks,
        "metrics": {"top5_hits": hits_top5, "total_queries": 50, "avg_ms": avg_ms, "max_ms": max_ms},
    }
