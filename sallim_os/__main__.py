"""살림 × 이음 (Sallim × Ieum) 통합 CLI 진입점 (`./sallim`)."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from kordel_brains.center import BrainCenter

from .brain import QuotaRelayOrchestrator
from .browser import run_browse_web
from .errors import DomainRefusal
from .exporter import SUPPORTED_FORMATS as M4_EXPORT_FORMATS, export_document
from .ingest import ingest_path
from .ledger import Ledger
from .maru import MaruServer, build_m4_blocks_from_matter, _export_fallback, seed_maru_demo
from .mcp_server import serve_stdio
from .native import ROOT_DIR, ensure_native_binary, native_seal, native_stt, native_tts
from .recipe import run_schedule_tuition_recipe
from .search import search_blocks

DEFAULT_DB = Path(".sallim/ledger.db")
DEFAULT_APP_PATH = ROOT_DIR / "dist" / "Kordel.app"
BUILD_APP_SH = ROOT_DIR / "native" / "build_app.sh"


def _print_json(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="kordel",
        description="Kordel — AI-Native Personal OS 통합 CLI (4계층 두뇌 · 27 MCP 시스템콜 · Kordel.app)",
    )
    parser.add_argument("--db", default=None, help="장부 SQLite 경로 (기본: .sallim/ledger.db)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    db_parent = argparse.ArgumentParser(add_help=False)
    db_parent.add_argument("--db", dest="sub_db", default=None, help="장부 SQLite 경로 (기본: .sallim/ledger.db)")

    # init
    p_init = sub.add_parser("init", parents=[db_parent], help="장부·증인·네이티브 바이너리 초기화")
    p_init.add_argument("--matter", default="m:default", help="기본 건 ID")
    p_init.add_argument("--title", default="내 살림", help="기본 건 제목")

    # app
    p_app = sub.add_parser("app", help="macOS 네이티브 Kordel.app 빌드·서명 및 실행")
    p_app.add_argument("--build-only", action="store_true", help="실행하지 않고 dist/Kordel.app 빌드 및 codesign 검증만 수행")
    p_app.add_argument("--rebuild", action="store_true", help="기존 dist/Kordel.app이 있어도 강제로 다시 빌드")
    p_app.add_argument("--install", action="store_true", help="~/Applications/Kordel.app으로 함께 설치")

    # ingest
    p_ing = sub.add_parser("ingest", parents=[db_parent], help="파일/폴더 무파괴(store='ref') 색인")
    p_ing.add_argument("path", help="색인할 파일 또는 디렉터리")
    p_ing.add_argument("--matter", default="m:default", help="대상 건 ID")
    p_ing.add_argument("--title", default=None, help="건 제목")
    p_ing.add_argument("--ocr-scans", action="store_true", help="스캔본 PDF를 macOS Vision OCR로 즉시 색인")

    # find
    p_find = sub.add_parser("find", parents=[db_parent], help="한국어 NFC 2-gram + FTS5 검색")
    p_find.add_argument("query", help="검색어 (2글자 명사·조사 결합형 지원)")
    p_find.add_argument("--matter", default=None)
    p_find.add_argument("--limit", type=int, default=5)

    # open
    p_open = sub.add_parser("open", parents=[db_parent], help="블록 ID 또는 blob ID 원문·출처 자리표 열기")
    p_open.add_argument("--block-id", type=int, default=None)
    p_open.add_argument("--blob-id", default=None)

    # recipe
    p_rec = sub.add_parser("recipe", parents=[db_parent], help="모델 없는 상시 레시피(시간표·정산표 → 안내 카드 & 12-연산 수업판)")
    p_rec.add_argument("--matter", default="m:default")
    p_rec.add_argument("--occ", default="2027-01-09")

    # export
    p_exp = sub.add_parser("export", parents=[db_parent], help="M4 무손상 4종 문서 출고(xlsx·hwpx·pdf·html + 증명서) 또는 교사/학생 렌즈 출고")
    p_exp.add_argument("--matter", default="m:default", help="대상 건 ID")
    p_exp.add_argument("--occ", default="2027-01-09", help="출고 회차/일시 키")
    p_exp.add_argument("--title", default=None, help="문서 제목")
    p_exp.add_argument("--formats", default="xlsx,hwpx,pdf,html", help="쉼표 구분 출고 형식 (xlsx,hwpx,pdf,html)")
    p_exp.add_argument("--out-dir", default=None, help="출고 디렉터리 (기본: <db_dir>/exports)")
    p_exp.add_argument("--spec-json", default=None, help="M4 blocks JSON 파일 경로(생략 시 장부 사실·안내문 자동 조립)")
    p_exp.add_argument("--lens", choices=("teacher", "student"), default=None, help="12-연산 반응형 수업판 HTML 출고")
    p_exp.add_argument("--dry-run", action="store_true", help="검증만 수행하고 파일 미저장")

    # ask
    p_ask = sub.add_parser("ask", parents=[db_parent], help="4계층 두뇌(Apple 내장·로컬·계정·구독 CLI·오프라인 무모델)에게 질의")
    p_ask.add_argument("prompt", help="질문 또는 작업 요청")
    p_ask.add_argument("--matter", default="m:default")
    p_ask.add_argument("--mode", choices=("auto", "apple", "local", "claude", "codex", "offline"), default="auto")
    p_ask.add_argument("--timeout", type=int, default=90)

    # relay-demo
    p_rel = sub.add_parser("relay-demo", parents=[db_parent], help="Claude 구독 → SQLite wake v2 → Codex 구독 이어달리기 시연")
    p_rel.add_argument("--matter", default="m:relay")
    p_rel.add_argument("--timeout", type=int, default=90)

    # seal
    p_seal = sub.add_parser("seal", parents=[db_parent], help="브라우저 밖 macOS 네이티브 NSAlert 도장 결재 창 실행")
    p_seal.add_argument("effect_id", help="결재할 effect ID")

    # voice
    p_voice = sub.add_parser("voice", parents=[db_parent], help="macOS 온디바이스 한국어 음성(TTS/STT) 및 말 버퍼→매듭")
    vsub = p_voice.add_subparsers(dest="vcmd", required=True)
    pv_tts = vsub.add_parser("tts", help="온디바이스 한국어 음성 합성")
    pv_tts.add_argument("text")
    pv_tts.add_argument("--out", default=None)
    pv_tts.add_argument("--play", action="store_true")
    pv_stt = vsub.add_parser("stt", help="온디바이스 한국어 음성 인식(오디오 파일 또는 마이크 상태)")
    pv_stt.add_argument("audio", nargs="?", default=None)
    pv_talk = vsub.add_parser("talk", help="말 버퍼에 수정 초안 담기")
    pv_talk.add_argument("text")
    pv_talk.add_argument("--matter", default="m:default")
    pv_talk.add_argument("--path", default="안내문구")
    pv_knot = vsub.add_parser("knot", help="말 버퍼를 매듭(knot)으로 장부에 커밋")
    pv_knot.add_argument("--matter", default="m:default")
    pv_knot.add_argument("--seen", action="store_true")

    # maru
    p_maru = sub.add_parser("maru", parents=[db_parent], help="마루(Maru) v2 3배율 로컬 앱 서버 기동 (127.0.0.1 전용)")
    p_maru.add_argument("--port", type=int, default=8765)
    p_maru.add_argument("--matter", default="m:default")
    p_maru.add_argument("--seed-demo", action="store_true", help="시연용 샘플 데이터를 강제로 보강 시드")
    p_maru.add_argument("--no-seed", action="store_true", help="빈 장부일 때 시연용 샘플 자동 시드 비활성화")

    # browse
    p_brw = sub.add_parser("browse", parents=[db_parent], help="자율 인터랙티브 웹 브라우저 조작·스크린샷 보고 (sallim_browse)")
    p_brw.add_argument("url", help="접속할 공개 HTTPS URL")
    p_brw.add_argument("--matter", default="m:default", help="대상 건 ID")
    p_brw.add_argument("--envelope", default=None, help="동결된 권한 봉투 ID (aside_prepare 시 필수)")
    p_brw.add_argument("--goal", default="", help="수행 목적 요약")
    p_brw.add_argument("--mode", choices=("public", "aside_prepare"), default="public", help="실행 모드 (기본: public)")
    p_brw.add_argument("--steps-json", default=None, help="조작 단계 JSON 문자열 또는 JSON 파일 경로")
    p_brw.add_argument("--timeout", type=int, default=35, help="실행 타임아웃(초)")

    # mcp-serve
    sub.add_parser("mcp-serve", parents=[db_parent], help="표준 MCP 22-시스템콜 JSON-RPC 2.0 stdio 서버 실행")

    # test
    p_test = sub.add_parser("test", help="살림 × 이음 10대 졸업 검증 시험 전체 실행 (test_1~test_10)")
    p_test.add_argument("--skip-live-cli", action="store_true", help="실시간 외부 구독 CLI 호출만 건너뛰기")

    args = parser.parse_args(argv)
    db_path = getattr(args, "sub_db", None) or args.db or str(DEFAULT_DB)
    args.db = db_path

    if args.cmd == "mcp-serve":
        serve_stdio(args.db)
        return 0

    if args.cmd == "test":
        from tests.test_runner import run_all_tests

        return run_all_tests(skip_live_cli=args.skip_live_cli)

    if args.cmd == "app":
        needs_build = args.rebuild or args.install or not DEFAULT_APP_PATH.exists()
        if needs_build:
            cmd = ["bash", str(BUILD_APP_SH)]
            if args.install:
                cmd.append("--install")
            subprocess.run(cmd, check=True)
        else:
            verify = subprocess.run(
                ["codesign", "--verify", "--deep", "--strict", str(DEFAULT_APP_PATH)],
                capture_output=True,
                text=True,
            )
            if verify.returncode != 0:
                subprocess.run(["bash", str(BUILD_APP_SH)], check=True)
        if args.build_only:
            _print_json({"ok": True, "app_path": str(DEFAULT_APP_PATH.resolve()), "signed": True, "opened": False})
            return 0
        subprocess.run(["open", str(DEFAULT_APP_PATH)], check=True)
        _print_json({"ok": True, "app_path": str(DEFAULT_APP_PATH.resolve()), "signed": True, "opened": True})
        return 0

    if args.cmd == "init":
        bin_path = ensure_native_binary()
        ledger = Ledger(args.db)
        matter = ledger.create_matter(args.matter, args.title)
        _print_json(
            {
                "ok": True,
                "db": str(ledger.db_path.resolve()),
                "witness": str(ledger.witness_path.resolve()),
                "native_binary": str(bin_path),
                "matter": matter,
                "chain": ledger.verify_chain(),
            }
        )
        return 0

    ledger = Ledger(args.db)

    if args.cmd == "ingest":
        res = ingest_path(
            ledger,
            args.path,
            matter_id=args.matter,
            matter_title=args.title,
            ocr_scans=bool(args.ocr_scans),
        )
        _print_json(res)
        return 0

    if args.cmd == "find":
        res = search_blocks(ledger, args.query, matter_id=args.matter, limit=args.limit)
        _print_json(res)
        return 0

    if args.cmd == "open":
        from .mcp_server import SallimMCPDispatcher

        disp = SallimMCPDispatcher(ledger)
        res = disp.call_tool("sallim_open", {"block_id": args.block_id, "blob_id": args.blob_id})
        _print_json(res)
        return 0

    if args.cmd == "recipe":
        res = run_schedule_tuition_recipe(ledger, matter_id=args.matter, occ=args.occ)
        _print_json(res)
        return 0

    if args.cmd == "export":
        title = args.title or f"살림_{args.matter}"
        out_dir = Path(args.out_dir).expanduser() if args.out_dir else (ledger.db_path.parent / "exports")
        if args.lens:
            res = _export_fallback(
                ledger,
                matter_id=args.matter,
                target_type=f"lens_{args.lens}",
                target_id=None,
                title=title,
                blocks=None,
                formats=["html"],
                out_dir=out_dir,
                occ=args.occ,
            )
            _print_json(res)
            return 0 if res.get("ok") else 1

        fmts = [f.strip().lower() for f in args.formats.split(",") if f.strip()]
        bad = [f for f in fmts if f not in M4_EXPORT_FORMATS]
        if bad or not fmts:
            _print_json({"ok": False, "error": f"지원하지 않는 M4 출고 형식: {bad} (가능: {list(M4_EXPORT_FORMATS)})"})
            return 1
        if args.spec_json:
            raw_spec = json.loads(Path(args.spec_json).read_text(encoding="utf-8"))
            blocks = raw_spec["blocks"] if isinstance(raw_spec, dict) and "blocks" in raw_spec else raw_spec
        else:
            blocks = build_m4_blocks_from_matter(ledger, args.matter, title=title)
        res = export_document(
            ledger,
            args.matter,
            args.occ,
            title,
            blocks,
            formats=fmts,
            out_dir=out_dir,
            dry_run=bool(args.dry_run),
        )
        _print_json(res)
        return 0 if res.get("ok") else 1

    if args.cmd == "ask":
        if ledger.get_matter(args.matter, include_locked=True) is None:
            ledger.create_matter(args.matter, args.matter)
        center = BrainCenter()
        try:
            res = center.router(ledger).ask(args.matter, args.prompt, mode=args.mode, timeout=args.timeout)
        finally:
            center.close()
        _print_json(res)
        return 0

    if args.cmd == "relay-demo":
        if ledger.get_matter(args.matter, include_locked=True) is None:
            ledger.create_matter(args.matter, "구독 이어달리기 시연 건")
            ledger.add_fact(args.matter, "수업시각", "토요일 오후 3시", grade=3, anchor="시간표!B2", actor="owner")
            ledger.add_fact(args.matter, "수업료", "320,000원", grade=3, anchor="정산!C2", actor="owner")
        orch = QuotaRelayOrchestrator(ledger)
        res = orch.run_relay_handoff(
            args.matter,
            stage1_prompt="sallim_take로 수업시각과 수업료 사실을 확인하고, 2단계 담당자에게 전달할 인수인계표를 sallim_finish로 저장하세요.",
            stage2_prompt="sallim_wake로 직전 두뇌의 인수인계표를 읽고, 학부모 안내 요약을 한 문장으로 정리한 뒤 sallim_finish로 마감하세요.",
            timeout=args.timeout,
        )
        _print_json(res)
        return 0

    if args.cmd == "seal":
        eff = ledger.get_effect(args.effect_id)
        if eff is None:
            _print_json({"ok": False, "error": "effect_not_found"})
            return 1
        card = {
            "effect_id": eff["id"],
            "digest": eff["digest"],
            "title": eff["purpose"],
            "face": json.loads(eff["face_json"]),
            "warnings": json.loads(eff["warnings_json"]),
        }
        res = native_seal(card, headless_test=None, allow_test_env=False)
        if res.get("approved") and res.get("seal_token"):
            app = ledger.approve_effect(eff["id"], seal_token=res["seal_token"], voice="seal")
            res["approval"] = app
        _print_json(res)
        return 0

    if args.cmd == "voice":
        if args.vcmd == "tts":
            _print_json(native_tts(args.text, out_path=args.out, play=args.play))
        elif args.vcmd == "stt":
            _print_json(native_stt(args.audio))
        elif args.vcmd == "talk":
            if ledger.get_matter(args.matter, include_locked=True) is None:
                ledger.create_matter(args.matter, args.matter)
            tid = ledger.add_turn(
                args.matter,
                "owner",
                args.text,
                draft_artifact_id=f"art:notice:{args.matter}",
                draft_path=args.path,
                draft_val=args.text,
            )
            _print_json({"ok": True, "turn_id": tid})
        elif args.vcmd == "knot":
            _print_json(ledger.commit_knot(args.matter, seen_on_screen=args.seen))
        return 0

    if args.cmd == "browse":
        if ledger.get_matter(args.matter, include_locked=True) is None:
            ledger.create_matter(args.matter, args.matter)
        steps_list = None
        if args.steps_json:
            sp = Path(args.steps_json)
            raw_s = sp.read_text(encoding="utf-8") if sp.exists() and sp.is_file() else args.steps_json
            steps_list = json.loads(raw_s)
        try:
            res = run_browse_web(
                ledger,
                matter_id=args.matter,
                url=args.url,
                steps=steps_list,
                goal=args.goal,
                envelope_id=args.envelope,
                mode=args.mode,
                timeout_sec=args.timeout,
            )
            _print_json(res)
            return 0 if res.get("ok") else 1
        except DomainRefusal as exc:
            _print_json(exc.to_dict())
            return 1

    if args.cmd == "maru":
        seeded_demo = False
        if not args.no_seed:
            seed_res = seed_maru_demo(ledger, matter_id=args.matter, force=args.seed_demo)
            seeded_demo = bool(seed_res.get("seeded"))
        if ledger.get_matter(args.matter, include_locked=True) is None:
            ledger.create_matter(args.matter, "내 살림")
        srv = MaruServer(ledger, matter_id=args.matter, port=args.port)
        url = srv.start(background=False)
        print(f"살림 마루(Maru) v2 로컬 서버 시작: {url}", flush=True)
        if seeded_demo:
            print(
                "※ 빈 장부가 감지되어 즉시 체험용 샘플 데이터(근거 자리표·{f:anchor} 안내문·내 자리·결재 대기 카드)를 자동 시드했습니다. (비활성화: --no-seed)",
                flush=True,
            )
        print("※ 127.0.0.1 전용 · HttpOnly 쿠키+CSRF · 256비트 난수 세션 토큰 보호 · 종료: Ctrl+C", flush=True)
        srv.serve_forever()
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
