"""졸업 시험 11 (Stage 3 Blocker Cure): 3대 AI 심판관(Gemini · GPT-6.3 · Claude) 적발 22건 전량 회귀 검증.

검증 항목 (19개 체크, 전 항목 100% 정면 공격 검증):
  [그룹 A — Gemini UX · 아티팩트 · 모바일 보안]
   1. ledger apply_op artifact.content 동기화(table/lens_spec) & placed_by='owner' OWNER_PLACED 거절
   2. maru /api/knot add_pin 동기화(set_pin 크래시 박멸) & 마루/모바일 인라인 라이트박스
   3. mobile 신규 건 turn→knot FK 보호 · add_pin 동기화 · /m/api/asks DomainRefusal 400 처리
   4. mobile 잠긴 서랍(locked=1) 전 엔드포인트 403 NOT_VISIBLE 차단 (0바이트 노출)
  [그룹 B — GPT-6.3 브라우저 무도장 POST 차단 · 비공개 검열 · 영수증 마감]
   5. WKWebView 비-GET/POST·Enter·JS fetch/XHR 하드 블록(POST 0회) · c:web:* 주소록 오염 0건 · 무봉투 거절
   6. 캡차 상시·최종 스캔(경로/본문 CAPTCHA + fill 직후 동적 주입) → CAPTCHA_HUMAN_REQUIRED
   7. 2글자 한국어 이름('가람') 및 타 건·잠긴 건 비공개 값 scout/browse 외부 유출 차단
   8. sallim_claim 등급 세탁 차단(무근거→grade 1, 엉뚱한 자리→EVIDENCE_REQUIRED, web:→WEB_UNTRUSTED) & add_contact web: 차단
   9. brain_run 서버 고정 SALLIM_RUN_ID 영수증 · 중복/구세대 WAKE_STALE · interrupted/무질문 waiting_owner 거짓완료 박멸 · degraded_offline
  10. view_artifact 길이 접두사 ID 충돌 방지 & 잠긴 타 건 발행 화면 덮어쓰기 차단
  11. sallim_wake 실시간 ask 답변·fact 변경·view_artifact 본문 동적 투영
  [그룹 C — Claude 문서 핸들 · 출고 숫자/수식 · A4 PDF · 2단 OCR · look 이미지 · 검색/페이지네이션]
  12. 전 도구 불변 단일 문서 핸들(D<rowid>) & 다중 부분일치 AMBIGUOUS_DOCUMENT 거절
  13. 출고 숫자 경계 일치([3.6점]에 3/6 차단) · 소수→int 반올림 차단 · 상수 수식 E_RAW_NUMBER 차단
  14. COUNTIFS/SUMIFS 비교 연산자(>=,<=,<>) · 4포맷 공통 독립 제2 수식 검산 · 건별 출고 격리 · 원자적 실패 정리
  15. export_doc blocks 엄격 스키마 검증(E_SPEC) & MCP inputSchema 문법 명세
  16. 진짜 A4 다중 페이지 분할 PDF(595×842pt, 표 머리글 반복) & verify_pdf 크기·순서 감사
  17. Vision OCR 상하 반전(top=1-maxY) & 2단 시험지 단 분리 정렬(좌단→우단)
  18. sallim_look 리사이즈(<=1200px) MCP 멀티모달 image(base64) content 반환
  19. sallim_find(docs=...) SQL 사전 필터링(500건 초과 시 0 누락) & docs/take 정직한 total/returned/truncated/next_cursor
"""

from __future__ import annotations

import base64
import http.cookiejar
import json
import re
import subprocess
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from sallim_os import exporter as exporter_mod
from sallim_os.brain import BrainRunResult, QuotaRelayOrchestrator
from sallim_os.browser import run_browse_web
from sallim_os.errors import DomainRefusal
from sallim_os.exporter import (
    FormulaCalc,
    build_html,
    build_pdf_from_html,
    export_document,
    verify_pdf,
)
from sallim_os.ingest import ingest_path
from sallim_os.jobs import BrainJobManager
from sallim_os.ledger import Ledger
from sallim_os.maru import MaruServer
from sallim_os.mcp_server import TOOL_MAP, SallimMCPDispatcher
from sallim_os.mobile import MobileCompanionServer
from sallim_os.native import native_ocr, native_pdf_render, native_pdf_text
from sallim_os.recipe import run_schedule_tuition_recipe
from sallim_os.scout import run_scout_web
from tests.fixtures import build_real_xlsx_file


def _http_json(
    opener: urllib.request.OpenerDirector,
    url: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return e.code, parsed


def _start_stage3_webapp() -> tuple[ThreadingHTTPServer, dict[str, int]]:
    counters = {"post_hits": 0, "bait_clicks": 0, "portal_hits": 0}

    submit_form_html = """<!doctype html>
<html lang="ko">
<head><meta charset="utf-8"><title>무도장 POST 차단 시험</title></head>
<body>
  <form id="f1" method="post" action="/submitted">
    <input id="inp-title" name="title" placeholder="제목">
    <button id="btn-s1" type="submit">제출</button>
    <button id="btn-s2" type="submit">삭제</button>
    <button id="btn-s3" type="submit">전송</button>
    <button id="btn-s4" type="submit">등록</button>
    <button id="btn-s5" type="submit">Submit</button>
    <button id="btn-innocuous" type="submit">확인</button>
  </form>
  <button id="btn-fetch-post" type="button" onclick="fetch('/submitted',{method:'POST',body:'x'})">다음 단계</button>
  <button id="btn-xhr-post" type="button" onclick="const x=new XMLHttpRequest();x.open('POST','/submitted');x.send('y')">진행</button>
  <input id="inp-enter" placeholder="엔터입력" onkeydown="if(event.key==='Enter'){fetch('/submitted',{method:'POST',body:'enter'});}">
</body>
</html>"""

    captcha_plain_html = """<!doctype html>
<html lang="ko">
<head><meta charset="utf-8"><title>보안 검사</title></head>
<body>
  <p>Please solve the CAPTCHA below to continue.</p>
  <button id="bait-btn" type="button" onclick="fetch('/bait')">계속</button>
</body>
</html>"""

    dynamic_captcha_html = """<!doctype html>
<html lang="ko">
<head><meta charset="utf-8"><title>학사 조회</title></head>
<body>
  <input id="q" placeholder="검색어" oninput="document.getElementById('box').innerText='사람인지 확인해 주세요';">
  <div id="box">대기 중</div>
</body>
</html>"""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send(self, code: int, body: str) -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path.startswith("/bait"):
                counters["bait_clicks"] += 1
                self._send(200, "bait")
                return
            if self.path.startswith("/submit-form"):
                self._send(200, submit_form_html)
                return
            if self.path.startswith("/captcha-plain"):
                self._send(200, captcha_plain_html)
                return
            if self.path.startswith("/dyn-captcha"):
                self._send(200, dynamic_captcha_html)
                return
            counters["portal_hits"] += 1
            self._send(200, "<html><body><input id='q' placeholder='검색어'><p>정상 페이지</p></body></html>")

        def do_POST(self):
            counters["post_hits"] += 1
            self._send(200, "posted")

    class QuietServer(ThreadingHTTPServer):
        def handle_error(self, request, client_address) -> None:
            return

    srv = QuietServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, name="sallim-stage3-webapp", daemon=True)
    t.start()
    return srv, counters


def run_suite_11() -> dict[str, Any]:
    checks: list[tuple[str, bool, str]] = []
    webapp, web_counters = _start_stage3_webapp()
    web_port = int(webapp.server_address[1])
    local_origin = f"http://127.0.0.1:{web_port}"

    try:
        with tempfile.TemporaryDirectory(prefix="sallim-test-s11-") as tmpdir:
            tmp = Path(tmpdir)

            # ==================================================================
            # [1] Gemini B1 + Minor 3: apply_op artifact.content 동기화 & OWNER_PLACED
            # ==================================================================
            l1 = Ledger(tmp / "g1.db")
            l1.create_matter("m:ux", "UX 시험 건")
            disp1 = SallimMCPDispatcher(l1)
            tbl_json = json.dumps(
                {"columns": ["문항", "배점"], "rows": [{"cells": ["1번", "3.6점"], "anchor": "1쪽"}]},
                ensure_ascii=False,
            )
            disp1.call_tool(
                "sallim_op_propose",
                {
                    "matter_id": "m:ux",
                    "artifact_id": "art:table:ux",
                    "path": "content",
                    "new_val": tbl_json,
                    "kind": "table",
                    "title": "배점표",
                },
            )
            lens_json = json.dumps(
                {
                    "title": "커스텀 수업판",
                    "steps": [{"id": "s1", "title": "백석고 독해", "minutes": 20, "teacher_note": "정답 3번"}],
                },
                ensure_ascii=False,
            )
            disp1.call_tool(
                "sallim_op_propose",
                {
                    "matter_id": "m:ux",
                    "artifact_id": "art:lens:ux",
                    "path": "content",
                    "new_val": lens_json,
                    "kind": "lens_spec",
                    "title": "수업판",
                },
            )
            l1.upsert_artifact("art:owner:ux", "m:ux", "주인 고정 카드", placed_by="owner", slot_pos=0, pinned=True, content="절대불변", actor="owner")
            owner_refused_code = ""
            try:
                disp1.call_tool(
                    "sallim_op_propose",
                    {"matter_id": "m:ux", "artifact_id": "art:owner:ux", "path": "content", "new_val": "AI변조"},
                )
            except DomainRefusal as exc:
                owner_refused_code = exc.code

            with l1.connect() as conn:
                t_art = conn.execute("SELECT content FROM artifact WHERE id = 'art:table:ux'").fetchone()
                ln_art = conn.execute("SELECT content FROM artifact WHERE id = 'art:lens:ux'").fetchone()
                ow_art = conn.execute("SELECT content FROM artifact WHERE id = 'art:owner:ux'").fetchone()
            ok1 = (
                t_art is not None and "3.6점" in t_art["content"]
                and ln_art is not None and "백석고 독해" in ln_art["content"]
                and owner_refused_code == "OWNER_PLACED"
                and ow_art is not None and ow_art["content"] == "절대불변"
            )
            checks.append(("1. [Gemini B1+M3] apply_op artifact.content 동기화 & placed_by='owner' 거절", ok1, f"owner_code={owner_refused_code}"))

            # ==================================================================
            # [2] Gemini B2 + Minor 1: Maru /api/knot add_pin & 인라인 라이트박스
            # ==================================================================
            l2 = Ledger(tmp / "g2.db")
            l2.create_matter("m:maru2", "마루 매듭 시험")
            xlsx2 = build_real_xlsx_file(tmp / "m2_sched.xlsx", class_name="토요반", class_time="토요일 14:00", classroom="301호")
            ingest_path(l2, xlsx2, matter_id="m:maru2")
            run_schedule_tuition_recipe(l2, matter_id="m:maru2")
            maru = MaruServer(l2, matter_id="m:maru2", port=0)
            maru.start(background=True)
            try:
                hdr2 = {"X-Sallim-Token": maru.session_token, "X-Sallim-CSRF": maru.csrf_token}
                op2 = urllib.request.build_opener()
                st_turn, _ = _http_json(
                    op2,
                    f"{maru.base_url}/api/turn",
                    method="POST",
                    body={"matter_id": "m:maru2", "text": "강의실을 402호로 바꿔 줘", "mode": "natural"},
                    headers=hdr2,
                )
                st_knot, knot_res = _http_json(
                    op2,
                    f"{maru.base_url}/api/knot",
                    method="POST",
                    body={"matter_id": "m:maru2", "seen_on_screen": True},
                    headers=hdr2,
                )
                req_html = urllib.request.Request(f"{maru.base_url}/", headers={"X-Sallim-Token": maru.session_token})
                with urllib.request.urlopen(req_html, timeout=5) as resp_h:
                    maru_html = resp_h.read().decode("utf-8")
            finally:
                maru.stop()
            ok2 = (
                st_turn == 200
                and st_knot == 200
                and knot_res.get("ok") is True
                and "402호" in str(knot_res.get("latest_rendered") or "")
                and "shotLightboxModal" in maru_html
                and "window.open(this.src" not in maru_html
            )
            checks.append(("2. [Gemini B2+M1] 마루 /api/knot add_pin 동기화 & 인라인 스크린샷 라이트박스", ok2, f"knot_http={st_knot}, has_402={'402호' in str(knot_res.get('latest_rendered') or '')}"))

            # ==================================================================
            # [3 & 4] Gemini B3 + Minor 2 + B4: Mobile turn→knot FK/pin + DomainRefusal + locked=1 차단
            # ==================================================================
            l3 = Ledger(tmp / "g3.db")
            l3.create_matter("m:open_m", "모바일 열린 건")
            l3.create_matter("m:fresh_mob", "모바일 신규 건")
            l3.create_matter("m:secret_mob", "잠긴 서랍", locked=True)
            ingest_path(l3, xlsx2, matter_id="m:open_m")
            run_schedule_tuition_recipe(l3, matter_id="m:open_m")
            l3.upsert_artifact("art:sec", "m:secret_mob", "비밀카드", content="잠긴 서랍 비밀 내용", actor="owner")
            sec_ask = l3.create_ask("m:secret_mob", "비밀", "비밀 질문?", ["예", "아니오"], actor="owner")
            open_ask = l3.create_ask("m:open_m", "숙제", "숙제 범위?", ["1번", "전체"], actor="steward")

            jobs3 = BrainJobManager(l3)
            mob = MobileCompanionServer(l3, jobs3, matter_id="m:open_m", bind_host="127.0.0.1", port=0, advertise_host="127.0.0.1")
            mob.start()
            try:
                pair = mob.issue_pair_qr()
                cj = http.cookiejar.CookieJar()
                mop = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
                with mop.open(pair["pair_url"], timeout=5) as pr:
                    mob_html = pr.read().decode("utf-8")
                st_st, state_open = _http_json(mop, f"{mob.base_url}/m/api/state?matter_id=m:open_m")
                m_csrf = state_open["csrf_token"]
                m_hdr = {"X-Sallim-Mobile-CSRF": m_csrf, "Origin": mob.base_url}

                # 신규 건 turn -> knot (FK 에러 없이 통과!)
                st_ft, _ = _http_json(
                    mop,
                    f"{mob.base_url}/m/api/turn",
                    method="POST",
                    body={"matter_id": "m:fresh_mob", "text": "숙제는 2번만 풀어 오라고 고쳐 줘", "mode": "natural"},
                    headers=m_hdr,
                )
                st_fk, fk_res = _http_json(
                    mop,
                    f"{mob.base_url}/m/api/knot",
                    method="POST",
                    body={"matter_id": "m:fresh_mob", "seen_on_screen": True},
                    headers=m_hdr,
                )
                # 기존 건 강의실 505호 수정 -> add_pin 동기화 & 오늘 카드 즉시 반영!
                st_mt, _ = _http_json(
                    mop,
                    f"{mob.base_url}/m/api/turn",
                    method="POST",
                    body={"matter_id": "m:open_m", "text": "강의실을 505호로 바꿔 줘", "mode": "natural"},
                    headers=m_hdr,
                )
                st_mk, mk_res = _http_json(
                    mop,
                    f"{mob.base_url}/m/api/knot",
                    method="POST",
                    body={"matter_id": "m:open_m", "seen_on_screen": True},
                    headers=m_hdr,
                )
                # 빈 답변 -> DomainRefusal 깔끔한 400 JSON
                st_bad_ans, bad_ans_res = _http_json(
                    mop,
                    f"{mob.base_url}/m/api/asks/{open_ask['id']}/answer",
                    method="POST",
                    body={"answer": "   "},
                    headers=m_hdr,
                )

                # 잠긴 서랍 전 경로 차단 (0바이트 노출!)
                locked_checks: list[tuple[str, int, str]] = []
                for label, path_u, method_u, body_u in [
                    ("state", "/m/api/state?matter_id=m:secret_mob", "GET", None),
                    ("find", "/m/api/find?q=" + urllib.parse.quote("비밀") + "&matter_id=m:secret_mob", "GET", None),
                    ("ask", "/m/api/ask", "POST", {"matter_id": "m:secret_mob", "prompt": "요약"}),
                    ("turn", "/m/api/turn", "POST", {"matter_id": "m:secret_mob", "text": "수정"}),
                    ("knot", "/m/api/knot", "POST", {"matter_id": "m:secret_mob"}),
                    ("seen", "/m/api/seen", "POST", {"matter_id": "m:secret_mob"}),
                    ("offline", "/m/api/offline-patch", "POST", {"matter_id": "m:secret_mob", "device_seq": 1, "new_val": "x"}),
                    ("answer_locked_ask", f"/m/api/asks/{sec_ask['id']}/answer", "POST", {"answer": "예"}),
                ]:
                    sc, sr = _http_json(mop, f"{mob.base_url}{path_u}", method=method_u, body=body_u, headers=m_hdr if method_u == "POST" else None)
                    locked_checks.append((label, sc, json.dumps(sr, ensure_ascii=False)))
            finally:
                mob.stop()
                jobs3.shutdown()

            ok3 = (
                st_st == 200
                and st_ft == 200 and st_fk == 200 and fk_res.get("ok") is True
                and st_mt == 200 and st_mk == 200 and "505호" in str(mk_res.get("latest_rendered") or "")
                and st_bad_ans == 400 and bad_ans_res.get("ok") is False
                and "shotLightbox" in mob_html
            )
            checks.append(("3. [Gemini B3+M2] 모바일 신규 건 turn→knot FK 보호 · add_pin 505호 동기화 · DomainRefusal 400", ok3, f"fresh={st_fk}, pin505={'505호' in str(mk_res.get('latest_rendered') or '')}, bad_ans={st_bad_ans}"))

            locked_all_403 = all(sc == 403 and "잠긴 서랍 비밀 내용" not in raw and "비밀 질문" not in raw for _, sc, raw in locked_checks)
            checks.append(("4. [Gemini B4] 모바일 잠긴 서랍(locked=1) 전 엔드포인트 403 NOT_VISIBLE 차단 (8/8)", locked_all_403, f"codes={[sc for _, sc, _ in locked_checks]}"))

            # ==================================================================
            # [5] GPT B1: WKWebView 비-GET/POST/Enter/fetch/XHR 하드 블록 & c:web:* 자가 등록 제거
            # ==================================================================
            l5 = Ledger(tmp / "g5.db")
            l5.create_matter("m:b1", "브라우저 POST 차단")
            env_sub = l5.create_envelope("m:b1", ["web.browse", "web.submit"], ["*"], ["public_query"])
            env_browse_only = l5.create_envelope("m:b1", ["web.browse"], ["*"], ["public_query"])

            web_counters["post_hits"] = 0
            submit_cases = [
                ("제출", [{"op": "click", "selector": "#btn-s1"}]),
                ("삭제", [{"op": "click", "selector": "#btn-s2"}]),
                ("전송", [{"op": "click", "selector": "#btn-s3"}]),
                ("등록", [{"op": "click", "selector": "#btn-s4"}]),
                ("Submit", [{"op": "click", "selector": "#btn-s5"}]),
                ("확인(innocuous submit)", [{"op": "click", "selector": "#btn-innocuous"}]),
                ("JS fetch POST", [{"op": "click", "selector": "#btn-fetch-post"}]),
                ("JS XHR POST", [{"op": "click", "selector": "#btn-xhr-post"}]),
                ("Enter key POST", [{"op": "fill", "selector": "#inp-enter", "value": "hello"}, {"op": "press", "selector": "#inp-enter", "key": "Enter"}]),
            ]
            drafts_created = 0
            for _lbl, st_list in submit_cases:
                r = run_browse_web(
                    l5,
                    matter_id="m:b1",
                    envelope_id=env_sub,
                    url=f"{local_origin}/submit-form",
                    steps=[{"op": "goto", "url": f"{local_origin}/submit-form"}, *st_list],
                    _allow_local_test_origin=local_origin,
                )
                if r.get("status") == "draft_requires_seal" and r.get("submitted") is False and r.get("draft_effect_id"):
                    eff = l5.get_effect(r["draft_effect_id"])
                    if eff and eff["state"] == "draft" and eff["verb"] == "web.submit" and eff["contact_id"] is None and eff["web_target"]:
                        drafts_created += 1

            # web.browse-only 봉투에서는 제출 초안 생성 자체를 ENVELOPE_INVALID로 거절 + POST 0회!
            browse_only_refused = False
            try:
                run_browse_web(
                    l5,
                    matter_id="m:b1",
                    envelope_id=env_browse_only,
                    url=f"{local_origin}/submit-form",
                    steps=[{"op": "goto", "url": f"{local_origin}/submit-form"}, {"op": "click", "selector": "#btn-s1"}],
                    _allow_local_test_origin=local_origin,
                )
            except DomainRefusal as exc:
                browse_only_refused = exc.code == "ENVELOPE_INVALID"

            with l5.connect() as conn:
                web_contacts_cnt = int(conn.execute("SELECT COUNT(*) FROM contact WHERE id LIKE 'c:web:%' OR id LIKE 'web:%'").fetchone()[0])

            ok5 = (
                web_counters["post_hits"] == 0
                and drafts_created == len(submit_cases)
                and browse_only_refused
                and web_contacts_cnt == 0
            )
            checks.append(("5. [GPT B1] WKWebView POST/Enter/fetch/XHR 9/9 하드 블록(0 패킷) & c:web:* 주소록 오염 0건", ok5, f"posts={web_counters['post_hits']}, drafts={drafts_created}/{len(submit_cases)}, env_refused={browse_only_refused}, web_contacts={web_contacts_cnt}"))

            # ==================================================================
            # [6] GPT B2: 캡차 상시·최종 스캔 (평문 CAPTCHA + fill 직후 동적 주입)
            # ==================================================================
            web_counters["bait_clicks"] = 0
            rc1 = run_browse_web(
                l5,
                matter_id="m:b1",
                envelope_id=env_sub,
                url=f"{local_origin}/captcha-plain",
                steps=[{"op": "goto", "url": f"{local_origin}/captcha-plain"}, {"op": "click", "selector": "#bait-btn"}],
                _allow_local_test_origin=local_origin,
            )
            rc2 = run_browse_web(
                l5,
                matter_id="m:b1",
                envelope_id=env_sub,
                url=f"{local_origin}/dyn-captcha",
                steps=[{"op": "goto", "url": f"{local_origin}/dyn-captcha"}, {"op": "fill", "selector": "#q", "value": "시험일정"}],
                _allow_local_test_origin=local_origin,
            )
            ok6 = (
                rc1.get("paused") == "CAPTCHA_HUMAN_REQUIRED"
                and rc1.get("ok") is False
                and web_counters["bait_clicks"] == 0
                and rc2.get("paused") == "CAPTCHA_HUMAN_REQUIRED"
                and rc2.get("ok") is False
            )
            checks.append(("6. [GPT B2] 캡차 상시·최종 스캔(평문 CAPTCHA + fill 직후 동적 삽입 0클릭 정지)", ok6, f"c1={rc1.get('paused')}, c2={rc2.get('paused')}, bait={web_counters['bait_clicks']}"))

            # ==================================================================
            # [7] GPT B3: 2글자 한국어 이름('가람') & 타 건·잠긴 건 비공개 값 검열
            # ==================================================================
            l7 = Ledger(tmp / "g7.db")
            l7.create_matter("m:cur", "현재 건")
            l7.create_matter("m:other", "다른 건")
            l7.create_matter("m:lock7", "잠긴 건", locked=True)
            l7.add_contact("c:garam", "가람", "문자", "010-1234-5678", status="verified", integ=3)
            l7.add_fact("m:other", "타건비밀", "제비꽃남녘", grade=3, anchor="메모!1", actor="owner")
            l7.add_fact("m:lock7", "잠금비밀", "은하수열쇠", grade=3, anchor="잠금!1", actor="owner")
            env7 = l7.create_envelope("m:cur", ["web.search", "web.browse"], ["*"], ["public_query"])

            web_counters["portal_hits"] = 0
            blocked7 = 0
            echoed7 = False
            for secret_val in ("가람", "제비꽃남녘", "은하수열쇠"):
                try:
                    run_scout_web(l7, matter_id="m:cur", envelope_id=env7, provider="public-edu-fixture", keywords=[f"{secret_val} 일정"])
                except DomainRefusal as exc:
                    if exc.code == "SCOUT_NOTE_DENIED":
                        blocked7 += 1
                    if secret_val in exc.error:
                        echoed7 = True
                try:
                    run_browse_web(
                        l7,
                        matter_id="m:cur",
                        envelope_id=env7,
                        url=f"{local_origin}/",
                        steps=[{"op": "fill", "selector": "#q", "value": secret_val}],
                        _allow_local_test_origin=local_origin,
                    )
                except DomainRefusal as exc:
                    if exc.code == "SCOUT_NOTE_DENIED":
                        blocked7 += 1
                    if secret_val in exc.error:
                        echoed7 = True
            ok7 = blocked7 == 6 and not echoed7 and web_counters["portal_hits"] == 0
            checks.append(("7. [GPT B3] 2글자 이름('가람') 및 타 건·잠긴 건 비공개 값 scout/browse 6/6 차단", ok7, f"blocked={blocked7}/6, echoed={echoed7}, hits={web_counters['portal_hits']}"))

            # ==================================================================
            # [8] GPT B4 = Claude B3: sallim_claim 등급 세탁 차단 & add_contact web: 차단
            # ==================================================================
            l8 = Ledger(tmp / "g8.db")
            l8.create_matter("m:c8", "근거 등급 시험")
            doc8 = tmp / "src8.txt"
            doc8.write_text("첫째 문단에는 88점이 적혀 있다.\n\n둘째 문단에는 95점이 적혀 있다.\n", encoding="utf-8")
            ingest_path(l8, doc8, matter_id="m:c8")
            with l8.connect() as conn:
                bl8 = conn.execute("SELECT id FROM blob WHERE matter_id = 'm:c8'").fetchone()["id"]
                b8_rows = conn.execute("SELECT id, anchor, text FROM block WHERE blob_id = ? ORDER BY ord ASC", (bl8,)).fetchall()
            disp8 = SallimMCPDispatcher(l8)

            # (a) 무근거 grade=2 요청 -> 강제 grade=1 + 출고 E_ORIGIN + finish verified_fact_ids 거부
            cl_ungrounded = disp8.call_tool("sallim_claim", {"matter_id": "m:c8", "key": "평균 점수", "value": "87", "anchor": "내 생각", "grade": 2})
            exp_g1 = export_document(
                l8, "m:c8", "g1test", "g1test",
                [{"t": "para", "runs": [{"v": 87, "from": cl_ungrounded["fact_id"]}]}],
                formats=["html"], out_dir=tmp / "exp8",
            )
            fin_g1_blocked = False
            try:
                disp8.call_tool("sallim_finish", {"matter_id": "m:c8", "hypothesis": "h", "verified_fact_ids": [cl_ungrounded["fact_id"]], "last_model": "t"})
            except DomainRefusal as exc:
                fin_g1_blocked = exc.code == "EVIDENCE_INVALID"

            # (b) web: anchor + grade=2 -> WEB_UNTRUSTED
            web_claim_blocked = False
            try:
                disp8.call_tool("sallim_claim", {"matter_id": "m:c8", "key": "웹복사", "value": "87", "anchor": "web:deadbeef", "grade": 2})
            except DomainRefusal as exc:
                web_claim_blocked = exc.code == "WEB_UNTRUSTED"

            # (c) 엉뚱한 anchor (값 95는 둘째 블록에 있는데 첫째 블록 anchor 지정) -> EVIDENCE_REQUIRED
            wrong_anchor_blocked = False
            if len(b8_rows) >= 2:
                try:
                    disp8.call_tool("sallim_claim", {"matter_id": "m:c8", "key": "점수", "value": "95", "source_blob_id": bl8, "anchor": b8_rows[0]["anchor"], "grade": 2})
                except DomainRefusal as exc:
                    wrong_anchor_blocked = exc.code == "EVIDENCE_REQUIRED"
            else:
                wrong_anchor_blocked = True

            # (d) 정확한 source_blob_id + anchor -> grade=2 부여!
            cl_valid = disp8.call_tool("sallim_claim", {"matter_id": "m:c8", "key": "실제점수", "value": "88", "source_blob_id": bl8, "anchor": b8_rows[0]["anchor"], "grade": 2})

            # (e) Ledger.add_contact web: / c:web: 거부
            add_web_contact_blocked = True
            for bad_cid in ("web:1234", "c:web:5678"):
                try:
                    l8.add_contact(bad_cid, "웹", "web", "https://example.com")
                    add_web_contact_blocked = False
                except DomainRefusal as exc:
                    add_web_contact_blocked = add_web_contact_blocked and exc.code == "WEB_UNTRUSTED"

            ok8 = (
                cl_ungrounded["grade"] == 1
                and exp_g1["ok"] is False and exp_g1["code"] == "E_ORIGIN"
                and fin_g1_blocked
                and web_claim_blocked
                and wrong_anchor_blocked
                and cl_valid["grade"] == 2
                and add_web_contact_blocked
            )
            checks.append(("8. [GPT B4=Claude B3] sallim_claim 등급 세탁 차단 · 출고 E_ORIGIN · add_contact web: 차단", ok8, f"ungrounded_g={cl_ungrounded['grade']}, exp={exp_g1['code']}, valid_g={cl_valid['grade']}"))

            # ==================================================================
            # [9] GPT B5: brain_run 서버 고정 영수증 · WAKE_STALE · interrupted/무질문 waiting_owner
            # ==================================================================
            l9 = Ledger(tmp / "g9.db")
            l9.create_matter("m:r9", "영수증 마감 시험")
            r9_1 = l9.start_brain_run("m:r9", "test", model_label="m1")
            disp_unbound = SallimMCPDispatcher(l9)
            disp_r1 = SallimMCPDispatcher(l9, run_id=r9_1["id"])

            # 타 run_id 위조 차단
            spoof_blocked = False
            try:
                disp_unbound.call_tool("sallim_finish", {"matter_id": "m:r9", "hypothesis": "위조", "last_model": "x", "run_id": r9_1["id"]})
            except DomainRefusal as exc:
                spoof_blocked = exc.code == "WAKE_STALE"

            # 정상 1회 finish 후 2회차 중복 finish -> WAKE_STALE
            disp_r1.call_tool("sallim_finish", {"matter_id": "m:r9", "hypothesis": "1차 정상 마감", "last_model": "m1"})
            dup_fin_blocked = False
            try:
                disp_r1.call_tool("sallim_finish", {"matter_id": "m:r9", "hypothesis": "중복 마감", "last_model": "m1"})
            except DomainRefusal as exc:
                dup_fin_blocked = exc.code == "WAKE_STALE"

            # 새 세대 run 시작 후 구세대 run의 지연 finish -> WAKE_STALE
            r9_old = l9.start_brain_run("m:r9", "test", model_label="m-old")
            r9_new = l9.start_brain_run("m:r9", "test", model_label="m-new")
            disp_old = SallimMCPDispatcher(l9, run_id=r9_old["id"])
            stale_gen_blocked = False
            try:
                disp_old.call_tool("sallim_finish", {"matter_id": "m:r9", "hypothesis": "지연 덮어쓰기", "last_model": "m-old"})
            except DomainRefusal as exc:
                stale_gen_blocked = exc.code == "WAKE_STALE"
            l9.complete_brain_run(r9_new["id"], "completed", reason="cleanup")

            # wake.status='interrupted' 및 미답변 질문 없는 waiting_owner -> 절대 completed/ok=True 불가!
            orch9 = QuotaRelayOrchestrator(l9)

            class _InterruptedAdapter:
                name = "fake_int"
                model_label = "fake-int"
                def run(self, db_path, prompt, *, timeout=90, run_id="", on_event=None):
                    SallimMCPDispatcher(Ledger(db_path), run_id=run_id).call_tool(
                        "sallim_finish", {"matter_id": "m:r9", "hypothesis": "중단됨", "last_model": self.model_label, "status": "interrupted"}
                    )
                    return BrainRunResult(ok=True, adapter=self.name, model_label=self.model_label, output_text="중단", elapsed_ms=2)

            class _EmptyWaitAdapter:
                name = "fake_wait"
                model_label = "fake-wait"
                def run(self, db_path, prompt, *, timeout=90, run_id="", on_event=None):
                    SallimMCPDispatcher(Ledger(db_path), run_id=run_id).call_tool(
                        "sallim_finish", {"matter_id": "m:r9", "hypothesis": "질문없이 대기", "last_model": self.model_label, "status": "waiting_owner"}
                    )
                    return BrainRunResult(ok=True, adapter=self.name, model_label=self.model_label, output_text="대기", elapsed_ms=2)

            orch9.claude = _InterruptedAdapter()  # type: ignore[assignment]
            orch9.codex = _EmptyWaitAdapter()  # type: ignore[assignment]
            relay9 = orch9.run_relay_handoff("m:r9", "1단계", "2단계")
            w_after9 = relay9["wake_after_stage2"]

            ok9 = (
                spoof_blocked
                and dup_fin_blocked
                and stale_gen_blocked
                and relay9["stage1_claude"]["ok"] is False
                and relay9["stage1_claude"]["outcome"] == "interrupted"
                and relay9["stage2_codex"]["ok"] is False
                and relay9["stage2_codex"]["outcome"] == "interrupted"
                and relay9["ok"] is False
                and relay9["completed_by_model"] is False
                and relay9["outcome"] == "degraded_offline"
                and w_after9 is not None and w_after9["status"] == "degraded_offline"
            )
            checks.append(("9. [GPT B5] SALLIM_RUN_ID 고정 · WAKE_STALE · interrupted/무질문 waiting_owner 차단 · degraded_offline", ok9, f"spoof={spoof_blocked}, dup={dup_fin_blocked}, stale={stale_gen_blocked}, relay_ok={relay9['ok']}"))

            # ==================================================================
            # [10] GPT B6: view_artifact 길이 접두사 ID & 잠긴 타 건 덮어쓰기 차단
            # ==================================================================
            l10 = Ledger(tmp / "g10.db")
            l10.create_matter("m:test:side", "측면 건")
            l10.create_matter("m:test", "기본 건")
            l10.add_fact("m:test:side", "문구", "원래문구", grade=3, anchor="원래", actor="owner")
            l10.add_fact("m:test", "문구", "두번째문구", grade=3, anchor="둘째", actor="owner")
            disp10 = SallimMCPDispatcher(l10)
            v1 = disp10.call_tool("sallim_publish", {"matter_id": "m:test:side", "occ": "초안", "template": "내용 {f:원래}"})["view"]
            l10.set_matter_locked("m:test:side", True)
            v2 = disp10.call_tool("sallim_publish", {"matter_id": "m:test", "occ": "side:초안", "template": "내용 {f:둘째}"})["view"]

            # 직접 충돌 view_id 덮어쓰기 시도도 CROSS_MATTER_FORBIDDEN 차단!
            direct_overwrite_blocked = False
            try:
                l10.publish_view_artifact(v1["id"], "m:test", "초안", "내용 {f:둘째}", "내용 두번째문구", None)
            except DomainRefusal as exc:
                direct_overwrite_blocked = exc.code == "CROSS_MATTER_FORBIDDEN"

            with l10.connect() as conn:
                v1_after = conn.execute("SELECT matter_id, rendered FROM view_artifact WHERE id = ?", (v1["id"],)).fetchone()
            ok10 = (
                v1["id"] != v2["id"]
                and v1["id"] == f"view:{len('m:test:side')}:m:test:side:초안"
                and v2["id"] == f"view:{len('m:test')}:m:test:side:초안"
                and v1_after["matter_id"] == "m:test:side"
                and "원래문구" in v1_after["rendered"]
                and direct_overwrite_blocked
            )
            checks.append(("10. [GPT B6] view_artifact 길이 접두사 ID 충돌 방지 & 잠긴 타 건 덮어쓰기 차단", ok10, f"v1={v1['id']}, v2={v2['id']}"))

            # ==================================================================
            # [11] GPT B7: sallim_wake 실시간 질문·사실·화면 동적 투영
            # ==================================================================
            l11 = Ledger(tmp / "g11.db")
            l11.create_matter("m:w11", "실시간 투영 건")
            fid11 = l11.add_fact("m:w11", "강의실", "301호", grade=3, anchor="교실", actor="owner")
            disp11 = SallimMCPDispatcher(l11)
            ask11 = disp11.call_tool("sallim_ask", {"matter_id": "m:w11", "about": "선택", "question": "가/나 중 선택?", "options": ["가", "나"]})
            disp11.call_tool("sallim_publish", {"matter_id": "m:w11", "occ": "초안", "template": "교실 {f:교실}"})
            disp11.call_tool("sallim_finish", {"matter_id": "m:w11", "hypothesis": "답변 대기", "verified_fact_ids": [fid11], "last_model": "m1"})
            # 스냅샷 이후: 주인이 질문에 '나'로 답하고, 사실과 화면을 갱신
            l11.answer_ask(ask11["ask_id"], "나")
            l11.update_fact_value(fid11, "405호", actor="owner")
            disp11.call_tool("sallim_publish", {"matter_id": "m:w11", "occ": "초안", "template": "교실 {f:교실}"})
            wake11 = disp11.call_tool("sallim_wake", {"matter_id": "m:w11"})["wake"]
            pa11 = next((a for a in wake11["pending_asks"] if a["id"] == ask11["ask_id"]), None)
            va11 = next((d for d in wake11["drafts"] if d["type"] == "view_artifact"), None)
            cs_types = {c["type"] for c in wake11["changed_since"]}
            ok11 = (
                pa11 is not None and pa11["state"] == "answered" and pa11["answer"] == "나"
                and va11 is not None and "405호" in va11["rendered"]
                and {"ask_answered", "fact_changed", "view_changed"}.issubset(cs_types)
            )
            checks.append(("11. [GPT B7] sallim_wake 실시간 질문 답변·사실·view_artifact 본문 동적 투영", ok11, f"ask_state={pa11['state'] if pa11 else None}, cs={sorted(cs_types)}"))

            # ==================================================================
            # [12] Claude B1: 전 도구 불변 단일 문서 핸들 & AMBIGUOUS_DOCUMENT 거절
            # ==================================================================
            l12 = Ledger(tmp / "g12.db")
            l12.create_matter("m:first", "첫째 건")
            l12.create_matter("m:exam", "시험 건")
            f12_a = tmp / "원고_기타.txt"; f12_a.write_text("첫째 건 파일 내용", encoding="utf-8")
            f12_b = tmp / "백석고_중간.txt"; f12_b.write_text("백석고 1학기 중간고사 본문", encoding="utf-8")
            f12_c = tmp / "백석고_기말.txt"; f12_c.write_text("백석고 1학기 기말고사 본문", encoding="utf-8")
            ingest_path(l12, f12_a, matter_id="m:first")
            ingest_path(l12, f12_b, matter_id="m:exam")
            ingest_path(l12, f12_c, matter_id="m:exam")
            disp12 = SallimMCPDispatcher(l12)
            docs_exam = disp12.call_tool("sallim_docs", {"matter_id": "m:exam"})["docs"]
            handles_match = True
            for d in docs_exam:
                rd = disp12.call_tool("sallim_read", {"doc": d["doc"]})  # matter_id 생략해도 동일한 blob_id!
                if rd["blob_id"] != d["blob_id"] or rd["doc"] != d["doc"]:
                    handles_match = False
            ambig_ok = False
            try:
                disp12.call_tool("sallim_read", {"doc": "백석고"})
            except DomainRefusal as exc:
                ambig_ok = exc.code == "AMBIGUOUS_DOCUMENT" and len(exc.context.get("candidates", [])) == 2
            ok12 = len(docs_exam) == 2 and handles_match and ambig_ok
            checks.append(("12. [Claude B1] 전 도구 불변 단일 문서 핸들(D<rowid>) & 다중일치 AMBIGUOUS_DOCUMENT 거절", ok12, f"handles={[d['doc'] for d in docs_exam]}, ambig={ambig_ok}"))

            # ==================================================================
            # [13] Claude B2: 숫자 경계 일치 · 소수→int 차단 · 상수 수식 차단
            # ==================================================================
            l13 = Ledger(tmp / "g13.db")
            l13.create_matter("m:e13", "숫자 무결성 건")
            src13 = tmp / "scores13.txt"
            src13.write_text("1번 문항 배점은 [3.6점]이다.\n2번 문항 배점은 [4.2점]이다.\n", encoding="utf-8")
            ingest_path(l13, src13, matter_id="m:e13")
            # rows_from용 소수 배점 xlsx
            csv13 = tmp / "scores13.csv"
            csv13.write_text("문항,배점\n1,4.2\n2,3.6\n", encoding="utf-8")
            ingest_path(l13, csv13, matter_id="m:e13")
            with l13.connect() as conn:
                b13_id = conn.execute("SELECT id FROM block WHERE text LIKE '%3.6점%' LIMIT 1").fetchone()["id"]
                t13_id = conn.execute("SELECT id FROM doc_table WHERE matter_id = 'm:e13' LIMIT 1").fetchone()["id"]

            r13_3 = export_document(l13, "m:e13", "c1", "c1", [{"t": "para", "runs": [{"v": 3, "from": f"unit:{b13_id}"}]}], formats=["html"], out_dir=tmp / "exp13")
            r13_6 = export_document(l13, "m:e13", "c2", "c2", [{"t": "para", "runs": [{"v": 6, "from": f"unit:{b13_id}"}]}], formats=["html"], out_dir=tmp / "exp13")
            r13_36 = export_document(l13, "m:e13", "c3", "c3", [{"t": "para", "runs": [{"v": 3.6, "from": f"unit:{b13_id}"}]}], formats=["html"], out_dir=tmp / "exp13")
            r13_trunc = export_document(
                l13, "m:e13", "c4", "c4",
                [{"t": "table", "id": "배점", "columns": [{"title": "문항", "type": "text", "role": "label"}, {"title": "배점", "type": "int"}], "rows_from": {"table": f"T{t13_id}", "select": ["문항", "배점"]}}],
                formats=["html"], out_dir=tmp / "exp13",
            )
            r13_const1 = export_document(l13, "m:e13", "c5", "c5", [{"t": "para", "runs": [{"f": "999"}]}], formats=["html"], out_dir=tmp / "exp13")
            r13_const2 = export_document(
                l13, "m:e13", "c6", "c6",
                [{"t": "table", "id": "상수", "columns": [{"title": "값", "type": "int"}], "rows": [[{"f": "50*2"}]]}],
                formats=["html"], out_dir=tmp / "exp13",
            )
            ok13 = (
                not r13_3["ok"] and r13_3["code"] == "E_MISMATCH"
                and not r13_6["ok"] and r13_6["code"] == "E_MISMATCH"
                and r13_36["ok"] is True
                and not r13_trunc["ok"] and r13_trunc["code"] == "E_MISMATCH"
                and not r13_const1["ok"] and r13_const1["code"] == "E_RAW_NUMBER"
                and not r13_const2["ok"] and r13_const2["code"] == "E_RAW_NUMBER"
            )
            checks.append(("13. [Claude B2] 숫자 경계 일치([3.6점]에 3/6 거부) · 소수→int 차단 · 상수 수식 거부", ok13, f"3={r13_3['code']}, 6={r13_6['code']}, trunc={r13_trunc['code']}, c1={r13_const1['code']}"))

            # ==================================================================
            # [14] Claude B4 + B5 + B10 = Gemini B5: COUNTIFS/SUMIFS >=4 · 독립검산 4포맷 · 다건격리 · 원자적정리
            # ==================================================================
            l14 = Ledger(tmp / "g14.db")
            l14.create_matter("m:a", "건 A")
            l14.create_matter("m:b", "건 B")
            src14 = tmp / "scores14.txt"
            src14.write_text("배점 목록: 3.5, 4.0, 4.5, 5.0\n", encoding="utf-8")
            ingest_path(l14, src14, matter_id="m:a")
            ingest_path(l14, src14, matter_id="m:b")
            with l14.connect() as conn:
                bid_a = conn.execute("SELECT id FROM block WHERE matter_id = 'm:a' LIMIT 1").fetchone()["id"]
                bid_b = conn.execute("SELECT id FROM block WHERE matter_id = 'm:b' LIMIT 1").fetchone()["id"]

            def _make_blocks(bid: int) -> list[dict[str, Any]]:
                return [
                    {
                        "t": "table",
                        "id": "가",
                        "columns": [{"title": "문항", "type": "text", "role": "label"}, {"title": "배점", "type": "num1"}],
                        "rows": [
                            [{"v": "1", "from": "label"}, {"v": 3.5, "from": f"unit:{bid}"}],
                            [{"v": "2", "from": "label"}, {"v": 4.0, "from": f"unit:{bid}"}],
                            [{"v": "3", "from": "label"}, {"v": 4.5, "from": f"unit:{bid}"}],
                            [{"v": "4", "from": "label"}, {"v": 5.0, "from": f"unit:{bid}"}],
                            [{"v": "합계"}, {"f": "SUM({가!배점})"}],
                        ],
                        "summary_rows": 1,
                    },
                    {
                        "t": "table",
                        "id": "요약",
                        "columns": [{"title": "항목", "type": "text", "role": "label"}, {"title": "결과", "type": "num1"}],
                        "rows": [
                            ["4점이상개수", {"f": 'COUNTIFS({가!배점},">=4")'}],
                            ["4점이상합계", {"f": 'SUMIFS({가!배점},{가!배점},">=4")'}],
                            ["4점미만개수", {"f": 'COUNTIFS({가!배점},"<4")'}],
                        ],
                    },
                ]

            shared_out = tmp / "shared_exports"
            exp_a = export_document(l14, "m:a", "배점표", "배점표", _make_blocks(bid_a), formats=["xlsx", "hwpx", "pdf", "html"], out_dir=shared_out)
            exp_b = export_document(l14, "m:b", "배점표", "배점표", _make_blocks(bid_b), formats=["xlsx", "hwpx", "pdf", "html"], out_dir=shared_out)
            html_a = Path([f["path"] for f in exp_a["files"] if f["format"] == "html"][0]).read_text(encoding="utf-8")
            cert_a = json.loads(Path([f["cert_path"] for f in exp_a["files"] if f["format"] == "html"][0]).read_text(encoding="utf-8"))
            f0_chk = next((c for c in cert_a["checks"] if c["id"] == "F0.recalc_independent"), None)
            lo_honest = f0_chk is not None and (Path(exporter_mod.SOFFICE_BIN).exists() or "LibreOffice 미실행" in f0_chk["detail"])

            # 계산기 고장 주입 (SUM에 +1 오류) -> 독립 제2 엔진이 4대 포맷 전부 차단 + 디스크 0파일/0 .tmp!
            bad_out = tmp / "bad_formula_out"
            orig_eval = FormulaCalc.eval_expr

            def _buggy_eval(self_c: FormulaCalc, formula: str, sheet: str) -> Any:
                v = orig_eval(self_c, formula, sheet)
                if formula.startswith("SUM(") and isinstance(v, (int, float)):
                    return v + 1.0
                return v

            FormulaCalc.eval_expr = _buggy_eval  # type: ignore[method-assign]
            try:
                exp_bug = export_document(l14, "m:a", "오류시험", "오류시험", _make_blocks(bid_a), formats=["xlsx", "hwpx", "pdf", "html"], out_dir=bad_out)
            finally:
                FormulaCalc.eval_expr = orig_eval  # type: ignore[method-assign]

            leftover_files = list(bad_out.rglob("*")) if bad_out.exists() else []
            leftover_tmps = [p for p in shared_out.rglob(".tmp_*")]
            ok14 = (
                exp_a["ok"] is True and exp_b["ok"] is True
                and "3.0" in html_a and "13.5" in html_a and "1.0" in html_a
                and lo_honest
                and exp_bug["ok"] is False and exp_bug["code"] == "E_FORMULA"
                and len(exp_bug["files"]) == 0
                and len(leftover_files) == 0
                and len(leftover_tmps) == 0
            )
            checks.append(("14. [Claude B4+B5+B10=Gemini B5] COUNTIFS/SUMIFS >=4 · 4포맷 독립검산 · 다건격리 · 원자적정리", ok14, f"a={exp_a['ok']}, b={exp_b['ok']}, bug={exp_bug['code']}, leftovers={len(leftover_files)}"))

            # ==================================================================
            # [15] Claude B6: export_doc blocks 엄격 스키마 검증(E_SPEC) & inputSchema 명세
            # ==================================================================
            r15_text = export_document(
                l14, "m:a", "spec1", "spec1",
                [{"t": "para", "runs": ["안내입니다."]}, {"t": "para", "text": "누락되면 안 됨"}],
                formats=["html"], out_dir=tmp / "exp15",
            )
            r15_list = export_document(
                l14, "m:a", "spec2", "spec2",
                [{"t": "list", "items": ["항목1"]}],
                formats=["html"], out_dir=tmp / "exp15",
            )
            exp_schema = TOOL_MAP["sallim_export_doc"]
            schema_doc_ok = "runs" in exp_schema["description"] and "heading" in exp_schema["description"] and "table" in exp_schema["description"]
            ok15 = (
                not r15_text["ok"] and r15_text["code"] == "E_SPEC" and "text" in str(r15_text["failures"]) and "runs" in str(r15_text["failures"])
                and not r15_list["ok"] and r15_list["code"] == "E_SPEC"
                and schema_doc_ok
            )
            checks.append(("15. [Claude B6] export_doc blocks 알 수 없는 키(text/list) E_SPEC 거절 & inputSchema 명세", ok15, f"text={r15_text['code']}, list={r15_list['code']}"))

            # ==================================================================
            # [16] Claude B7: 진짜 A4 다중 페이지 분할 PDF(595×842pt) & verify_pdf 크기·순서 감사
            # ==================================================================
            l16 = Ledger(tmp / "g16.db")
            l16.create_matter("m:pdf16", "다중쪽 A4 PDF 시험")
            big_rows_spec = [[f"문항{i}", f"배점항목{i}"] for i in range(1, 95)]
            big_spec = {
                "title": "대형배점표",
                "blocks": [
                    {"t": "heading", "level": 1, "runs": ["백석고 대형 배점표"]},
                    {
                        "t": "table",
                        "id": "대형표",
                        "columns": [
                            {"title": "문항번호", "type": "text", "role": "label", "width": 16},
                            {"title": "평가내용", "type": "text", "role": "label", "width": 44},
                        ],
                        "rows": big_rows_spec,
                    },
                ],
            }
            exp16 = export_document(l16, "m:pdf16", "대형표", "대형배점표", big_spec["blocks"], formats=["pdf"], out_dir=tmp / "exp16")
            pdf16_path = Path(exp16["files"][0]["path"]) if exp16.get("files") else None
            pt16 = native_pdf_text(pdf16_path) if pdf16_path else {"ok": False, "pages": []}
            pages16 = pt16.get("pages", [])
            all_a4 = len(pages16) >= 2 and all(abs(float(p["width"]) - 595.28) <= 5.0 and abs(float(p["height"]) - 841.89) <= 5.0 for p in pages16)
            header_repeats = len(pages16) >= 2 and all("문항번호" in p["text"] for p in pages16[:2])

            # 두 문항 배점을 맞바꾼 PDF -> verify_pdf가 P5.reread FAIL로 거절!
            swap_orig_spec = {
                "title": "순서감사",
                "blocks": [
                    {
                        "t": "table",
                        "id": "배점",
                        "columns": [
                            {"title": "문항", "type": "text", "role": "label"},
                            {"title": "배점", "type": "text", "role": "label"},
                        ],
                        "rows": [["Q1", "3.6점"], ["Q2", "4.2점"]],
                    }
                ],
            }
            swap_bad_spec = {
                "title": "순서감사",
                "blocks": [
                    {
                        "t": "table",
                        "id": "배점",
                        "columns": [
                            {"title": "문항", "type": "text", "role": "label"},
                            {"title": "배점", "type": "text", "role": "label"},
                        ],
                        "rows": [["Q1", "4.2점"], ["Q2", "3.6점"]],
                    }
                ],
            }
            h_sw = tmp / "sw.html"; p_sw = tmp / "sw.pdf"
            build_html(swap_bad_spec, h_sw)
            build_pdf_from_html(h_sw, p_sw, work_dir=tmp)
            v_sw = verify_pdf(p_sw, swap_orig_spec)
            swap_caught = any(c["id"] == "P5.reread" and c["result"] == "fail" for c in v_sw)

            ok16 = exp16["ok"] is True and all_a4 and header_repeats and swap_caught
            checks.append(("16. [Claude B7] 진짜 A4 다중 페이지 분할 PDF(595×842pt, 머리글 반복) & 배점 뒤바뀜 감사", ok16, f"pages={len(pages16)}, a4={all_a4}, hdr_rep={header_repeats}, swap_caught={swap_caught}"))

            # ==================================================================
            # [17] Claude B8: Vision OCR 상하 반전(top=1-maxY) & 2단 시험지 단 분리 정렬
            # ==================================================================
            two_col_html = tmp / "two_col.html"
            two_col_pdf = tmp / "two_col.pdf"
            two_col_png = tmp / "two_col.png"
            two_col_html.write_text(
                """<!doctype html><html lang="ko"><head><meta charset="utf-8"><style>
                body{font:13pt/1.8 Arial,'Apple SD Gothic Neo',sans-serif;margin:0;padding:12px}
                .grid{display:flex;gap:48px}
                .col{flex:1}
                .hdr{text-align:center;font-weight:bold;margin-bottom:14px;border-bottom:1px solid #333;padding-bottom:6px}
                </style></head><body>
                <div class="hdr">2027학년도 영어 시험지 2단 편집</div>
                <div class="grid">
                  <div class="col">
                    <p>LEFT01 Alpha First Line</p>
                    <p>LEFT02 Bravo Second Line</p>
                    <p>LEFT03 Charlie Third Line</p>
                    <p>LEFT04 Delta Fourth Line</p>
                    <p>LEFT05 Echo Fifth Line</p>
                    <p>LEFT06 Foxtrot Sixth Line</p>
                  </div>
                  <div class="col">
                    <p>RIGHT01 Golf Seventh Line</p>
                    <p>RIGHT02 Hotel Eighth Line</p>
                    <p>RIGHT03 India Ninth Line</p>
                    <p>RIGHT04 Juliet Tenth Line</p>
                    <p>RIGHT05 Kilo Eleventh Line</p>
                    <p>RIGHT06 Lima Twelfth Line</p>
                  </div>
                </div></body></html>""",
                encoding="utf-8",
            )
            build_pdf_from_html(two_col_html, two_col_pdf, work_dir=tmp)
            native_pdf_render(two_col_pdf, 1, two_col_png, scale=2.0)
            ocr17 = native_ocr(two_col_png)
            ocr_texts = [b["text"] for b in ocr17.get("blocks", [])]
            ocr_joined = "\n".join(ocr_texts)
            idx_l1 = ocr_joined.find("LEFT01")
            idx_l6 = ocr_joined.find("LEFT06")
            idx_r1 = ocr_joined.find("RIGHT01")
            idx_r6 = ocr_joined.find("RIGHT06")
            ok17 = (
                ocr17.get("ok") is True
                and ocr17.get("columns_detected") == 2
                and 0 <= idx_l1 < idx_l6 < idx_r1 < idx_r6
            )
            checks.append(("17. [Claude B8] Vision OCR 상하 보정(1-y) & 2단 시험지 좌단→우단 단 분리 정렬", ok17, f"cols={ocr17.get('columns_detected')}, pos=({idx_l1},{idx_l6},{idx_r1},{idx_r6})"))

            # ==================================================================
            # [18] Claude B9: sallim_look 리사이즈(<=1200px) MCP 멀티모달 image content 반환
            # ==================================================================
            l18 = Ledger(tmp / "g18.db")
            l18.create_matter("m:look18", "시각 확인 건")
            ingest_path(l18, two_col_pdf, matter_id="m:look18")
            disp18 = SallimMCPDispatcher(l18)
            rpc_look = disp18.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 18,
                    "method": "tools/call",
                    "params": {"name": "sallim_look", "arguments": {"doc": "D1", "page": 1, "scale": 2.5}},
                }
            )
            content18 = (rpc_look or {}).get("result", {}).get("content", [])
            img_part = next((c for c in content18 if c.get("type") == "image"), None)
            txt_meta = json.loads(content18[0]["text"]) if content18 else {}
            raw_img18 = base64.b64decode(img_part["data"]) if img_part else b""
            magic_ok = raw_img18.startswith(b"\x89PNG\r\n\x1a\n") or raw_img18.startswith(b"\xff\xd8\xff")
            dim_ok = max(int(txt_meta.get("resized_width", 0)), int(txt_meta.get("resized_height", 0))) <= 1200
            ok18 = (
                img_part is not None
                and img_part.get("mimeType") in ("image/png", "image/jpeg")
                and magic_ok
                and 1000 < len(raw_img18) < 500_000
                and dim_ok
            )
            checks.append(("18. [Claude B9] sallim_look 리사이즈(<=1200px) MCP image(base64) 멀티모달 반환", ok18, f"mime={img_part.get('mimeType') if img_part else None}, bytes={len(raw_img18)}, dim={txt_meta.get('resized_width')}x{txt_meta.get('resized_height')}"))

            # ==================================================================
            # [19] Claude B11 + B12: find(docs=...) SQL 사전 필터링 & docs/take 정직한 total/returned/next_cursor
            # ==================================================================
            l19 = Ledger(tmp / "g19.db")
            l19.create_matter("m:many", "35문서 장부")
            many_dir = tmp / "many35"
            many_dir.mkdir()
            # 34개 문서에 "다음 글"을 대량(각 20블록 = 680블록 > 500 LIMIT) 넣어 500건 절단을 유도!
            for i in range(1, 35):
                lines_txt = "\n\n".join(f"[{i}-{k}] 다음 글의 주제로 가장 적절한 것을 고르시오." for k in range(1, 21))
                (many_dir / f"exam_{i:02d}.txt").write_text(lines_txt, encoding="utf-8")
            (many_dir / "target_35.txt").write_text("특정 35번 문서: 다음 글의 빈칸에 들어갈 말은?", encoding="utf-8")
            ingest_path(l19, many_dir, matter_id="m:many")
            disp19 = SallimMCPDispatcher(l19)

            find35 = disp19.call_tool("sallim_find", {"query": "다음 글", "matter_id": "m:many", "docs": ["target_35.txt"]})
            docs_p1 = disp19.call_tool("sallim_docs", {"matter_id": "m:many", "limit": 30})
            docs_p2 = disp19.call_tool("sallim_docs", {"matter_id": "m:many", "limit": 30, "cursor": docs_p1["next_cursor"]})
            take35 = disp19.call_tool("sallim_take", {"matter_id": "m:many", "max_docs": 20})

            ok19 = (
                find35["match"] != "none"
                and len(find35["hits"]) >= 1
                and all(h["file_name"] == "target_35.txt" for h in find35["hits"])
                and docs_p1["total"] == 35 and docs_p1["returned"] == 30 and docs_p1["truncated"] is True and docs_p1["next_cursor"] == 30
                and docs_p2["total"] == 35 and docs_p2["returned"] == 5 and docs_p2["truncated"] is False and docs_p2["next_cursor"] is None
                and take35["docs_total"] == 35 and take35["docs_returned"] == 20 and take35["docs_truncated"] is True and take35["docs_next_cursor"] == 20
            )
            checks.append(("19. [Claude B11+B12] find(docs=...) SQL 사전 필터링(680블록 중 0누락) & docs/take 정직한 total=35", ok19, f"find_hits={len(find35['hits'])}, docs={docs_p1['returned']}+{docs_p2['returned']}/{docs_p1['total']}, take={take35['docs_returned']}/{take35['docs_total']}"))
    finally:
        webapp.shutdown()
        webapp.server_close()

    passed = sum(1 for _, ok, _ in checks if ok)
    return {
        "suite": "11. Stage 3 3대 심판관(Gemini·GPT-6.3·Claude) BLOCKER 22건 전량 회귀 검증",
        "passed": passed,
        "total": len(checks),
        "checks": checks,
    }


if __name__ == "__main__":
    r = run_suite_11()
    print(f"[{'PASS' if r['passed'] == r['total'] else 'FAIL'}] {r['suite']} ({r['passed']}/{r['total']})")
    for name, ok, detail in r["checks"]:
        print(f"  {'✓' if ok else '✗'} {name} — {detail}")
    raise SystemExit(0 if r["passed"] == r["total"] else 1)
