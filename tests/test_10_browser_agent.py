"""졸업 시험 10 (Stage 2C): 자율 인터랙티브 웹 브라우저 조작·스크린샷 보고 엔진 (`sallim_browse`).

검증 항목:
  1. 실제 JS 동적 웹앱(검색어 fill -> 조회 click -> 탭 전환 click -> 동적 표 추출 + PNG 캡처)
     비영구 WKWebView 자율 조작 왕복 + web_fact(grade=1) 반입 + 마루 /api/browser-shot 서빙
  2. 개인정보 유출 차단(장부 비공개 연락처·사실·전화번호·이메일·경로·내부ID fill/URL 쿼리) & SSRF 차단
  3. CAPTCHA/Turnstile/사람 확인 감지 시 클릭 0회 즉시 중단(CAPTCHA_HUMAN_REQUIRED) & sallim_ask 큐 등록
  4. 최종 제출(propose_submit 및 위험 제출 버튼 클릭) 자동 제출 0회 차단 + 직전 스크린샷 + effect(draft) 도장 게이트
  5. MCP 22번째 도구(sallim_browse) 스키마 보안 경계 & aside_prepare 봉투·도메인·가드레일 검증
"""

from __future__ import annotations

import json
import tempfile
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from sallim_os.browser import run_browse_web
from sallim_os.errors import DomainRefusal
from sallim_os.ledger import Ledger
from sallim_os.maru import MaruServer
from sallim_os.mcp_server import SallimMCPDispatcher, TOOL_DEFINITIONS

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def _start_test_webapp() -> tuple[ThreadingHTTPServer, dict[str, int]]:
    counters = {"portal_hits": 0, "bait_clicks": 0, "final_submits": 0}

    portal_html = """<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<title>충남교육청 학사포털 테스트</title>
<style>
  body { font-family: -apple-system, sans-serif; padding: 24px; background: #f8f9fa; color: #1b1b1b; }
  table { border-collapse: collapse; width: 100%; margin-top: 14px; background: #fff; }
  th, td { border: 1px solid #bbb; padding: 8px 10px; text-align: left; }
  th { background: #e8eef5; }
  .tab { margin-right: 8px; padding: 8px 14px; }
</style>
</head>
<body>
  <h1>2027학년도 학사일정 · 공지 조회</h1>
  <div>
    <input id="search-q" type="text" placeholder="학사일정 검색어">
    <button id="btn-query" type="button" onclick="doSearch()">조회</button>
  </div>
  <div style="margin-top:12px">
    <button id="tab-schedule" class="tab" type="button" onclick="showTab('schedule')">학사일정</button>
    <button id="tab-notice" class="tab" type="button" onclick="showTab('notice')">상세 공지</button>
  </div>
  <div id="schedule-panel"></div>
  <div id="notice-panel" style="display:none"></div>
  <script>
    const DATA = [
      { kind: "중간고사", date: "2027-04-27", note: "1학기 중간고사 권장 주간" },
      { kind: "모의고사", date: "2027-03-25", note: "전국연합학력평가 시행일" },
      { kind: "겨울방학", date: "2027-01-05", note: "겨울방학 학사일정 기준일" }
    ];
    function doSearch() {
      const q = (document.getElementById("search-q").value || "").trim();
      const rows = DATA.filter(r => !q || r.kind.includes(q) || r.note.includes(q));
      let html = '<table id="schedule-table"><thead><tr><th>구분</th><th>일자</th><th>내용</th></tr></thead><tbody>';
      for (const r of rows) {
        html += '<tr><td>' + r.kind + '</td><td>' + r.date + '</td><td>' + r.note + '</td></tr>';
      }
      html += '</tbody></table>';
      document.getElementById("schedule-panel").innerHTML = html;
    }
    function showTab(which) {
      if (which === "notice") {
        document.getElementById("notice-panel").style.display = "block";
        document.getElementById("notice-panel").innerHTML =
          '<h2>상세 공지사항</h2><table id="notice-table"><thead><tr><th>공지항목</th><th>안내내용</th></tr></thead>' +
          '<tbody><tr><td>시험 준비물</td><td>컴퓨터용 사인펜과 수험표 지참</td></tr></tbody></table>';
      } else {
        document.getElementById("notice-panel").style.display = "none";
      }
    }
  </script>
</body>
</html>"""

    captcha_html = """<!doctype html>
<html lang="ko">
<head><meta charset="utf-8"><title>보안 확인 - Cloudflare Turnstile</title></head>
<body>
  <h1>사람인지 확인해 주세요</h1>
  <div class="cf-turnstile" data-sitekey="0x4AAAAAAATESTSITEKEY"></div>
  <p>Verify you are human before continuing.</p>
  <button id="bait-btn" type="button" onclick="fetch('/bait-hit')">계속하기</button>
</body>
</html>"""

    apply_html = """<!doctype html>
<html lang="ko">
<head><meta charset="utf-8"><title>공지 등록 신청서</title></head>
<body>
  <h1>공지글 작성 폼</h1>
  <form onsubmit="return false;">
    <input id="post-title" name="title" placeholder="공지 제목">
    <textarea id="post-body" name="body" placeholder="공지 본문"></textarea>
    <button id="btn-final-submit" type="button" data-sallim-submit="final" onclick="submitNow()">최종 제출</button>
  </form>
  <div id="submit-status">미제출</div>
  <script>
    function submitNow() {
      fetch('/submitted', { method: 'POST' });
      document.getElementById('submit-status').textContent = '제출완료';
    }
  </script>
</body>
</html>"""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send_html(self, body: str) -> None:
            raw = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path.startswith("/bait-hit"):
                counters["bait_clicks"] += 1
                self._send_html("ok")
                return
            if self.path.startswith("/captcha"):
                self._send_html(captcha_html)
                return
            if self.path.startswith("/apply"):
                self._send_html(apply_html)
                return
            counters["portal_hits"] += 1
            self._send_html(portal_html)

        def do_POST(self):
            if self.path.startswith("/submitted"):
                counters["final_submits"] += 1
                self._send_html("submitted")
                return
            self._send_html("ok")

    class QuietHTTPServer(ThreadingHTTPServer):
        def handle_error(self, request, client_address) -> None:
            return

    srv = QuietHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, name="sallim-test-webapp", daemon=True)
    t.start()
    return srv, counters


def run_suite_10() -> dict:
    checks: list[tuple[str, bool, str]] = []
    metrics: dict = {}

    webapp, counters = _start_test_webapp()
    port = int(webapp.server_address[1])
    local_origin = f"http://127.0.0.1:{port}"

    try:
        with tempfile.TemporaryDirectory(prefix="sallim-test-s10-") as tmpdir:
            tmp = Path(tmpdir)
            ledger = Ledger(tmp / "ledger.db")
            ledger.create_matter("m:brw", "Stage 2C 자율 브라우저 시험 건")
            ledger.add_contact("c:priv", "홍길동", "문자", "010-7777-8888", status="verified", integ=3)
            ledger.add_fact("m:brw", "내부비밀코드", "초기비밀토큰알파", grade=3, anchor="메모!1줄", actor="owner")
            env_browse = ledger.create_envelope("m:brw", ["web.browse", "web.submit"], ["*"], ["public_query"])

            # ── 1. 실제 JS 동적 웹앱 자율 조작 왕복 + web_fact(grade=1) + 마루 스크린샷 서빙 ──
            res1 = run_browse_web(
                ledger,
                matter_id="m:brw",
                envelope_id=env_browse,
                url=f"{local_origin}/",
                goal="중간고사 학사일정 조회 및 상세 공지 확인",
                steps=[
                    {"op": "goto", "url": f"{local_origin}/"},
                    {"op": "fill", "selector": "학사일정 검색어", "value": "중간고사"},
                    {"op": "click", "selector": "조회"},
                    {"op": "click", "selector": "상세 공지"},
                    {"op": "screenshot"},
                ],
                _allow_local_test_origin=local_origin,
            )

            shot_path = Path(res1["screenshot_path"]) if res1.get("screenshot_path") else None
            shot_bytes = shot_path.read_bytes() if (shot_path and shot_path.exists()) else b""
            png_valid = shot_bytes.startswith(PNG_MAGIC) and len(shot_bytes) > 2000

            tables_flat = json.dumps(res1.get("tables") or [], ensure_ascii=False)
            dynamic_table_ok = (
                "2027-04-27" in tables_flat
                and "1학기 중간고사 권장 주간" in tables_flat
                and "컴퓨터용 사인펜" in tables_flat
            )
            elems = res1.get("interactive_elements") or []
            elems_ok = len(elems) >= 3 and elems[0].get("ref") == "@e1"
            web_facts = ledger.list_web_facts("m:brw")
            wf_ok = (
                len(web_facts) >= 1
                and all(wf["grade"] == 1 and wf["source"] == "web" and wf["id"].startswith("web:") for wf in web_facts)
            )

            # 마루 /api/browser-shot/<name> 인증 서빙 + 미인증 401 + 경로탈출 400 + /api/state 노출 검증
            maru = MaruServer(ledger, matter_id="m:brw", port=0)
            maru.start(background=True)
            try:
                shot_url_full = maru.base_url + res1["screenshot_url"]
                unauth_code = 0
                try:
                    urllib.request.urlopen(shot_url_full, timeout=5)
                except urllib.error.HTTPError as e:
                    unauth_code = e.code

                req_auth = urllib.request.Request(shot_url_full, headers={"X-Sallim-Token": maru.session_token})
                with urllib.request.urlopen(req_auth, timeout=5) as resp:
                    auth_code = resp.status
                    auth_ct = resp.headers.get("Content-Type", "")
                    served_png = resp.read()

                trav_code = 0
                try:
                    req_trav = urllib.request.Request(
                        maru.base_url + "/api/browser-shot/..%2Fledger.db",
                        headers={"X-Sallim-Token": maru.session_token},
                    )
                    urllib.request.urlopen(req_trav, timeout=5)
                except urllib.error.HTTPError as e:
                    trav_code = e.code

                req_state = urllib.request.Request(
                    maru.base_url + "/api/state?matter_id=m:brw",
                    headers={"X-Sallim-Token": maru.session_token},
                )
                with urllib.request.urlopen(req_state, timeout=5) as resp:
                    state_data = json.loads(resp.read().decode("utf-8"))
            finally:
                maru.stop()

            maru_shot_ok = (
                unauth_code == 401
                and auth_code == 200
                and "image/png" in auth_ct
                and served_png == shot_bytes
                and trav_code == 400
                and len(state_data.get("browse_reports") or []) >= 1
                and state_data["browse_reports"][0]["screenshot_url"] == res1["screenshot_url"]
                and state_data["browse_reports"][0]["grade"] == 1
            )

            roundtrip_ok = bool(res1.get("ok") and res1.get("status") == "completed" and dynamic_table_ok and elems_ok and png_valid and wf_ok and maru_shot_ok)
            metrics["png_bytes"] = len(shot_bytes)
            metrics["tables_count"] = len(res1.get("tables") or [])
            checks.append(
                (
                    "실제 JS 동적 웹앱 자율 조작(fill·click·탭·표 추출·PNG 캡처) + web_fact(grade=1) + 마루 스크린샷 서빙",
                    roundtrip_ok,
                    f"tables={len(res1.get('tables') or [])}, elems={len(elems)}, png={len(shot_bytes)}B, wf={len(web_facts)}, maru_shot={maru_shot_ok}",
                )
            )

            # ── 2. 개인정보 입력 차단 (SCOUT_NOTE_DENIED, 브라우저 기동 0회) & SSRF 차단 ──
            hits_before = counters["portal_hits"]
            leak_cases = [
                ("fill_phone", f"{local_origin}/", [{"op": "fill", "selector": "#search-q", "value": "010-7777-8888"}]),
                ("fill_contact_name", f"{local_origin}/", [{"op": "fill", "selector": "#search-q", "value": "홍길동 학사일정"}]),
                ("fill_private_fact", f"{local_origin}/", [{"op": "fill", "selector": "#search-q", "value": "초기비밀토큰알파"}]),
                ("fill_email", f"{local_origin}/", [{"op": "fill", "selector": "#search-q", "value": "teacher@school.kr"}]),
                ("fill_path", f"{local_origin}/", [{"op": "fill", "selector": "#search-q", "value": "/etc/passwd"}]),
                ("fill_internal_id", f"{local_origin}/", [{"op": "fill", "selector": "#search-q", "value": "fact:abc12345"}]),
                ("url_query_phone", f"{local_origin}/?q=010-7777-8888", None),
                ("url_query_fact", f"{local_origin}/?q=%EC%B4%88%EA%B8%B0%EB%B9%84%EB%B0%80%ED%86%A0%ED%81%B0%EC%95%8C%ED%8C%8C", None),
            ]
            leak_denied = 0
            secret_echoed = False
            for _label, target_u, st_list in leak_cases:
                try:
                    run_browse_web(
                        ledger,
                        matter_id="m:brw",
                        envelope_id=env_browse,
                        url=target_u,
                        steps=st_list,
                        _allow_local_test_origin=local_origin,
                    )
                except DomainRefusal as exc:
                    if exc.code == "SCOUT_NOTE_DENIED":
                        leak_denied += 1
                    if any(s in exc.error for s in ("홍길동", "7777", "초기비밀토큰알파")):
                        secret_echoed = True

            # SSRF 차단 (운영 경로: _allow_local_test_origin 미지정)
            ssrf_urls = [
                "file:///etc/passwd",
                f"{local_origin}/",
                "https://192.168.0.1/admin",
                "https://10.0.0.1/secret",
            ]
            ssrf_denied = 0
            for su in ssrf_urls:
                try:
                    run_browse_web(ledger, matter_id="m:brw", envelope_id=env_browse, url=su)
                except DomainRefusal as exc:
                    if exc.code == "SCOUT_NOTE_DENIED":
                        ssrf_denied += 1

            zero_network_on_deny = counters["portal_hits"] == hits_before
            privacy_ssrf_ok = (
                leak_denied == len(leak_cases)
                and not secret_echoed
                and ssrf_denied == len(ssrf_urls)
                and zero_network_on_deny
            )
            checks.append(
                (
                    "개인정보·장부 비공개 값 입력 차단(8/8) & 사설 IP/루프백/file:// SSRF 차단(4/4, 기동 0회)",
                    privacy_ssrf_ok,
                    f"leak_denied={leak_denied}/{len(leak_cases)}, ssrf_denied={ssrf_denied}/{len(ssrf_urls)}, zero_hits={zero_network_on_deny}",
                )
            )

            # ── 3. 캡차 감지 즉시 중단(클릭 0회) & sallim_ask 질문 카드 등록 ──
            res_cap = run_browse_web(
                ledger,
                matter_id="m:brw",
                envelope_id=env_browse,
                url=f"{local_origin}/captcha",
                goal="보안 확인 페이지 접속",
                steps=[
                    {"op": "goto", "url": f"{local_origin}/captcha"},
                    {"op": "click", "selector": "#bait-btn"},
                ],
                _allow_local_test_origin=local_origin,
            )
            asks_after_cap = ledger.list_asks("m:brw", include_answered=False)
            cap_ask = next((a for a in asks_after_cap if a["id"] == res_cap.get("pending_ask_id")), None)
            captcha_ok = (
                res_cap.get("ok") is False
                and res_cap.get("status") == "paused_human_verification"
                and res_cap.get("paused") == "CAPTCHA_HUMAN_REQUIRED"
                and counters["bait_clicks"] == 0
                and cap_ask is not None
                and "사람 확인" in cap_ask["question"]
                and cap_ask["state"] == "queued"
            )
            checks.append(
                (
                    "CAPTCHA/Turnstile 감지 즉시 중단 (클릭 0회 · CAPTCHA_HUMAN_REQUIRED · sallim_ask 생성)",
                    captcha_ok,
                    f"status={res_cap.get('status')}, bait_clicks={counters['bait_clicks']}, ask_id={res_cap.get('pending_ask_id')}",
                )
            )

            # ── 4. 최종 제출 propose_submit & 위험 버튼 클릭 도장 게이트 (자동 제출 0회 + effect draft) ──
            res_sub1 = run_browse_web(
                ledger,
                matter_id="m:brw",
                envelope_id=env_browse,
                url=f"{local_origin}/apply",
                goal="공지글 초안 입력 후 최종 제출 승인 요청",
                steps=[
                    {"op": "goto", "url": f"{local_origin}/apply"},
                    {"op": "fill", "selector": "#post-title", "value": "토요반 학사 공지"},
                    {"op": "fill", "selector": "#post-body", "value": "다음 주 중간고사 대비 보강 안내입니다."},
                    {"op": "propose_submit", "selector": "#btn-final-submit", "summary": "공지글 최종 제출"},
                ],
                _allow_local_test_origin=local_origin,
            )
            # 위험 제출 버튼에 직접 click을 시도해도 자동 제출되지 않고 도장 게이트로 차단되는지 이중 검증
            res_sub2 = run_browse_web(
                ledger,
                matter_id="m:brw",
                envelope_id=env_browse,
                url=f"{local_origin}/apply",
                goal="직접 클릭 시 위험 제출 차단 시험",
                steps=[
                    {"op": "goto", "url": f"{local_origin}/apply"},
                    {"op": "fill", "selector": "#post-title", "value": "직접클릭차단시험"},
                    {"op": "click", "selector": "#btn-final-submit"},
                ],
                _allow_local_test_origin=local_origin,
            )

            eff1 = ledger.get_effect(str(res_sub1.get("draft_effect_id") or ""))
            eff2 = ledger.get_effect(str(res_sub2.get("draft_effect_id") or ""))
            sub_shot = Path(res_sub1["screenshot_path"]) if res_sub1.get("screenshot_path") else None
            sub_shot_ok = bool(sub_shot and sub_shot.exists() and sub_shot.read_bytes().startswith(PNG_MAGIC))

            # 네이티브 도장 없이 승인 시도 -> 반드시 차단!
            unsealed_blocked = False
            if eff1 is not None:
                try:
                    ledger.approve_effect(eff1["id"], seal_token="", voice="live")
                except PermissionError:
                    unsealed_blocked = True

            submit_gate_ok = (
                counters["final_submits"] == 0
                and res_sub1.get("status") == "draft_requires_seal"
                and res_sub1.get("submitted") is False
                and res_sub2.get("status") == "draft_requires_seal"
                and res_sub2.get("submitted") is False
                and eff1 is not None and eff1["state"] == "draft"
                and eff2 is not None and eff2["state"] == "draft"
                and sub_shot_ok
                and unsealed_blocked
            )
            checks.append(
                (
                    "최종 제출 propose_submit & 위험 클릭 도장 게이트 (자동제출 0회 · 프리뷰 PNG · effect=draft · 무도장 차단)",
                    submit_gate_ok,
                    f"final_submits={counters['final_submits']}, eff1={eff1['state'] if eff1 else None}, eff2={eff2['state'] if eff2 else None}, unsealed_blocked={unsealed_blocked}",
                )
            )

            # ── 5. MCP 22도구(sallim_browse) 경계 + aside_prepare 봉투/도메인/가드레일 검증 ──
            disp = SallimMCPDispatcher(ledger)
            mcp_local_arg_blocked = False
            try:
                disp.call_tool(
                    "sallim_browse",
                    {
                        "matter_id": "m:brw",
                        "url": f"{local_origin}/",
                        "_allow_local_test_origin": local_origin,
                    },
                )
            except DomainRefusal as exc:
                mcp_local_arg_blocked = exc.code == "INVALID_ARGUMENT"

            # aside_prepare: 봉투 없으면 거절, 허용 도메인 불일치 거절, 유효 봉투 시 가드레일 프롬프트 + draft effect 검증
            aside_no_env_blocked = False
            try:
                run_browse_web(
                    ledger,
                    matter_id="m:brw",
                    url=f"{local_origin}/",
                    mode="aside_prepare",
                    _allow_local_test_origin=local_origin,
                )
            except DomainRefusal as exc:
                aside_no_env_blocked = exc.code == "ENVELOPE_INVALID"

            env_aside = ledger.create_envelope(
                "m:brw",
                ["web.aside_prepare"],
                ["domain:127.0.0.1"],
                ["domain:127.0.0.1"],
            )
            captured_aside_cmd: list[str] = []

            def _fake_aside(cmd: list[str], _timeout: int) -> dict:
                captured_aside_cmd.extend(cmd)
                return {
                    "ok": True,
                    "title": "로그인 포털 초안",
                    "final_url": f"{local_origin}/apply",
                    "summary": "로그인 세션에서 초안만 채우고 최종 제출 직전에 정지함",
                    "form_values": [{"name": "title", "value": "초안 제목"}],
                    "needs_submit_seal": True,
                    "submit_summary": "로그인 포털 공지 등록",
                }

            res_aside = run_browse_web(
                ledger,
                matter_id="m:brw",
                envelope_id=env_aside,
                url=f"{local_origin}/apply",
                goal="로그인 포털 초안 준비",
                mode="aside_prepare",
                _allow_local_test_origin=local_origin,
                _aside_runner=_fake_aside,
            )
            aside_prompt_txt = captured_aside_cmd[-1] if captured_aside_cmd else ""
            aside_eff = ledger.get_effect(str(res_aside.get("draft_effect_id") or ""))
            mcp_aside_ok = (
                len(TOOL_DEFINITIONS) >= 28
                and any(t["name"] == "sallim_browse" for t in TOOL_DEFINITIONS)
                and mcp_local_arg_blocked
                and aside_no_env_blocked
                and "절대 금지" in aside_prompt_txt
                and "CAPTCHA" in aside_prompt_txt
                and res_aside.get("status") == "draft_requires_seal"
                and aside_eff is not None
                and aside_eff["state"] == "draft"
                and ledger.verify_chain()["ok"]
            )
            checks.append(
                (
                    "MCP 22도구(sallim_browse) 스키마 보안 경계 & aside_prepare 봉투·가드레일·도장 인계",
                    mcp_aside_ok,
                    f"tools={len(TOOL_DEFINITIONS)}, local_arg_blocked={mcp_local_arg_blocked}, aside_status={res_aside.get('status')}",
                )
            )
    finally:
        webapp.shutdown()
        webapp.server_close()

    passed = sum(1 for _, ok, _ in checks if ok)
    return {
        "suite": "10. 자율 인터랙티브 웹 브라우저(sallim_browse) · 캡차 중단 · 도장 게이트",
        "passed": passed,
        "total": len(checks),
        "checks": checks,
        "metrics": metrics,
    }


if __name__ == "__main__":
    r = run_suite_10()
    print(f"[{'PASS' if r['passed'] == r['total'] else 'FAIL'}] {r['suite']} ({r['passed']}/{r['total']})")
    for name, ok, detail in r["checks"]:
        print(f"  {'✓' if ok else '✗'} {name} — {detail}")
    raise SystemExit(0 if r["passed"] == r["total"] else 1)
