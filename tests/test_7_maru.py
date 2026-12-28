"""졸업 시험 7: 마루(Maru) v2 비동기 SSE · 질문 카드 · 음성 왕복 · 색인/근거/출고 · 동적 렌즈 · 보안 강화."""

from __future__ import annotations

import http.cookiejar
import json
import secrets
import socket
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from sallim_os.ingest import ingest_path
from sallim_os.ledger import Ledger, now_ts
from sallim_os.maru import MaruServer, seed_maru_demo
from sallim_os.native import native_pdf_text
from sallim_os.recipe import run_schedule_tuition_recipe
from tests.fixtures import build_real_xlsx_file


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _read_sse_events(url: str, headers: dict[str, str], *, timeout: float = 15.0) -> list[dict]:
    req = urllib.request.Request(url, headers=headers)
    events: list[dict] = []
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        cur_event = ""
        for raw_line in resp:
            line = raw_line.decode("utf-8").rstrip("\r\n")
            if line.startswith("event:"):
                cur_event = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                payload = json.loads(line.split(":", 1)[1].strip())
                payload.setdefault("type", cur_event)
                events.append(payload)
                if payload.get("type") in ("job_completed", "job_error", "job_cancelled"):
                    break
    return events


def run_suite_7() -> dict:
    checks: list[tuple[str, bool, str]] = []
    with tempfile.TemporaryDirectory(prefix="sallim-test-s7-") as tmpdir:
        tmp = Path(tmpdir)
        ledger = Ledger(tmp / "ledger.db")
        ledger.create_matter("m:maru", "토요반 마루 시연")
        ledger.upsert_artifact(
            "art:owner1",
            "m:maru",
            "주인의 핵심 시간표 카드",
            placed_by="owner",
            slot_pos=0,
            pinned=True,
            content="토요반 301호",
            actor="owner",
        )
        xlsx = build_real_xlsx_file(tmp / "시간표.xlsx")
        ingest_path(ledger, xlsx, matter_id="m:maru")
        run_schedule_tuition_recipe(ledger, matter_id="m:maru", occ="2027-01-09")

        srv = MaruServer(ledger, matter_id="m:maru", port=0, mobile_bind_host="127.0.0.1")
        srv.start(background=True)
        port = srv.actual_port
        try:
            # 1. 세션 토큰 없는 요청 -> 401 차단
            unauth_code = 0
            try:
                urllib.request.urlopen(f"{srv.base_url}/api/state", timeout=5)
            except urllib.error.HTTPError as e:
                unauth_code = e.code
            checks.append(("토큰 없는 요청 401 차단", unauth_code == 401, f"http={unauth_code}"))

            # 2. 타 Origin POST 요청 -> 403 차단 & POST 쿼리 토큰 401 차단
            bad_origin_code = 0
            req_bad_origin = urllib.request.Request(
                f"{srv.base_url}/api/recipe",
                data=b"{}",
                headers={
                    "Content-Type": "application/json",
                    "X-Sallim-Token": srv.session_token,
                    "Origin": "https://evil.example.com",
                },
                method="POST",
            )
            try:
                urllib.request.urlopen(req_bad_origin, timeout=5)
            except urllib.error.HTTPError as e:
                bad_origin_code = e.code

            query_post_code = 0
            req_qpost = urllib.request.Request(
                f"{srv.base_url}/api/recipe?token={srv.session_token}",
                data=b"{}",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                urllib.request.urlopen(req_qpost, timeout=5)
            except urllib.error.HTTPError as e:
                query_post_code = e.code

            checks.append(
                (
                    "외부 Origin 403 차단 & POST 쿼리 토큰 401 차단",
                    bad_origin_code == 403 and query_post_code == 401,
                    f"origin={bad_origin_code}, query_post={query_post_code}",
                )
            )

            # 3. 최초 GET /?token=... -> 303 / 리다이렉트(토큰 숨김) + HttpOnly/SameSite=Strict 쿠키 + CSRF 강제
            no_redir = urllib.request.build_opener(_NoRedirect())
            redir_code = 0
            redir_loc = ""
            redir_cookie = ""
            try:
                no_redir.open(srv.url, timeout=5)
            except urllib.error.HTTPError as e:
                redir_code = e.code
                redir_loc = e.headers.get("Location", "")
                redir_cookie = e.headers.get("Set-Cookie", "")

            cj = http.cookiejar.CookieJar()
            cookie_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
            with cookie_opener.open(srv.url, timeout=5) as resp:
                body = resp.read().decode("utf-8")
                csp = resp.headers.get("Content-Security-Policy", "")
                cors = resp.headers.get("Access-Control-Allow-Origin")
                has_zooms = all(k in body for k in ("한 줄", "한 장", "한 판", "말로 고치기", "12-연산 반응형 수업판"))
                token_hidden = srv.session_token not in body

            # 쿠키만 있고 CSRF 헤더 없는 POST -> 403 차단
            no_csrf_code = 0
            try:
                cookie_opener.open(
                    urllib.request.Request(
                        f"{srv.base_url}/api/recipe",
                        data=b"{}",
                        headers={"Content-Type": "application/json", "Origin": srv.base_url},
                        method="POST",
                    ),
                    timeout=5,
                )
            except urllib.error.HTTPError as e:
                no_csrf_code = e.code

            # 쿠키 + X-Sallim-CSRF POST -> 200 성공
            with cookie_opener.open(
                urllib.request.Request(
                    f"{srv.base_url}/api/recipe",
                    data=b"{}",
                    headers={
                        "Content-Type": "application/json",
                        "Origin": srv.base_url,
                        "X-Sallim-CSRF": srv.csrf_token,
                    },
                    method="POST",
                ),
                timeout=5,
            ) as ok_csrf_resp:
                csrf_ok = ok_csrf_resp.status == 200

            checks.append(
                (
                    "303 토큰 숨김 · HttpOnly/SameSite=Strict · CSRF 강제 · 무CORS · 3배율 UI",
                    redir_code == 303
                    and redir_loc == "/"
                    and ("HttpOnly" in redir_cookie and "SameSite=Strict" in redir_cookie)
                    and ("default-src 'self'" in csp)
                    and (cors is None)
                    and has_zooms
                    and token_hidden
                    and no_csrf_code == 403
                    and csrf_ok,
                    f"redir={redir_code}->{redir_loc}, hidden={token_hidden}, no_csrf={no_csrf_code}, csrf_ok={csrf_ok}",
                )
            )

            hdr = {"X-Sallim-Token": srv.session_token}
            json_hdr = {"Content-Type": "application/json", "X-Sallim-Token": srv.session_token}

            # 4. 비동기 /api/ask (202) + SSE 이벤트 스트리밍 완주
            req_ask = urllib.request.Request(
                f"{srv.base_url}/api/ask",
                data=json.dumps({"matter_id": "m:maru", "prompt": "수업료", "mode": "offline"}).encode("utf-8"),
                headers=json_hdr,
                method="POST",
            )
            with urllib.request.urlopen(req_ask, timeout=5) as aresp:
                ask_status = aresp.status
                ask_data = json.loads(aresp.read().decode("utf-8"))
            job_id = ask_data["job_id"]
            sse_events = _read_sse_events(f"{srv.base_url}/api/jobs/{job_id}/events", hdr)
            ev_types = [e["type"] for e in sse_events]
            comp_ev = next((e for e in sse_events if e["type"] == "job_completed"), {})
            comp_txt = str(comp_ev.get("output_text", ""))
            checks.append(
                (
                    "비동기 /api/ask (202) & SSE 이벤트 스트리밍 완주",
                    ask_status == 202
                    and "job_started" in ev_types
                    and "job_completed" in ev_types
                    and ("320" in comp_txt or "복자여고2" in comp_txt),
                    f"status={ask_status}, events={ev_types}",
                )
            )

            # 5. sallim_ask 질문 표시 및 답변 후 자동 재개 (auto_resume)
            ask_id = f"ask:{secrets.token_hex(4)}"
            with ledger.connect() as conn:
                conn.execute(
                    "INSERT INTO ask(id, matter_id, about, question, options_json, state, created_at) VALUES (?, ?, ?, ?, ?, 'queued', ?)",
                    (ask_id, "m:maru", "시험범위", "2024년 기출도 포함할까요?", json.dumps(["2025년만", "모두 포함"], ensure_ascii=False), now_ts()),
                )
                conn.commit()
            with urllib.request.urlopen(urllib.request.Request(f"{srv.base_url}/api/state", headers=hdr), timeout=5) as sresp:
                st_before = json.loads(sresp.read().decode("utf-8"))
            req_ans = urllib.request.Request(
                f"{srv.base_url}/api/asks/{ask_id}/answer",
                data=json.dumps({"answer": "모두 포함", "auto_resume": True, "mode": "offline"}).encode("utf-8"),
                headers=json_hdr,
                method="POST",
            )
            with urllib.request.urlopen(req_ans, timeout=5) as anresp:
                ans_data = json.loads(anresp.read().decode("utf-8"))
            resume_events = _read_sse_events(f"{srv.base_url}/api/jobs/{ans_data['resume_job_id']}/events", hdr)
            checks.append(
                (
                    "sallim_ask 질문 노출 & 답변 후 후속 작업 자동 재개",
                    any(a["id"] == ask_id for a in st_before.get("asks", []))
                    and ans_data["ok"]
                    and ans_data["ask"]["state"] == "answered"
                    and any(e["type"] == "job_completed" for e in resume_events),
                    f"ask_id={ask_id}, resume={ans_data.get('resume_job_id')}",
                )
            )

            # 6. 자연어 말로 고치기(turn) -> 매듭(knot) 즉시 오늘 카드 반영 -> 눈으로 확인(seen)
            req_turn = urllib.request.Request(
                f"{srv.base_url}/api/turn",
                data=json.dumps(
                    {"matter_id": "m:maru", "text": "이번 주 토요반 숙제는 1번만 풀어 오라고 고쳐 줘", "mode": "natural"}
                ).encode("utf-8"),
                headers=json_hdr,
                method="POST",
            )
            with urllib.request.urlopen(req_turn, timeout=5) as tresp:
                turn_res = json.loads(tresp.read().decode("utf-8"))
            req_knot = urllib.request.Request(
                f"{srv.base_url}/api/knot",
                data=json.dumps({"matter_id": "m:maru", "seen_on_screen": False}).encode("utf-8"),
                headers=json_hdr,
                method="POST",
            )
            with urllib.request.urlopen(req_knot, timeout=5) as kresp:
                knot_res = json.loads(kresp.read().decode("utf-8"))
            with urllib.request.urlopen(urllib.request.Request(f"{srv.base_url}/api/state", headers=hdr), timeout=5) as sresp2:
                st_after_knot = json.loads(sresp2.read().decode("utf-8"))
            with urllib.request.urlopen(
                urllib.request.Request(
                    f"{srv.base_url}/api/seen",
                    data=json.dumps({"matter_id": "m:maru"}).encode("utf-8"),
                    headers=json_hdr,
                    method="POST",
                ),
                timeout=5,
            ) as seen_resp:
                seen_res = json.loads(seen_resp.read().decode("utf-8"))
            rendered_now = (st_after_knot.get("latest_view") or {}).get("rendered", "")
            checks.append(
                (
                    "자연어 말로 고치기 정제 -> 매듭(knot) 즉시 오늘 카드 반영 & 확인 해제",
                    turn_res["parsed_val"] == "이번 주 토요반 숙제는 1번만 풀어 오세요."
                    and knot_res["ok"]
                    and knot_res["unseen"] is True
                    and "1번만 풀어 오세요." in rendered_now
                    and "고쳐 줘" not in rendered_now
                    and len(st_after_knot.get("unseen_ops", [])) >= 1
                    and seen_res["marked_seen"] >= 1,
                    f"parsed='{turn_res.get('parsed_val')}', in_view={'1번만 풀어 오세요.' in rendered_now}",
                )
            )

            # 7. /api/ingest · /api/find · /api/open · /api/export · 동적 /lens(교사/학생) · /api/matters
            md_doc = tmp / "백석고_기출.md"
            md_doc.write_text(
                "백석고 중간고사 서술형 1번 문항입니다. 첫 번째 영어 지문 문장을 정확히 배열하세요.\n\n"
                "두 번째 문장은 앞선 실험의 결과를 설명하며 중요한 근거를 제시합니다.\n\n"
                "세 번째 문장은 학생 안전 보험과 시험 유의사항을 함께 안내합니다.\n\n"
                "네 번째 문장은 최종 정리와 복습 과제를 요약합니다.\n",
                encoding="utf-8",
            )
            req_ing = urllib.request.Request(
                f"{srv.base_url}/api/ingest",
                data=json.dumps({"matter_id": "m:maru", "paths": [str(md_doc)]}).encode("utf-8"),
                headers=json_hdr,
                method="POST",
            )
            with urllib.request.urlopen(req_ing, timeout=10) as ir:
                ing_res = json.loads(ir.read().decode("utf-8"))

            with urllib.request.urlopen(
                urllib.request.Request(f"{srv.base_url}/api/find?q=" + urllib.parse.quote("서술형"), headers=hdr),
                timeout=5,
            ) as fr:
                find_res = json.loads(fr.read().decode("utf-8"))
            first_bid = find_res["hits"][0]["block_id"]
            with urllib.request.urlopen(
                urllib.request.Request(f"{srv.base_url}/api/open?block_id={first_bid}", headers=hdr), timeout=5
            ) as orsp:
                open_res = json.loads(orsp.read().decode("utf-8"))

            exp_dir = tmp / "exports"
            req_exp = urllib.request.Request(
                f"{srv.base_url}/api/export",
                data=json.dumps(
                    {
                        "matter_id": "m:maru",
                        "target_type": "view",
                        "title": "토요반_안내문",
                        "formats": ["xlsx", "hwpx", "pdf", "html", "csv", "md"],
                        "out_dir": str(exp_dir),
                    }
                ).encode("utf-8"),
                headers=json_hdr,
                method="POST",
            )
            with urllib.request.urlopen(req_exp, timeout=45) as er:
                exp_res = json.loads(er.read().decode("utf-8"))
            exp_files = {f["format"]: f for f in exp_res.get("files", [])}
            pdf_file = exp_files.get("pdf", {}).get("path")
            pdf_ok = bool(pdf_file and Path(pdf_file).exists() and native_pdf_text(pdf_file).get("ok"))
            m4_certs_ok = all(
                fmt in exp_files
                and Path(exp_files[fmt]["path"]).exists()
                and exp_files[fmt].get("cert_path")
                and Path(exp_files[fmt]["cert_path"]).exists()
                for fmt in ("xlsx", "hwpx", "pdf", "html")
            )

            def _extract_spec_json(doc: str) -> str:
                marker = '<script type="application/json" id="spec">'
                i = doc.index(marker) + len(marker)
                j = doc.index("</script>", i)
                return doc[i:j]

            # 교사용/학생용 렌즈 HTML 출고 확인
            lens_export_ok = True
            for lt_type in ("lens_teacher", "lens_student"):
                req_le = urllib.request.Request(
                    f"{srv.base_url}/api/export",
                    data=json.dumps(
                        {
                            "matter_id": "m:maru",
                            "target_type": lt_type,
                            "title": f"토요반_{lt_type}",
                            "formats": ["html"],
                            "out_dir": str(exp_dir),
                        }
                    ).encode("utf-8"),
                    headers=json_hdr,
                    method="POST",
                )
                with urllib.request.urlopen(req_le, timeout=10) as ler:
                    le_res = json.loads(ler.read().decode("utf-8"))
                le_path = Path(le_res["path"]) if le_res.get("path") else None
                if not (le_res.get("ok") and le_path and le_path.exists()):
                    lens_export_ok = False
                elif lt_type == "lens_student":
                    le_spec = _extract_spec_json(le_path.read_text(encoding="utf-8"))
                    if "teacher_only" in le_spec or "정답" in le_spec:
                        lens_export_ok = False

            # 동적 /lens 교사용 vs 학생용 (정답 비가시화)
            with urllib.request.urlopen(
                urllib.request.Request(f"{srv.base_url}/lens?mode=teacher&matter_id=m:maru", headers=hdr), timeout=5
            ) as lt:
                lens_csp = lt.headers.get("Content-Security-Policy", "")
                teacher_html = lt.read().decode("utf-8")
            with urllib.request.urlopen(
                urllib.request.Request(f"{srv.base_url}/lens?mode=student&matter_id=m:maru", headers=hdr), timeout=5
            ) as ls:
                student_html = ls.read().decode("utf-8")

            teacher_spec_raw = _extract_spec_json(teacher_html)
            student_spec_raw = _extract_spec_json(student_html)

            checks.append(
                (
                    "색인(/api/ingest)·근거(/api/open)·M4 4종+증명서/CSV/MD/렌즈 출고·동적 /lens",
                    ing_res["ok"]
                    and ing_res["total_files"] >= 1
                    and open_res["ok"]
                    and "서술형" in open_res["block"]["text"]
                    and exp_res["ok"]
                    and len(exp_res["files"]) == 6
                    and m4_certs_ok
                    and lens_export_ok
                    and pdf_ok
                    and "default-src 'none'" in lens_csp
                    and "teacher_only" in teacher_spec_raw
                    and "정답" in teacher_spec_raw
                    and "teacher_only" not in student_spec_raw
                    and "정답" not in student_spec_raw
                    and "백석고 중간고사" in teacher_spec_raw,
                    f"files={len(exp_res.get('files', []))}, m4_certs={m4_certs_ok}, lens_export={lens_export_ok}, pdf_ok={pdf_ok}",
                )
            )

            # 8. 온디바이스 한국어 TTS -> STT 왕복
            req_tts = urllib.request.Request(
                f"{srv.base_url}/api/voice/tts",
                data=json.dumps({"text": "토요반 수업 시간표 확인 완료"}).encode("utf-8"),
                headers=json_hdr,
                method="POST",
            )
            with urllib.request.urlopen(req_tts, timeout=20) as tts_resp:
                caf_bytes = tts_resp.read()
                tts_ct = tts_resp.headers.get("Content-Type", "")
            req_stt = urllib.request.Request(
                f"{srv.base_url}/api/voice/stt",
                data=caf_bytes,
                headers={"Content-Type": "audio/x-caf", "X-Sallim-Token": srv.session_token},
                method="POST",
            )
            with urllib.request.urlopen(req_stt, timeout=20) as stt_resp:
                stt_res = json.loads(stt_resp.read().decode("utf-8"))
            checks.append(
                (
                    "온디바이스 한국어 /api/voice/tts -> /api/voice/stt 왕복",
                    "audio" in tts_ct
                    and len(caf_bytes) > 1000
                    and stt_res.get("ok") is True
                    and ("수업" in stt_res.get("text", "") or "시간표" in stt_res.get("text", "")),
                    f"caf={len(caf_bytes)}B, stt='{stt_res.get('text', '')}'",
                )
            )
        finally:
            srv.stop()

        # 9. 종료 후 포트 완전 해제 확인
        closed = False
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.0)
            closed = sock.connect_ex(("127.0.0.1", port)) != 0
        checks.append(("서버 종료 후 백그라운드 프로세스/포트 완전 해제", closed, f"port={port} closed={closed}"))

        # 10. 빈 DB 첫 기동 자동 시드 검증 & is_demo 배너 플래그
        fresh_ledger = Ledger(tmp / "fresh_ledger.db")
        s1 = seed_maru_demo(fresh_ledger, matter_id="m:default")
        s2 = seed_maru_demo(fresh_ledger, matter_id="m:default")
        fresh_srv = MaruServer(fresh_ledger, matter_id="m:default", port=0, mobile_bind_host="127.0.0.1")
        fresh_srv.start(background=True)
        try:
            req_st = urllib.request.Request(
                f"{fresh_srv.base_url}/api/state", headers={"X-Sallim-Token": fresh_srv.session_token}
            )
            with urllib.request.urlopen(req_st, timeout=5) as r_st:
                fstate = json.loads(r_st.read().decode("utf-8"))
            req_find = urllib.request.Request(
                f"{fresh_srv.base_url}/api/find?q=" + urllib.parse.quote("보험을"),
                headers={"X-Sallim-Token": fresh_srv.session_token},
            )
            with urllib.request.urlopen(req_find, timeout=5) as r_fd:
                ffind = json.loads(r_fd.read().decode("utf-8"))
            seed_ok = (
                s1["seeded"] is True
                and s2["seeded"] is False
                and fstate["is_demo"] is True
                and fstate["chain"]["ok"]
                and fstate["latest_view"] is not None
                and "{f:수업료}" in fstate["latest_view"]["template"]
                and len(fstate["facts"]) >= 4
                and any(f["anchor"] == "시간표!B2" for f in fstate["facts"])
                and any(a["placed_by"] == "owner" for a in fstate["artifacts"])
                and len(fstate["effects"]) >= 1
                and len(ffind["hits"]) >= 1
            )
            checks.append(
                (
                    "빈 DB 첫 기동 자동 시드(근거 자리표·is_demo·내 자리·검색·멱등성)",
                    seed_ok,
                    f"is_demo={fstate.get('is_demo')}, facts={len(fstate['facts'])}, hits={len(ffind['hits'])}",
                )
            )
        finally:
            fresh_srv.stop()

    passed = sum(1 for _, ok, _ in checks if ok)
    return {"suite": "7. 마루(Maru) v2 비동기 SSE · 음성 · 색인/출고 · 보안", "passed": passed, "total": len(checks), "checks": checks}


if __name__ == "__main__":
    res = run_suite_7()
    for name, ok, detail in res["checks"]:
        print(f"{'PASS' if ok else 'FAIL'} | {name} | {detail}")
    raise SystemExit(0 if res["passed"] == res["total"] else 1)
