"""졸업 시험 9: sallim_native 확장 · M3 아이폰 QR 이중 리스너 보안 · 맥 살림.app 번들 및 데몬 핸드셰이크."""

from __future__ import annotations

import http.cookiejar
import json
import os
import plistlib
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from sallim_os.ledger import Ledger
from sallim_os.maru import MaruServer, seed_maru_demo
from sallim_os.native import (
    native_html_to_pdf,
    native_ocr,
    native_pdf_render,
    native_pdf_text,
    native_qr_svg,
    native_stt,
)

ROOT_DIR = Path(__file__).resolve().parent.parent


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _verify_qr_finders(svg: str, modules: int) -> bool:
    quiet = 4
    grid = [[0] * modules for _ in range(modules)]
    for m in re.finditer(r"M(\d+),(\d+)h(\d+)v1h-\d+z", svg):
        x, y, ln = int(m.group(1)) - quiet, int(m.group(2)) - quiet, int(m.group(3))
        if 0 <= y < modules:
            for dx in range(ln):
                if 0 <= x + dx < modules:
                    grid[y][x + dx] = 1

    def is_finder(ox: int, oy: int) -> bool:
        for dy in range(7):
            for dx in range(7):
                want = 1 if (dy in (0, 6) or dx in (0, 6) or (2 <= dy <= 4 and 2 <= dx <= 4)) else 0
                if grid[oy + dy][ox + dx] != want:
                    return False
        return True

    # CIQRCodeGenerator는 1모듈 흰 테두리 포함 (1,1), (w-8,1), (1,w-8)이 3개 파인더
    return is_finder(1, 1) and is_finder(modules - 8, 1) and is_finder(1, modules - 8) and not is_finder(modules - 8, modules - 8)


def _read_sse_events(opener: urllib.request.OpenerDirector, url: str, *, timeout: float = 15.0) -> list[dict]:
    events: list[dict] = []
    with opener.open(url, timeout=timeout) as resp:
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


def run_suite_9() -> dict:
    checks: list[tuple[str, bool, str]] = []
    with tempfile.TemporaryDirectory(prefix="sallim-test-s9-") as tmpdir:
        tmp = Path(tmpdir)

        # ── 1. sallim_native 신규 기능 실동작 (qr-svg, html-pdf, pdf-render, stt --mic --seconds) ──
        qr_res = native_qr_svg("http://192.168.0.10:8766/m/pair?code=verify_qr_ok")
        qr_ok = bool(qr_res.get("ok") and "<svg" in qr_res.get("svg", "") and _verify_qr_finders(qr_res["svg"], int(qr_res["modules"])))
        checks.append(("sallim_native qr-svg (파인더 방향·SVG 정상)", qr_ok, f"modules={qr_res.get('modules')}, len={len(qr_res.get('svg', ''))}"))

        html_file = tmp / "sample.html"
        pdf_file = tmp / "sample.pdf"
        png_file = tmp / "sample_p1.png"
        html_file.write_text(
            "<!doctype html><html lang='ko'><head><meta charset='utf-8'>"
            "<style>body{font-family:Arial,'Apple SD Gothic Neo',sans-serif;padding:28px;font-size:18px}</style></head>"
            "<body><h1>살림 출고 검증 all spell bell</h1><p>복자여고2 토요반 수업료 320,000원</p></body></html>",
            encoding="utf-8",
        )
        pdf_res = native_html_to_pdf(html_file, pdf_file)
        pdf_txt = native_pdf_text(pdf_file)
        extracted_text = pdf_txt["pages"][0]["text"] if pdf_txt.get("ok") and pdf_txt.get("pages") else ""
        render_res = native_pdf_render(pdf_file, 1, png_file, scale=2.0)
        ocr_res = native_ocr(png_file)
        ocr_joined = " ".join(b["text"] for b in ocr_res.get("blocks", []))

        t0 = time.perf_counter()
        mic_fast = native_stt(None, seconds=2)
        mic_ms = round((time.perf_counter() - t0) * 1000, 1)

        checks.append(
            (
                "sallim_native html-pdf(ll 무손실) · pdf-render · Vision OCR · 빠른 stt --mic",
                bool(pdf_res.get("ok"))
                and pdf_res.get("pages", 0) >= 1
                and "all spell bell" in extracted_text
                and "320,000원" in extracted_text
                and bool(render_res.get("ok"))
                and render_res.get("width", 0) > 800
                and bool(ocr_res.get("ok"))
                and "all spell bell" in ocr_joined
                and mic_ms < 1500
                and ("guidance" in mic_fast),
                f"pdf={pdf_res.get('size')}B, png={render_res.get('width')}x{render_res.get('height')}, mic_ms={mic_ms}",
            )
        )

        # ── 2. M3 아이폰 QR 이중 리스너 보안 및 실시간 대화/오프라인 패치/도장 차단 ──
        ledger = Ledger(tmp / "mobile_ledger.db")
        seed_maru_demo(ledger, matter_id="m:default")
        srv = MaruServer(ledger, matter_id="m:default", port=0, mobile_bind_host="127.0.0.1", mobile_port=0)
        srv.start(background=True)
        mac_hdr = {"X-Sallim-Token": srv.session_token, "Content-Type": "application/json"}
        try:
            # Mac에서 QR 발급 -> MobileCompanionServer 별도 포트 기동
            with urllib.request.urlopen(
                urllib.request.Request(f"{srv.base_url}/api/mobile/pair-qr", data=b'{"label":"Test-iPhone"}', headers=mac_hdr, method="POST"),
                timeout=10,
            ) as qresp:
                qr_data = json.loads(qresp.read().decode("utf-8"))

            mob_base = srv.mobile.base_url
            pair_url = qr_data["pair_url"]
            dual_port_ok = srv.actual_port != srv.mobile.actual_port

            # (a) 미인증 요청 100% 401 차단 + CORS 헤더 0개
            unauth_statuses = []
            cors_seen = []
            for u in (f"{mob_base}/m", f"{mob_base}/m/api/state"):
                try:
                    urllib.request.urlopen(u, timeout=5)
                except urllib.error.HTTPError as e:
                    unauth_statuses.append(e.code)
                    cors_seen.append(e.headers.get("Access-Control-Allow-Origin"))
            checks.append(
                (
                    "M3 이중 리스너 분리 & 미인증 요청 100% 401 차단 · 무CORS",
                    dual_port_ok and all(c == 401 for c in unauth_statuses) and all(x is None for x in cors_seen),
                    f"mac_port={srv.actual_port}, mob_port={srv.mobile.actual_port}, unauth={unauth_statuses}",
                )
            )

            # (b) 1회용 QR 페어링 성공 (303 /m + HttpOnly 쿠키 + DB 해시만 저장) & 동일 QR 2회차 재사용 401 차단
            mob_cj = http.cookiejar.CookieJar()
            mob_no_redir = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPCookieProcessor(mob_cj))
            first_code = 0
            first_loc = ""
            first_cookie = ""
            try:
                mob_no_redir.open(pair_url, timeout=5)
            except urllib.error.HTTPError as e:
                first_code = e.code
                first_loc = e.headers.get("Location", "")
                first_cookie = e.headers.get("Set-Cookie", "")

            # 동일 QR 코드 2회차 재사용 시도 -> 반드시 401!
            reuse_code = 0
            try:
                urllib.request.urlopen(pair_url, timeout=5)
            except urllib.error.HTTPError as e:
                reuse_code = e.code

            # DB에 원문 토큰이 없고 SHA-256 해시만 저장되었는지 확인
            raw_cookie_tok = ""
            for ck in mob_cj:
                if ck.name == "sallim_mobile":
                    raw_cookie_tok = ck.value.split(".", 1)[1]
            with ledger.connect() as conn:
                dev_row = conn.execute("SELECT * FROM paired_device ORDER BY created_at DESC LIMIT 1").fetchone()
            hash_only_ok = dev_row is not None and raw_cookie_tok != "" and raw_cookie_tok != dev_row["token_hash"] and len(dev_row["token_hash"]) == 64

            checks.append(
                (
                    "1회용 QR 페어링 성공(303 /m · 해시 저장) & 동일 QR 2회차 401 차단",
                    first_code == 303
                    and first_loc == "/m"
                    and ("HttpOnly" in first_cookie and "SameSite=Strict" in first_cookie)
                    and reuse_code == 401
                    and hash_only_ok,
                    f"first={first_code}->{first_loc}, second_reuse={reuse_code}, hash_only={hash_only_ok}",
                )
            )

            # (c) 모바일 PWA · 상태 조회 · CSRF 검증 · 비동기 대화 SSE · 오프라인 패치 3-way 병합
            mob_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(mob_cj))
            with mob_opener.open(f"{mob_base}/m", timeout=5) as mp:
                mob_html = mp.read().decode("utf-8")
            with mob_opener.open(f"{mob_base}/m/api/state", timeout=5) as ms:
                mob_state = json.loads(ms.read().decode("utf-8"))
            mob_csrf = mob_state["csrf_token"]

            # CSRF 없는 POST -> 403 차단
            no_csrf_mob = 0
            try:
                mob_opener.open(
                    urllib.request.Request(
                        f"{mob_base}/m/api/ask",
                        data=b'{"prompt":"test"}',
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    ),
                    timeout=5,
                )
            except urllib.error.HTTPError as e:
                no_csrf_mob = e.code

            mob_post_hdr = {"Content-Type": "application/json", "X-Sallim-Mobile-CSRF": mob_csrf}
            with mob_opener.open(
                urllib.request.Request(
                    f"{mob_base}/m/api/ask",
                    data=json.dumps({"matter_id": "m:default", "prompt": "시간표 확인", "mode": "offline"}).encode("utf-8"),
                    headers=mob_post_hdr,
                    method="POST",
                ),
                timeout=5,
            ) as mask_resp:
                mask_data = json.loads(mask_resp.read().decode("utf-8"))
            mob_sse = _read_sse_events(mob_opener, f"{mob_base}/m/api/jobs/{mask_data['job_id']}/events")

            # 오프라인 패치 병합 + 동일 device_seq 중복 멱등성
            patch_payload = json.dumps(
                {
                    "device_seq": 101,
                    "matter_id": "m:default",
                    "artifact_id": "art:notice:m:default",
                    "path": "안내문구",
                    "base_val": "출발 전 탑승권과 영수증 폴더를 확인해 주세요.",
                    "new_val": "모바일 오프라인 수정: 워크북 지참",
                    "voice": "live",
                }
            ).encode("utf-8")
            with mob_opener.open(
                urllib.request.Request(f"{mob_base}/m/api/offline-patch", data=patch_payload, headers=mob_post_hdr, method="POST"),
                timeout=5,
            ) as p1:
                p1_res = json.loads(p1.read().decode("utf-8"))
            with mob_opener.open(
                urllib.request.Request(f"{mob_base}/m/api/offline-patch", data=patch_payload, headers=mob_post_hdr, method="POST"),
                timeout=5,
            ) as p2:
                p2_res = json.loads(p2.read().decode("utf-8"))
            with mob_opener.open(f"{mob_base}/m/api/state", timeout=5) as ms2:
                mob_state2 = json.loads(ms2.read().decode("utf-8"))

            checks.append(
                (
                    "모바일 PWA · CSRF 강제 · 실시간 SSE 대화 · 오프라인 패치 병합(멱등성)",
                    ("Kordel Companion" in mob_html or "살림 모바일" in mob_html)
                    and no_csrf_mob == 403
                    and any(e["type"] == "job_completed" for e in mob_sse)
                    and p1_res["results"][0]["status"] == "merged"
                    and p2_res["results"][0]["status"] == "duplicate_noop"
                    and "워크북 지참" in (mob_state2.get("latest_view") or {}).get("rendered", ""),
                    f"no_csrf={no_csrf_mob}, p1={p1_res['results'][0]['status']}, p2={p2_res['results'][0]['status']}",
                )
            )

            # (d) 모바일 도장/승인/색인/출고 원천 차단 (403 mobile_seal_forbidden) & 맥으로 도장 요청만 허용
            forbidden_results = {}
            for bad_path in ("/m/api/seal", "/m/api/approve", "/api/seal", "/api/approve", "/m/api/ingest", "/m/api/export"):
                try:
                    mob_opener.open(
                        urllib.request.Request(f"{mob_base}{bad_path}", data=b"{}", headers=mob_post_hdr, method="POST"),
                        timeout=5,
                    )
                    forbidden_results[bad_path] = (200, "")
                except urllib.error.HTTPError as e:
                    err_body = json.loads(e.read().decode("utf-8"))
                    forbidden_results[bad_path] = (e.code, err_body.get("error", ""))

            eff_id = mob_state["effects"][0]["id"]
            with mob_opener.open(
                urllib.request.Request(
                    f"{mob_base}/m/api/effect/request_seal",
                    data=json.dumps({"effect_id": eff_id}).encode("utf-8"),
                    headers=mob_post_hdr,
                    method="POST",
                ),
                timeout=5,
            ) as sr_resp:
                sr_data = json.loads(sr_resp.read().decode("utf-8"))
            with ledger.connect() as conn:
                app_cnt = conn.execute("SELECT COUNT(*) FROM approval").fetchone()[0]

            all_forbidden = all(code == 403 and err == "mobile_seal_forbidden" for code, err in forbidden_results.values())
            checks.append(
                (
                    "모바일 /m/api/seal·/m/api/approve 403 mobile_seal_forbidden 차단 & 맥 도장 요청 전용",
                    all_forbidden and sr_data["ok"] and sr_data["approved"] is False and app_cnt == 0,
                    f"forbidden={forbidden_results}, approvals={app_cnt}",
                )
            )

            # (e) revoke-all 즉시 세션 무효화 -> 기존 유효 쿠키 즉시 401!
            with urllib.request.urlopen(
                urllib.request.Request(
                    f"{srv.base_url}/api/mobile/revoke-all",
                    data=json.dumps({"stop_listener": False}).encode("utf-8"),
                    headers=mac_hdr,
                    method="POST",
                ),
                timeout=5,
            ) as rv_resp:
                rv_data = json.loads(rv_resp.read().decode("utf-8"))
            after_revoke_code = 0
            try:
                mob_opener.open(f"{mob_base}/m/api/state", timeout=5)
            except urllib.error.HTTPError as e:
                after_revoke_code = e.code
            checks.append(
                (
                    "revoke-all 즉시 모바일 세션 무효화 (기존 쿠키 -> 401)",
                    rv_data["ok"] and rv_data["revoked_count"] >= 1 and after_revoke_code == 401,
                    f"revoked={rv_data.get('revoked_count')}, after_http={after_revoke_code}",
                )
            )
        finally:
            srv.stop()

        # ── 3. macOS Kordel.app 번들 빌드 · 구조 · Info.plist · codesign 검증 ──
        app_bundle = tmp / "Kordel.app"
        build_proc = subprocess.run(
            ["bash", str(ROOT_DIR / "native" / "build_app.sh"), "--out", str(app_bundle)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        plist_path = app_bundle / "Contents" / "Info.plist"
        app_bin = app_bundle / "Contents" / "MacOS" / "KordelApp"
        nat_bin = app_bundle / "Contents" / "Resources" / "sallim_native"
        verify_proc = subprocess.run(
            ["codesign", "--verify", "--deep", "--strict", str(app_bundle)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        plist = plistlib.loads(plist_path.read_bytes()) if plist_path.exists() else {}
        bundle_ok = (
            build_proc.returncode == 0
            and app_bin.is_file()
            and os.access(app_bin, os.X_OK)
            and nat_bin.is_file()
            and os.access(nat_bin, os.X_OK)
            and verify_proc.returncode == 0
            and plist.get("CFBundleIdentifier") == "app.kordel.desktop"
            and plist.get("CFBundleName") == "Kordel"
            and bool(plist.get("NSMicrophoneUsageDescription"))
            and bool(plist.get("NSSpeechRecognitionUsageDescription"))
            and bool(plist.get("NSLocalNetworkUsageDescription"))
            and plist.get("NSAppTransportSecurity", {}).get("NSAllowsLocalNetworking") is True
        )
        checks.append(
            (
                "Kordel.app 번들 빌드 · Info.plist TCC 권한 · codesign --verify 무결성",
                bundle_ok,
                f"build_rc={build_proc.returncode}, sign_rc={verify_proc.returncode}, id={plist.get('CFBundleIdentifier')}",
            )
        )

        # ── 4. 살림.app 백그라운드 마루 데몬 READY 파이프 핸드셰이크 & SIGTERM 깔끔한 종료 ──
        rt_file = tmp / "maru_runtime.json"
        daemon_db = tmp / "daemon.db"
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT_DIR)
        dproc = subprocess.Popen(
            [sys.executable, "-B", "-m", "sallim_os.maru", "--daemon", "--port", "0", "--db", str(daemon_db), "--runtime-file", str(rt_file)],
            cwd=str(ROOT_DIR),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        ready_obj = {}
        daemon_port = 0
        health_ok = False
        token_in_ps = True
        try:
            assert dproc.stdout is not None
            first_line = dproc.stdout.readline().strip()
            if first_line.startswith("READY "):
                ready_obj = json.loads(first_line[len("READY ") :])
                daemon_port = int(ready_obj["port"])
                # ps 명령줄에 세션 토큰이 노출되지 않았는지 확인
                ps_out = subprocess.check_output(["ps", "-p", str(dproc.pid), "-o", "args="], text=True)
                token_in_ps = ready_obj["token"] in ps_out
                with urllib.request.urlopen(
                    urllib.request.Request(f"{ready_obj['base_url']}/api/health", headers={"X-Sallim-Token": ready_obj["token"]}),
                    timeout=5,
                ) as hresp:
                    health_ok = hresp.status == 200 and json.loads(hresp.read().decode("utf-8")).get("ok") is True
        finally:
            dproc.send_signal(signal.SIGTERM)
            try:
                dproc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                dproc.kill()
                dproc.wait(timeout=3)

        port_closed = False
        if daemon_port:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1.0)
                port_closed = s.connect_ex(("127.0.0.1", daemon_port)) != 0
        checks.append(
            (
                "마루 데몬 READY 파이프 핸드셰이크(ps 토큰 비노출) & SIGTERM 완전 종료",
                bool(ready_obj.get("token"))
                and not token_in_ps
                and health_ok
                and dproc.returncode is not None
                and port_closed
                and not rt_file.exists(),
                f"port={daemon_port}, token_in_ps={token_in_ps}, health={health_ok}, closed={port_closed}",
            )
        )

    passed = sum(1 for _, ok, _ in checks if ok)
    return {"suite": "9. 네이티브 확장 · M3 아이폰 QR 보안 · 살림.app 번들", "passed": passed, "total": len(checks), "checks": checks}


if __name__ == "__main__":
    res = run_suite_9()
    for name, ok, detail in res["checks"]:
        print(f"{'PASS' if ok else 'FAIL'} | {name} | {detail}")
    raise SystemExit(0 if res["passed"] == res["total"] else 1)
