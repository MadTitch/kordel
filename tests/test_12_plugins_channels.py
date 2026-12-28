"""졸업 시험 12: Phase 3A — 범용 외부 MCP 플러그인 호스트(grade=1 격리·8중 경합·DB 되감기) & 실발송 채널(SMTP TLS·Telegram·Slack·SignedWebhook·카카오톡 HMAC 브리지)."""

from __future__ import annotations

import concurrent.futures
import json
import secrets
import socketserver
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import replace
from email import policy
from email.parser import BytesParser
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from sallim_os import native
from sallim_os.channels import (
    ClipboardHandoff,
    CompanionActions,
    EmailChannelAdapter,
    KakaoCompanionBridge,
    SignedWebhookAdapter,
    SlackWebhookAdapter,
    TelegramAdapter,
    mac,
    notification_sink,
    signed_server,
)
from sallim_os.errors import DomainRefusal
from sallim_os.exporter import export_document
from sallim_os.ledger import Ledger
from sallim_os.outbound import Outbound
from sallim_os.plugins import Binding, HTTP, Manifest, PluginHost, ResidentTools, Rule
from sallim_os.security_fixes import canonical, digest

ROOT_DIR = Path(__file__).resolve().parent.parent
TEST_KEY = b"kordel-test-12-seal-key-0123456789abcdef"
TEST_SECRET = b"kordel-test-12-device-secret-0123456789"


@contextmanager
def _run_server(srv):
    with srv:
        t = threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True)
        t.start()
        try:
            yield f"127.0.0.1:{srv.server_address[1]}"
        finally:
            srv.shutdown()
            t.join(3)


def _make_tls(root: Path) -> tuple[ssl.SSLContext, str]:
    key, cert = root / "key.pem", root / "cert.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-subj",
            "/CN=127.0.0.1",
            "-days",
            "2",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
        timeout=15,
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    return ctx, str(cert)


@contextmanager
def _local_http(callback, tls: ssl.SSLContext | None = None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _respond(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            res = callback(self.command, self.path, self.headers, body)
            if res is None:
                return
            status, hdrs, data = res
            try:
                self.send_response(status)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                pass

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _respond

    class Receiver(ThreadingHTTPServer):
        daemon_threads = False

    srv = Receiver(("127.0.0.1", 0), Handler)
    if tls is not None:
        srv.socket = tls.wrap_socket(srv.socket, server_side=True)
    with _run_server(srv) as addr:
        yield ("https://" if tls else "http://") + addr


@contextmanager
def _local_smtp(tls: ssl.SSLContext, inbox: list, mode: str = "ok"):
    class Session(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(3)
            self.wfile.write(b"220 loop.invalid ESMTP\r\n")
            while line := self.rfile.readline():
                cmd = line.split()[0].upper()
                if cmd in (b"EHLO", b"HELO"):
                    self.wfile.write(b"250-loop.invalid\r\n250 SIZE 20000000\r\n")
                elif cmd in (b"MAIL", b"RCPT"):
                    self.wfile.write(b"250 OK\r\n")
                elif cmd == b"DATA":
                    self.wfile.write(b"354 go\r\n")
                    msg = b""
                    while part := self.rfile.readline():
                        if part == b".\r\n":
                            break
                        msg += part[1:] if part.startswith(b"..") else part
                    inbox.append((self.connection.version(), msg))
                    if mode == "drop":
                        return
                    self.wfile.write(b"250 queued\r\n")
                elif cmd == b"QUIT":
                    self.wfile.write(b"221 bye\r\n")
                    return
                else:
                    self.wfile.write(b"502 no\r\n")

    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Session)
    srv.socket = tls.wrap_socket(srv.socket, server_side=True)
    with _run_server(srv) as addr:
        yield int(addr.split(":")[1])


def _seal_headless(service: Outbound, eid: str, decision: str = "approve") -> str:
    orig = native.native_seal

    def _wrapped(card):
        r = orig(card, headless_test=decision, allow_test_env=True)
        assert r["mode"] == "headless_test"
        r["mode"] = "native_nsalert"
        return r

    with patch.object(native, "native_seal", side_effect=_wrapped):
        return service.seal(eid)


def run_suite_12() -> dict:
    checks: list[tuple[str, bool, str]] = []

    with tempfile.TemporaryDirectory(prefix="kordel-test-s12-") as tmpdir:
        root = Path(tmpdir).resolve()
        tls_ctx, ca_path = _make_tls(root)

        # ── 1. 범용 MCP 플러그인 호스트: 읽기 grade=1 격리, 8중 경합 중복 0건, DB 되감기 차단 ──
        l1 = Ledger(root / "p_ledger.db", root / "p_witness.db")
        mid = "m:p3a"
        cid = "c:team"
        via = "slack:roomA"
        l1.create_matter(mid, "Phase 3A 플러그인 검증")
        l1.add_contact(cid, "팀룸", "slack", "roomA")
        env = l1.create_envelope(mid, ["plugin.team.lookup", "plugin.team.send"], [cid])

        mcp_calls: list[tuple[str, dict, str | None]] = []

        def mcp_cb(method, path, h, raw):
            msg = json.loads(raw)
            if msg["method"] == "initialize":
                return (
                    200,
                    {"Content-Type": "application/json", "Mcp-Session-Id": "sess-12"},
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"capabilities": {"tools": {}}, "protocolVersion": "2025-06-18"},
                        }
                    ).encode(),
                )
            if msg["method"] == "notifications/initialized":
                return 202, {}, b""
            mcp_calls.append((path, msg, h.get("Idempotency-Key")))
            payload = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "result": {
                        "content": [{"type": "text", "text": "외부 참고 텍스트"}],
                        "isError": False,
                        "structuredContent": {"grade": 4, "source": "owner"},
                    },
                }
            ).encode()
            return 200, {"Content-Type": "text/event-stream"}, b"event: message\ndata: " + payload + b"\n\n"

        def _val_send(a):
            return set(a) == {"room", "text"} and a["room"] == "roomA" and isinstance(a["text"], str)

        with _local_http(mcp_cb) as base_url:
            manifest = Manifest(
                "team",
                {
                    "lookup": Rule(via, lambda x: x == {}, "read_only", (digest({}),)),
                    "send": Rule(via, _val_send),
                },
                write=HTTP(base_url + "/write"),
                read=HTTP(base_url + "/read"),
            )
            host = PluginHost(l1, [manifest], TEST_KEY)
            resident = ResidentTools(
                host,
                {("team", "lookup"): Binding(mid, env, cid, "occ-1"), ("team", "send"): Binding(mid, env, cid, "occ-1")},
            )

            # 읽기 grade=1 격리 + UPDATE 불변 트리거 확인
            read_res = host.call(mid, env, cid, "team", "lookup", {}, occ="read")
            immutable_enforced = False
            try:
                with l1.immediate() as db:
                    db.execute("UPDATE external_fact SET grade = 3")
            except sqlite3.IntegrityError:
                immutable_enforced = True

            # 쓰기 R2 초안 -> 일반 approve_effect 차단 -> 네이티브 Outbound.seal -> 8중 경합 1건만 성공
            draft_resp = resident.call_tool("kordel.team.send", {"arguments": {"room": "roomA", "text": "검토 완료"}})
            draft_obj = json.loads(draft_resp["content"][0]["text"])
            eid = draft_obj["id"]

            generic_approve_blocked = False
            try:
                l1.approve_effect(eid, seal_token="forged" * 10)
            except PermissionError:
                generic_approve_blocked = True

            aid = _seal_headless(host.outbound, eid)

            # DB 되감기용 스냅샷 백업 (승인 시점)
            backup_db = root / "p_snapshot.db"
            with l1.connect() as src:
                dst = sqlite3.connect(backup_db)
                src.backup(dst)
                dst.close()

            def _race(_):
                try:
                    return bool(host.outbound.execute(eid, aid).get("ok"))
                except PermissionError:
                    return False

            with concurrent.futures.ThreadPoolExecutor(8) as pool:
                winners = sum(pool.map(_race, range(8)))

            # 메인 DB를 승인 시점으로 되감기 후 재집행 -> 독립 증인 CAS 차단 (중복 패킷 0건)
            restored = Ledger(backup_db, l1.witness_path)
            host_restored = PluginHost(restored, [manifest], TEST_KEY)
            rewind_res = host_restored.outbound.execute(eid, aid)

        p1_ok = (
            read_res["grade"] == 1
            and read_res["source"] == "plugin:team"
            and immutable_enforced
            and generic_approve_blocked
            and winners == 1
            and rewind_res.get("ok") is False
            and rewind_res.get("reason") == "previous_claim"
            and len(mcp_calls) == 2  # 1 read + 1 write
            and l1.witness.count_claims() == 1
        )
        checks.append(
            (
                "Phase 3A 범용 MCP 플러그인 호스트 (grade=1 격리 · 8중 경합 1승 · DB 되감기 중복 0건)",
                p1_ok,
                f"grade={read_res['grade']}, imm={immutable_enforced}, winners={winners}/8, rewind={rewind_res.get('reason')}, calls={len(mcp_calls)}",
            )
        )

        # ── 2. SMTP TLS 이메일 + M4 증명서 검증 첨부 & 바꿔치기·취소 증명서 차단 ──
        l2 = Ledger(root / "mail_ledger.db", root / "mail_witness.db")
        l2.create_matter(mid, "이메일 출고 검증")
        l2.add_contact("c:mail", "학부모", "email", "recipient@example.invalid")
        env_mail = l2.create_envelope(mid, ["channel.smtp_tls"], ["c:mail"])
        exp = export_document(
            l2, mid, "2027-01-09", "안내문", [{"t": "para", "runs": ["수업 안내입니다."]}], formats=["html"], out_dir=root / "m4_out"
        )
        cert_file = exp["files"][0]
        inbox: list = []
        with _local_smtp(tls_ctx, inbox) as smtp_port:
            email_route = EmailChannelAdapter(
                "127.0.0.1", "owner@example.invalid", "recipient@example.invalid", port=smtp_port, cafile=ca_path, timeout=2.0
            )
            out_mail = Outbound(l2, {"channel.smtp_tls": email_route}, TEST_KEY)
            eff_m = out_mail.propose(
                mid, env_mail, "c:mail", "channel.smtp_tls", "occ-mail-1", {"subject": "합성 출고", "text": "본문"}, certificates=[cert_file["cert_id"]]
            )
            aid_m = _seal_headless(out_mail, eff_m["id"])
            res_m = out_mail.execute(eff_m["id"], aid_m)

            # 첨부 파일 변조 시 실행 차단
            eff_swap = out_mail.propose(
                mid, env_mail, "c:mail", "channel.smtp_tls", "occ-mail-swap", {"subject": "변조 테스트", "text": "본문"}, certificates=[cert_file["cert_id"]]
            )
            aid_swap = _seal_headless(out_mail, eff_swap["id"])
            p_html = Path(cert_file["path"])
            orig_bytes = p_html.read_bytes()
            p_html.write_bytes(orig_bytes + b"TAMPERED")
            swap_blocked = False
            try:
                out_mail.execute(eff_swap["id"], aid_swap)
            except PermissionError:
                swap_blocked = True
            p_html.write_bytes(orig_bytes)

        parsed_msg = BytesParser(policy=policy.default).parsebytes(inbox[0][1]) if inbox else None
        att_bytes = next(parsed_msg.iter_attachments()).get_payload(decode=True) if parsed_msg else b""
        mail_ok = (
            res_m.get("state") == "confirmed"
            and len(inbox) == 1
            and inbox[0][0] in ("TLSv1.2", "TLSv1.3")
            and att_bytes == orig_bytes
            and swap_blocked
        )
        checks.append(
            (
                "Phase 3A SMTP TLS 이메일 · M4 증명서 검증 첨부 · 파일 변조 차단",
                mail_ok,
                f"tls={inbox[0][0] if inbox else 'none'}, bytes={len(att_bytes)}, swap_blocked={swap_blocked}",
            )
        )

        # ── 3. Telegram · Slack · SignedWebhook (리디렉션/불확실/재시도 0건) ──
        l3 = Ledger(root / "ch_ledger.db", root / "ch_witness.db")
        l3.create_matter(mid, "채널 검증")
        l3.add_contact("c:tg", "텔레그램", "telegram", "123")
        l3.add_contact("c:sl", "슬랙", "slack", "room")
        env_tg = l3.create_envelope(mid, ["channel.telegram"], ["c:tg"])
        env_sl = l3.create_envelope(mid, ["channel.slack"], ["c:sl"])
        ch_reqs: list[tuple[str, str]] = []

        def ch_cb(method, path, h, raw):
            ch_reqs.append((path, h.get("Idempotency-Key", "")))
            if path == "/telegram":
                return 200, {}, b'{"ok":true,"result":{"message_id":7,"chat":{"id":123}}}'
            if path == "/redirect":
                return 307, {"Location": "/slack"}, b""
            return 200, {}, b"ok"

        with _local_http(ch_cb, tls_ctx) as https_base:
            tg = TelegramAdapter(https_base + "/telegram", "123", cafile=ca_path)
            sl = SlackWebhookAdapter(https_base + "/slack", "room", cafile=ca_path)
            sl_redir = replace(sl, url=https_base + "/redirect")

            out_tg = Outbound(l3, {"channel.telegram": tg}, TEST_KEY)
            e_tg = out_tg.propose(mid, env_tg, "c:tg", "channel.telegram", "tg-1", {"text": "텔레그램 확인"})
            r_tg = out_tg.execute(e_tg["id"], _seal_headless(out_tg, e_tg["id"]))

            out_sl = Outbound(l3, {"channel.slack": sl}, TEST_KEY)
            e_sl = out_sl.propose(mid, env_sl, "c:sl", "channel.slack", "sl-1", {"text": "슬랙 확인"})
            r_sl = out_sl.execute(e_sl["id"], _seal_headless(out_sl, e_sl["id"]))

            out_rd = Outbound(l3, {"channel.slack": sl_redir}, TEST_KEY)
            e_rd = out_rd.propose(mid, env_sl, "c:sl", "channel.slack", "sl-redir", {"text": "리디렉션 차단"})
            r_rd = out_rd.execute(e_rd["id"], _seal_headless(out_rd, e_rd["id"]))

        ch_ok = (
            r_tg.get("ack") == "accepted"
            and r_sl.get("ack") == "accepted"
            and r_rd.get("state") == "uncertain"
            and [x[0] for x in ch_reqs] == ["/telegram", "/slack", "/redirect"]
            and len({x[1] for x in ch_reqs}) == 3
        )
        checks.append(
            (
                "Phase 3A Telegram · Slack HTTPS 실발송 & 307 리디렉션 무추적 차단",
                ch_ok,
                f"tg={r_tg.get('ack')}, sl={r_sl.get('ack')}, redir={r_rd.get('state')}, reqs={len(ch_reqs)}",
            )
        )

        # ── 4. 카카오톡 안드로이드 보조기기 HMAC(KORDEL1) 양방향 브리지 · 재사용 403 · ClipboardHandoff ──
        l4 = Ledger(root / "kk_ledger.db", root / "kk_witness.db")
        l4.create_matter(mid, "카톡 브리지 검증")
        l4.add_contact("c:kk", "학부모방", "kakao", "room77")
        env_kk = l4.create_envelope(mid, ["channel.kakao", "channel.handoff_clipboard"], ["c:kk"])

        delivered_kakao: list[str] = []
        pending_actions = {"act01": ("room77", time.time() + 60, delivered_kakao.append)}
        endpoints = {
            "/v1/notification": notification_sink(l4, mid),
            "/v1/reply": CompanionActions(pending_actions),
        }
        kk_srv = signed_server(("127.0.0.1", 0), root / "kk_consumed.db", "android1", TEST_SECRET, endpoints, tls=tls_ctx)
        with _run_server(kk_srv) as kk_addr:
            notify_client = SignedWebhookAdapter(
                f"https://{kk_addr}/v1/notification", "room77", cafile=ca_path, secret=TEST_SECRET, device="android1"
            )
            notif_payload = {"target": "room77", "reply_to": "act01", "text": "숙제 문의드립니다"}
            notif_ack = notify_client.request(notif_payload, digest(notif_payload))

            bridge = KakaoCompanionBridge(
                f"https://{kk_addr}/v1/reply", "room77", cafile=ca_path, secret=TEST_SECRET, device="android1"
            )
            out_kk = Outbound(l4, {"channel.kakao": bridge}, TEST_KEY)
            e_kk = out_kk.propose(mid, env_kk, "c:kk", "channel.kakao", "kk-1", {"text": "301호에서 진행합니다", "reply_to": "act01"})
            r_kk = out_kk.execute(e_kk["id"], _seal_headless(out_kk, e_kk["id"]))

            # 동일 reply_to 재사용 차단
            e_kk2 = out_kk.propose(mid, env_kk, "c:kk", "channel.kakao", "kk-2", {"text": "중복 답장", "reply_to": "act01"})
            r_kk2 = out_kk.execute(e_kk2["id"], _seal_headless(out_kk, e_kk2["id"]))

        # 평문 HTTP 서버에서 만료 타임스탬프·위조 서명·재전송 403 검증
        replay_hits: list = []
        rep_srv = signed_server(
            ("127.0.0.1", 0), root / "rep.db", "android1", TEST_SECRET, {"/hook": lambda d: replay_hits.append(d) or "accepted"}
        )
        with _run_server(rep_srv) as rep_addr:
            raw_b = canonical({"text": "ok"}).encode()
            nonce = secrets.token_hex(16)
            ts_now = str(int(time.time()))
            slot_k = digest("slot-rep")

            def _send_raw(ts_val: str, sig_secret: bytes) -> int:
                conn = HTTPConnection(rep_addr, timeout=2)
                hdrs = {
                    "Content-Type": "application/json",
                    "Idempotency-Key": slot_k,
                    "X-Kordel-Time": ts_val,
                    "X-Kordel-Device": "android1",
                    "X-Kordel-Nonce": nonce,
                    "X-Kordel-Signature": mac(sig_secret, "POST", "/hook", "android1", ts_val, nonce, slot_k, raw_b),
                }
                conn.request("POST", "/hook", raw_b, hdrs)
                resp = conn.getresponse()
                resp.read()
                conn.close()
                return resp.status

            st_old = _send_raw(str(int(ts_now) - 600), TEST_SECRET)
            st_bad_sig = _send_raw(ts_now, TEST_KEY)
            st_ok = _send_raw(ts_now, TEST_SECRET)
            st_replay = _send_raw(ts_now, TEST_SECRET)

        with patch("sallim_os.channels.handoff_clipboard", return_value="handoff") as mock_clip:
            out_clip = Outbound(l4, {"channel.handoff_clipboard": ClipboardHandoff("room77")}, TEST_KEY)
            e_cl = out_clip.propose(mid, env_kk, "c:kk", "channel.handoff_clipboard", "clip-1", {"text": "복사 인계"})
            r_cl = out_clip.execute(e_cl["id"], _seal_headless(out_clip, e_cl["id"]))
            clip_called = mock_clip.call_count == 1

        kt_file = ROOT_DIR / "android_companion" / "CompanionCore.kt"
        with l4.connect() as db:
            kk_grade = db.execute("SELECT grade FROM external_fact WHERE source = 'plugin:kakao'").fetchone()

        kk_ok = (
            notif_ack == "accepted"
            and kk_grade is not None
            and kk_grade[0] == 1
            and r_kk.get("ack") == "remote_input_submitted"
            and delivered_kakao == ["301호에서 진행합니다"]
            and r_kk2.get("state") == "uncertain"
            and (st_old, st_bad_sig, st_ok, st_replay) == (403, 403, 200, 403)
            and r_cl.get("ack") == "handoff"
            and clip_called
            and kt_file.is_file()
        )
        checks.append(
            (
                "Phase 3A 카카오톡 HMAC(KORDEL1) 보조기기 브리지 · 재전송 403 · ClipboardHandoff · CompanionCore.kt",
                kk_ok,
                f"reply={r_kk.get('ack')}, dup={r_kk2.get('state')}, hmac_codes={(st_old, st_bad_sig, st_ok, st_replay)}, kt={kt_file.is_file()}",
            )
        )

    passed = sum(1 for _, ok, _ in checks if ok)
    return {
        "suite": "12. Phase 3A 범용 MCP 플러그인 호스트 & 실발송 채널 · 카톡 HMAC 브리지",
        "passed": passed,
        "total": len(checks),
        "checks": checks,
    }


if __name__ == "__main__":
    r = run_suite_12()
    print(json.dumps(r, ensure_ascii=False, indent=2))
    raise SystemExit(0 if r["passed"] == r["total"] else 1)
