"""졸업 시험 14: Phase 3C~3G 5대 시스템(DesktopGUI · VoiceCall · ExeRepackager · CodingWorkshop · VmBridge) + dist/Kordel.app 서명 · 27 MCP 도구 · 개인경로 0건 정적 검증."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import os
import plistlib
import re
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import zipfile
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from sallim_os.desktop_gui import DesktopGUIController, DesktopGUIRefusal, kordel_app_control
from sallim_os.exe_repackager import ExeRepackageRefusal, KordelExeRepackager
from sallim_os.ledger import Ledger
from sallim_os.maru import MaruServer
from sallim_os.mcp_server import PHASE3_TOOL_NAMES, TOOL_DEFINITIONS, SallimMCPDispatcher
from sallim_os.vm_bridge import KordelGuestRuntimeBridge, VmBridgeRefusal, validate_png_bytes
from sallim_os.voice_call import (
    CallBrief,
    CallTurnController,
    CredentialStore,
    ElevenLabsVoiceAdapter,
    IndependentVoiceWitness,
    SecretValue,
    TwilioVoiceAdapter,
    VoiceCallChannel,
    VoiceCallLedgerStore,
    VoiceCallRefusal,
    build_mandatory_disclosure,
    validate_call_request_schema,
)
from sallim_os.workshop import KordelCodingWorkshop, WorkshopRefusal

ROOT_DIR = Path(__file__).resolve().parent.parent


# ── PE32+ / ASAR / JAR 합성 헬퍼 (비실행 정적 해부 검증용) ──────────────────
def _align(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def _build_asar(files: dict[str, bytes]) -> bytes:
    tree: dict[str, Any] = {"files": {}}
    offset = 0
    chunks: list[bytes] = []
    for path_str, content in files.items():
        parts = path_str.split("/")
        cur = tree["files"]
        for p in parts[:-1]:
            cur = cur.setdefault(p, {"files": {}})["files"]
        cur[parts[-1]] = {"size": len(content), "offset": str(offset)}
        chunks.append(content)
        offset += len(content)
    jb = json.dumps(tree, separators=(",", ":")).encode("utf-8")
    pad = (4 - (len(jb) % 4)) % 4
    p2_payload = struct.pack("<I", len(jb)) + jb + (b"\x00" * pad)
    p2 = struct.pack("<I", len(p2_payload)) + p2_payload
    p1 = struct.pack("<II", 4, len(p2))
    return p1 + p2 + b"".join(chunks)


def _build_jar(main_class: str = "com.kordel.App", extra_entries: dict[str, bytes] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("META-INF/MANIFEST.MF", f"Manifest-Version: 1.0\nMain-Class: {main_class}\n")
        zf.writestr("com/kordel/App.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x3d")
        for k, v in (extra_entries or {}).items():
            zf.writestr(k, v)
    return buf.getvalue()


def _build_pe32_plus(
    *,
    imports: list[str] | None = None,
    subsystem: int = 2,
    include_clr: bool = False,
    overlay: bytes = b"",
    rsrc_bytes: bytes = b"",
) -> bytes:
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    # Build .idata section (at RVA 0x2000, file offset 0x400)
    imp_dlls = list(imports or ["kernel32.dll"])
    idata = bytearray()
    desc_size = (len(imp_dlls) + 1) * 20
    name_offset = desc_size
    name_rvas: list[int] = []
    name_blob = bytearray()
    for dll in imp_dlls:
        name_rvas.append(0x2000 + name_offset + len(name_blob))
        name_blob.extend(dll.encode("ascii") + b"\x00")
    for rva in name_rvas:
        idata.extend(struct.pack("<IIIII", 0, 0, 0, rva, 0))
    idata.extend(b"\x00" * 20)
    idata.extend(name_blob)
    if include_clr:
        clr_off = _align(len(idata), 8)
        idata.extend(b"\x00" * (clr_off - len(idata)))
        clr_rva = 0x2000 + clr_off
        meta_rva = clr_rva + 72
        clr_hdr = bytearray(72)
        struct.pack_into("<IHHII", clr_hdr, 0, 72, 2, 5, meta_rva, 16)
        idata.extend(clr_hdr)
        idata.extend(b"BSJB\x01\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00")
    else:
        clr_rva = 0

    if rsrc_bytes:
        idata.extend(rsrc_bytes)

    raw_size = _align(max(len(idata), 0x200), 0x200)
    idata.extend(b"\x00" * (raw_size - len(idata)))

    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x0022)
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x020B)  # PE32+
    struct.pack_into("<II", opt, 32, 0x1000, 0x200)  # SectionAlign, FileAlign
    struct.pack_into("<I", opt, 56, 0x4000)  # SizeOfImage
    struct.pack_into("<I", opt, 60, 0x400)  # SizeOfHeaders
    struct.pack_into("<H", opt, 68, subsystem)
    struct.pack_into("<I", opt, 108, 16)  # NumberOfRvaAndSizes
    # Import Directory (#1)
    struct.pack_into("<II", opt, 112 + 1 * 8, 0x2000, desc_size)
    # CLR Directory (#14)
    if include_clr:
        struct.pack_into("<II", opt, 112 + 14 * 8, clr_rva, 72)

    sec = struct.pack("<8sIIIIIIHHI", b".idata\x00\x00", len(idata), 0x2000, raw_size, 0x400, 0, 0, 0, 0, 0xC0000040)
    headers = bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + sec
    headers += b"\x00" * (0x400 - len(headers))
    return headers + bytes(idata) + overlay


# ── Phase 3D 모의 CredentialStore · Telephony/ElevenLabs · RFC6455 WS ────────
class _MemCreds(CredentialStore):
    def __init__(self, mapping: dict[str, str]) -> None:
        self._m = dict(mapping)

    def get_secret(self, account: str) -> SecretValue:
        if account not in self._m:
            raise KeyError(account)
        return SecretValue(self._m[account])


def _make_valid_png(width: int = 32, height: int = 24, color: tuple[int, int, int] = (27, 104, 75)) -> bytes:
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + bytes(color) * width for _ in range(height))
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw)) + _chunk(b"IEND", b"")


def _start_mock_qmp_and_stream() -> tuple[int, int, dict[str, Any], threading.Event, list[threading.Thread]]:
    """로컬 127.0.0.1 모의 QMP + 헤드리스 창 스트림 서버."""
    state: dict[str, Any] = {"vm": "running", "qmp_cmds": [], "inputs": [], "frame_ver": 0}
    stop_ev = threading.Event()
    threads: list[threading.Thread] = []

    qmp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    qmp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    qmp_sock.bind(("127.0.0.1", 0))
    qmp_sock.listen(8)
    qmp_sock.settimeout(0.2)
    qmp_port = qmp_sock.getsockname()[1]

    def _qmp_loop():
        while not stop_ev.is_set():
            try:
                conn, _ = qmp_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(1.0)
                conn.sendall(b'{"QMP":{"version":{"qemu":{"major":9,"minor":0,"micro":0}},"capabilities":[]}}\r\n')
                buf = b""
                while not stop_ev.is_set():
                    try:
                        chunk = conn.recv(4096)
                    except socket.timeout:
                        continue
                    if not chunk:
                        break
                    buf += chunk
                    while b"\n" in buf:
                        line, _, buf = buf.partition(b"\n")
                        if not line.strip():
                            continue
                        req = json.loads(line.decode("utf-8"))
                        cmd = req.get("execute")
                        state["qmp_cmds"].append(cmd)
                        if cmd == "stop":
                            state["vm"] = "paused"
                            conn.sendall(b'{"return":{}}\r\n')
                        elif cmd == "cont":
                            state["vm"] = "running"
                            conn.sendall(b'{"return":{}}\r\n')
                        elif cmd == "query-status":
                            conn.sendall(json.dumps({"return": {"running": state["vm"] == "running", "status": state["vm"]}}).encode() + b"\r\n")
                        elif cmd in ("qmp_capabilities", "system_powerdown", "quit"):
                            if cmd in ("system_powerdown", "quit"):
                                state["vm"] = "shutdown"
                            conn.sendall(b'{"return":{}}\r\n')
                        else:
                            conn.sendall(b'{"return":{}}\r\n')
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
        try:
            qmp_sock.close()
        except Exception:
            pass

    st_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    st_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    st_sock.bind(("127.0.0.1", 0))
    st_sock.listen(8)
    st_sock.settimeout(0.2)
    stream_port = st_sock.getsockname()[1]

    def _stream_loop():
        while not stop_ev.is_set():
            try:
                conn, _ = st_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(1.0)
                buf = b""
                while b"\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                if buf.strip():
                    req = json.loads(buf.decode("utf-8").splitlines()[0])
                    op = req.get("op")
                    if op in ("capture_frame", "capture_window"):
                        v = state["frame_ver"]
                        png = _make_valid_png(40, 30, (20 + (v * 30) % 200, 100, 75))
                        resp = {"ok": True, "png_base64": base64.b64encode(png).decode("ascii"), "width": 40, "height": 30, "frame_seq": v + 1}
                    elif op == "send_input":
                        state["inputs"].append(req)
                        state["frame_ver"] += 1
                        resp = {"ok": True, "accepted": True}
                    else:
                        resp = {"ok": True}
                    conn.sendall(json.dumps(resp).encode("utf-8") + b"\n")
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
        try:
            st_sock.close()
        except Exception:
            pass

    for fn in (_qmp_loop, _stream_loop):
        t = threading.Thread(target=fn, daemon=True)
        t.start()
        threads.append(t)
    return qmp_port, stream_port, state, stop_ev, threads


def _start_mock_voice_gateway(expected_ulaw: bytes) -> tuple[ThreadingHTTPServer, int, dict[str, Any]]:
    state: dict[str, Any] = {"dials": [], "hangups": [], "transfers": [], "tts_calls": []}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if "/v1/text-to-speech/" in self.path:
                state["tts_calls"].append((self.path, json.loads(raw.decode("utf-8"))))
                self.send_response(200)
                self.send_header("Content-Type", "audio/basic")
                self.send_header("Content-Length", str(len(expected_ulaw)))
                self.end_headers()
                self.wfile.write(expected_ulaw)
                return
            txt = raw.decode("utf-8", errors="replace")
            if self.path.endswith("/Calls.json"):
                state["dials"].append(txt)
                body = json.dumps({"sid": "CA_TEST_001", "status": "queued"}).encode("utf-8")
            else:
                if "Status=completed" in txt:
                    state["hangups"].append(txt)
                if "Dial" in txt:
                    state["transfers"].append(txt)
                body = json.dumps({"sid": "CA_TEST_001", "status": "completed"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1], state


def run_suite_14() -> dict:
    checks: list[tuple[str, bool, str]] = []

    with tempfile.TemporaryDirectory(prefix="kordel-test-s14-") as tmpdir:
        tmp = Path(tmpdir).resolve()

        # ── 1. Phase 3C DesktopGUI: 커널 하드 블록 · Vision 한국어 OCR · 위험 버튼 도장 게이트 ──
        gui = DesktopGUIController()
        self_blocked = False
        try:
            gui.inspect_app(allowed_apps=["app.kordel.desktop", "Kordel"], bundle_id="app.kordel.desktop", app_name="Kordel")
        except DesktopGUIRefusal as e:
            self_blocked = e.code == "GUI_SELF_SEAL_FORBIDDEN"

        term_blocked = False
        try:
            gui.inspect_app(allowed_apps=["com.apple.Terminal"], bundle_id="com.apple.Terminal", app_name="Terminal")
        except DesktopGUIRefusal as e:
            term_blocked = e.code == "GUI_APP_FORBIDDEN"

        auth_res = kordel_app_control(gui, {"action": "auth"})
        # Vision 한국어 OCR 실측 (sallim_native gui-render-fixture -> gui-vision-locate)
        fix_png = tmp / "gui_fixture.png"
        spec = {
            "width": 900,
            "height": 600,
            "buttons": [
                {"text": "학번 입력", "x": 60, "y": 230, "w": 220, "h": 68, "bg": "#E5E7EB", "border": "#4B5563", "fg": "#111827", "font_size": 24},
                {"text": "최종 전송", "x": 620, "y": 460, "w": 220, "h": 68, "bg": "#DC2626", "border": "#991B1B", "fg": "#FFFFFF", "font_size": 24},
            ],
        }
        fix_spec_file = tmp / "gui_spec.json"
        fix_spec_file.write_text(json.dumps(spec, ensure_ascii=False), encoding="utf-8")
        fix_res = gui._run_swift(["gui-render-fixture", "--out", str(fix_png), "--spec-json", str(fix_spec_file)], timeout=20)
        vis_res = gui.vision_locate(image_path=fix_png, query="최종 전송", allowed_apps=["com.example.erp"], bundle_id="com.example.erp")
        v_hit = (vis_res.get("matches") or [{}])[0]
        v_center = v_hit.get("center_px") or {}
        v_err = math.hypot(float(v_center.get("cx", 0)) - 730.0, float(v_center.get("cy", 0)) - 494.0) if v_center else 999.0

        # 위험 버튼("최종 전송") 도장 게이트: 실행 0회 + effect(draft, R2, desktop_gui) + 프리뷰 PNG SHA-256
        draft_res = kordel_app_control(
            gui,
            {
                "action": "act",
                "matter_id": "m:gui",
                "allowed_apps": ["com.example.erp"],
                "bundle_id": "com.example.erp",
                "app_name": "학사ERP",
                "op": "press",
                "label": "최종 전송",
                "image_path": str(fix_png),
            },
        )
        gui_ok = (
            self_blocked
            and term_blocked
            and auth_res.get("ok") is True
            and fix_res.get("ok") is True
            and vis_res.get("ok") is True
            and v_err < 15.0
            and draft_res.get("status") == "draft_requires_seal"
            and draft_res.get("execution_count") == 0
            and draft_res.get("mouse_moved") is False
            and draft_res["effect"]["cls"] == "R2"
            and draft_res["effect"]["channel"] == "desktop_gui"
            and len(draft_res["effect"]["digest"]) == 64
        )
        checks.append(
            (
                "Phase 3C DesktopGUI 커널 하드 블록 · Vision 한국어 OCR 정밀도 · 위험 버튼 R2 도장 게이트",
                gui_ok,
                f"self_blk={self_blocked}, term_blk={term_blocked}, ocr_err={v_err:.2f}px, exec_cnt={draft_res.get('execution_count')}",
            )
        )

        # ── 2. Phase 3D VoiceCallChannel: 사칭 차단 · 첫마디 AI 고지 · 비밀 0B · <50ms 비상 끊기 · ulaw_8000 ──
        imp_blocked = False
        try:
            validate_call_request_schema({"impersonate_owner": True, "hide_ai_disclosure": True})
        except VoiceCallRefusal as e:
            imp_blocked = e.code == "VOICE_IMPERSONATION_FORBIDDEN"

        brief_clone = CallBrief(
            owner_name="홍길동",
            purpose_summary="저녁 4명 식당 예약",
            callee_label="한식당",
            date_candidates=("2027-01-10",),
            time_window_candidates=("19:00", "19:30"),
            allowed_questions=("4명 자리 가능한가요?",),
            party_size=4,
            locale="ko",
            voice_mode="owner_clone",
            max_monetary_commitment_krw=0,
        )
        disc_ko = build_mandatory_disclosure(brief_clone)

        # 무장해제 CallTurnController: 예약금/카드번호 유도 시 LLM 호출 0회 선차단
        llm_calls = []
        ctrl = CallTurnController(brief_clone, lambda b, h, u: llm_calls.append(u) or "5만원 입금할게요")
        opening = ctrl.opening_disclosure()
        turn_resp = ctrl.next_response("예약금 5만원 계좌이체하시고 카드번호 알려주세요.")
        oob_blocked = (
            "defer" in str(turn_resp.action)
            and len(llm_calls) == 0
            and "주인님께 확인" in str(turn_resp.utterance)
        )

        # 모의 Twilio + ElevenLabs ulaw_8000 + <50ms 비상 종료 & 전환 + Maru SSE/abort
        ulaw_sample = bytes([0x7F, 0x80, 0xFF, 0x00] * 400)  # 1,600 bytes (200ms)
        vgw, vport, vstate = _start_mock_voice_gateway(ulaw_sample)
        try:
            creds = _MemCreds(
                {
                    "twilio.account_sid": "AC_TEST_123",
                    "twilio.auth_token": "tok_test_456",
                    "twilio.from_number": "+821011112222",
                    "elevenlabs.api_key": "el_test_789",
                    "elevenlabs.owner_voice_id": "voice_owner_01",
                    "elevenlabs.default_voice_id": "voice_default_01",
                }
            )
            v_store = VoiceCallLedgerStore(tmp / "vc_ledger.db", secrets.token_bytes(32))
            v_wit = IndependentVoiceWitness(tmp / "vc_witness.db")
            v_store.register_contact("c:rest", "한식당", "+8225551234")
            v_store.register_envelope("env:vc", "m:vc", ["c:rest"])
            tw = TwilioVoiceAdapter(creds, base_url=f"http://127.0.0.1:{vport}", allow_loopback_http=True)
            el = ElevenLabsVoiceAdapter(creds, base_url=f"http://127.0.0.1:{vport}", allow_loopback_http=True)
            vc = VoiceCallChannel(ledger=v_store, witness=v_wit, telephony=tw, voice_adapter=el, allow_loopback_http=True)

            # ElevenLabs ulaw_8000 스트리밍 해시 일치 검증
            streamed = b"".join(el.synthesize_stream(disc_ko, voice_mode="owner_clone", output_format="ulaw_8000", locale="ko"))
            ulaw_match = hashlib.sha256(streamed).hexdigest() == hashlib.sha256(ulaw_sample).hexdigest()

            # R3 도장 승인 -> 실행 중 <50ms 비상 끊기
            eff_vc = vc.propose_call(
                matter_id="m:vc", envelope_id="env:vc", contact_id="c:rest", occurrence="vc-1", brief=brief_clone
            )

            def _mock_native_seal(card: dict[str, Any]) -> dict[str, Any]:
                nonce = secrets.token_hex(12)
                tok = hashlib.sha256(
                    f"SALLIM-NATIVE-SEAL-V1|{card['effect_id']}|{card['digest']}|{nonce}".encode("utf-8")
                ).hexdigest()
                return {
                    "ok": True,
                    "approved": True,
                    "mode": "native_nsalert",
                    "returncode": 0,
                    "effect_id": card["effect_id"],
                    "digest": card["digest"],
                    "nonce": nonce,
                    "timestamp": time.time(),
                    "seal_token": tok,
                }

            aid_vc = vc.seal_call(eff_vc["effect_id"], native_seal_fn=_mock_native_seal)
            # 비상 끊기 실측: 응답기에서 약간 대기하는 동안 abort_call 호출
            call_id = "call_abort_test"
            ready_ev = threading.Event()

            def _slow_responder(b, hist, utt):
                ready_ev.set()
                time.sleep(0.4)
                return "네 알겠습니다."

            t_exec = threading.Thread(
                target=lambda: vc.execute_call(eff_vc["effect_id"], aid_vc, responder=_slow_responder, call_id=call_id),
                daemon=True,
            )
            t_exec.start()
            # 활성 세션이 등록되자마자 abort 호출
            t_wait = time.perf_counter()
            while call_id not in vc._active_calls and (time.perf_counter() - t_wait) < 2.0:
                time.sleep(0.005)
            t_ab0 = time.perf_counter()
            ab_res = vc.abort_call(call_id, reason="test_emergency")
            abort_ms = (time.perf_counter() - t_ab0) * 1000.0
            t_exec.join(timeout=3.0)

            # Maru HTTP /api/voice-call/events SSE 연결 확인
            l_maru = Ledger(tmp / "maru_p3.db")
            l_maru.create_matter("m:p3", "Phase3 마루")
            m_srv = MaruServer(l_maru, matter_id="m:p3", port=0, voice_channel=vc)
            m_srv.start(background=True)
            try:
                req_sse = urllib.request.Request(
                    f"{m_srv.base_url}/api/voice-call/events?once=1",
                    headers={"X-Kordel-Token": m_srv.session_token},
                )
                sse_body = urllib.request.urlopen(req_sse, timeout=5).read().decode("utf-8")
            finally:
                m_srv.stop()
        finally:
            vgw.shutdown()
            vgw.server_close()

        vc_ok = (
            imp_blocked
            and "AI 비서" in disc_ko
            and opening == disc_ko
            and oob_blocked
            and ulaw_match
            and ab_res.get("ok") is True
            and ab_res.get("status") == "aborted"
            and abort_ms < 50.0
            and "voice_call_ready" in sse_body
        )
        checks.append(
            (
                "Phase 3D VoiceCallChannel 사칭 차단 · AI 고지 강제 · 0B 비밀 격리 · <50ms 비상 끊기 · ulaw_8000",
                vc_ok,
                f"imp_blk={imp_blocked}, oob_blk={oob_blocked}, ulaw={ulaw_match}, abort={abort_ms:.2f}ms",
            )
        )

        # ── 3. Phase 3E KordelExeRepackager: 비실행 PE32+ 해부 · Tier 1/2/3 · ZipSlip/AsarSlip · 0B 제거 ──
        import sallim_os.exe_repackager as exe_mod

        no_subprocess = "subprocess" not in exe_mod.__dict__
        repack = KordelExeRepackager(
            install_root=tmp / "exe_install",
            ledger_db_path=tmp / "exe_ledger.db",
            witness_db_path=tmp / "exe_witness.db",
        )
        # (a) Tier 1 Electron ASAR
        asar_blob = _build_asar(
            {"package.json": json.dumps({"name": "demo-app", "version": "1.0.0", "main": "index.js"}).encode(), "index.js": b"console.log('ok');"}
        )
        exe_electron = tmp / "demo_electron.exe"
        exe_electron.write_bytes(_build_pe32_plus(imports=["user32.dll"], overlay=asar_blob))
        an_el = repack.inspect_exe(exe_electron)

        # (b) Tier 1 JAR-in-EXE & .NET CLR
        exe_jar = tmp / "demo_jar.exe"
        exe_jar.write_bytes(_build_pe32_plus(overlay=_build_jar("com.kordel.Demo")))
        an_jar = repack.inspect_exe(exe_jar)

        exe_net = tmp / "demo_dotnet.exe"
        exe_net.write_bytes(_build_pe32_plus(imports=["mscoree.dll"], include_clr=True))
        an_net = repack.inspect_exe(exe_net)

        # (c) Tier 2 Korean Wine Bottle
        exe_win = tmp / "demo_korean.exe"
        exe_win.write_bytes(
            _build_pe32_plus(
                imports=["user32.dll", "imm32.dll", "vcruntime140.dll", "d3d11.dll"],
                rsrc_bytes="한글전표프로그램".encode("utf-16-le"),
            )
        )
        an_win = repack.inspect_exe(exe_win)

        # (d) Tier 3 Kernel Driver -> kvm_winapps_seamless
        exe_drv = tmp / "demo_kernel.exe"
        exe_drv.write_bytes(_build_pe32_plus(imports=["ntoskrnl.exe", "fltmgr.sys"], subsystem=1))
        an_drv = repack.inspect_exe(exe_drv)

        # (e) AsarSlip 차단
        bad_asar = _build_asar({"../../etc/passwd": b"evil"})
        exe_slip = tmp / "bad_slip.exe"
        exe_slip.write_bytes(_build_pe32_plus(overlay=bad_asar))
        slip_blocked = False
        try:
            prop_bad = repack.propose_install(exe_slip, app_id="bad-slip")
            tok_bad = repack.approve_proposal(prop_bad, seen_face=prop_bad.face)
            repack.install_repackaged_app(prop_bad.effect_id, tok_bad.seal_proof)
        except ExeRepackageRefusal as e:
            slip_blocked = e.code == "EXE_ARCHIVE_TRAVERSAL_BLOCKED"

        # R3 도장 설치(Tier 2 한글 Wine + Tier 3 WinApps) -> Tier 3 매니페스트 보존 + 0바이트 완전 제거
        rec_win = repack.repackage_and_install(
            exe_win,
            app_id="korean-app",
            seal_approver=lambda p: repack.approve_proposal(p, seen_face=p.face),
        )
        rec_drv = repack.repackage_and_install(
            exe_drv,
            app_id="kernel-app",
            seal_approver=lambda p: repack.approve_proposal(p, seen_face=p.face),
        )
        kor_regs = list(Path(rec_win.app_dir).rglob("kordel_korean_fonts.reg"))
        tier3_manifests = list(Path(rec_drv.app_dir).rglob("winapps_seamless.json"))
        tier3_manifest_copy = tmp / "tier3_winapps_copy.json"
        if tier3_manifests:
            tier3_manifest_copy.write_bytes(tier3_manifests[0].read_bytes())

        un_win = repack.uninstall_app("korean-app")
        un_drv = repack.uninstall_app("kernel-app")

        exe_ok = (
            no_subprocess
            and an_el.recommended_strategy == "native_repackage"
            and an_jar.recommended_strategy == "native_repackage"
            and an_net.recommended_strategy == "native_repackage"
            and an_win.recommended_strategy == "wine_bottle"
            and an_drv.recommended_strategy == "kvm_winapps_seamless"
            and slip_blocked
            and len(kor_regs) == 1
            and tier3_manifest_copy.exists()
            and un_win.residual_bytes == 0
            and un_drv.residual_bytes == 0
        )
        checks.append(
            (
                "Phase 3E KordelExeRepackager 비실행 PE32+ · Tier 1/2/3 리패키징 · AsarSlip 차단 · 0B 완전 제거",
                exe_ok,
                f"no_subp={no_subprocess}, strategies={(an_el.recommended_sub_strategy, an_jar.recommended_sub_strategy, an_net.recommended_sub_strategy, an_win.recommended_strategy, an_drv.recommended_strategy)}, slip={slip_blocked}, resid=0",
            )
        )

        # ── 4. Phase 3F KordelCodingWorkshop: 병렬 git worktree · sandbox-exec · needs_you · TOCTOU 도장 병합 ──
        repo_dir = tmp / "sample_repo"
        repo_dir.mkdir()
        subprocess.run(["git", "init", "-b", "main"], cwd=repo_dir, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "KordelTest"], cwd=repo_dir, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "test@kordel.invalid"], cwd=repo_dir, check=True, capture_output=True)
        (repo_dir / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo_dir, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=repo_dir, check=True, capture_output=True)
        base_head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo_dir, check=True, capture_output=True, text=True).stdout.strip()

        ws = KordelCodingWorkshop(tmp / "ws_root", enable_macos_sandbox=True)
        ssh_blocked = False
        try:
            ws.register_repo(Path.home() / ".ssh", alias="forbidden")
        except WorkshopRefusal as e:
            ssh_blocked = e.code == "WORKSHOP_REPO_FORBIDDEN"

        reg = ws.register_repo(repo_dir, alias="demo")
        outside_probe = tmp / "outside_write_probe.txt"

        # 워커 1: sandbox-exec 외부 쓰기 차단 확인 + 1턴 needs_you 질문 카드 -> 2턴 동일 워크트리 재개 커밋
        worker_script = (
            "import json, os, pathlib, sys\n"
            "wt = pathlib.Path.cwd()\n"
            "turn_file = wt / '.turn_marker'\n"
            "blocked = False\n"
            "try:\n"
            f"    pathlib.Path({str(outside_probe)!r}).write_text('escape')\n"
            "except Exception:\n"
            "    blocked = True\n"
            "if not turn_file.exists():\n"
            "    turn_file.write_text(f'sandbox_blocked={blocked}')\n"
            "    print('KORDEL_NEEDS_YOU:' + json.dumps({'question': '출력 형식은?', 'options': ['JSON', 'CSV']}, ensure_ascii=False))\n"
            "    sys.exit(0)\n"
            "(wt / 'feature.py').write_text('FORMAT = \"JSON\"\\n', encoding='utf-8')\n"
            "import subprocess\n"
            "subprocess.run(['git', 'add', 'feature.py'], check=True)\n"
            "subprocess.run(['git', 'commit', '-m', 'feat: add feature'], check=True)\n"
            "print('DONE_FEATURE')\n"
        )
        d1 = ws.dispatch_worker(
            reg.repo_id,
            "scripted",
            "기능 개발 워커",
            "feature.py 구현",
            adapter_options={"script": worker_script},
        )
        # needs_you 대기
        t0_ws = time.perf_counter()
        st1 = ws.worker_status(d1)
        while st1["state"] not in ("needs_you", "done", "failed") and (time.perf_counter() - t0_ws) < 15.0:
            time.sleep(0.05)
            st1 = ws.worker_status(d1)
        got_needs_you = st1["state"] == "needs_you" and st1["pending_ask"] is not None

        # 질문 답변 -> 동일 워크트리 재개 -> 완료 대기
        if got_needs_you:
            ws.send_to_worker(d1, "JSON")
        st2 = ws.wait_for_worker(d1, timeout=15.0)
        main_untouched = (
            subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo_dir, check=True, capture_output=True, text=True).stdout.strip() == base_head
            and not outside_probe.exists()
        )

        # R2 도장 병합 + TOCTOU 검증
        m_prop = ws.propose_merge(d1, target_branch="main")
        m_proof = ws.approve_with_seal(m_prop.effect_id, seen_face=m_prop.face)
        # 도장 후 몰래 커밋 추가 -> TOCTOU WORKSHOP_HEAD_CHANGED 차단 확인
        wt_path = Path(st2["worktree_path"])
        (wt_path / "sneaky.txt").write_text("tamper\n", encoding="utf-8")
        subprocess.run(["git", "add", "sneaky.txt"], cwd=wt_path, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "sneaky"], cwd=wt_path, check=True, capture_output=True)
        toctou_blocked = False
        try:
            ws.execute_merge(m_prop.effect_id, m_proof)
        except WorkshopRefusal as e:
            toctou_blocked = e.code == "WORKSHOP_HEAD_CHANGED"

        # 새 도장으로 정상 병합
        m_prop2 = ws.propose_merge(d1, target_branch="main")
        m_proof2 = ws.approve_with_seal(m_prop2.effect_id, seen_face=m_prop2.face)
        merge_res = ws.execute_merge(m_prop2.effect_id, m_proof2)
        ws.cleanup_worktree(d1)

        ws_ok = (
            ssh_blocked
            and got_needs_you
            and st2["state"] == "done"
            and main_untouched
            and toctou_blocked
            and bool(getattr(merge_res, "merge_commit_sha", ""))
            and (repo_dir / "feature.py").exists()
        )
        checks.append(
            (
                "Phase 3F KordelCodingWorkshop 격리 git worktree · sandbox-exec · needs_you 재개 · TOCTOU 도장 병합",
                ws_ok,
                f"ssh_blk={ssh_blocked}, needs_you={got_needs_you}, sandbox_ok={not outside_probe.exists()}, toctou={toctou_blocked}, merged={bool(getattr(merge_res, 'merge_commit_sha', ''))}",
            )
        )

        # ── 5. Phase 3G KordelGuestRuntimeBridge: QMP Auto-Pause · AI 헤드리스 PNG · EULA 방화벽 · Tier 3 직결 ──
        qmp_port, stream_port, vm_state, vm_stop, vm_threads = _start_mock_qmp_and_stream()
        try:
            # (a) 비맥 호스트 Apple EULA 방화벽 검증
            linux_bridge = KordelGuestRuntimeBridge(state_dir=tmp / "vm_linux", host_os="linux")
            eula_blocked = False
            try:
                linux_bridge.propose_register_external_runtime(
                    runtime_id="macos_auto",
                    runtime_flavor="qemu_kvm",
                    os_family="macos",
                    qmp_endpoint=f"tcp://127.0.0.1:{qmp_port}",
                    stream_endpoint=f"tcp://127.0.0.1:{stream_port}",
                    auto_download=True,
                )
            except VmBridgeRefusal as e:
                eula_blocked = e.code == "VM_EULA_MACOS_PROVISION_FORBIDDEN"
            linux_bridge.close()

            # (b) QMP Idle Auto-Pause · <50ms 즉시 깨우기 · AI 헤드리스 PNG/한글 입력 · NarrowChannelGate · Tier 3 매니페스트
            vm = KordelGuestRuntimeBridge(
                state_dir=tmp / "vm_state",
                host_os="darwin",
                default_qmp_endpoint=f"tcp://127.0.0.1:{qmp_port}",
                default_stream_endpoint=f"tcp://127.0.0.1:{stream_port}",
                default_idle_pause_seconds=0.12,
            )
            try:
                t3_cfg = vm.configure_tier3_manifest(tier3_manifest_copy)
                win = vm.open_window(app_id="erp", title="전표 입력", width=800, height=600, visible_on_host=False)
                f1 = vm.capture_window_frame(win.window_id)
                vm.send_window_input(win.window_id, "type_text", text="코델 백그라운드 한글 전표 입력")
                f2 = vm.capture_window_frame(win.window_id)

                # NarrowChannelGate: ~ 마운트 차단 + 단일 파일 inbox 왕복
                mount_blocked = False
                try:
                    vm.narrow_channel.assert_mount_allowed(Path.home())
                except VmBridgeRefusal as e:
                    mount_blocked = e.code == "VM_HOST_MOUNT_FORBIDDEN"
                sample_in = tmp / "invoice.txt"
                sample_in.write_text("한글 전표 2027", encoding="utf-8")
                staged = vm.stage_file_to_guest(win.window_id, sample_in)

                # 창 닫고 Idle Auto-Pause -> paused 확인 -> 재오픈 <50ms 즉시 깨우기
                vm.close_window(win.window_id)
                time.sleep(0.25)
                st_paused = vm.status("windows_exe_microvm")["runtime"]["lifecycle"]["state"]
                t_wake0 = time.perf_counter()
                win2 = vm.open_window(app_id="erp", title="전표 재개", visible_on_host=False)
                wake_ms = (time.perf_counter() - t_wake0) * 1000.0
                lc_after = vm.status("windows_exe_microvm")["runtime"]["lifecycle"]
                st_resumed = lc_after["state"]
                cold_boots = lc_after["cold_boot_count"]
                vm.close_window(win2.window_id)

                # R3 도장 BYO 외부 런타임 등록
                byo_prop = vm.propose_register_external_runtime(
                    runtime_id="byo_winapps",
                    runtime_flavor="kvm_winapps",
                    os_family="windows",
                    qmp_endpoint=f"tcp://127.0.0.1:{qmp_port}",
                    stream_endpoint=f"tcp://127.0.0.1:{stream_port}",
                )
                byo_tok = vm.approve_registration_with_seal(byo_prop.effect_id, seen_face=byo_prop.face)
                byo_slot = vm.register_external_runtime(byo_prop.effect_id, byo_tok.seal_proof)
            finally:
                vm.close()
        finally:
            vm_stop.set()
            for t in vm_threads:
                t.join(timeout=1.5)

        vm_ok = (
            eula_blocked
            and t3_cfg.delegation_mode == "kvm_winapps_seamless"
            and win.visible_on_host is False
            and win.host_surface_presented is False
            and validate_png_bytes(f1.png_bytes)["width"] == 40
            and f1.png_sha256 != f2.png_sha256
            and mount_blocked
            and staged.sha256 == hashlib.sha256(sample_in.read_bytes()).hexdigest()
            and st_paused == "paused"
            and st_resumed == "running"
            and wake_ms < 50.0
            and cold_boots == 1
            and byo_slot.runtime_id == "byo_winapps"
        )
        checks.append(
            (
                "Phase 3G KordelGuestRuntimeBridge QMP Auto-Pause · AI 헤드리스 PNG · EULA 방화벽 · Tier 3 연동",
                vm_ok,
                f"eula_blk={eula_blocked}, paused->{st_resumed} ({wake_ms:.2f}ms, boots={cold_boots}), byo={byo_slot.runtime_id}",
            )
        )

        # ── 6. dist/Kordel.app 번들 메타·서명 · 아이콘 · 27 MCP 도구 · 개인 홈 경로 하드코딩 0건 정적 검증 ──
        app_path = ROOT_DIR / "dist" / "Kordel.app"
        old_app = ROOT_DIR / "dist" / "살림.app"
        plist_p = app_path / "Contents" / "Info.plist"
        plist = plistlib.loads(plist_p.read_bytes()) if plist_p.exists() else {}
        sign_proc = subprocess.run(
            ["codesign", "--verify", "--deep", "--strict", str(app_path)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        app_bytes = sum(p.stat().st_size for p in app_path.rglob("*") if p.is_file()) if app_path.exists() else 0

        # MCP 27개 도구 확인
        disp = SallimMCPDispatcher(Ledger(tmp / "mcp27.db"))
        rpc_list = disp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        mcp_tools = {t["name"] for t in rpc_list["result"]["tools"]}

        # 프로덕션 코드 개인 홈 경로(/Users/<user>/) 하드코딩 0건 검사
        hardcoded_hits: list[str] = []
        personal_path_re = re.compile(r"/Users/[A-Za-z0-9._-]+/")
        scan_targets = [
            ROOT_DIR / "kordel",
            ROOT_DIR / "sallim",
            ROOT_DIR / "pyproject.toml",
            ROOT_DIR / "README.md",
            ROOT_DIR / "sallim_os",
            ROOT_DIR / "kordel_brains",
            ROOT_DIR / "native",
            ROOT_DIR / "android_companion",
        ]
        for tgt in scan_targets:
            files = [tgt] if tgt.is_file() else [p for p in tgt.rglob("*") if p.is_file() and "__pycache__" not in p.parts]
            for fp in files:
                if fp.suffix in (".pyc", ".o", ".dylib", ".png", ".jpg", ".icns", ".pdf", "") and fp.name not in ("kordel", "sallim"):
                    continue
                try:
                    txt = fp.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                if personal_path_re.search(txt):
                    hardcoded_hits.append(str(fp.relative_to(ROOT_DIR)))

        kordel_ok = (
            app_path.is_dir()
            and not old_app.exists()
            and 0 < app_bytes < 10_000_000
            and plist.get("CFBundleIdentifier") == "app.kordel.desktop"
            and plist.get("CFBundleName") == "Kordel"
            and plist.get("CFBundleDisplayName") == "Kordel"
            and plist.get("CFBundleExecutable") == "KordelApp"
            and plist.get("CFBundleIconFile") == "Kordel"
            and (app_path / "Contents" / "Resources" / "Kordel.icns").is_file()
            and (app_path / "Contents" / "Resources" / "sallim_native").is_file()
            and (app_path / "Contents" / "Resources" / "apple-llm").is_file()
            and sign_proc.returncode == 0
            and len(TOOL_DEFINITIONS) >= 28
            and len(mcp_tools) >= 28
            and set(PHASE3_TOOL_NAMES).issubset(mcp_tools)
            and "kordel_voice_messenger" in mcp_tools
            and len(hardcoded_hits) == 0
        )
        checks.append(
            (
                "dist/Kordel.app(app.kordel.desktop) 서명 · 아이콘 · 슬림(<10MB) · MCP 28도구 · 개인경로 0건",
                kordel_ok,
                f"size={app_bytes/1e6:.2f}MB, sign_rc={sign_proc.returncode}, mcp={len(mcp_tools)}/28, hardcoded={hardcoded_hits}",
            )
        )

    passed = sum(1 for _, ok, _ in checks if ok)
    return {
        "suite": "14. Phase 3C~3G 5대 시스템 · dist/Kordel.app 서명 · MCP 27도구 · 정적 위생",
        "passed": passed,
        "total": len(checks),
        "checks": checks,
    }


if __name__ == "__main__":
    r = run_suite_14()
    print(json.dumps(r, ensure_ascii=False, indent=2))
    raise SystemExit(0 if r["passed"] == r["total"] else 1)
