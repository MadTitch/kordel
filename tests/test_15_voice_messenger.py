"""졸업 시험 15: Phase 5 백그라운드 핸즈프리 음성 메신저 (`voice_messenger.py`) · 28번째 MCP 시스템콜 · 실 온디바이스 TTS→STT 확답 왕복."""

from __future__ import annotations

import concurrent.futures
import http.cookiejar
import json
import secrets
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from sallim_os.channels import CompanionActions, KakaoCompanionBridge, signed_server
from sallim_os.ledger import Ledger
from sallim_os.maru import MaruServer
from sallim_os.mcp_server import SallimMCPDispatcher
from sallim_os.native import native_tts
from sallim_os.voice_messenger import (
    HttpChannelBackgroundAdapter,
    KakaoCompanionBackgroundAdapter,
    KakaoDesktopBackgroundAdapter,
    KordelVoiceMessengerRelay,
    VoiceMessengerRefusal,
    extract_verbatim_body,
)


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


def run_suite_15() -> dict[str, Any]:
    checks: list[tuple[str, bool, str]] = []

    with tempfile.TemporaryDirectory(prefix="kordel-test-s15-") as tmpdir:
        tmp = Path(tmpdir).resolve()
        ledger = Ledger(tmp / "ledger.db")
        ledger.create_matter("m:vm", "리스본 출장 및 분기 정산")
        ledger.add_contact("c:jihoon", "박지훈", "카카오톡", "room_jihoon", status="verified", integ=3)
        env_id = ledger.create_envelope("m:vm", ["voice_messenger.send"], ["c:jihoon"], ["text"])

        # TTS 호출 기록 (비블로킹 온디바이스 스텁 + Check #6에서는 실제 native_tts/native_stt 사용)
        tts_spoken: list[str] = []

        def _capture_tts(text: str) -> dict[str, Any]:
            tts_spoken.append(text)
            return {"ok": True, "text": text, "on_device": True}

        # 실제 HMAC KORDEL1 안드로이드 보조기기 브리지 리스너 기동 (창 포커스 탈취 0%)
        secret = secrets.token_bytes(32)
        delivered_remote_inputs: list[str] = []
        pending_tokens: dict[str, tuple[str, float, Any]] = {
            "tok_reply_01": ("room_jihoon", 9999999999.0, lambda msg: delivered_remote_inputs.append(msg)),
            "tok_reply_02": ("room_jihoon", 9999999999.0, lambda msg: delivered_remote_inputs.append(msg)),
            "tok_reply_03": ("room_jihoon", 9999999999.0, lambda msg: delivered_remote_inputs.append(msg)),
        }
        companion_srv = signed_server(
            ("127.0.0.1", 0),
            tmp / "companion_consumed.db",
            "android_pixel_bg",
            secret,
            {"/v1/reply": CompanionActions(pending_tokens)},
        )
        comp_port = companion_srv.server_address[1]
        comp_thread = threading.Thread(target=companion_srv.serve_forever, daemon=True)
        comp_thread.start()

        try:
            relay = KordelVoiceMessengerRelay(
                tmp / "vm_state",
                ledger=ledger,
                read_mode="read_aloud",
                tts_fn=_capture_tts,
            )
            relay.register_adapter(
                "kakao_companion",
                KakaoCompanionBackgroundAdapter(
                    bridge_factory=lambda room: KakaoCompanionBridge(
                        url=f"http://127.0.0.1:{comp_port}/v1/reply",
                        target=room,
                        secret=secret,
                        device="android_pixel_bg",
                    )
                ),
            )
            slack_delivered: list[dict[str, Any]] = []
            relay.register_adapter(
                "slack",
                HttpChannelBackgroundAdapter(
                    channel="slack",
                    transport_fn=lambda p: (slack_delivered.append(p) or {"status": "ok"}),
                ),
            )

            # 데스크톱 어댑터 activate_app=True 원천 차단 검증
            focus_blocked = False
            try:
                KakaoDesktopBackgroundAdapter(activate_app=True)
            except VoiceMessengerRefusal as exc:
                focus_blocked = exc.code == "VOICE_WINDOW_FOCUS_FORBIDDEN"

            # ── 1. 카톡 보조기기 인바운드 알림 백그라운드 수신 → 온디바이스 TTS 낭독 & active_reply_target 자동 결속 ──
            relay.set_mode(read_mode="read_aloud", muted_rooms=["room_noisy_group"])
            muted_res = relay.ingest_incoming(
                channel="kakao_companion",
                room_id="room_noisy_group",
                sender="단체방",
                text="점심 메뉴 투표",
                reply_to="tok_muted",
                member_count=25,
            )
            in_res = relay.ingest_incoming(
                channel="kakao_companion",
                room_id="room_jihoon",
                sender="박지훈",
                text="공항 도착했어, 30분 뒤에 로비에서 보자.",
                reply_to="tok_reply_01",
                member_count=2,
                verified_room=True,
            )
            active_tgt = relay.reader.get_active_reply_target()
            c1_ok = (
                focus_blocked
                and muted_res["spoken"] is False
                and muted_res["skip_reason"] == "room_muted"
                and in_res["ok"] is True
                and in_res["window_activated"] is False
                and in_res["spoken"] is True
                and "박지훈" in str(in_res["spoken_text"])
                and "공항 도착했어" in str(in_res["spoken_text"])
                and active_tgt is not None
                and active_tgt["room_id"] == "room_jihoon"
                and active_tgt["reply_to"] == "tok_reply_01"
            )
            checks.append(
                (
                    "1. 카톡 보조기기 인바운드 백그라운드 수신(창 활성화 0건) · TTS 낭독 · active_reply_target 자동 결속",
                    c1_ok,
                    f"focus_blk={focus_blocked}, muted_skip={muted_res.get('skip_reason')}, target={active_tgt.get('room_id') if active_tgt else None}",
                )
            )

            # ── 2. verbatim 모드 말한 그대로 본문 추출 보존 vs 명령어 분리 정확도 ──
            ex1 = extract_verbatim_body("답장으로 지금 게이트 나왔어 10분 뒤에 도착해라고 그대로 보내줘", mode="verbatim")
            ex2 = extract_verbatim_body("박지훈 님 카톡에 저녁 식당 7시 30분으로 예약 완료했어!라고 보내", mode="verbatim")
            ex3 = extract_verbatim_body("그 사람한테 '확인했어, 바로 갈게~'라고 그대로 답장해줘", mode="verbatim")
            ex4 = extract_verbatim_body("슬랙에 릴리스 노트 검토 끝났어요라고 전송해줘", mode="verbatim")
            c2_ok = (
                ex1["exact_text"] == "지금 게이트 나왔어 10분 뒤에 도착해"
                and ex1["preserved_verbatim"] is True
                and ex2["exact_text"] == "저녁 식당 7시 30분으로 예약 완료했어!"
                and ex2["recipient_hint"] == "박지훈"
                and ex2["channel_hint"] == "kakao_companion"
                and ex3["exact_text"] == "확인했어, 바로 갈게~"
                and ex4["exact_text"] == "릴리스 노트 검토 끝났어요"
                and ex4["channel_hint"] == "slack"
            )
            checks.append(
                (
                    "2. verbatim 모드 말한 그대로 본문 보존 & 호출 명령 틀 정밀 분리",
                    c2_ok,
                    f"ex1={ex1['exact_text']!r}, ex2=({ex2['recipient_hint']}, {ex2['exact_text']!r})",
                )
            )

            # ── 3. 음성 복창 → 긍정 발화('응 보내') 1회 백그라운드 전송 + 6스레드 동시 경합/재사용 중복 발송 0건 ──
            prep = relay.prepare_reply(
                spoken_text="그 사람한테 지금 게이트 나왔어 10분 뒤에 로비에서 보자라고 그대로 보내줘",
                matter_id="m:vm",
                mode="verbatim",
            )
            ch_id = prep["challenge"]["challenge_id"]
            readback_ok = (
                prep["ok"] is True
                and prep["window_activated"] is False
                and "박지훈(카톡)에게 ‘지금 게이트 나왔어 10분 뒤에 로비에서 보자’라고 보낼까요?" == prep["challenge"]["readback_prompt"]
                and prep["challenge"]["readback_prompt"] in tts_spoken
            )

            def _try_confirm(_idx: int) -> tuple[bool, str]:
                try:
                    res = relay.confirm_reply(challenge_id=ch_id, spoken_answer="응 보내")
                    return True, f"sent:wseq={res.get('witness_seq')}"
                except VoiceMessengerRefusal as exc:
                    return False, exc.code

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                race_results = list(pool.map(_try_confirm, range(6)))

            successes = [r for r in race_results if r[0]]
            replayed_blocks = [r for r in race_results if not r[0] and r[1] == "VOICE_CONFIRM_REPLAYED"]
            # 재사용 1회 더 시도
            reuse_code = ""
            try:
                relay.confirm_reply(challenge_id=ch_id, spoken_answer="응 보내")
            except VoiceMessengerRefusal as exc:
                reuse_code = exc.code

            c3_ok = (
                readback_ok
                and len(successes) == 1
                and len(replayed_blocks) == 5
                and reuse_code == "VOICE_CONFIRM_REPLAYED"
                and len(delivered_remote_inputs) == 1
                and delivered_remote_inputs[0] == "지금 게이트 나왔어 10분 뒤에 로비에서 보자"
                and relay.gate.witness.count_claims() == 1
            )
            checks.append(
                (
                    "3. 음성 복창 → '응 보내' 백그라운드 1회 전송 + 6스레드 경합·재사용 중복 발송 0건",
                    c3_ok,
                    f"wins={len(successes)}/6, replayed={len(replayed_blocks)}, delivered={len(delivered_remote_inputs)}, witness={relay.gate.witness.count_claims()}",
                )
            )

            # ── 4. 복합 부정 발화('아니 보내지 마', '잠깐 취소해', '아니 다시 말할게') 100% 발송 차단 ──
            neg_utterances = ("아니 보내지 마", "잠깐 취소해", "아니 다시 말할게", "보내지 말고 취소")
            neg_blocked = 0
            before_deliv = len(delivered_remote_inputs)
            for idx, neg_utt in enumerate(neg_utterances):
                p_neg = relay.prepare_reply(
                    spoken_text=f"답장으로 테스트 문장 {idx}라고 그대로 보내줘",
                    matter_id="m:vm",
                    reply_to="tok_reply_02",
                )
                try:
                    relay.confirm_reply(challenge_id=p_neg["challenge"]["challenge_id"], spoken_answer=neg_utt)
                except VoiceMessengerRefusal as exc:
                    if exc.code == "VOICE_CONFIRM_CANCELLED":
                        neg_blocked += 1
            c4_ok = neg_blocked == len(neg_utterances) and len(delivered_remote_inputs) == before_deliv
            checks.append(
                (
                    "4. 복합 부정 발화('아니 보내지 마' 등 4종) 100% VOICE_CONFIRM_CANCELLED 차단 (오발송 0건)",
                    c4_ok,
                    f"cancelled={neg_blocked}/{len(neg_utterances)}, extra_sends={len(delivered_remote_inputs) - before_deliv}",
                )
            )

            # ── 5. 고위험(계좌·카드·OTP · 대규모 단체방 · 미검증 수신자) 음성 단독 발송 차단 → 본체 R3 도장 승격 ──
            high_risk_cases = [
                ("계좌번호", {"spoken_text": "답장으로 국민은행 123-456-789012 계좌로 50만원 송금해줘라고 그대로 보내줘", "reply_to": "tok_reply_02"}),
                ("카드번호", {"spoken_text": "답장으로 법인카드 번호 4532-1111-2222-3333 이야라고 그대로 보내줘", "reply_to": "tok_reply_02"}),
                ("OTP인증번호", {"spoken_text": "답장으로 방금 온 인증번호 OTP 839201 이야라고 그대로 보내줘", "reply_to": "tok_reply_02"}),
                ("대규모단체방", {"spoken_text": "답장으로 오늘 회의 3시로 옮겼습니다라고 그대로 보내줘", "room_id": "room_allhands", "recipient": "전사 공지방", "member_count": 42, "reply_to": "tok_group"}),
                ("미검증수신자", {"spoken_text": "답장으로 자료 확인 부탁드립니다라고 그대로 보내줘", "room_id": "room_unknown", "recipient": "외부 신규 담당자", "verified_room": False, "reply_to": "tok_unv"}),
            ]
            escalated = 0
            seal_ids: list[str] = []
            for _label, kw in high_risk_cases:
                try:
                    relay.prepare_reply(matter_id="m:vm", contact_id="c:jihoon", envelope_id=env_id, **kw)
                except VoiceMessengerRefusal as exc:
                    if exc.code == "VOICE_HIGH_RISK_REQUIRES_SEAL" and exc.context.get("requires_seal") is True:
                        eff = exc.context.get("seal_effect") or {}
                        if eff.get("cls") == "R3" and eff.get("state") == "draft":
                            escalated += 1
                            seal_ids.append(str(eff.get("effect_id") or ""))
            c5_ok = (
                escalated == len(high_risk_cases)
                and len(delivered_remote_inputs) == before_deliv
                and len(relay.gate.list_seal_drafts()) >= len(high_risk_cases)
            )
            checks.append(
                (
                    "5. 계좌/카드/OTP · 대규모 단체방 · 미검증 수신자 VOICE_HIGH_RISK_REQUIRES_SEAL 차단 & R3 도장 자동 승격",
                    c5_ok,
                    f"escalated={escalated}/{len(high_risk_cases)}, seal_drafts={len(relay.gate.list_seal_drafts())}",
                )
            )

            # ── 6. 실제 macOS 온디바이스 한국어 TTS → STT 왕복 ('응 보내줘') + 28번째 MCP + 마루 HTTP API 통합 ──
            wav_path = tmp / "confirm_yes_send.caf"
            tts_real = native_tts("응 보내줘", out_path=wav_path, play=False)
            p_e2e = relay.prepare_reply(
                spoken_text="그 사람한테 리스본 호텔 체크인 완료했어라고 그대로 보내줘",
                matter_id="m:vm",
                reply_to="tok_reply_03",
            )
            e2e_res = relay.confirm_reply(
                challenge_id=p_e2e["challenge"]["challenge_id"],
                audio_path=wav_path,
            )

            # 28번째 MCP 시스템콜(kordel_voice_messenger) 호출 확인
            disp = SallimMCPDispatcher(ledger)
            mcp_st = disp.call_tool("kordel_voice_messenger", {"action": "status"})
            mcp_in = disp.call_tool(
                "kordel_voice_messenger",
                {
                    "action": "ingest_incoming",
                    "channel": "slack",
                    "room_id": "room_release",
                    "sender": "이서연",
                    "text": "v2.4 빌드 통과했습니다.",
                },
            )

            # 마루 HTTP /api/voice-messenger/* 엔드포인트 왕복 확인
            maru = MaruServer(ledger, matter_id="m:vm", port=0, voice_messenger=relay)
            maru.start(background=True)
            try:
                op = urllib.request.build_opener()
                hdr = {"X-Kordel-Token": maru.session_token, "X-Kordel-CSRF": maru.csrf_token}
                st_code, st_body = _http_json(op, f"{maru.base_url}/api/voice-messenger/status", headers=hdr)
                md_code, md_body = _http_json(
                    op,
                    f"{maru.base_url}/api/voice-messenger/mode",
                    method="POST",
                    body={"read_mode": "announce_sender"},
                    headers=hdr,
                )
            finally:
                maru.stop()

            c6_ok = (
                tts_real.get("ok") is True
                and wav_path.exists()
                and e2e_res.get("ok") is True
                and e2e_res.get("sent") is True
                and e2e_res.get("transcribed_from_audio") is True
                and delivered_remote_inputs[-1] == "리스본 호텔 체크인 완료했어"
                and mcp_st.get("ok") is True
                and mcp_in.get("ok") is True
                and st_code == 200
                and md_code == 200
                and md_body.get("policy", {}).get("read_mode") == "announce_sender"
            )
            checks.append(
                (
                    "6. 실제 macOS 온디바이스 TTS→STT('응 보내줘') 종단간 전송 + 28번째 MCP + 마루 HTTP API 통합",
                    c6_ok,
                    f"stt={e2e_res.get('spoken_answer')!r}, delivered={len(delivered_remote_inputs)}, mcp_ok={mcp_st.get('ok')}, http=({st_code},{md_code})",
                )
            )
        finally:
            companion_srv.shutdown()
            companion_srv.server_close()

    passed = sum(1 for _, ok, _ in checks if ok)
    return {
        "suite": "15. Phase 5 백그라운드 핸즈프리 음성 메신저 (verbatim · 복창 확답 · R3 승격 · TTS→STT)",
        "passed": passed,
        "total": len(checks),
        "checks": checks,
    }


if __name__ == "__main__":
    r = run_suite_15()
    for name, ok, detail in r["checks"]:
        print(f"{'PASS' if ok else 'FAIL'} | {name} | {detail}")
    raise SystemExit(0 if r["passed"] == r["total"] else 1)
