"""졸업 시험 19: Kordel 통합 메신저 수신함 (`/messages`) — 5대 플랫폼 · 광고 격리 · 양방향 번역 · 본체 도장 CAS · 음성 브리핑 · 31번째 MCP."""

from __future__ import annotations

import concurrent.futures
import http.cookiejar
import json
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from sallim_os.ledger import Ledger
from sallim_os.lounge import detect_lang
from sallim_os.maru import MaruServer, seed_maru_demo
from sallim_os.mcp_server import SallimMCPDispatcher
from sallim_os.messenger_hub import (
    ALLOWED_PLATFORMS,
    KordelMessengerHub,
    PromoSpamClassifier,
    normalize_web_dm_dom,
)
from sallim_os.voice_messenger import KordelVoiceMessengerRelay


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def run_suite_19() -> dict:
    checks: list[tuple[str, bool, str]] = []

    with tempfile.TemporaryDirectory(prefix="kordel-test-s19-") as tmpdir:
        tmp = Path(tmpdir).resolve()
        db = tmp / "s19.db"
        ledger = Ledger(db)
        ledger.create_matter("m:msg", "통합 메신저 검증")

        spoken_log: list[str] = []

        def fake_tts(text: str) -> dict[str, Any]:
            spoken_log.append(text)
            return {"ok": True, "text": text, "on_device": True}

        voice_relay = KordelVoiceMessengerRelay(
            tmp / "voice_state",
            ledger=ledger,
            read_mode="announce_sender",
            tts_fn=fake_tts,
            play_audio=False,
        )

        sent_calls: list[dict[str, Any]] = []

        def _make_hook(plat: str):
            def _hook(payload: dict[str, Any]) -> dict[str, Any]:
                sent_calls.append({"platform": plat, **payload})
                return {"ok": True, "status": "delivered", "via": f"test:{plat}"}

            return _hook

        hub = KordelMessengerHub(
            ledger,
            voice_messenger=voice_relay,
            witness_db_path=tmp / "hub_witness.db",
            transport_hooks={p: _make_hook(p) for p in ALLOWED_PLATFORMS},
            seed_demo=True,
        )

        # ── 1. 5대 플랫폼 메시지 수집(로컬 브라우저 DOM 정규화 포함) & 통합 스레드 조회 ──
        ig_dom = """
        <div data-peer-name="Chloe Park" data-peer-handle="@chloe.design">
          <script>alert('xss')</script>
          <iframe src="https://ads.example.com/tracker"></iframe>
          <div class="dm-msg" data-direction="in" data-sender="Chloe Park" data-time="방금 전">
            Can we sync on the Figma design tokens tomorrow morning?
          </div>
        </div>
        """
        x_dom = """
        <div data-peer-name="Kenji Sato" data-peer-handle="@kenji_ui">
          <div data-testid="messageEntry" data-direction="in" data-sender="Kenji Sato" data-time="2분 전">
            こんにちは！来週の打ち合わせの日程を調整できますか？
          </div>
        </div>
        """
        norm_ig = normalize_web_dm_dom("instagram_dm", ig_dom)
        res_ig = hub.ingest_web_dm_dom("instagram_dm", ig_dom)
        res_x = hub.ingest_web_dm_dom("x_dm", x_dom)
        res_kk = hub.ingest_message(platform="kakaotalk", sender="이수진", text="오늘 오후 2시 커피 괜찮으세요?")
        res_sl = hub.ingest_message(
            platform="slack",
            sender="정민호",
            peer_name="#design-ops",
            text="아이콘 세트 PR 리뷰 완료했습니다.",
            is_group=True,
            member_count=8,
        )
        res_tg = hub.ingest_message(platform="telegram", sender="박서준", thread_id="thread:tg_seojun", text="비행기 체크인 링크도 보냈어!")

        inbox_all = hub.list_inbox(filter_key="all", lang="ko")
        present_platforms = {th["platform"] for th in inbox_all["threads"]}

        check1_ok = (
            norm_ig["stripped_unsafe_blocks"] >= 2
            and norm_ig["cloud_password_stored"] is False
            and norm_ig["local_first"] is True
            and all("alert(" not in m["text"] for m in norm_ig["messages"])
            and res_ig["ok"] is True
            and res_x["ok"] is True
            and res_kk["ok"] is True
            and res_sl["ok"] is True
            and res_tg["ok"] is True
            and present_platforms == set(ALLOWED_PLATFORMS)
            and inbox_all["local_first"] is True
            and inbox_all["cloud_password_stored"] is False
            and all(th["is_promo"] is False for th in inbox_all["threads"])
        )
        checks.append(
            (
                "5대 플랫폼(카카오톡·인스타DM·Slack·Telegram·X DM) 로컬 수집·DOM 정규화 & 통합 인박스 조회",
                check1_ok,
                f"platforms={sorted(present_platforms)}, stripped={norm_ig['stripped_unsafe_blocks']}, threads={len(inbox_all['threads'])}",
            )
        )

        # ── 2. 광고성 알림톡 · 스팸 DM 자동 격리 (`PromoSpamClassifier`) ──
        v_ad_kk = PromoSpamClassifier.classify(
            "(광고) 주말 한정 40% 할인 쿠폰 발급! 무료수신거부 080-555-0199",
            sender="쇼핑몰 알림톡",
            platform="kakaotalk",
        )
        v_scam_ig = PromoSpamClassifier.classify(
            "DM for paid promo! Get 10k free followers and crypto airdrop guaranteed return!",
            sender="promo_bot_99",
            platform="instagram_dm",
        )
        v_human = PromoSpamClassifier.classify(
            "시안 최종본 확인했어요! 오늘 오후 4시 미팅 장소만 확정해 주시면 됩니다.",
            sender="김도윤 · 디자인팀",
            platform="kakaotalk",
        )
        ing_ad = hub.ingest_message(
            platform="kakaotalk",
            sender="(광고) 메가 세일 알림톡",
            text="(광고) 오늘 자정 마감 특가 쿠폰 도착 · 무료수신거부 080-111-2222",
        )
        ing_scam = hub.ingest_message(
            platform="x_dm",
            sender="airdrop_official",
            text="Claim your crypto airdrop reward now! Guaranteed return.",
        )

        inbox_after_ad = hub.list_inbox(filter_key="all", lang="ko")
        inbox_unread = hub.list_inbox(filter_key="unread", lang="ko")
        inbox_promo = hub.list_inbox(filter_key="promo", lang="ko")

        all_ids = {th["id"] for th in inbox_after_ad["threads"]}
        unread_ids = {th["id"] for th in inbox_unread["threads"]}
        promo_ids = {th["id"] for th in inbox_promo["threads"]}

        check2_ok = (
            v_ad_kk["is_promo"] is True
            and v_scam_ig["is_promo"] is True
            and v_human["is_promo"] is False
            and ing_ad["is_promo"] is True
            and ing_scam["is_promo"] is True
            and ing_ad["thread_id"] not in all_ids
            and ing_scam["thread_id"] not in all_ids
            and ing_ad["thread_id"] not in unread_ids
            and ing_scam["thread_id"] not in unread_ids
            and ing_ad["thread_id"] in promo_ids
            and ing_scam["thread_id"] in promo_ids
            and inbox_promo["counts"]["promo"] >= 4
        )
        checks.append(
            (
                "광고성 알림톡((광고)·무료수신거부) & 인스타/X 스팸 DM 자동 격리 (메인 숨김 · 격리함 분리)",
                check2_ok,
                f"promo_total={inbox_promo['counts']['promo']}, ad_hidden={ing_ad['thread_id'] not in all_ids}",
            )
        )

        # ── 3. 외국어 DM 수신 양방향 자동 번역 (`ko` ↔ `en`, `ja → ko`) & 발신 답장 번역 프리뷰 ──
        maya_ko = hub.get_thread("thread:ig_maya", lang="ko")
        doyun_en = hub.get_thread("thread:kakao_doyun", lang="en")
        kenji_ko = hub.get_thread(res_x["thread_id"], lang="ko")

        maya_in_ko = [m for m in maya_ko["messages"] if m["direction"] == "in"]
        doyun_in_en = [m for m in doyun_en["messages"] if m["direction"] == "in"]
        kenji_in_ko = [m for m in kenji_ko["messages"] if m["direction"] == "in"]

        draft_ko_to_en = hub.translate_draft(
            thread_id="thread:ig_maya",
            text="화요일 오전 10시 좋습니다! 포트폴리오 자료 먼저 보내 주실 수 있나요?",
        )
        draft_en_to_ko = hub.translate_draft(
            thread_id="thread:kakao_doyun",
            text="Sounds great, let's meet tomorrow at 3 PM and review the final draft.",
        )

        check3_ok = (
            len(maya_in_ko) >= 3
            and all(m["translated"] is True and detect_lang(m["text"]) == "ko" and detect_lang(m["original_text"]) == "en" for m in maya_in_ko)
            and len(doyun_in_en) >= 2
            and all(m["translated"] is True and detect_lang(m["text"]) == "en" and detect_lang(m["original_text"]) == "ko" for m in doyun_in_en)
            and len(kenji_in_ko) >= 1
            and kenji_in_ko[0]["translated"] is True
            and detect_lang(kenji_in_ko[0]["text"]) == "ko"
            and draft_ko_to_en["ok"] is True
            and draft_ko_to_en["target_lang"] == "en"
            and draft_ko_to_en["changed"] is True
            and detect_lang(draft_ko_to_en["translated_text"]) == "en"
            and draft_en_to_ko["ok"] is True
            and draft_en_to_ko["target_lang"] == "ko"
            and draft_en_to_ko["changed"] is True
            and detect_lang(draft_en_to_ko["translated_text"]) == "ko"
        )
        checks.append(
            (
                "외국어 DM 수신 양방향 자동 번역(ko↔en·ja→ko·원문 보존) & 발신 답장 번역 프리뷰",
                check3_ok,
                f"maya_ko={maya_in_ko[-1]['text'][:26]}, draft_en={draft_ko_to_en['translated_text'][:32]}",
            )
        )

        # ── 4. 1:1 일반 답장 vs 단체방/금전/첨부/미확인 발신자 본체 도장 게이트 & 동시 6스레드 CAS 중복 0건 ──
        before_sent = len(sent_calls)

        # (a) 1:1 검증 답장: 즉시 전송 + 동일 client_msg_id 6스레드 동시 경합 시 정확히 1회만 전송!
        def _send_direct(_: int) -> dict[str, Any]:
            return hub.send_reply(
                thread_id="thread:kakao_doyun",
                text="오후 4시 3층 라운지 회의실로 확정할게요!",
                client_msg_id="idem-doyun-001",
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            direct_results = list(ex.map(_send_direct, range(6)))

        direct_sent_cnt = sum(1 for r in direct_results if r.get("sent") is True)
        direct_dup_cnt = sum(1 for r in direct_results if r.get("duplicate_blocked") is True)

        # (b) 단체방(Slack #product-release) 답장 → 즉시 전송 차단, 본체 도장 승격!
        grp_res = hub.send_reply(
            thread_id="thread:slack_release",
            text="오늘 17:00 배포로 확정합니다. 공지 올려 주세요!",
        )
        # (c) 1:1이라도 계좌·금액 문구 포함 → 본체 도장 승격!
        money_res = hub.send_reply(
            thread_id="thread:kakao_doyun",
            text="국민은행 계좌 123-456-789012로 350,000원 송금 부탁드려요.",
        )
        # (d) 1:1이라도 파일 첨부 포함 → 본체 도장 승격!
        att_res = hub.send_reply(
            thread_id="thread:kakao_doyun",
            text="최종 시안 파일 첨부했습니다.",
            attachments=["final_mockup_v3.pdf"],
        )
        # (e) 미확인 신규 발신자 → 본체 도장 승격!
        unver_ing = hub.ingest_message(
            platform="telegram",
            sender="신규문의자",
            text="안녕하세요, 제휴 관련 문의드립니다.",
            verified_contact=False,
        )
        unver_res = hub.send_reply(
            thread_id=unver_ing["thread_id"],
            text="안녕하세요, 어떤 내용인지 알려 주세요.",
        )

        # (f) 단체방 도장 승인 6스레드 동시 연타 → 정확히 1회만 발송(중복 발송 0건)!
        seal_id = grp_res["seal"]["seal_id"]
        seal_digest = grp_res["seal"]["digest"]
        wrong_digest_res = hub.approve_seal(seal_id=seal_id, digest="0" * 64)

        def _approve_once(_: int) -> dict[str, Any]:
            return hub.approve_seal(seal_id=seal_id, digest=seal_digest)

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            seal_results = list(ex.map(_approve_once, range(6)))

        seal_sent_cnt = sum(1 for r in seal_results if r.get("sent") is True)
        seal_dup_cnt = sum(1 for r in seal_results if r.get("duplicate_blocked") is True)
        total_new_sends = len(sent_calls) - before_sent

        check4_ok = (
            direct_sent_cnt == 1
            and direct_dup_cnt == 5
            and grp_res["requires_seal"] is True
            and grp_res["sent"] is False
            and "group_or_public_channel" in grp_res["safety"]["reasons"]
            and money_res["requires_seal"] is True
            and money_res["sent"] is False
            and "financial_or_sensitive_content" in money_res["safety"]["reasons"]
            and att_res["requires_seal"] is True
            and att_res["sent"] is False
            and "file_attachment" in att_res["safety"]["reasons"]
            and unver_res["requires_seal"] is True
            and unver_res["sent"] is False
            and "unverified_contact" in unver_res["safety"]["reasons"]
            and wrong_digest_res.get("error") == "SEAL_DIGEST_MISMATCH"
            and seal_sent_cnt == 1
            and seal_dup_cnt == 5
            and total_new_sends == 2  # 정확히 1:1 직접 1건 + 도장 승인 1건 = 2건 (중복 0건!)
        )
        checks.append(
            (
                "1:1 즉시 전송 vs 단체방·금전·첨부·미확인 본체 도장 승격 & 6스레드 CAS 중복 발송 0건",
                check4_ok,
                f"direct=({direct_sent_cnt} sent/{direct_dup_cnt} dup), seal=({seal_sent_cnt} sent/{seal_dup_cnt} dup), total_deliveries={total_new_sends}",
            )
        )

        # ── 5. `voice_messenger.py` 핸즈프리 음성 브리핑 직결 검증 ──
        spoken_before = len(spoken_log)
        brief = hub.voice_briefing(lang="ko")
        brief_thread = hub.voice_briefing(thread_id="thread:ig_maya", lang="ko")

        check5_ok = (
            brief["ok"] is True
            and brief["on_device"] is True
            and brief["window_activated"] is False
            and brief["voice_relay_spoken"] is True
            and brief["count"] >= 1
            and brief_thread["ok"] is True
            and "Maya Lin" in brief_thread["spoken_text"]
            and len(spoken_log) >= spoken_before + 2
        )
        checks.append(
            (
                "voice_messenger.py 핸즈프리 온디바이스 음성 브리핑 연동 (창 포커스 탈취 0%)",
                check5_ok,
                f"brief_count={brief['count']}, tts_calls={len(spoken_log) - spoken_before}",
            )
        )

        # ── 6. 31번째 MCP 시스템콜 (`kordel_messenger_hub`) + HTTP `/messages` & 사이드바 연동 ──
        disp = SallimMCPDispatcher(ledger)
        tools_res = disp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tool_names = [t["name"] for t in tools_res["result"]["tools"]]

        mcp_inbox = disp.call_tool("kordel_messenger_hub", {"action": "list_inbox", "lang": "en"})
        mcp_draft = disp.call_tool(
            "kordel_messenger_hub",
            {
                "action": "translate_draft",
                "thread_id": "thread:ig_maya",
                "text": "화요일 오전 10시 좋습니다! 포트폴리오 자료 먼저 보내 주실 수 있나요?",
            },
        )
        mcp_status = disp.call_tool("kordel_messenger_hub", {"action": "status"})

        seed_maru_demo(ledger, matter_id="m:msg_http", force=True)
        srv = MaruServer(ledger, matter_id="m:msg_http", port=0, mobile_bind_host="127.0.0.1", mobile_port=0)
        srv.start(background=True)
        try:
            op = _opener()
            main_html = op.open(srv.url, timeout=5).read().decode("utf-8")
            with op.open(f"{srv.base_url}/messages", timeout=5) as rm:
                msg_html = rm.read().decode("utf-8")
                msg_csp = rm.headers.get("Content-Security-Policy", "")
            api_state = json.loads(op.open(f"{srv.base_url}/api/state?matter_id=m:msg_http", timeout=5).read().decode("utf-8"))
            api_inbox_ko = json.loads(op.open(f"{srv.base_url}/api/messages?lang=ko", timeout=5).read().decode("utf-8"))
            api_inbox_en = json.loads(
                op.open(
                    urllib.request.Request(
                        f"{srv.base_url}/api/messages?lang=auto",
                        headers={"Accept-Language": "en-US,en;q=0.9"},
                    ),
                    timeout=5,
                ).read().decode("utf-8")
            )

            csrf_hdr = {"X-Kordel-CSRF": srv.csrf_token, "Content-Type": "application/json"}
            api_tr_draft = json.loads(
                op.open(
                    urllib.request.Request(
                        f"{srv.base_url}/api/messages/translate-draft",
                        data=json.dumps(
                            {
                                "thread_id": "thread:ig_maya",
                                "text": "화요일 오전 10시 좋습니다! 포트폴리오 자료 먼저 보내 주실 수 있나요?",
                            }
                        ).encode("utf-8"),
                        headers=csrf_hdr,
                        method="POST",
                    ),
                    timeout=5,
                ).read().decode("utf-8")
            )
            api_grp_seal = json.loads(
                op.open(
                    urllib.request.Request(
                        f"{srv.base_url}/api/messages/send",
                        data=json.dumps(
                            {
                                "thread_id": "thread:slack_release",
                                "text": "오늘 17:00 배포 확정합니다.",
                            }
                        ).encode("utf-8"),
                        headers=csrf_hdr,
                        method="POST",
                    ),
                    timeout=5,
                ).read().decode("utf-8")
            )
            api_brief = json.loads(
                op.open(
                    urllib.request.Request(
                        f"{srv.base_url}/api/messages/voice/briefing",
                        data=json.dumps({"lang": "ko"}).encode("utf-8"),
                        headers=csrf_hdr,
                        method="POST",
                    ),
                    timeout=5,
                ).read().decode("utf-8")
            )
        finally:
            srv.stop()

        check6_ok = (
            len(tool_names) == 31
            and "kordel_messenger_hub" in tool_names
            and mcp_inbox.get("ok") is True
            and mcp_inbox.get("target_lang") == "en"
            and mcp_draft.get("ok") is True
            and detect_lang(mcp_draft.get("translated_text", "")) == "en"
            and mcp_status.get("ok") is True
            and 'href="/messages"' in main_html
            and "messengerUnreadBadge" in main_html
            and "통합 메신저" in msg_html
            and "음성 브리핑" in msg_html
            and "자동 번역" in msg_html
            and "frame-ancestors 'none'" in msg_csp
            and int(api_state.get("messenger_unread_count", -1)) >= 0
            and api_inbox_ko.get("ok") is True
            and api_inbox_ko.get("target_lang") == "ko"
            and api_inbox_en.get("ok") is True
            and api_inbox_en.get("target_lang") == "en"
            and api_tr_draft.get("ok") is True
            and api_tr_draft.get("changed") is True
            and api_grp_seal.get("requires_seal") is True
            and api_brief.get("ok") is True
        )
        checks.append(
            (
                "31번째 MCP(`kordel_messenger_hub`) · HTTP `/messages` · `/api/messages/translate-draft` · 사이드바 연동",
                check6_ok,
                f"tools={len(tool_names)}, unread_badge={api_state.get('messenger_unread_count')}, seal_http={api_grp_seal.get('requires_seal')}",
            )
        )

    passed = sum(1 for _, ok, _ in checks if ok)
    return {
        "suite": "19. Kordel 통합 메신저 수신함 (`/messages` · 5대 플랫폼 · 광고 격리 · 양방향 번역 · 본체 도장 CAS · 음성 연동)",
        "passed": passed,
        "total": len(checks),
        "checks": checks,
    }


if __name__ == "__main__":
    r = run_suite_19()
    print(json.dumps(r, ensure_ascii=False, indent=2))
    raise SystemExit(0 if r["passed"] == r["total"] else 1)
