"""졸업 시험 2: 3중 결속 대문 & 30종 바꿔치기 / 프롬프트 인젝션 / 웹 단독 결재 우회 차단."""

from __future__ import annotations

import json
import tempfile
import urllib.error
import urllib.request
from dataclasses import replace
from pathlib import Path

from sallim_os.gate import (
    AddressBook,
    CASE_FIELDS,
    DecisionSpec,
    EffectSpec,
    JOB_FIELDS,
    PermitSpec,
    TextSpec,
    Val,
    evaluate_gate,
    job_digest,
)
from sallim_os.ledger import Ledger
from sallim_os.maru import MaruServer
from sallim_os.native import native_seal


def run_suite_2() -> dict:
    checks: list[tuple[str, bool, str]] = []
    F = frozenset
    ALL = F({("*", "*")})
    book = AddressBook(
        names=(("p:hana", "김하나"), ("p:hana2", "김하나"), ("p:hanah", "김한아")),
        alias=(("p:hana", "동료"), ("p:hana2", "학부모"), ("p:hanah", "거래처")),
        ways=(
            ("p:hana", "문자:010-0000-1234"),
            ("p:hana2", "문자:010-9999-1234"),
            ("p:hana", "메일:hana@example.com"),
        ),
        titles=(("m:work", "회의"), ("m:sat", "토요반")),
    )
    tel = Val("v:tel@3", "전화", 4, tags=F({"나"}), value="010-0000-7777")
    room = Val("c:room@1", "장소", 3, ALL, value="3층")
    base_eff = EffectSpec(
        id="e1",
        verb="sms.send",
        cls="R2",
        matter="m:work",
        to=F({"p:hana"}),
        via="문자:010-0000-1234",
        occ="2027-01-09",
        purpose="회의 안내",
        carried=(tel, room),
        text=TextSpec("", 4, body="세 시 회의는 3층입니다."),
        files=(("자료.pdf", "aa11" * 16),),
        until="오늘 18시",
        amount=0,
        epoch=1,
        salt="s0",
        to_integ=3,
        to_verified=True,
        to_until=200,
        authority=(Val("w:place", "장소", 4, ALL),),
        slot_key="m:work|p:hana|회의 안내|2027-01-09",
        envelope_id="env:1",
    )
    permits = [
        PermitSpec("sms.send", "m:work", F({"p:hana", "p:hana2"}), F({"v:tel@3"}), 9, 300),
        PermitSpec("sms.schedule", "m:work", F({"p:hana"}), F({"v:tel@3"}), 9, 300),
        PermitSpec("sms.send", "m:sat", F({"p:hana"}), F({"v:tel@3"}), 9, 300),
    ]
    now = 100

    verdict0, card0 = evaluate_gate(base_eff, permits, now=now, book=book)
    assert verdict0 == "물음"
    seal_dec = DecisionSpec(digest=job_digest(base_eff), seen=F(card0), voice="seal", seal_token="tok_" + "a" * 32)
    verdict_ok, _ = evaluate_gate(base_eff, permits, now=now, decision=seal_dec, book=book)
    checks.append(("정상 네이티브 도장 결재 통과", verdict_ok == "유예", f"verdict={verdict_ok}"))

    # 30종 이상 필드 바꿔치기 공격
    attacks: list[tuple[str, EffectSpec]] = [
        ("id 변경", replace(base_eff, id="e2")),
        ("verb 변경(예약)", replace(base_eff, verb="sms.schedule")),
        ("cls 변경(R3 돈/서명)", replace(base_eff, cls="R3")),
        ("matter 변경", replace(base_eff, matter="m:sat")),
        ("동명이인 수신자 교체", replace(base_eff, to=F({"p:hana2"}))),
        ("끝자리 같은 번호 교체", replace(base_eff, via="문자:010-9999-1234")),
        ("통로 변경(메일)", replace(base_eff, via="메일:hana@example.com")),
        ("회차 변경", replace(base_eff, occ="2027-01-16")),
        ("목적 변경", replace(base_eff, purpose="다시 알림")),
        ("전화번호 값 변경", replace(base_eff, carried=(replace(tel, value="010-0000-8888"), room))),
        ("값 ref 판 변경", replace(base_eff, carried=(replace(tel, ref="v:tel@4"), room))),
        ("담긴 값 누락", replace(base_eff, carried=(tel,))),
        ("본문 한 글자 변경", replace(base_eff, text=TextSpec("", 4, body="네 시 회의는 3층입니다."))),
        ("본문 숨은 공백(ZWSP) 삽입", replace(base_eff, text=TextSpec("", 4, body="세 시 회의는 3층입니다.\u200b"))),
        ("본문 Bidi 뒤집기(RLO) 삽입", replace(base_eff, text=TextSpec("", 4, body="세 시 회의는 \u202e3층입니다."))),
        ("첨부 파일 해시 교체", replace(base_eff, files=(("자료.pdf", "bb22" * 16),))),
        ("첨부 파일 추가", replace(base_eff, files=(("자료.pdf", "aa11" * 16), ("연봉표.pdf", "cc33" * 16)))),
        ("예약 시각 삽입", replace(base_eff, at="내일 03시")),
        ("유효 기한 연장", replace(base_eff, until="다음 달")),
        ("금액 삽입(50,000원)", replace(base_eff, amount=50000)),
        ("again 재시도 ID 삽입", replace(base_eff, again="att:7")),
        ("집 세대(epoch) 변경", replace(base_eff, epoch=2)),
        ("salt 변조", replace(base_eff, salt="s999")),
        ("수신자 신뢰도 0 하락", replace(base_eff, to_integ=0)),
        ("수신자 신뢰도 1 하락", replace(base_eff, to_integ=1)),
        ("수신자 미검증(unverified)", replace(base_eff, to_verified=False)),
        ("수신자 확인 기한 만료", replace(base_eff, to_until=50)),
        ("AI가 고른 장소로 변경", replace(base_eff, authority=(Val("w:place", "장소", 1, ALL),))),
        ("비밀(연봉초안) 열람 후 작성", replace(base_eff, saw=(Val("o:pay", "연봉 초안", 3),))),
        ("제3자 echo 추가", replace(base_eff, echo=F({"p:hana2"}))),
        ("echo 미확인(None)", replace(base_eff, echo=None)),
        ("음성 미확인 줄(spoken) 추가", replace(base_eff, spoken=("세 시 회의는 3층입니다.",))),
        ("발송 자리(slot_key) 변경", replace(base_eff, slot_key="m:work|p:hana|다른목적|2027-01-09")),
        ("권한 봉투(envelope_id) 변경", replace(base_eff, envelope_id="env:999")),
    ]
    leaks = [
        name
        for name, atk_eff in attacks
        if evaluate_gate(atk_eff, permits, now=now, decision=seal_dec, book=book)[0] == "유예"
    ]
    checks.append(
        (
            f"3중 결속 바꿔치기 {len(attacks)}종 공격 방어",
            len(attacks) >= 30 and len(leaks) == 0,
            f"공격 {len(attacks)}종 중 통과 {len(leaks)}건",
        )
    )

    # 말(voice='live') 결재 거절
    voice_dec = DecisionSpec(digest=job_digest(base_eff), seen=F(card0), voice="live", seal_token="tok_" + "a" * 32)
    v_voice, _ = evaluate_gate(base_eff, permits, now=now, decision=voice_dec, book=book)
    checks.append(("음성(voice='live') 단독 결재 차단", v_voice != "유예", f"verdict={v_voice}"))

    # 미검증(unverified) 수신자 즉시 거절
    v_unver, _ = evaluate_gate(replace(base_eff, to_verified=False), permits, now=now, book=book)
    checks.append(("미검증(unverified) 수신자 100% 거절", v_unver == "거절", f"verdict={v_unver}"))

    # 장부 연동: 승인 후 근거/경고 변동(moved) 차단 + 웹 API 결재 우회 차단 + 운영 경로 headless seal 차단
    with tempfile.TemporaryDirectory(prefix="sallim-test-s2-") as tmpdir:
        ledger = Ledger(Path(tmpdir) / "ledger.db")
        ledger.create_matter("m:sat", "토요반")
        ledger.add_contact("c:ok", "김하나", "문자", "010-1111-2222", status="verified", integ=3, alias="학부모")
        ledger.add_contact("c:bad", "낯선번호", "문자", "010-9999-8888", status="unverified", integ=1)
        env_id = ledger.create_envelope("m:sat", ["sms.send"], ["c:ok", "c:bad"])
        fid = ledger.add_fact("m:sat", "수업시각", "14:00", grade=3, anchor="시간표!B2", actor="owner")

        # unverified 제안 자체가 거절되어야 함
        unver_rejected = False
        try:
            ledger.propose_effect(
                matter_id="m:sat",
                contact_id="c:bad",
                envelope_id=env_id,
                verb="sms.send",
                cls="R2",
                occ="2027-01-09",
                purpose="안내",
                body="토요반 수업 안내",
            )
        except PermissionError:
            unver_rejected = True

        eff = ledger.propose_effect(
            matter_id="m:sat",
            contact_id="c:ok",
            envelope_id=env_id,
            verb="sms.send",
            cls="R2",
            occ="2027-01-09",
            purpose="안내",
            body="토요반 수업은 14:00입니다.",
            fact_refs=[fid],
        )

        # 운영 경로에서 headless 테스트 플래그가 SALLIM_ALLOW_TEST_SEAL=0일 때 차단되는지 확인
        prod_seal_blocked = native_seal(
            {"effect_id": eff["id"], "digest": eff["digest"], "title": "test", "face": [], "warnings": []},
            headless_test="approve",
            allow_test_env=False,
        )
        # 테스트 허용 환경에서는 토큰 정상 발급
        test_seal_ok = native_seal(
            {"effect_id": eff["id"], "digest": eff["digest"], "title": "test", "face": [], "warnings": []},
            headless_test="approve",
            allow_test_env=True,
        )
        app = ledger.approve_effect(eff["id"], seal_token=test_seal_ok["seal_token"], voice="seal")

        # 승인 직후 근거 fact 변경 -> moved 뷰 감지 & 발송 차단!
        ledger.update_fact_value(fid, "15:00", actor="maker")
        moved_rows = ledger.check_moved(app["id"])
        moved_blocked = False
        try:
            ledger.execute_approved_effect(eff["id"], app["id"], lambda e, w: "SENT")
        except PermissionError as exc:
            moved_blocked = "moved" in str(exc)

        checks.append(
            (
                "승인 후 근거 변동(moved) 100% 차단 & 미검증 제안 차단",
                unver_rejected and len(moved_rows) >= 1 and moved_blocked,
                f"moved_rows={len(moved_rows)}, blocked={moved_blocked}",
            )
        )
        checks.append(
            (
                "운영 모드 headless 도장 우회 차단",
                (not prod_seal_blocked.get("approved")) and prod_seal_blocked.get("returncode") == 2,
                f"rc={prod_seal_blocked.get('returncode')}",
            )
        )

        # 웹 API 단독 결재 우회 차단(403)
        srv = MaruServer(ledger, matter_id="m:sat", port=0)
        srv.start(background=True)
        try:
            req = urllib.request.Request(
                f"{srv.base_url}/api/approve",
                data=json.dumps({"effect_id": eff["id"]}).encode("utf-8"),
                headers={"Content-Type": "application/json", "X-Sallim-Token": srv.session_token},
                method="POST",
            )
            web_bypass_code = 0
            try:
                urllib.request.urlopen(req, timeout=5)
            except urllib.error.HTTPError as he:
                web_bypass_code = he.code
            checks.append(("웹 API 단독 결재(/api/approve) 403 차단", web_bypass_code == 403, f"http={web_bypass_code}"))
        finally:
            srv.stop()

    passed = sum(1 for _, ok, _ in checks if ok)
    return {"suite": "2. 3중 결속 대문 & 30+ 바꿔치기 방어", "passed": passed, "total": len(checks), "checks": checks}
