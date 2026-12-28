"""졸업 시험 1: 장부 불변식 · 개별 열쇠 잊기(forget) · 오프라인 3방향 병합."""

from __future__ import annotations

import sqlite3
import tempfile
from pathlib import Path

from sallim_os.ledger import Ledger
from sallim_os.search import build_index_tokens, search_blocks


def run_suite_1() -> dict:
    checks: list[tuple[str, bool, str]] = []
    with tempfile.TemporaryDirectory(prefix="sallim-test-s1-") as tmpdir:
        tmp = Path(tmpdir)
        db = tmp / "ledger.db"
        ledger = Ledger(db)
        ledger.create_matter("m:open", "열린 토요반 건", locked=False)
        ledger.create_matter("m:secret", "잠긴 병원 상담 서랍", locked=True)

        # 1. 해시 사슬 append-only 및 무결성
        chain = ledger.verify_chain()
        checks.append(("해시 사슬 무결성 검증", chain["ok"] and chain["count"] >= 2, f"events={chain['count']}"))

        update_blocked = False
        delete_blocked = False
        with ledger.connect() as conn:
            try:
                conn.execute("UPDATE event SET kind = 'tampered' WHERE seq = 1")
            except sqlite3.IntegrityError:
                update_blocked = True
            try:
                conn.execute("DELETE FROM event WHERE seq = 1")
            except sqlite3.IntegrityError:
                delete_blocked = True
        checks.append(("event UPDATE/DELETE 차단", update_blocked and delete_blocked, "append-only enforced"))

        # 2. {f:anchor} 외 생숫자 삽입 차단 트리거
        raw_digit_blocked = False
        try:
            ledger.publish_view_artifact(
                "v:bad",
                "m:open",
                "2027-01-09",
                "수업 시각은 15:00이고 수업료는 {f:정산!C2}입니다.",
                "수업 시각은 15:00",
                "2026-12-27 21:00:00",
            )
        except sqlite3.IntegrityError as exc:
            raw_digit_blocked = "raw digits forbidden" in str(exc)
        ok_view = ledger.publish_view_artifact(
            "v:ok",
            "m:open",
            "2027-01-09",
            "수업 시각은 {f:시간표!B2}이고 수업료는 {f:정산!C2}입니다.",
            "수업 시각은 15:00이고 수업료는 320,000원입니다.",
            "2026-12-27 21:00:00",
        )
        checks.append(
            (
                "{f:anchor} 외 생숫자 차단 SQL 트리거",
                raw_digit_blocked and ok_view["id"] == "v:ok",
                "raw digits aborted, {f:시간표!B2} allowed",
            )
        )

        # 3. placed_by='owner' AI 이동 차단
        ledger.upsert_artifact(
            "art:pin1", "m:open", "주인이 놓은 핵심 카드", placed_by="owner", slot_pos=0, pinned=True, actor="owner"
        )
        owner_guard_ok = False
        try:
            ledger.upsert_artifact(
                "art:pin1", "m:open", "AI가 바꾼 제목", placed_by="ai", slot_pos=9, pinned=False, actor="ai"
            )
        except sqlite3.IntegrityError as exc:
            owner_guard_ok = "owner-placed" in str(exc)
        checks.append(("placed_by='owner' AI 이동·개명 차단", owner_guard_ok, "trigger enforced"))

        # 4. 잠긴 서랍(locked=1) 완전 비가시성
        ledger.save_wake("m:secret", "비밀 가설", [], [], last_model="claude-sub")
        visible_matters = [m["id"] for m in ledger.list_matters(include_locked=False)]
        locked_hidden = (
            "m:secret" not in visible_matters
            and ledger.get_matter("m:secret", include_locked=False) is None
            and ledger.load_wake("m:secret", include_locked=False) is None
        )
        checks.append(("잠긴 서랍(locked=1) 완전 비가시성", locked_hidden, f"visible={visible_matters}"))

        # 5. 개별 DEK 열쇠 파기(forget): 해시 사슬 유지 + 복호화 불능 + 디스크 평문 소거
        secret_text = "병원에서혈압약을새처방으로바꿨다"
        dek_id = ledger.create_dek("dek:med1", "m:open")
        ledger.add_encrypted_fact("f:enc1", "m:open", "처방메모", secret_text, dek_id=dek_id, anchor="비밀기록")
        decrypted_before = ledger.read_encrypted_fact("f:enc1")
        # FTS 블록에도 dek_id를 연결해 색인 후 forget 시 완전 소거 검증
        blob_id = ledger.register_blob("m:open", "/virtual/med.txt", "a" * 64, 100, 1, "text/plain", "b" * 64)
        with ledger.connect() as conn:
            cur = conn.execute(
                "INSERT INTO block(matter_id, blob_id, ord, kind, anchor, text, dek_id) VALUES (?, ?, 1, 'memo', '1줄', ?, ?)",
                ("m:open", blob_id, secret_text, dek_id),
            )
            conn.execute("INSERT INTO block_fts(rowid, tokens) VALUES (?, ?)", (cur.lastrowid, build_index_tokens(secret_text)))
            conn.commit()
        hit_before = len(search_blocks(ledger, "혈압약")["hits"])
        ledger.forget_dek(dek_id)
        decrypt_failed = False
        try:
            ledger.read_encrypted_fact("f:enc1")
        except PermissionError:
            decrypt_failed = True
        hit_after = len(search_blocks(ledger, "혈압약")["hits"])
        raw_bytes_left = any(
            secret_text.encode("utf-8") in Path(str(db) + ext).read_bytes()
            for ext in ("", "-wal", "-shm")
            if Path(str(db) + ext).exists()
        )
        chain_after_forget = ledger.verify_chain()
        checks.append(
            (
                "DEK 열쇠 파기(forget) 후 사슬 유지·복호화 불능·디스크 소거",
                decrypted_before == secret_text
                and hit_before == 1
                and decrypt_failed
                and hit_after == 0
                and not raw_bytes_left
                and chain_after_forget["ok"],
                f"hits {hit_before}->{hit_after}, raw_left={raw_bytes_left}, chain_ok={chain_after_forget['ok']}",
            )
        )

        # 6. 오프라인 순번 패치 3-way 병합 무손실 + 중복 멱등성 + 수다→매듭
        ledger.upsert_artifact("art:doc", "m:open", "토요반 안내문", placed_by="ai", actor="maker")
        ledger.apply_op("m:open", "art:doc", "숙제", "1~3번", actor="owner", voice="input")
        ledger.apply_op("m:open", "art:doc", "교실", "301호", actor="maker", voice="none")

        # 폰이 교실을 201호로 고침 (AI가 쓴 자리 -> 주인 폰 편집 우선 병합)
        m1 = ledger.apply_offline_patch(
            device_id="phone-1",
            device_seq=1,
            matter_id="m:open",
            artifact_id="art:doc",
            path="교실",
            base_val="301호",
            new_val="201호",
            voice="live",
        )
        # 같은 device_seq 재전송 -> duplicate_noop
        m1_dup = ledger.apply_offline_patch(
            device_id="phone-1",
            device_seq=1,
            matter_id="m:open",
            artifact_id="art:doc",
            path="교실",
            base_val="301호",
            new_val="201호",
            voice="live",
        )
        # 집에서 주인이 숙제를 "5번만"으로 고쳤는데 폰은 옛 기준("1~3번")에서 "없음"으로 고침 -> 충돌 물음(ask)으로 양쪽 보존
        ledger.apply_op("m:open", "art:doc", "숙제", "5번만", actor="owner", voice="input")
        m2 = ledger.apply_offline_patch(
            device_id="phone-1",
            device_seq=2,
            matter_id="m:open",
            artifact_id="art:doc",
            path="숙제",
            base_val="1~3번",
            new_val="없음",
            voice="live",
        )
        fields_now = ledger.current_artifact_fields("art:doc")
        merge_ok = (
            m1["status"] == "merged"
            and m1_dup["status"] == "duplicate_noop"
            and m2["status"] == "conflict"
            and set(m2["options"]) == {"5번만", "없음"}
            and fields_now["교실"]["new_val"] == "201호"
            and fields_now["숙제"]["new_val"] == "5번만"
        )
        checks.append(("오프라인 순번 패치 3-way 병합 무손실·중복 멱등", merge_ok, f"m1={m1['status']}, m2={m2['status']}"))

        # 수다 버퍼 -> 매듭(knot) 커밋: 중간 수다는 버리고 최종 순 변경만 커밋
        ledger.add_turn("m:open", "owner", "오늘 날씨 춥네")
        ledger.add_turn("m:open", "owner", "숙제 2번으로 바꿔", draft_artifact_id="art:doc", draft_path="안내", draft_val="2번")
        ledger.add_turn("m:open", "owner", "아니 1번만", draft_artifact_id="art:doc", draft_path="안내", draft_val="1번만")
        knot_res = ledger.commit_knot("m:open", seen_on_screen=False)
        open_turns_after = ledger.list_open_turns("m:open")
        fields_after_knot = ledger.current_artifact_fields("art:doc")
        knot_ok = (
            len(knot_res["net_op_ids"]) == 1
            and len(open_turns_after) == 0
            and fields_after_knot["안내"]["new_val"] == "1번만"
            and fields_after_knot["안내"]["unseen"] == 1
        )
        checks.append(("수다 버퍼 → 매듭(knot) 순 변경 커밋 & unseen 표시", knot_ok, f"net_ops={len(knot_res['net_op_ids'])}"))

    passed = sum(1 for _, ok, _ in checks if ok)
    return {"suite": "1. 장부 불변식 · DEK 잊기 · 오프라인 병합", "passed": passed, "total": len(checks), "checks": checks}
