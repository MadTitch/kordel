"""모델 없는 상시 레시피 (이음 — Zero-Model Offline Recipe).

모든 LLM이 꺼진 상태에서도 결정론적으로 동작한다:
  - 색인된 .xlsx 시간표·정산표의 검증된 셀 fact(grade >= 2)를 읽어 학부모/학생 안내 카드(view_artifact)와
    12-연산 반응형 수업판 HTML을 자동 갱신
  - 잠긴 서랍(locked=1)에서는 레시피 실행을 즉시 차단
  - 등급 1(참고/웹) 사실만으로는 절대 "준비 완료" 배지를 띄우지 않음
  - 산출물의 모든 숫자·시각·금액은 반드시 {f:anchor} 자리표로만 바인딩(생숫자 0개)
  - 주인이 직접 고친 문장(op.yields_to_owner), 회차별 예외 고정(pin), 제외 문서(exclude) 100% 보존
"""

from __future__ import annotations

import re
import sqlite3
from typing import Any

from .errors import DomainRefusal
from .ledger import Ledger
from .lens.builder import make_student_spec, render_lens_html


PINNABLE_RECIPE_PATHS: frozenset[str] = frozenset(
    {
        "일정제목",
        "일정시각",
        "장소",
        "예산",
        # 기존 레거시 워크플로·회귀 테스트 하위 호환 키
        "반이름",
        "수업시각",
        "강의실",
        "수업료",
    }
)

DEFAULT_TEMPLATE = (
    "[수업 안내 · {f:반이름}]\n"
    "수업 일시: {f:수업시각}\n"
    "강의실: {f:강의실}\n"
    "수업료(정산): {f:수업료}\n"
    "안내 문구: {f:안내문구}"
)

UNIVERSAL_TEMPLATE = (
    "[일정·정산 요약 · {f:일정제목}]\n"
    "일정 시각: {f:일정시각}\n"
    "장소: {f:장소}\n"
    "정산 금액: {f:예산}\n"
    "메모: {f:안내문구}"
)


def _find_fact_value(
    facts: list[dict[str, Any]],
    *,
    anchor_exact: str | None = None,
    keywords: tuple[str, ...] = (),
    min_grade: int = 2,
) -> tuple[str | None, str | None, str | None, int]:
    """(value, anchor, checked_at, grade) 반환. min_grade 이상만 우선 채택."""
    eligible = [f for f in facts if int(f.get("grade", 0)) >= min_grade and not f.get("encrypted")]
    if anchor_exact:
        for f in eligible:
            if f["anchor"] == anchor_exact or f["key"] == anchor_exact:
                return f["value"], f["anchor"], f["checked_at"], int(f["grade"])
    for f in eligible:
        k = (f["key"] or "").lower()
        a = (f["anchor"] or "").lower()
        if any(kw in k or kw in a for kw in keywords):
            return f["value"], f["anchor"], f["checked_at"], int(f["grade"])
    return None, None, None, 0


def _parse_int_won(val: str | None, default: int = 0) -> int:
    if not val:
        return default
    digits = re.sub(r"[^0-9]", "", str(val))
    return int(digits) if digits else default


def _format_won(val: str | None) -> str:
    if not val:
        return "미확인"
    if "원" in val:
        return val
    n = _parse_int_won(val, -1)
    return f"{n:,}원" if n >= 0 else val


def run_schedule_tuition_recipe(
    ledger: Ledger,
    *,
    matter_id: str,
    occ: str = "2027-01-09",
    artifact_id: str | None = None,
    require_verified_source: bool = True,
) -> dict[str, Any]:
    """수업 시간표·정산표(.xlsx) → 안내 카드(view_artifact) + 12-연산 수업판 자동 갱신 레시피."""
    art_id = artifact_id or f"art:notice:{matter_id}"
    matter = ledger.get_matter(matter_id, include_locked=True)
    if matter is None:
        raise KeyError(f"matter not found: {matter_id}")
    if matter["locked"]:
        raise DomainRefusal(
            "NOT_VISIBLE",
            "잠긴 서랍(locked=1)에서는 오프라인 레시피를 실행할 수 없습니다.",
        )

    # 제외 목록(exclude)에 걸리지 않은 blob에서 나온 활성 fact만 읽기 (web_fact는 별도 테이블이라 자동 격리)
    with ledger.connect() as conn:
        rows = conn.execute(
            """
            SELECT f.*, b.norm_hash, b.path AS blob_path
            FROM fact f
            LEFT JOIN blob b ON b.id = f.source_blob_id
            WHERE f.matter_id = ?
              AND f.superseded_by IS NULL
              AND f.ciphertext IS NULL
              AND f.id NOT GLOB 'web:*'
              AND (
                  f.source_blob_id IS NULL OR NOT EXISTS (
                      SELECT 1 FROM exclude ex
                      WHERE ex.matter_id = f.matter_id AND ex.norm_hash = b.norm_hash AND ex.active = 1
                  )
              )
            ORDER BY f.grade DESC, f.updated_seq DESC, f.created_at DESC
            """,
            (matter_id,),
        ).fetchall()
    facts = [dict(r) for r in rows]

    min_grade = 2 if require_verified_source else 0
    # 범용 키(일정제목/일정시각/장소/예산)가 있는 건이면 범용 템플릿으로 렌더링하고,
    # 기존 테스트/레거시 시간표 건은 기존 템플릿과 키를 100% 호환 유지한다.
    univ_title, univ_title_a, uchk1, ug1 = _find_fact_value(
        facts, keywords=("일정제목", "프로젝트", "출장명", "일정!a2"), min_grade=min_grade
    )
    univ_time, univ_time_a, uchk2, ug2 = _find_fact_value(
        facts, keywords=("일정시각", "출발일시", "일정!b2", "일시"), min_grade=min_grade
    )
    univ_place, univ_place_a, uchk3, ug3 = _find_fact_value(
        facts, keywords=("장소", "숙소", "일정!c2", "위치"), min_grade=min_grade
    )
    univ_budget, univ_budget_a, uchk4, ug4 = _find_fact_value(
        facts, keywords=("예산", "경비", "정산!c2", "정산금액"), min_grade=min_grade
    )
    is_universal = bool(univ_title and (univ_time or univ_place or univ_budget))

    class_name, class_anchor, chk1, g1 = _find_fact_value(
        facts, anchor_exact="시간표!A2", keywords=("반이름", "시간표!a2", "반명"), min_grade=min_grade
    )
    class_time, time_anchor, chk2, g2 = _find_fact_value(
        facts, anchor_exact="시간표!B2", keywords=("수업시각", "시간표!b2", "시각", "시간"), min_grade=min_grade
    )
    classroom, room_anchor, chk3, g3 = _find_fact_value(
        facts, anchor_exact="시간표!C2", keywords=("강의실", "시간표!c2", "교실"), min_grade=min_grade
    )
    tuition_raw, tuition_anchor, chk4, g4 = _find_fact_value(
        facts, anchor_exact="정산!C2", keywords=("수업료", "정산!c2", "정산!d2", "합계", "금액"), min_grade=min_grade
    )
    if tuition_raw is None:
        tuition_raw, tuition_anchor, chk4, g4 = _find_fact_value(
            facts, anchor_exact="시간표!D2", keywords=("수업료",), min_grade=min_grade
        )

    if is_universal and not class_name:
        class_name, class_anchor, chk1, g1 = univ_title, univ_title_a, uchk1, ug1
        class_time, time_anchor, chk2, g2 = univ_time, univ_time_a, uchk2, ug2
        classroom, room_anchor, chk3, g3 = univ_place, univ_place_a, uchk3, ug3
        tuition_raw, tuition_anchor, chk4, g4 = univ_budget, univ_budget_a, uchk4, ug4
    else:
        is_universal = False

    # 등급 1(참고) 사실만 존재해서 검증 바인딩이 비어 있는 경우 감지
    only_grade1_present = False
    if require_verified_source and (class_time is None or tuition_raw is None):
        lt_time = _find_fact_value(facts, anchor_exact="시간표!B2", keywords=("수업시각", "시각"), min_grade=1)[0]
        lt_fee = _find_fact_value(facts, anchor_exact="정산!C2", keywords=("수업료", "금액"), min_grade=1)[0]
        if (class_time is None and lt_time is not None) or (tuition_raw is None and lt_fee is not None):
            only_grade1_present = True

    # 회차별 예외 고정(pin) 적용 — 주인(owner) 직접 고정이므로 검증 등급 4와 동급
    pins = ledger.get_pins(matter_id, occ)
    pinned_keys: list[str] = []
    if "반이름" in pins:
        class_name = pins["반이름"]
        pinned_keys.append("반이름")
        g1 = 4
    if "수업시각" in pins:
        class_time = pins["수업시각"]
        pinned_keys.append("수업시각")
        g2 = 4
    if "강의실" in pins:
        classroom = pins["강의실"]
        pinned_keys.append("강의실")
        g3 = 4
    if "수업료" in pins:
        tuition_raw = pins["수업료"]
        pinned_keys.append("수업료")
        g4 = 4
    if "일정제목" in pins:
        class_name = pins["일정제목"]
        pinned_keys.append("일정제목")
        g1 = 4
    if "일정시각" in pins:
        class_time = pins["일정시각"]
        pinned_keys.append("일정시각")
        g2 = 4
    if "장소" in pins:
        classroom = pins["장소"]
        pinned_keys.append("장소")
        g3 = 4
    if "예산" in pins:
        tuition_raw = pins["예산"]
        pinned_keys.append("예산")
        g4 = 4

    # 아티팩트 준비(주인이 놓은 자리 placed_by='owner'는 건드리지 않음)
    with ledger.connect() as conn:
        art_exists = conn.execute("SELECT id, placed_by FROM artifact WHERE id = ?", (art_id,)).fetchone()
    if art_exists is None:
        ledger.upsert_artifact(
            art_id,
            matter_id,
            title=f"{matter['title']} 안내문",
            kind="notice",
            placed_by="ai",
            slot_pos=1,
            content="",
            actor="maker",
        )

    # 주인이 직접 고친 문장(op_yields_to_owner) 보존 시험 및 적용
    default_notice_line = (
        "출발 전 탑승권과 영수증 폴더를 확인해 주세요."
        if is_universal
        else "교재와 필기구를 챙겨 등원해 주세요."
    )
    owner_preserved_paths: list[str] = []
    recipe_fields = (
        {
            "안내문구": default_notice_line,
            "장소안내": f"{classroom or '미확인'}에서 진행됩니다.",
        }
        if is_universal
        else {
            "안내문구": default_notice_line,
            "강의실안내": f"{classroom or '미확인'} 강의실로 오세요.",
        }
    )
    for path, val in recipe_fields.items():
        try:
            ledger.apply_op(
                matter_id,
                art_id,
                path,
                val,
                actor="maker",
                voice="none",
                yields_to_owner=True,
                unseen=False,
            )
        except (sqlite3.IntegrityError, DomainRefusal) as exc:
            if "op_yields_to_owner" in str(exc) or (isinstance(exc, DomainRefusal) and exc.code in ("OWNER_EDITED", "OWNER_PLACED")):
                owner_preserved_paths.append(path)
            else:
                raise

    cur_fields = ledger.current_artifact_fields(art_id)
    notice_sentence = cur_fields.get("안내문구", {}).get("new_val", default_notice_line)

    checked_candidates = [c for c in (chk1, chk2, chk3, chk4) if c]
    checked_at = max(checked_candidates) if checked_candidates else None
    verified_bindings_ok = (
        bool(checked_at)
        and bool(class_time)
        and bool(tuition_raw)
        and (g2 >= 2 or "수업시각" in pinned_keys)
        and (g4 >= 2 or "수업료" in pinned_keys)
    )
    if verified_bindings_ok:
        ready_badge = f"준비 완료 (자료 확인: {checked_at})"
    elif only_grade1_present:
        ready_badge = "확인 필요 (참고 등급 1 사실만 존재 — 원본 확인 필수)"
    else:
        ready_badge = "확인 필요 (원본 자료 확인 시각 또는 검증 사실 없음)"

    active_template = UNIVERSAL_TEMPLATE if is_universal else DEFAULT_TEMPLATE
    if is_universal:
        bindings = {
            "일정제목": class_name or "미확인 일정",
            "일정시각": class_time or "미확인",
            "장소": classroom or "미확인",
            "예산": _format_won(tuition_raw),
            "안내문구": notice_sentence,
        }
    else:
        bindings = {
            "반이름": class_name or "미확인 반",
            "수업시각": class_time or "미확인",
            "강의실": classroom or "미확인",
            "수업료": _format_won(tuition_raw),
            "안내문구": notice_sentence,
        }
    rendered = active_template
    for k, v in bindings.items():
        rendered = rendered.replace(f"{{f:{k}}}", str(v))
    rendered_with_badge = f"{rendered}\n상태: {ready_badge}"

    vid = f"view:{len(matter_id)}:{matter_id}:{occ}"
    with ledger.connect() as conn:
        prev_view = conn.execute(
            "SELECT input_gen FROM view_artifact WHERE id = ?", (vid,)
        ).fetchone()
    next_gen = (int(prev_view["input_gen"]) + 1) if prev_view else 1

    view_row = ledger.publish_view_artifact(
        view_id=vid,
        matter_id=matter_id,
        occ=occ,
        template=active_template,
        rendered=rendered_with_badge,
        checked_at=checked_at,
        input_gen=next_gen,
    )

    # 12-연산 반응형 보드 스펙 생성 (작성자 보기 + 공유용 보기)
    tuition_num = _parse_int_won(tuition_raw, 0)
    lens_spec = (
        build_interactive_board_spec(
            title=f"{bindings['일정제목']} 진행 순서 & 시간 배분 보드",
            budget_won=tuition_num,
        )
        if is_universal
        else build_lesson_lens_spec(
            title=f"{bindings['반이름']} 수업 순서 & 시간 배분판",
            tuition_won=tuition_num,
        )
    )
    teacher_html = render_lens_html(lens_spec)
    student_spec = make_student_spec(lens_spec)
    student_html = render_lens_html(student_spec)

    return {
        "ok": True,
        "mode": "offline_zero_model",
        "matter_id": matter_id,
        "occ": occ,
        "view_id": view_row["id"],
        "template": active_template,
        "rendered": rendered_with_badge,
        "checked_at": checked_at,
        "ready_badge": ready_badge,
        "verified_ready": verified_bindings_ok,
        "bindings": bindings,
        "anchors": {
            "반이름": class_anchor,
            "수업시각": time_anchor,
            "강의실": room_anchor,
            "수업료": tuition_anchor,
        },
        "pins_applied": pinned_keys,
        "owner_preserved_paths": owner_preserved_paths,
        "input_gen": next_gen,
        "lens_spec": lens_spec,
        "teacher_html_bytes": len(teacher_html.encode("utf-8")),
        "student_html_bytes": len(student_html.encode("utf-8")),
    }


def build_lesson_lens_spec(title: str = "수업 문장 순서 & 시간 배분판", tuition_won: int = 320000) -> dict[str, Any]:
    """12-연산 반응형 렌즈 스펙(교사용 정답 포함, 학생용 변환 시 24순열 완전 비가시)."""
    return {
        "title": title,
        "inputs": {
            "문장": [
                {
                    "id": "s1",
                    "글": "Some city schools have turned their empty rooftops into small gardens.",
                    "말": "",
                    "초": 50,
                    "가리킴": None,
                },
                {
                    "id": "s2",
                    "글": "These gardens give students a place to watch insects up close.",
                    "말": "These gardens",
                    "초": 40,
                    "가리킴": "s1",
                },
                {
                    "id": "s3",
                    "글": "One class, for example, spent a month counting the bees that came by.",
                    "말": "for example",
                    "초": 70,
                    "가리킴": "s2",
                },
                {
                    "id": "s4",
                    "글": "Their records later helped the city choose which flowers to plant.",
                    "말": "Their records",
                    "초": 60,
                    "가리킴": "s3",
                },
            ],
            "순서": ["s3", "s1", "s4", "s2"],
            "수업": 300,
            "수업료": tuition_won,
        },
        "teacher_only": {"정답": ["s1", "s2", "s3", "s4"]},
        "teacher_fields": {"문장": ["가리킴"]},
        "each": {
            "자리": ["index", "$순서", "$줄.id"],
            "거리": ["sub", ["index", "$순서", "$줄.가리킴"], "$자리"],
            "지시함": ["not", ["eq", "$줄.말", ""]],
            "이어짐": ["lt", "$거리", 0],
            "뒤에 있음": ["gt", "$거리", 0],
            "칸": ["abs", "$거리"],
            "여기까지": ["sumTo", "$순서", "$문장", "초", "$줄.id"],
            "제자리": ["eq", "$자리", ["index", "$정답", "$줄.id"]],
        },
        "once": {
            "지시어": ["count", "$줄들", "지시함"],
            "이어진 것": ["count", "$줄들", "이어짐"],
            "쓴 시간": ["sum", "$문장", "초"],
            "남음": ["sub", "$수업", "$쓴 시간"],
            "모자람": ["sub", "$쓴 시간", "$수업"],
            "맞은 자리": ["count", "$줄들", "제자리"],
        },
        "line": [
            {"if": ["lt", "$남음", 0], "say": "지시어 {f:지시어}개 가운데 {f:이어진 것}개가 앞 문장을 가리킵니다. 수업 시간이 {f:모자람|분초} 모자랍니다."},
            {"if": ["gt", "$이어진 것", -1], "say": "지시어 {f:지시어}개 가운데 {f:이어진 것}개가 앞 문장을 가리킵니다. {f:남음|분초}가 남습니다."},
            {"if": ["lt", "$남음", 0], "say": "앞을 가리키는 말이 {f:지시어}개 있습니다. 수업 시간이 {f:모자람|분초} 모자랍니다."},
            {"if": True, "say": "앞을 가리키는 말이 {f:지시어}개 있습니다. {f:남음|분초}가 남습니다."},
        ],
        "row": [
            {"if": ["not", "$지시함"], "say": "앞을 가리키는 말이 없습니다."},
            {"if": "$이어짐", "say": "{f:줄.말}: {f:칸}칸 앞 문장을 가리킵니다."},
            {"if": "$뒤에 있음", "say": "{f:줄.말}: 가리키는 문장이 아직 {f:칸}칸 뒤에 있습니다."},
            {"if": True, "say": "{f:줄.말}: 무엇을 가리킬까요?"},
        ],
        "sheet": [
            {"part": "fact", "label": "모두 읽는 데 걸리는 시간", "say": "{f:쓴 시간|분초}"},
            {"part": "fact", "label": "앞을 가리키는 지시어", "say": "{f:이어진 것} / {f:지시어}"},
            {"part": "fact", "label": "정답과 같은 자리", "say": "{f:맞은 자리}"},
            {"part": "fact", "label": "연동 수업료", "say": "{f:수업료|원}"},
        ],
        "board": [
            {"part": "order", "of": "순서", "rows": "문장", "text": "글", "time": "여기까지", "unit": "초"},
            {"part": "number", "of": "수업", "label": "수업 시간(초)", "min": 60, "max": 3600, "step": 30},
        ],
    }


def build_interactive_board_spec(
    title: str = "진행 순서 & 시간 배분 보드", budget_won: int = 2480000
) -> dict[str, Any]:
    """범용 12-연산 반응형 인터랙티브 보드 스펙 (작성자 보기 기준 순서 포함, 공유용 보기 완전 비가시)."""
    return {
        "title": title,
        "inputs": {
            "문장": [
                {
                    "id": "s1",
                    "글": "인천공항 출국 수속 및 리스본행 항공편 탑승권 확인",
                    "말": "",
                    "초": 45,
                    "가리킴": None,
                },
                {
                    "id": "s2",
                    "글": "리스본 공항 도착 후 시내 숙소 체크인 및 Wi-Fi 연결",
                    "말": "도착 직후",
                    "초": 40,
                    "가리킴": "s1",
                },
                {
                    "id": "s3",
                    "글": "파트너사 분기 정산 미팅 및 영수증 원본 스캔 업로드",
                    "말": "체크인 이후",
                    "초": 65,
                    "가리킴": "s2",
                },
                {
                    "id": "s4",
                    "글": "저녁 팀 만찬 식당 예약 최종 확인 및 동료 카톡 공유",
                    "말": "미팅 마무리",
                    "초": 50,
                    "가리킴": "s3",
                },
            ],
            "순서": ["s3", "s1", "s4", "s2"],
            "배정시간": 240,
            "예산": budget_won,
        },
        "teacher_only": {"정답": ["s1", "s2", "s3", "s4"]},
        "teacher_fields": {"문장": ["가리킴"]},
        "each": {
            "자리": ["index", "$순서", "$줄.id"],
            "거리": ["sub", ["index", "$순서", "$줄.가리킴"], "$자리"],
            "지시함": ["not", ["eq", "$줄.말", ""]],
            "이어짐": ["lt", "$거리", 0],
            "뒤에 있음": ["gt", "$거리", 0],
            "칸": ["abs", "$거리"],
            "여기까지": ["sumTo", "$순서", "$문장", "초", "$줄.id"],
            "제자리": ["eq", "$자리", ["index", "$정답", "$줄.id"]],
        },
        "once": {
            "지시어": ["count", "$줄들", "지시함"],
            "이어진 것": ["count", "$줄들", "이어짐"],
            "쓴 시간": ["sum", "$문장", "초"],
            "남음": ["sub", "$배정시간", "$쓴 시간"],
            "모자람": ["sub", "$쓴 시간", "$배정시간"],
            "맞은 자리": ["count", "$줄들", "제자리"],
        },
        "line": [
            {"if": ["lt", "$남음", 0], "say": "연결 단계 {f:지시어}개 중 {f:이어진 것}개가 앞 단계 뒤에 배치됐습니다. 배정 시간이 {f:모자람|분초} 부족합니다."},
            {"if": ["gt", "$이어진 것", -1], "say": "연결 단계 {f:지시어}개 중 {f:이어진 것}개가 앞 단계 뒤에 배치됐습니다. {f:남음|분초} 여유가 있습니다."},
            {"if": ["lt", "$남음", 0], "say": "선행 조건이 있는 단계가 {f:지시어}개 있습니다. 배정 시간이 {f:모자람|분초} 부족합니다."},
            {"if": True, "say": "선행 조건이 있는 단계가 {f:지시어}개 있습니다. {f:남음|분초} 여유가 있습니다."},
        ],
        "row": [
            {"if": ["not", "$지시함"], "say": "첫 시작 단계입니다."},
            {"if": "$이어짐", "say": "{f:줄.말}: {f:칸}단계 앞 항목과 자연스럽게 이어집니다."},
            {"if": "$뒤에 있음", "say": "{f:줄.말}: 선행 단계가 아직 {f:칸}단계 뒤에 있습니다."},
            {"if": True, "say": "{f:줄.말}: 어느 단계 뒤에 둘지 배치해 보세요."},
        ],
        "sheet": [
            {"part": "fact", "label": "전체 예상 소요", "say": "{f:쓴 시간|분초}"},
            {"part": "fact", "label": "선행 순서 일치", "say": "{f:이어진 것} / {f:지시어}"},
            {"part": "fact", "label": "기준 순서 일치", "say": "{f:맞은 자리}"},
            {"part": "fact", "label": "연동 예산", "say": "{f:예산|원}"},
        ],
        "board": [
            {"part": "order", "of": "순서", "rows": "문장", "text": "글", "time": "여기까지", "unit": "초"},
            {"part": "number", "of": "배정시간", "label": "배정 시간(초)", "min": 60, "max": 3600, "step": 30},
        ],
    }
