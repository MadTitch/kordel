"""구조화 자기교정 거절 오류 (DomainRefusal) 및 MCP 인자 검증기.

모든 MCP 거절·제약 위반은 일관된 구조로 반환되어, 안쪽 집사 AI가
내부 예외 전문이나 비밀 값을 보지 않고도 스스로 교정·대응할 수 있게 한다.
"""

from __future__ import annotations

import re
import secrets
import sqlite3
from typing import Any


# 코드별 기본 (why_blocked, fix_hint, allowed_next_calls, retry) 사전
ERROR_CATALOG: dict[str, tuple[str, str, list[str], str]] = {
    "TEMPLATE_RAW_DIGITS": (
        "발행 템플릿(template)에 {f:자리표} 바깥의 생숫자가 포함되어 있습니다.",
        "sallim_take나 sallim_find로 확인한 사실 자리표({f:자리표})만 사용하고, 숫자는 직접 적지 마세요.",
        ["sallim_take", "sallim_find", "sallim_open", "sallim_publish", "sallim_finish"],
        "after_fix",
    ),
    "ANCHOR_UNKNOWN": (
        "템플릿의 {f:자리표} 중 현재 건의 유효한 사실(fact)과 연결되지 않는 항목이 있습니다.",
        "sallim_take로 현재 건의 사실 자리표를 확인하거나, 원문을 연 뒤 sallim_claim으로 등록하세요.",
        ["sallim_take", "sallim_find", "sallim_open", "sallim_claim", "sallim_publish"],
        "after_fix",
    ),
    "RENDER_MISMATCH": (
        "제출한 rendered 문자열이 실제 장부 사실로 렌더링한 결과와 다릅니다.",
        "rendered를 생략하거나 실제 장부 값과 정확히 일치하게 다시 제출하세요.",
        ["sallim_take", "sallim_publish", "sallim_finish"],
        "after_fix",
    ),
    "OWNER_EDITED": (
        "가장 최근의 편집자가 주인입니다. 주인이 직접 고친 자리는 AI가 덮어쓸 수 없습니다.",
        "기존 주인 편집을 보존하세요. 변경이 꼭 필요하면 대기 질문을 확인한 뒤 sallim_ask로 한 번만 물으세요.",
        ["sallim_take", "sallim_ask", "sallim_finish"],
        "after_owner_action",
    ),
    "OWNER_PLACED": (
        "주인이 직접 놓거나 고정한 아티팩트 자리는 AI가 이동·개명할 수 없습니다.",
        "기존 주인 자리를 유지하고 새 AI 아티팩트를 쓰거나 주인에게 sallim_ask로 확인하세요.",
        ["sallim_take", "sallim_ask", "sallim_finish"],
        "after_owner_action",
    ),
    "RECIPIENT_UNVERIFIED": (
        "미검증(unverified) 수신 주소로는 결재 카드조차 띄울 수 없습니다.",
        "주소록 검증 전에는 발송을 시도하지 말고, sallim_ask로 주인에게 수신처 검증을 요청하세요.",
        ["sallim_take", "sallim_ask", "sallim_finish"],
        "after_owner_action",
    ),
    "ENVELOPE_INVALID": (
        "권한 봉투가 없거나 만료되었거나 현재 건·행위·수신처를 허용하지 않습니다.",
        "sallim_take로 유효한 권한 봉투를 확인하고, 없으면 주인에게 허락을 요청하세요.",
        ["sallim_take", "sallim_ask", "sallim_finish"],
        "after_owner_action",
    ),
    "UNSAFE_TEXT": (
        "눈에 보이지 않는 제어문자·방향 뒤집기 문자 등 혼동 문자가 포함되어 차단되었습니다.",
        "보이지 않는 특수 문자를 제거한 순수 본문으로 다시 작성하세요.",
        ["sallim_take", "sallim_effect_propose", "sallim_finish"],
        "after_fix",
    ),
    "EVIDENCE_INVALID": (
        "참조한 근거 사실이 존재하지 않거나 타 건 소속이거나 등급 1(웹 참고) 이하입니다.",
        "sallim_take나 sallim_open으로 같은 건의 검증된 내부 근거를 확인하세요.",
        ["sallim_take", "sallim_find", "sallim_open", "sallim_finish"],
        "after_fix",
    ),
    "APPROVAL_MOVED": (
        "승인 이후 근거 사실·본문·수신처·건 상태가 바뀌어 기존 승인이 무효화되었습니다.",
        "기존 승인을 재사용하지 말고 바뀐 근거를 다시 확인한 뒤 주인의 새 결재를 요청하세요.",
        ["sallim_take", "sallim_open", "sallim_ask", "sallim_finish"],
        "after_owner_action",
    ),
    "WITNESS_CLAIMED": (
        "독립 증인이 이미 이 발송 자리를 선점했습니다. 이중 발송 방지를 위해 재시도가 차단됩니다.",
        "자동 재발송을 시도하지 말고 sallim_take로 상태를 확인해 주인에게 보고하세요.",
        ["sallim_take", "sallim_finish"],
        "never",
    ),
    "NOT_VISIBLE": (
        "요청한 대상을 현재 범위에서 확인할 수 없거나 잠긴 서랍입니다.",
        "ID를 추측하거나 반복 조회하지 말고, 허용된 건 목록을 sallim_wake로 확인하세요.",
        ["sallim_wake", "sallim_finish"],
        "never",
    ),
    "CROSS_MATTER_FORBIDDEN": (
        "다른 건(matter)에 속한 아티팩트·봉투·사실을 교차 참조할 수 없습니다.",
        "현재 작업 중인 건에 속한 ID만 사용하세요.",
        ["sallim_take", "sallim_finish"],
        "after_fix",
    ),
    "INVALID_ARGUMENT": (
        "필수 인자가 빠졌거나, 허용되지 않은 인자 이름 또는 잘못된 자료형이 전달되었습니다.",
        "허용된 인자 목록과 자료형을 확인한 뒤 다시 호출하세요.",
        ["sallim_wake", "sallim_take"],
        "after_fix",
    ),
    "REQUIRED_FIELD": (
        "필수 인자가 누락되었습니다.",
        "누락된 필수 인자를 채워 다시 호출하세요.",
        ["sallim_wake", "sallim_take"],
        "after_fix",
    ),
    "EXACTLY_ONE_ID": (
        "block_id 또는 blob_id 중 정확히 하나를 지정해야 합니다.",
        "sallim_find나 sallim_docs에서 얻은 block_id 또는 blob_id 하나만 넘기세요.",
        ["sallim_find", "sallim_docs", "sallim_open"],
        "after_fix",
    ),
    "NO_SUCH_COLUMN": (
        "요청한 열 이름이 해당 표에 존재하지 않습니다.",
        "응답의 have 목록에 있는 실제 열 이름을 사용하세요.",
        ["sallim_table", "sallim_docs"],
        "after_fix",
    ),
    "NO_SUCH_DOC": (
        "해당 문서 핸들 또는 이름과 일치하는 문서를 찾을 수 없습니다.",
        "sallim_docs로 현재 건의 문서 목록과 핸들(D1 등)을 확인하세요.",
        ["sallim_docs", "sallim_take"],
        "after_fix",
    ),
    "NO_SUCH_TABLE": (
        "해당 표 ID 또는 시트 이름을 찾을 수 없습니다.",
        "sallim_docs로 문서별 표 목록을 확인하세요.",
        ["sallim_docs", "sallim_table"],
        "after_fix",
    ),
    "INVALID_REFERENCE": (
        "존재하지 않거나 폐기되었거나 타 건 소속인 참조 ID가 포함되었습니다.",
        "sallim_take로 유효한 ID를 확인한 뒤 다시 제출하세요.",
        ["sallim_take", "sallim_finish"],
        "after_fix",
    ),
    "INVALID_GRADE": (
        "허용되지 않는 사실 신뢰 등급이거나 AI가 자가 승격할 수 없는 등급입니다.",
        "grade를 생략하거나 0~2 범위의 근거에 맞는 값을 사용하세요.",
        ["sallim_find", "sallim_open", "sallim_claim"],
        "after_fix",
    ),
    "EVIDENCE_REQUIRED": (
        "원본 문서 근거가 확인되지 않거나 지정한 자리에서 값을 찾을 수 없습니다.",
        "sallim_open이나 sallim_read로 원문을 먼저 확인한 뒤 정확한 source_blob_id와 anchor를 넘기세요.",
        ["sallim_find", "sallim_open", "sallim_read", "sallim_claim"],
        "after_fix",
    ),
    "FACT_IMMUTABLE": (
        "원본 문서에서 자동 추출되었거나 주인이 확정한 사실(등급 3~4)은 AI가 임의로 변조할 수 없습니다.",
        "원본 파일이 바뀌었다면 sallim_reindex를 사용하거나, 확인이 필요하면 sallim_ask로 주인에게 물으세요.",
        ["sallim_take", "sallim_reindex", "sallim_ask", "sallim_finish"],
        "after_owner_action",
    ),
    "SCOUT_NOTE_DENIED": (
        "공개 웹 심부름 쪽지에 비공개 정보·개인정보·내부 ID·고엔트로피 토큰 또는 허용되지 않은 패턴이 감지되었습니다.",
        "쪽지를 변형·분할해 재전송하지 말고, 필요한 공개 조건을 주인에게 sallim_ask로 확인하세요.",
        ["sallim_take", "sallim_ask", "sallim_finish"],
        "never",
    ),
    "SCOUT_ISOLATION_UNAVAILABLE": (
        "안전한 격리 실행 환경을 사용할 수 없어 공개 웹 조회를 중단했습니다.",
        "네트워크 조회 없이 현재 내부 자료만으로 진행하거나 주인에게 보고하세요.",
        ["sallim_take", "sallim_ask", "sallim_finish"],
        "never",
    ),
    "SCOUT_FETCH_FAILED": (
        "허용된 공개 출처에서 자료를 가져오지 못했습니다.",
        "외부 출처 미확인으로 정직하게 기록하고 sallim_finish 또는 sallim_ask로 보고하세요.",
        ["sallim_take", "sallim_ask", "sallim_finish"],
        "never",
    ),
    "WEB_UNTRUSTED": (
        "웹에서 가져온 참고 자료(등급 1)는 연락처·봉투·발송 근거·확정 사실로 승격할 수 없습니다.",
        "웹 사실은 참고 표시로만 사용하고, 발송·확정이 필요하면 주인의 내부 확인을 거치세요.",
        ["sallim_take", "sallim_ask", "sallim_finish"],
        "never",
    ),
    "CAPTCHA_HUMAN_REQUIRED": (
        "웹사이트에서 사람 확인(CAPTCHA/Turnstile 등) 챌린지가 감지되어 자동 조작을 즉시 중단했습니다.",
        "절대 우회·클릭을 시도하지 말고, 생성된 sallim_ask 질문 카드로 주인이 직접 확인을 마치기를 기다리세요.",
        ["sallim_take", "sallim_finish"],
        "after_owner_action",
    ),
    "SUBMIT_REQUIRES_SEAL": (
        "되돌릴 수 없는 최종 제출·결제·삭제 단계는 자동 클릭할 수 없으며 네이티브 도장 결재가 필요합니다.",
        "생성된 결재 대기 카드(effect draft)와 프리뷰 스크린샷을 주인에게 보고하고 도장 승인을 기다리세요.",
        ["sallim_take", "sallim_finish"],
        "after_owner_action",
    ),
    "EXPORT_VERIFICATION_FAILED": (
        "출고 검증을 통과하지 못해 파일 내보내기가 거부되었습니다.",
        "failures 항목의 오류 코드와 위치를 확인해 출처(from)나 수식(f)을 고친 뒤 다시 호출하세요.",
        ["sallim_read", "sallim_table", "sallim_export_doc", "sallim_finish"],
        "after_fix",
    ),
    "E_RAW_NUMBER": (
        "출처(from)나 수식(f)이 없는 생숫자는 문서로 출고할 수 없습니다.",
        "숫자에 from('unit:<조각번호>' 또는 'label')을 붙이거나 수식 {f: ...}로 바꾸세요.",
        ["sallim_read", "sallim_table", "sallim_export_doc"],
        "after_fix",
    ),
    "E_MISMATCH": (
        "출고 명세의 숫자가 지정한 원문 근거 자리의 값과 일치하지 않습니다.",
        "sallim_open이나 sallim_read로 원문 자리를 다시 열어 정확한 숫자를 확인하세요.",
        ["sallim_open", "sallim_read", "sallim_export_doc"],
        "after_fix",
    ),
    "E_VERSION": (
        "출고 대상의 판 번호(base_version)가 최신 판과 다릅니다.",
        "최신 출고 판을 확인한 뒤 새 base_version으로 다시 출고하세요.",
        ["sallim_take", "sallim_export_doc"],
        "after_fix",
    ),
    "E_ORIGIN": (
        "출고 근거로 지정한 사실이나 단위가 신뢰할 수 없는 출처(등급 1 이하·웹 참고·타 건)입니다.",
        "같은 건의 내부 원본 문서(등급 2 이상 또는 unit:<조각번호>)를 근거로 지정하세요.",
        ["sallim_open", "sallim_read", "sallim_table", "sallim_export_doc"],
        "after_fix",
    ),
    "E_FORMULA": (
        "수식 문법·참조·조건 연산자 또는 독립 재계산 검산에서 불일치가 감지되었습니다.",
        "수식 문법과 참조 범위({표ID!열이름}) 및 조건식을 수정한 뒤 다시 출고하세요.",
        ["sallim_table", "sallim_export_doc"],
        "after_fix",
    ),
    "E_SPEC": (
        "출고 명세(blocks/tables/runs) 스키마에 알 수 없는 키나 지원하지 않는 블록 형식이 포함되었습니다.",
        "오류 메시지의 허용 키 목록과 예시(para의 runs 배열 등)를 확인해 명세를 고친 뒤 다시 호출하세요.",
        ["sallim_export_doc"],
        "after_fix",
    ),
    "E_SOURCE_CHANGED": (
        "색인 이후 원본 파일이 변경되어 기존 근거로는 출고할 수 없습니다.",
        "sallim_reindex로 변경된 원본 파일을 다시 색인한 뒤 출고하세요.",
        ["sallim_reindex", "sallim_docs", "sallim_export_doc"],
        "after_fix",
    ),
    "E_PDF_AUDIT": (
        "생성된 PDF가 A4 페이지 규격 또는 본문·숫자 순서 감사를 통과하지 못했습니다.",
        "PDF 생성 설정 및 본문 구성을 점검한 뒤 다시 출고하세요.",
        ["sallim_export_doc"],
        "after_fix",
    ),
    "WAKE_STALE": (
        "이미 마감되었거나 이전 세대에 속한 실행(run_id)에서는 인수인계 영수증을 덮어쓸 수 없습니다.",
        "새 실행에서 sallim_wake로 최신 상태를 확인하세요.",
        ["sallim_wake"],
        "never",
    ),
    "AMBIGUOUS_DOCUMENT": (
        "지정한 문서 이름이 2개 이상의 문서와 일치합니다.",
        "응답의 candidates 목록에서 정확한 문서 번호(D1 등)나 blob_id를 골라 다시 호출하세요.",
        ["sallim_docs", "sallim_read", "sallim_find"],
        "after_fix",
    ),
    "MCP_POLICY_BLOCKED": (
        "클라이언트 승인 정책에 의해 도구 호출이 차단되었습니다.",
        "허용된 어댑터 또는 오프라인 폴백으로 전환합니다.",
        [],
        "never",
    ),
    "HUSH_REMOTE_FORBIDDEN": (
        "비밀 서랍(hush=1) 건의 글은 이 맥 밖의 원격 두뇌·클라우드·모바일로 보낼 수 없습니다.",
        "이 맥의 온디바이스 두뇌(Apple 내장 모델 또는 로컬 모델)나 무모델 검색만 사용하세요.",
        ["sallim_take", "sallim_finish"],
        "never",
    ),
    "DISK_SPACE_INSUFFICIENT": (
        "선택한 로컬 모델을 내려받기에는 남은 디스크 저장 공간이 부족합니다.",
        "디스크 공간을 확보하거나 더 가벼운 모델 또는 맥 내장 AI/계정 연결을 사용해 주세요.",
        [],
        "after_owner_action",
    ),
    "INTERNAL_ERROR": (
        "처리 중 예상치 못한 내부 오류가 발생했습니다.",
        "sallim_take로 상태를 다시 확인하고 필요 시 주인에게 보고하세요.",
        ["sallim_take", "sallim_finish"],
        "never",
    ),
}


class DomainRefusal(Exception):
    """구조화된 자기교정 거절 오류."""

    def __init__(
        self,
        code: str,
        error: str | None = None,
        *,
        why_blocked: str | None = None,
        fix_hint: str | None = None,
        allowed_next_calls: list[str] | None = None,
        retry: str | None = None,
        side_effect: str = "none",
        context: dict[str, Any] | None = None,
    ) -> None:
        cat_why, cat_fix, cat_next, cat_retry = ERROR_CATALOG.get(
            code, ERROR_CATALOG["INTERNAL_ERROR"]
        )
        self.code = code
        self.error = error or cat_why
        self.why_blocked = why_blocked or cat_why
        self.fix_hint = fix_hint or cat_fix
        self.allowed_next_calls = (
            list(allowed_next_calls) if allowed_next_calls is not None else list(cat_next)
        )
        self.retry = retry or cat_retry
        self.side_effect = side_effect
        self.context = dict(context) if context else {}
        self.trace_id = f"tr_{secrets.token_hex(4)}"
        super().__init__(self.error)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": False,
            "code": self.code,
            "error": self.error,
            "why_blocked": self.why_blocked,
            "fix_hint": self.fix_hint,
            "allowed_next_calls": self.allowed_next_calls,
            "retry": self.retry,
            "side_effect": self.side_effect,
            "trace_id": self.trace_id,
        }
        if self.context:
            payload["context"] = self.context
        return payload


def _merge_phase3_error_catalogs() -> None:
    """Phase 3C~3G 확장 모듈의 오류 카탈로그를 ERROR_CATALOG에 병합한다."""
    try:
        from .desktop_gui import DESKTOP_GUI_ERROR_CATALOG

        for code, entry in DESKTOP_GUI_ERROR_CATALOG.items():
            ERROR_CATALOG.setdefault(code, entry)
    except Exception:
        pass
    try:
        from .voice_call import VOICE_CALL_ERROR_CATALOG

        for code, entry in VOICE_CALL_ERROR_CATALOG.items():
            ERROR_CATALOG.setdefault(code, entry)
    except Exception:
        pass
    try:
        from .exe_repackager import EXE_REPACKAGER_ERROR_CATALOG

        for code, entry in EXE_REPACKAGER_ERROR_CATALOG.items():
            ERROR_CATALOG.setdefault(code, entry)
    except Exception:
        pass
    try:
        from .workshop import WORKSHOP_ERROR_CATALOG

        for code, meta in WORKSHOP_ERROR_CATALOG.items():
            summary = str(meta.get("summary") or code)
            retry = "after_fix" if meta.get("retryable") else "never"
            ERROR_CATALOG.setdefault(code, (summary, "코딩 공방 정책 및 작업 상태를 확인하세요.", ["kordel_coding_workshop", "sallim_finish"], retry))
    except Exception:
        pass
    try:
        from .vm_bridge import VM_BRIDGE_ERROR_CATALOG

        for code, meta in VM_BRIDGE_ERROR_CATALOG.items():
            summary = str(meta.get("summary") or code)
            retry = "after_fix" if meta.get("retryable") else "never"
            ERROR_CATALOG.setdefault(code, (summary, "게스트 런타임 브리지 정책 및 상태를 확인하세요.", ["kordel_vm_bridge", "sallim_finish"], retry))
    except Exception:
        pass
    try:
        from .voice_messenger import VOICE_MESSENGER_ERROR_CATALOG

        for code, entry in VOICE_MESSENGER_ERROR_CATALOG.items():
            ERROR_CATALOG.setdefault(code, entry)
    except Exception:
        pass


_merge_phase3_error_catalogs()


def classify_exception(exc: Exception, *, operation: str = "") -> DomainRefusal:
    """일반 예외(SQLite 트리거, PermissionError, Phase 3 거절 예외 등)를 구조화된 DomainRefusal로 변환한다."""
    if isinstance(exc, DomainRefusal):
        return exc

    # Phase 3C~3G 모듈 자체 거절 예외(DesktopGUIRefusal, VoiceCallRefusal, ExeRepackageRefusal, WorkshopRefusal, VmBridgeRefusal)
    exc_code = getattr(exc, "code", None)
    if isinstance(exc_code, str) and exc_code:
        detail = (
            getattr(exc, "why_blocked", None)
            or getattr(exc, "detail", None)
            or getattr(exc, "message", None)
            or str(exc)
        )
        ctx = getattr(exc, "context", None)
        return DomainRefusal(exc_code, str(detail), context=ctx if isinstance(ctx, dict) else {"operation": operation})

    msg = str(exc)
    low = msg.lower()

    if isinstance(exc, sqlite3.IntegrityError):
        if "op_yields_to_owner" in msg:
            return DomainRefusal("OWNER_EDITED", "주인이 직접 편집한 자리입니다.", context={"operation": operation})
        if "raw digits forbidden" in msg:
            return DomainRefusal(
                "TEMPLATE_RAW_DIGITS",
                "템플릿의 {f:자리표} 바깥에 생숫자를 직접 적을 수 없습니다.",
                context={"operation": operation},
            )
        if "owner-placed" in msg:
            return DomainRefusal("OWNER_PLACED", "주인이 놓은 아티팩트 자리는 이동·개명할 수 없습니다.")
        if "web_immutable" in low or "web_untrusted" in low:
            return DomainRefusal("WEB_UNTRUSTED", "웹 참고 자료(등급 1)는 수정하거나 승격할 수 없습니다.")
        if "grade" in low and "check constraint" in low:
            return DomainRefusal("INVALID_GRADE", "사실 신뢰 등급은 0~4 범위여야 합니다.")
        if "foreign key" in low:
            return DomainRefusal("INVALID_REFERENCE", "참조한 대상 ID가 장부에 존재하지 않습니다.", context={"operation": operation})
        if "not null" in low:
            return DomainRefusal("REQUIRED_FIELD", "필수 항목이 비어 있습니다.", context={"operation": operation})
        return DomainRefusal("INVALID_ARGUMENT", "장부 제약 조건을 위반했습니다.", context={"operation": operation})

    if isinstance(exc, PermissionError):
        if "moved" in low or "변동 감지" in msg:
            return DomainRefusal("APPROVAL_MOVED", msg)
        if "미검증" in msg or "unverified" in low:
            return DomainRefusal("RECIPIENT_UNVERIFIED", msg)
        if "숨은" in msg or "제어/혼동" in msg:
            return DomainRefusal("UNSAFE_TEXT", msg)
        if "봉투" in msg or "맡긴 일이 아니" in msg:
            return DomainRefusal("ENVELOPE_INVALID", msg)
        if "독립 증인" in msg or "witness" in low:
            return DomainRefusal("WITNESS_CLAIMED", msg)
        if "잠긴" in msg or "찾을 수 없" in msg:
            return DomainRefusal("NOT_VISIBLE", "요청한 대상을 확인할 수 없거나 잠긴 서랍입니다.")
        return DomainRefusal("NOT_VISIBLE", msg)

    if isinstance(exc, KeyError):
        return DomainRefusal("INVALID_REFERENCE", f"대상을 찾을 수 없습니다: {msg}", context={"operation": operation})

    if isinstance(exc, (ValueError, TypeError)):
        return DomainRefusal("INVALID_ARGUMENT", msg, context={"operation": operation})

    return DomainRefusal("INTERNAL_ERROR", "요청 처리 중 내부 오류가 발생했습니다.", context={"operation": operation})


# ── JSON Schema 기반 도구 인자 엄격 검증 (Claude args_check.py 정식 통합) ────
_TYPE_MAP: dict[str, type | tuple[type, ...]] = {
    "object": dict,
    "array": list,
    "string": str,
    "boolean": bool,
    "null": type(None),
}


def _fits_type(expected: str, value: Any) -> bool:
    if expected in ("number", "integer"):
        if isinstance(value, bool):
            return False
        return isinstance(value, int if expected == "integer" else (int, float))
    py_t = _TYPE_MAP.get(expected)
    return isinstance(value, py_t) if py_t is not None else True


def check_schema_args(schema: dict[str, Any], value: Any, at: str = "", root: dict[str, Any] | None = None) -> list[str]:
    """inputSchema 기준으로 인자를 검사해 오류 문자열 목록을 반환한다(빈 리스트면 통과)."""
    root = root or schema
    here = at or "인자"

    if "$ref" in schema:
        ref_name = schema["$ref"].rsplit("/", 1)[1]
        return check_schema_args(root["$defs"][ref_name], value, at, root)

    if "oneOf" in schema:
        kinds = [
            x if "$ref" not in x else root["$defs"][x["$ref"].rsplit("/", 1)[1]]
            for x in schema["oneOf"]
        ]
        if any(not check_schema_args(k, value, at, root) for k in kinds):
            return []
        objs = [k for k in kinds if "properties" in k]
        tags = [t for k in objs for t in k["properties"].get("t", {}).get("enum", ())]
        if isinstance(value, dict) and objs:
            if tags and value.get("t") not in tags:
                return [f"{here}.t: {', '.join(tags)} 가운데 하나여야 함"]
            best = max(
                (k for k in objs if not tags or value["t"] in k["properties"]["t"]["enum"]),
                key=lambda k: len(set(value) & set(k["properties"])),
            )
            return check_schema_args(best, value, at, root)
        return min((check_schema_args(k, value, at, root) for k in kinds), key=len)

    want = schema.get("type", [])
    want_list = [want] if isinstance(want, str) else list(want)
    if want_list and not any(_fits_type(t, value) for t in want_list):
        return [f"{here}: {' 또는 '.join(want_list)} 이어야 함"]

    if "enum" in schema and value not in schema["enum"]:
        return [f"{here}: {', '.join(map(str, schema['enum']))} 가운데 하나여야 함"]

    problems: list[str] = []
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            problems.append(f"{here}: 비어 있을 수 없음")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            problems.append(f"{here}: {value[:30]!r} 는 정해진 형식이 아님")

    if _fits_type("number", value):
        if "minimum" in schema and value < schema["minimum"]:
            problems.append(f"{here}: {schema['minimum']} 이상이어야 함")
        if "maximum" in schema and value > schema["maximum"]:
            problems.append(f"{here}: {schema['maximum']} 이하여야 함")

    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            problems.append(f"{here}: 최소 {schema['minItems']}개 필요")
        item_schema = schema.get("items", {})
        if item_schema:
            for idx, item in enumerate(value):
                problems.extend(check_schema_args(item_schema, item, f"{at}[{idx}]", root))

    if isinstance(value, dict):
        props = schema.get("properties", {})
        dot = f"{at}." if at else ""
        for req_k in schema.get("required", ()):
            if req_k not in value:
                problems.append(f"{dot}{req_k}: 필수 인자 누락")
        # 최상위는 항상 추가 인자(additionalProperties) 금지
        allow_extra = schema.get("additionalProperties", bool(at))
        if allow_extra is False:
            for k in value:
                if k not in props:
                    problems.append(f"{dot}{k}: 허용되지 않는 인자")
        for k, v in value.items():
            if k in props:
                problems.extend(check_schema_args(props[k], v, f"{dot}{k}", root))

    return problems


def validate_tool_args(tool_def: dict[str, Any], args: Any) -> dict[str, Any]:
    """도구 호출 인자를 검증하고, 실패 시 허용 인자 목록과 함께 DomainRefusal을 던진다."""
    schema = tool_def.get("inputSchema", {"type": "object", "properties": {}})
    if not isinstance(args, dict):
        raise DomainRefusal(
            "INVALID_ARGUMENT",
            "도구 인자는 JSON 객체(dict)여야 합니다.",
            context={"tool": tool_def["name"], "allowed_args": sorted(schema.get("properties", {}).keys())},
        )
    problems = check_schema_args(schema, args)
    if problems:
        allowed = sorted(schema.get("properties", {}).keys())
        required = list(schema.get("required", ()))
        raise DomainRefusal(
            "INVALID_ARGUMENT",
            f"{tool_def['name']} 인자 오류: " + "; ".join(problems[:5]),
            why_blocked="; ".join(problems[:5]),
            fix_hint=f"허용 인자({', '.join(allowed)})와 필수 인자({', '.join(required)})를 확인해 다시 호출하세요.",
            context={
                "tool": tool_def["name"],
                "problems": problems[:8],
                "allowed_args": allowed,
                "required_args": required,
            },
        )
    return args
