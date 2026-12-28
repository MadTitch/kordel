"""Kordel Phase 5 — Hands-Free Background Voice Messenger Relay (`voice_messenger.py`).

카카오톡(안드로이드 보조기기 브리지 / 맥 비포커스 백그라운드) · 텔레그램 · 슬랙 · 사내 웹훅을
화면에 창을 띄우거나 포커스를 빼앗지 않고 백그라운드 음성만으로 읽고 답장하는 안전 중계 엔진.

핵심 4대 결정론 안전 장치:
  1. 창 포커스 탈취 0%: 안드로이드 보조기기 HMAC(`KORDEL1`) RemoteInput + HTTPS 백그라운드 채널 +
     맥 데스크톱 백그라운드 어댑터(`activate_app=False` 강제, 위반 시 `VOICE_WINDOW_FOCUS_FORBIDDEN`).
  2. 수신 메시지 온디바이스 낭독 (`InboundVoiceReader`): `off` | `announce_sender` | `read_aloud`,
     `allowed_rooms` / `muted_rooms` / `dnd` 필터, macOS 온디바이스 TTS 직렬 재생(외부 전송 0B),
     최근 수신 대화 `active_reply_target` (180초 TTL) 자동 문맥 유지.
  3. 말한 그대로 (`verbatim`) 보존 + 귀로 듣는 복창 확답 게이트 (`VoiceReadBackGate`):
     - 기본 `mode="verbatim"`에서 호출 명령 틀만 분리하고 사용자가 말한 문장을 글자 그대로 보존.
     - 온디바이스 TTS로 `"{수신자}({채널})에게 ‘{본문}’라고 보낼까요?"` 복창 + 30초 TTL 1회성 SHA-256 `challenge_id`.
     - 부정어 최우선 차단 (`VOICE_CONFIRM_CANCELLED`): `"아니"`, `"취소"`, `"보내지 마"`, `"잠깐"`, `"다시"` 등이
       포함되면 긍정어가 함께 있더라도 무조건 취소(오발송 0건).
     - 고위험 본문(계좌·카드·주민번호·비밀번호·OTP·금전 송금) 또는 대규모 단체방(`member_count >= 10` /
       `is_broadcast=True`) / 미검증 수신자는 음성 단독 발송 차단(`VOICE_HIGH_RISK_REQUIRES_SEAL`) 및
       본체 R3 도장 결재 카드로 자동 승격.
  4. 1회성 소비 + 물리 분리 `IndependentWitness` SQLite CAS: 동시 경합·재시도에서도 백그라운드 발송
     정확히 1회(중복 발송 0건) 보장.
"""

from __future__ import annotations

import hashlib
import json
import queue
import re
import secrets
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

from .channels import (
    KakaoCompanionBridge,
    SignedWebhookAdapter,
    SlackWebhookAdapter,
    TelegramAdapter,
)
from .ledger import Ledger, now_ts
from .native import native_stt, native_tts
from .witness import IndependentWitness


# ---------------------------------------------------------------------------
# 0. 상수 · 오류 카탈로그 · MCP 도구 정의 (28번째 시스템콜)
# ---------------------------------------------------------------------------

VALID_READ_MODES = frozenset({"off", "announce_sender", "read_aloud"})
VALID_DRAFT_MODES = frozenset({"verbatim", "polish"})
DEFAULT_CHALLENGE_TTL_SEC = 30.0
DEFAULT_REPLY_TARGET_TTL_SEC = 180.0
LARGE_GROUP_THRESHOLD = 10

CHANNEL_LABELS_KO: dict[str, str] = {
    "kakao": "카톡",
    "kakao_companion": "카톡",
    "kakao_desktop_bg": "카톡",
    "telegram": "텔레그램",
    "slack": "슬랙",
    "webhook": "사내 메신저",
}

VOICE_MESSENGER_ERROR_CATALOG: dict[str, tuple[str, str, list[str], str]] = {
    "VOICE_CONFIRM_CANCELLED": (
        "사용자의 취소·부정 발화가 감지되어 백그라운드 메시지 전송을 취소했습니다.",
        "발송이 취소되었으며 아무 메시지도 전송되지 않았습니다. 새로 말해서 초안을 다시 준비하세요.",
        ["kordel_voice_messenger", "sallim_finish"],
        "never",
    ),
    "VOICE_CONFIRM_EXPIRED": (
        "음성 복창 확인 유효 시간(30초)이 만료되어 안전을 위해 전송을 중단했습니다.",
        "초안을 다시 준비(prepare_reply)해 새 복창 확인을 받으세요.",
        ["kordel_voice_messenger"],
        "after_fix",
    ),
    "VOICE_CONFIRM_AMBIGUOUS": (
        "확답 발화가 명확한 긍정('응 보내', '보내줘' 등)이나 취소로 판별되지 않아 전송을 보류했습니다.",
        "다시 한 번 '응 보내' 또는 '취소'로 또렷하게 답해 주세요.",
        ["kordel_voice_messenger"],
        "after_fix",
    ),
    "VOICE_CONFIRM_REPLAYED": (
        "이미 소비되었거나 독립 증인이 선점한 복창 확인입니다. 중복 전송이 차단됩니다.",
        "중복 발송 방지를 위해 재시도하지 말고 상태를 확인하세요.",
        ["kordel_voice_messenger", "sallim_take"],
        "never",
    ),
    "VOICE_HIGH_RISK_REQUIRES_SEAL": (
        "민감 정보(계좌·카드·인증번호·송금) 또는 대규모 단체방·미검증 대상 메시지는 음성만으로 보낼 수 없어 본체 도장 확인으로 전환했습니다.",
        "맥 본체 화면의 도장 결재 카드에서 내용을 직접 확인하고 도장을 승인해 주세요.",
        ["sallim_take", "sallim_finish"],
        "after_owner_action",
    ),
    "VOICE_WINDOW_FOCUS_FORBIDDEN": (
        "백그라운드 음성 메신저는 앱 창 활성화(activate_app=True)나 포커스 탈취를 허용하지 않습니다.",
        "activate_app=False 비포커스 백그라운드 어댑터만 사용하세요.",
        ["kordel_voice_messenger"],
        "never",
    ),
    "VOICE_NO_REPLY_TARGET": (
        "답장할 최근 대화방이나 수신자가 지정되지 않았습니다.",
        "수신자 또는 방을 지정하거나 최근 수신 메시지가 도착한 뒤 다시 시도하세요.",
        ["kordel_voice_messenger"],
        "after_fix",
    ),
    "VOICE_CHANNEL_UNAVAILABLE": (
        "지정한 메신저 백그라운드 어댑터가 연결되어 있지 않거나 회신 토큰이 없습니다.",
        "카카오톡 보조기기 브리지 또는 텔레그램·슬랙 채널 설정을 확인하세요.",
        ["kordel_voice_messenger", "sallim_ask"],
        "after_owner_action",
    ),
    "VOICE_MESSENGER_INVALID": (
        "음성 메신저 요청 인자가 올바르지 않거나 금지된 제어문자가 포함되었습니다.",
        "허용된 action과 본문 형식을 확인해 다시 호출하세요.",
        ["kordel_voice_messenger"],
        "after_fix",
    ),
}


class VoiceMessengerRefusal(Exception):
    """구조화 자기교정 거절 오류 (Kordel DomainRefusal 호환)."""

    def __init__(
        self,
        code: str,
        why_blocked: str | None = None,
        *,
        context: dict[str, Any] | None = None,
    ) -> None:
        meta = VOICE_MESSENGER_ERROR_CATALOG.get(
            code,
            ("음성 메신저 안전 정책에 의해 거절되었습니다.", "설정을 확인하세요.", ["kordel_voice_messenger"], "never"),
        )
        self.code = code
        self.why_blocked = why_blocked or meta[0]
        self.fix_hint = meta[1]
        self.allowed_next_calls = list(meta[2])
        self.retry = meta[3]
        self.context = dict(context or {})
        super().__init__(f"[{self.code}] {self.why_blocked}")

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": False,
            "code": self.code,
            "error": self.why_blocked,
            "why_blocked": self.why_blocked,
            "fix_hint": self.fix_hint,
            "allowed_next_calls": self.allowed_next_calls,
            "retry": self.retry,
        }
        if self.context:
            payload["context"] = self.context
        return payload


KORDEL_VOICE_MESSENGER_TOOL_DEFINITION: dict[str, Any] = {
    "name": "kordel_voice_messenger",
    "description": (
        "화면을 보거나 창을 띄우지 않고 백그라운드에서 카카오톡·텔레그램·슬랙 메시지를 온디바이스 음성으로 "
        "읽어주고, 사용자가 말한 문장을 그대로(verbatim) 받아적어 귀로 복창 확인('응 보내') 후 1회 안전 전송한다. "
        "부정 발화는 최우선 취소되며, 민감정보·대규모 단체방·미검증 대상은 본체 R3 도장으로 승격된다."
    ),
    "inputSchema": {
        "type": "object",
        "additionalProperties": False,
        "required": ["action"],
        "properties": {
            "action": {
                "type": "string",
                "enum": [
                    "set_mode",
                    "ingest_incoming",
                    "read_unread",
                    "prepare_reply",
                    "confirm_reply",
                    "cancel_reply",
                    "status",
                ],
            },
            "matter_id": {"type": "string", "minLength": 1},
            "read_mode": {"type": "string", "enum": ["off", "announce_sender", "read_aloud"]},
            "dnd": {"type": "boolean"},
            "allowed_rooms": {"type": "array", "items": {"type": "string"}},
            "muted_rooms": {"type": "array", "items": {"type": "string"}},
            "channel": {"type": "string", "minLength": 1},
            "room_id": {"type": "string", "minLength": 1},
            "sender": {"type": "string", "minLength": 1},
            "recipient": {"type": "string", "minLength": 1},
            "text": {"type": "string"},
            "spoken_text": {"type": "string"},
            "spoken_answer": {"type": "string"},
            "audio_path": {"type": "string"},
            "reply_to": {"type": "string"},
            "mode": {"type": "string", "enum": ["verbatim", "polish"]},
            "challenge_id": {"type": "string", "minLength": 1},
            "member_count": {"type": "integer", "minimum": 1, "maximum": 100000},
            "is_broadcast": {"type": "boolean"},
            "verified_room": {"type": "boolean"},
            "contact_id": {"type": "string"},
            "envelope_id": {"type": "string"},
        },
    },
}


# ---------------------------------------------------------------------------
# 1. 텍스트 위생 · Verbatim 추출 · 고위험 판정 · 부정/긍정 판정
# ---------------------------------------------------------------------------

_UNSAFE_CONTROL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)

# 고위험 메시지 결정론 탐지 패턴 (계좌·카드·주민번호·OTP/비밀번호·금전 송금)
_HIGH_RISK_CONTENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("card_number", re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")),
    ("korean_rrn", re.compile(r"\b\d{6}\s*-\s*[1-4]\d{6}\b")),
    (
        "bank_account",
        re.compile(
            r"(?:계좌\s*번호|계좌로|입금\s*계좌|(?:국민|신한|우리|하나|농협|기업|카카오뱅크|토스뱅크|케이뱅크)\s*[\d-]{8,}|"
            r"\b\d{2,4}-\d{2,6}-\d{2,6}(?:-\d{1,3})?\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "secret_or_otp",
        re.compile(
            r"(?:비밀\s*번호|패스워드|인증\s*번호|보안\s*코드|\botp\b|\bpin\b\s*\d{4,}|password|verification\s*code)",
            re.IGNORECASE,
        ),
    ),
    (
        "money_transfer",
        re.compile(
            r"(?:계좌\s*이체|송금\s*(?:해|하|할|보내|완료|부탁)|입금\s*(?:해|하|할|보내|부탁)|"
            r"이체\s*(?:해|하|할|보내|부탁)|(?:\d[\d,]*\s*(?:만|천)?\s*원)\s*(?:을|를)?\s*(?:송금|입금|이체|보내|부쳐))",
            re.IGNORECASE,
        ),
    ),
)

# 부정어 최우선 차단 패턴 — 하나라도 매칭되면 긍정어가 함께 있어도 무조건 취소!
_NEGATIVE_CONFIRM_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"아니(?:요|야|야요|거든|야\b)?"),
    re.compile(r"아뇨"),
    re.compile(r"취소"),
    re.compile(r"보내지\s*마"),
    re.compile(r"전송하지\s*마"),
    re.compile(r"하지\s*마"),
    re.compile(r"안\s*보낼"),
    re.compile(r"안\s*보내"),
    re.compile(r"보내면\s*안"),
    re.compile(r"잠깐"),
    re.compile(r"다시"),
    re.compile(r"틀렸"),
    re.compile(r"잘못"),
    re.compile(r"스톱"),
    re.compile(r"멈춰"),
    re.compile(r"그만"),
    re.compile(r"말고"),
    re.compile(r"\bno\b", re.IGNORECASE),
    re.compile(r"\bnope\b", re.IGNORECASE),
    re.compile(r"\bcancel\b", re.IGNORECASE),
    re.compile(r"\bwait\b", re.IGNORECASE),
    re.compile(r"\bstop\b", re.IGNORECASE),
    re.compile(r"\bdon'?t\b", re.IGNORECASE),
    re.compile(r"\bdo\s+not\b", re.IGNORECASE),
)

# 명확한 긍정 확답 패턴 (부정어가 0건일 때만 평가)
_AFFIRMATIVE_CONFIRM_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^(?:응|어|네|예|그래|좋아|맞아|맞아요|오케이|ㅇㅇ)(?:[\s,.!?]*(?:응|네|예|보내|보내줘|보내\s*줘|보내세요|보내라|전송|전송해|전송해줘|전송해\s*줘|그래|맞아|오케이|바로|지금|그대로))*[.!?]*$"),
    re.compile(r"^(?:그대로\s*)?(?:응\s*)?(?:바로\s*)?(?:보내\s*줘요?|보내\s*주세요|보내\s*줘|보내세요|보내라|보내|전송해\s*줘요?|전송해\s*주세요|전송해\s*줘|전송하세요|전송해|전송)[.!?]*$"),
    re.compile(r"^(?:yes|yeah|yep|ok|okay|sure|confirm|send|send\s+it|go\s+ahead)(?:[\s,.!?]+(?:send|send\s+it|please|now))?[.!?]*$", re.IGNORECASE),
)

# Verbatim 발화에서 호출 프레임만 분리하기 위한 접두/접미 패턴
_CHANNEL_HINT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("kakao_companion", re.compile(r"(?:카카오톡|카톡)")),
    ("telegram", re.compile(r"(?:텔레그램|telegram)", re.IGNORECASE)),
    ("slack", re.compile(r"(?:슬랙|slack)", re.IGNORECASE)),
    ("webhook", re.compile(r"(?:사내\s*메신저|웹훅|webhook)", re.IGNORECASE)),
)

_FRAMING_SUFFIX_RE = re.compile(
    r"(?:라고|이라고|으라고|고)?\s*"
    r"(?:말한\s*그대로|그대로|원문\s*그대로)?\s*"
    r"(?:답장\s*보내\s*줘요?|답장\s*보내\s*주세요|답장\s*보내\s*줘|답장\s*보내|답장해\s*줘요?|답장해\s*주세요|답장해\s*줘|답장해|"
    r"전송해\s*줘요?|전송해\s*주세요|전송해\s*줘|전송해|전송|"
    r"보내\s*줘요?|보내\s*주세요|보내\s*줘|보내세요|보내라|보내)[.!?]*$"
)


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_hex(raw: str | bytes) -> str:
    b = raw.encode("utf-8") if isinstance(raw, str) else raw
    return hashlib.sha256(b).hexdigest()


def _sanitize_text(text: str, field_name: str = "text") -> str:
    if not isinstance(text, str):
        raise VoiceMessengerRefusal("VOICE_MESSENGER_INVALID", f"{field_name}는 문자열이어야 합니다.")
    if _UNSAFE_CONTROL_RE.search(text):
        raise VoiceMessengerRefusal(
            "VOICE_MESSENGER_INVALID",
            f"{field_name}에 허용되지 않는 숨은 제어문자나 방향 반전 문자가 포함되었습니다.",
        )
    return text.strip()


def _channel_label(channel: str) -> str:
    return CHANNEL_LABELS_KO.get((channel or "").strip().lower(), channel or "메신저")


def extract_verbatim_body(
    spoken_text: str,
    *,
    mode: str = "verbatim",
) -> dict[str, Any]:
    """호출 명령 틀만 분리하고 사용자가 말한 메시지 본문을 원형 그대로(`verbatim`) 추출한다.

    예:
      "박지훈 님 카톡에 공항 도착했어 30분 뒤에 로비에서 보자라고 그대로 보내줘"
        -> recipient_hint="박지훈", channel_hint="kakao_companion",
           body="공항 도착했어 30분 뒤에 로비에서 보자"
      "답장으로 지금 출발했어 10분 뒤에 도착해라고 그대로 보내줘"
        -> recipient_hint=None, channel_hint=None,
           body="지금 출발했어 10분 뒤에 도착해"
    """
    if mode not in VALID_DRAFT_MODES:
        raise VoiceMessengerRefusal("VOICE_MESSENGER_INVALID", f"지원하지 않는 작성 모드입니다: {mode}")

    raw = _sanitize_text(spoken_text, "spoken_text")
    if not raw:
        raise VoiceMessengerRefusal("VOICE_MESSENGER_INVALID", "보낼 메시지 내용이 비어 있습니다.")

    channel_hint: str | None = None
    recipient_hint: str | None = None
    work = raw

    # 1) 따옴표로 감싼 본문이 명시되어 있으면 프레임과 본문을 명확히 분리
    quoted = re.search(r"['\"‘“](.+?)['\"’”]", work)
    if quoted:
        prefix = work[: quoted.start()].strip()
        for ch_key, pat in _CHANNEL_HINT_PATTERNS:
            if pat.search(prefix):
                channel_hint = ch_key
                break
        rec_m = re.match(
            r"^(?:코델아\s*,?\s*)?(?:(?:방금\s*온|아까|그)\s*(?:사람|분)|([가-힣A-Za-z0-9_.\s]{1,24}?)(?:\s*님)?)\s*(?:한테|에게|께|(?:카카오톡|카톡|텔레그램|슬랙)\s*(?:으로|에|방에))",
            prefix,
        )
        if rec_m and rec_m.group(1):
            cand = re.sub(r"\s*(?:카카오톡|카톡|텔레그램|슬랙|답장으로|답장)$", "", rec_m.group(1)).strip()
            if cand and cand not in ("답장", "메시지", "카톡", "슬랙", "텔레그램"):
                recipient_hint = cand
        body = quoted.group(1).strip()
    else:
        # 2) 호출 접두어 제거 ("코델아", "답장으로", "<이름>님 카톡에", "그 사람한테" 등)
        work = re.sub(r"^코델아\s*,?\s*", "", work).strip()

        prefix_patterns = (
            # "<이름>님 카톡에 <본문>" / "<이름> 슬랙으로 <본문>"
            re.compile(
                r"^(?P<rec>[가-힣A-Za-z0-9_.]{1,20}(?:\s+[가-힣A-Za-z0-9_.]{1,12})?)\s*(?:님)?\s*"
                r"(?P<ch>카카오톡|카톡|텔레그램|슬랙|사내\s*메신저)(?:방)?(?:으로|에|으로\s*답장)?\s+(?P<body>.+)$"
            ),
            # "그 사람한테 / 방금 온 분에게 / <이름>한테 <본문>"
            re.compile(
                r"^(?:(?P<anon>(?:방금\s*온|아까\s*온|방금|아까|그)\s*(?:사람|분|상대))|(?P<rec>[가-힣A-Za-z0-9_.]{1,20}(?:\s+[가-힣A-Za-z0-9_.]{1,12})?)\s*(?:님)?)"
                r"\s*(?:한테|에게|께)\s*(?:(?P<ch>카카오톡|카톡|텔레그램|슬랙)(?:으로|에)?\s*)?(?:답장으로\s+)?(?P<body>.+)$"
            ),
            # "답장으로 / 답장 / 카톡으로 / 슬랙에 <본문>"
            re.compile(
                r"^(?:(?P<ch>카카오톡|카톡|텔레그램|슬랙)(?:으로|에)?\s*)?(?:답장으로|답장|메시지로)\s+(?P<body>.+)$"
            ),
            re.compile(
                r"^(?P<ch>카카오톡|카톡|텔레그램|슬랙)(?:으로|에)\s+(?P<body>.+)$"
            ),
        )

        body = work
        for pat in prefix_patterns:
            m = pat.match(work)
            if m:
                gd = m.groupdict()
                if gd.get("rec"):
                    cand = re.sub(r"\s*님$", "", gd["rec"].strip()).strip()
                    if cand not in ("답장", "메시지", "카톡", "슬랙", "텔레그램"):
                        recipient_hint = cand
                if gd.get("ch"):
                    for ch_key, cpat in _CHANNEL_HINT_PATTERNS:
                        if cpat.search(gd["ch"]):
                            channel_hint = ch_key
                            break
                body = gd["body"].strip()
                break

        # 3) 뒤쪽 전송 명령 틀만 제거 ("~라고 그대로 보내줘", "~라고 답장해", "~라고 보내")
        stripped = _FRAMING_SUFFIX_RE.sub("", body).strip()
        # 본문 자체를 다 지워 버리지 않도록 비어 있으면 원문 유지
        if stripped:
            body = stripped

        # 따옴표 잔여 제거 (문장 양끝에 쌍으로 둘러싸인 경우만)
        if len(body) >= 2 and ((body[0] == '"' and body[-1] == '"') or (body[0] == "'" and body[-1] == "'") or (body[0] == "‘" and body[-1] == "’") or (body[0] == "“" and body[-1] == "”")):
            body = body[1:-1].strip()

    if not body:
        raise VoiceMessengerRefusal("VOICE_MESSENGER_INVALID", "추출된 메시지 본문이 비어 있습니다.")

    final_text = body
    if mode == "polish":
        # 명시적으로 polish를 요청한 경우에만 마침표/정중한 끝맺음 보정
        if not re.search(r"[.!?요다]$", final_text):
            final_text = final_text + "입니다."
        elif final_text.endswith("요"):
            final_text = final_text + "."

    return {
        "mode": mode,
        "exact_text": final_text,
        "recipient_hint": recipient_hint,
        "channel_hint": channel_hint,
        "preserved_verbatim": mode == "verbatim",
    }


def classify_voice_confirmation(spoken_answer: str) -> tuple[str, str]:
    """후속 음성 확답을 판정한다.

    반환: ("cancelled" | "confirmed" | "ambiguous", reason)
    원칙: 부정어가 단 하나라도 포함되면 긍정어가 함께 있더라도 무조건 cancelled!
    """
    norm = unicodedata.normalize("NFKC", spoken_answer or "").strip()
    if not norm:
        return "ambiguous", "empty_utterance"

    # 1) 부정어 최우선 차단 (예: "아니 보내지 마", "잠깐 취소해", "아니 다시 말할게")
    for neg_pat in _NEGATIVE_CONFIRM_PATTERNS:
        m = neg_pat.search(norm)
        if m:
            return "cancelled", f"negative_keyword:{m.group(0)}"

    # 2) 부정어가 0건일 때만 명확한 긍정 확답 인정
    compact = re.sub(r"\s+", " ", norm).strip()
    for pos_pat in _AFFIRMATIVE_CONFIRM_PATTERNS:
        if pos_pat.match(compact):
            return "confirmed", f"affirmative:{compact}"

    return "ambiguous", f"unrecognized_confirmation:{compact[:40]}"


def assess_message_risk(
    *,
    exact_text: str,
    member_count: int = 2,
    is_broadcast: bool = False,
    verified_room: bool = True,
) -> tuple[bool, list[str]]:
    """고위험 메시지 여부 및 사유 목록을 결정론적으로 판정한다."""
    reasons: list[str] = []
    norm = unicodedata.normalize("NFKC", exact_text or "")
    for kind, pat in _HIGH_RISK_CONTENT_PATTERNS:
        if pat.search(norm):
            reasons.append(f"sensitive_content:{kind}")
    if is_broadcast:
        reasons.append("broadcast_target")
    if int(member_count) >= LARGE_GROUP_THRESHOLD:
        reasons.append(f"large_group_chat:members={int(member_count)}")
    if not verified_room:
        reasons.append("unverified_recipient_or_room")
    return len(reasons) > 0, reasons


# ---------------------------------------------------------------------------
# 2. 창 포커스 탈취 0% 백그라운드 메신저 어댑터 계층
# ---------------------------------------------------------------------------

class BackgroundMessengerAdapter(Protocol):
    channel: str
    activates_window: bool

    def send_background(
        self,
        *,
        room_id: str,
        recipient: str,
        text: str,
        idempotency_key: str,
        reply_to: str | None = None,
    ) -> dict[str, Any]: ...


@dataclass
class KakaoCompanionBackgroundAdapter:
    """안드로이드 보조기기 브리지(`KakaoCompanionBridge` /v1/reply RemoteInput) 백그라운드 어댑터.

    맥 모니터 창 변화·포커스 이동 0%.
    """

    bridge_factory: Callable[[str], KakaoCompanionBridge] | None = None
    transport_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None
    channel: str = "kakao_companion"
    activates_window: bool = False

    def send_background(
        self,
        *,
        room_id: str,
        recipient: str,
        text: str,
        idempotency_key: str,
        reply_to: str | None = None,
    ) -> dict[str, Any]:
        if not reply_to:
            raise VoiceMessengerRefusal(
                "VOICE_CHANNEL_UNAVAILABLE",
                "카카오톡 보조기기 백그라운드 답장에는 유효한 reply_to 토큰이 필요합니다.",
            )
        if self.transport_fn is not None:
            res = self.transport_fn(
                {
                    "channel": self.channel,
                    "target": room_id,
                    "recipient": recipient,
                    "text": text,
                    "reply_to": reply_to,
                    "idempotency_key": idempotency_key,
                    "window_activated": False,
                }
            )
            return {"status": res.get("status", "remote_input_submitted"), "window_activated": False, **res}
        if self.bridge_factory is not None:
            bridge = self.bridge_factory(room_id)
            status = bridge.request({"target": room_id, "text": text, "reply_to": reply_to}, idempotency_key)
            return {"status": status, "window_activated": False, "channel": self.channel}
        raise VoiceMessengerRefusal(
            "VOICE_CHANNEL_UNAVAILABLE",
            "카카오톡 보조기기 브리지 엔드포인트가 연결되지 않았습니다.",
        )


@dataclass
class KakaoDesktopBackgroundAdapter:
    """맥 데스크톱 메신저 비포커스 백그라운드 어댑터 (`activate_app=False` 강제)."""

    backend_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None
    activate_app: bool = False
    channel: str = "kakao_desktop_bg"
    activates_window: bool = False

    def __post_init__(self) -> None:
        if self.activate_app:
            raise VoiceMessengerRefusal(
                "VOICE_WINDOW_FOCUS_FORBIDDEN",
                "데스크톱 백그라운드 어댑터는 activate_app=True를 허용하지 않습니다.",
            )

    def send_background(
        self,
        *,
        room_id: str,
        recipient: str,
        text: str,
        idempotency_key: str,
        reply_to: str | None = None,
    ) -> dict[str, Any]:
        if self.activate_app:
            raise VoiceMessengerRefusal("VOICE_WINDOW_FOCUS_FORBIDDEN")
        if self.backend_fn is None:
            raise VoiceMessengerRefusal(
                "VOICE_CHANNEL_UNAVAILABLE",
                "맥 데스크톱 비포커스 백그라운드 어댑터가 연결되지 않았습니다.",
            )
        res = self.backend_fn(
            {
                "channel": self.channel,
                "room_id": room_id,
                "recipient": recipient,
                "text": text,
                "idempotency_key": idempotency_key,
                "activate_app": False,
            }
        )
        if res.get("window_activated"):
            raise VoiceMessengerRefusal("VOICE_WINDOW_FOCUS_FORBIDDEN")
        return {"status": res.get("status", "background_sent"), "window_activated": False, **res}


@dataclass
class HttpChannelBackgroundAdapter:
    """텔레그램(`TelegramAdapter`) · 슬랙(`SlackWebhookAdapter`) · 사내 웹훅 백그라운드 HTTPS 어댑터."""

    channel: str
    adapter: TelegramAdapter | SlackWebhookAdapter | SignedWebhookAdapter | None = None
    transport_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None
    activates_window: bool = False

    def send_background(
        self,
        *,
        room_id: str,
        recipient: str,
        text: str,
        idempotency_key: str,
        reply_to: str | None = None,
    ) -> dict[str, Any]:
        if self.transport_fn is not None:
            res = self.transport_fn(
                {
                    "channel": self.channel,
                    "room_id": room_id,
                    "recipient": recipient,
                    "text": text,
                    "reply_to": reply_to,
                    "idempotency_key": idempotency_key,
                    "window_activated": False,
                }
            )
            return {"status": res.get("status", "accepted"), "window_activated": False, **res}
        if self.adapter is not None:
            body = {"args": {"text": text}}
            status = self.adapter.send(None, "", body, idempotency_key)
            return {"status": status, "window_activated": False, "channel": self.channel}
        raise VoiceMessengerRefusal(
            "VOICE_CHANNEL_UNAVAILABLE",
            f"{self.channel} 백그라운드 채널 어댑터가 설정되지 않았습니다.",
        )


# ---------------------------------------------------------------------------
# 3. 백그라운드 수신 메시지 음성 낭독기 (`InboundVoiceReader`)
# ---------------------------------------------------------------------------

@dataclass
class IncomingMessage:
    msg_id: str
    channel: str
    room_id: str
    sender: str
    text: str
    reply_to: str | None = None
    member_count: int = 2
    is_broadcast: bool = False
    verified_room: bool = True
    received_at: float = field(default_factory=time.time)
    read_aloud: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "msg_id": self.msg_id,
            "channel": self.channel,
            "room_id": self.room_id,
            "sender": self.sender,
            "text": self.text,
            "reply_to": self.reply_to,
            "member_count": self.member_count,
            "is_broadcast": self.is_broadcast,
            "verified_room": self.verified_room,
            "received_at": self.received_at,
            "read_aloud": self.read_aloud,
        }


@dataclass
class ActiveReplyTarget:
    channel: str
    room_id: str
    sender: str
    reply_to: str | None
    member_count: int
    is_broadcast: bool
    verified_room: bool
    updated_at: float
    expires_at: float

    def is_expired(self, now: float | None = None) -> bool:
        return (time.time() if now is None else now) >= self.expires_at

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel": self.channel,
            "room_id": self.room_id,
            "sender": self.sender,
            "reply_to": self.reply_to,
            "member_count": self.member_count,
            "is_broadcast": self.is_broadcast,
            "verified_room": self.verified_room,
            "updated_at": self.updated_at,
            "expires_at": self.expires_at,
        }


class InboundVoiceReader:
    """수신 메시지를 온디바이스 한국어 TTS 직렬 큐로 읽어주고 최근 답장 대상을 유지한다."""

    def __init__(
        self,
        *,
        read_mode: str = "announce_sender",
        allowed_rooms: set[str] | None = None,
        muted_rooms: set[str] | None = None,
        dnd: bool = False,
        reply_target_ttl_sec: float = DEFAULT_REPLY_TARGET_TTL_SEC,
        tts_fn: Callable[[str], dict[str, Any]] | None = None,
        play_audio: bool = False,
    ) -> None:
        if read_mode not in VALID_READ_MODES:
            raise VoiceMessengerRefusal("VOICE_MESSENGER_INVALID", f"허용되지 않는 읽기 모드: {read_mode}")
        self.read_mode = read_mode
        self.allowed_rooms: set[str] = set(allowed_rooms or ())
        self.muted_rooms: set[str] = set(muted_rooms or ())
        self.dnd = bool(dnd)
        self.reply_target_ttl_sec = float(reply_target_ttl_sec)
        self._play_audio = bool(play_audio)
        self._tts_fn = tts_fn or self._default_on_device_tts

        self._lock = threading.Lock()
        self._tts_queue: queue.Queue[str] = queue.Queue()
        self._spoken_log: list[dict[str, Any]] = []
        self._messages: list[IncomingMessage] = []
        self._active_target: ActiveReplyTarget | None = None

    def _default_on_device_tts(self, text: str) -> dict[str, Any]:
        # macOS 온디바이스 TTS (외부 네트워크 전송 0B)
        return native_tts(text, out_path=None, play=self._play_audio)

    def speak_serial(self, text: str) -> dict[str, Any]:
        """직렬 큐를 통해 온디바이스 TTS를 재생하고 기록을 남긴다."""
        cleaned = _sanitize_text(text, "tts_text")
        self._tts_queue.put(cleaned)
        item = self._tts_queue.get()
        try:
            res = self._tts_fn(item)
        finally:
            self._tts_queue.task_done()
        entry = {"text": item, "ts": time.time(), "on_device": True, "ok": bool(res.get("ok", True))}
        with self._lock:
            self._spoken_log.append(entry)
            if len(self._spoken_log) > 100:
                self._spoken_log = self._spoken_log[-100:]
        return entry

    def set_policy(
        self,
        *,
        read_mode: str | None = None,
        dnd: bool | None = None,
        allowed_rooms: list[str] | None = None,
        muted_rooms: list[str] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if read_mode is not None:
                if read_mode not in VALID_READ_MODES:
                    raise VoiceMessengerRefusal("VOICE_MESSENGER_INVALID", f"허용되지 않는 읽기 모드: {read_mode}")
                self.read_mode = read_mode
            if dnd is not None:
                self.dnd = bool(dnd)
            if allowed_rooms is not None:
                self.allowed_rooms = {str(r).strip() for r in allowed_rooms if str(r).strip()}
            if muted_rooms is not None:
                self.muted_rooms = {str(r).strip() for r in muted_rooms if str(r).strip()}
            return self.policy_snapshot()

    def policy_snapshot(self) -> dict[str, Any]:
        return {
            "read_mode": self.read_mode,
            "dnd": self.dnd,
            "allowed_rooms": sorted(self.allowed_rooms),
            "muted_rooms": sorted(self.muted_rooms),
        }

    def _is_room_audible(self, room_id: str) -> tuple[bool, str]:
        if self.dnd:
            return False, "dnd_enabled"
        if self.read_mode == "off":
            return False, "read_mode_off"
        if room_id in self.muted_rooms:
            return False, "room_muted"
        if self.allowed_rooms and room_id not in self.allowed_rooms:
            return False, "room_not_in_allowed_list"
        return True, "ok"

    def ingest_incoming(
        self,
        *,
        channel: str,
        room_id: str,
        sender: str,
        text: str,
        reply_to: str | None = None,
        member_count: int = 2,
        is_broadcast: bool = False,
        verified_room: bool = True,
    ) -> dict[str, Any]:
        ch = _sanitize_text(channel, "channel")
        rid = _sanitize_text(room_id, "room_id")
        snd = _sanitize_text(sender, "sender")
        body = _sanitize_text(text, "text")
        now = time.time()

        msg = IncomingMessage(
            msg_id=f"vmsg:{secrets.token_hex(5)}",
            channel=ch,
            room_id=rid,
            sender=snd,
            text=body,
            reply_to=reply_to,
            member_count=int(member_count),
            is_broadcast=bool(is_broadcast),
            verified_room=bool(verified_room),
            received_at=now,
        )

        with self._lock:
            self._messages.append(msg)
            if len(self._messages) > 200:
                self._messages = self._messages[-200:]
            self._active_target = ActiveReplyTarget(
                channel=ch,
                room_id=rid,
                sender=snd,
                reply_to=reply_to,
                member_count=int(member_count),
                is_broadcast=bool(is_broadcast),
                verified_room=bool(verified_room),
                updated_at=now,
                expires_at=now + self.reply_target_ttl_sec,
            )
            audible, skip_reason = self._is_room_audible(rid)
            mode_now = self.read_mode

        spoken_text: str | None = None
        if audible:
            ch_lbl = _channel_label(ch)
            if mode_now == "announce_sender":
                spoken_text = f"{snd} 님에게 {ch_lbl} 메시지가 왔습니다. 읽어드릴까요?"
            elif mode_now == "read_aloud":
                spoken_text = f"{snd} 님 {ch_lbl} 메시지: {body}"
                msg.read_aloud = True
            if spoken_text:
                self.speak_serial(spoken_text)

        return {
            "ok": True,
            "message": msg.to_dict(),
            "spoken": spoken_text is not None,
            "spoken_text": spoken_text,
            "skip_reason": None if audible else skip_reason,
            "active_reply_target": self.get_active_reply_target(),
            "window_activated": False,
        }

    def read_unread(self, *, room_id: str | None = None, limit: int = 5) -> dict[str, Any]:
        with self._lock:
            unread = [
                m
                for m in self._messages
                if not m.read_aloud and (room_id is None or m.room_id == room_id)
            ][-max(1, int(limit)) :]

        spoken_items: list[str] = []
        for m in unread:
            ch_lbl = _channel_label(m.channel)
            line = f"{m.sender} 님 {ch_lbl} 메시지: {m.text}"
            self.speak_serial(line)
            m.read_aloud = True
            spoken_items.append(line)

        if not spoken_items:
            summary = "새로 도착한 메시지가 없습니다."
            self.speak_serial(summary)
        else:
            summary = " ".join(spoken_items)

        return {
            "ok": True,
            "count": len(unread),
            "messages": [m.to_dict() for m in unread],
            "spoken_text": summary,
            "window_activated": False,
        }

    def get_active_reply_target(self) -> dict[str, Any] | None:
        with self._lock:
            if self._active_target is None or self._active_target.is_expired():
                return None
            return self._active_target.to_dict()

    def find_recent_target_by_sender(self, sender_hint: str) -> dict[str, Any] | None:
        hint = (sender_hint or "").strip().lower()
        if not hint:
            return None
        with self._lock:
            for m in reversed(self._messages):
                if hint in m.sender.lower() or m.sender.lower() in hint:
                    return {
                        "channel": m.channel,
                        "room_id": m.room_id,
                        "sender": m.sender,
                        "reply_to": m.reply_to,
                        "member_count": m.member_count,
                        "is_broadcast": m.is_broadcast,
                        "verified_room": m.verified_room,
                    }
        return None

    def recent_messages(self, limit: int = 10) -> list[dict[str, Any]]:
        with self._lock:
            return [m.to_dict() for m in self._messages[-max(1, int(limit)) :]]

    def spoken_history(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._spoken_log[-max(1, int(limit)) :])


# ---------------------------------------------------------------------------
# 4. 귀로 듣는 복창 확답 게이트 (`VoiceReadBackGate`) + 독립 증인 SQLite CAS
# ---------------------------------------------------------------------------

@dataclass
class VoiceReadBackChallenge:
    challenge_id: str
    matter_id: str
    channel: str
    room_id: str
    recipient: str
    exact_text: str
    reply_to: str | None
    digest: str
    readback_prompt: str
    created_at: float
    expires_at: float
    member_count: int = 2
    is_broadcast: bool = False
    verified_room: bool = True
    state: str = "pending"  # pending | sent | cancelled | expired | escalated_seal
    witness_seq: int | None = None
    seal_effect_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "challenge_id": self.challenge_id,
            "matter_id": self.matter_id,
            "channel": self.channel,
            "room_id": self.room_id,
            "recipient": self.recipient,
            "exact_text": self.exact_text,
            "reply_to": self.reply_to,
            "digest": self.digest,
            "readback_prompt": self.readback_prompt,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "member_count": self.member_count,
            "is_broadcast": self.is_broadcast,
            "verified_room": self.verified_room,
            "state": self.state,
            "witness_seq": self.witness_seq,
            "seal_effect_id": self.seal_effect_id,
        }


class VoiceReadBackGate:
    """화면을 보지 않고 귀로 듣는 복창 확답 + 독립 증인 SQLite CAS 전송 게이트."""

    def __init__(
        self,
        witness_db_path: str | Path,
        *,
        reader: InboundVoiceReader,
        ledger: Ledger | None = None,
        challenge_ttl_sec: float = DEFAULT_CHALLENGE_TTL_SEC,
        stt_fn: Callable[[str], dict[str, Any]] | None = None,
    ) -> None:
        self.witness = IndependentWitness(witness_db_path)
        self.reader = reader
        self.ledger = ledger
        self.challenge_ttl_sec = float(challenge_ttl_sec)
        self._stt_fn = stt_fn or (lambda p: native_stt(p))

        self._lock = threading.Lock()
        self._challenges: dict[str, VoiceReadBackChallenge] = {}
        self._adapters: dict[str, BackgroundMessengerAdapter] = {}
        self._seal_drafts: list[dict[str, Any]] = []

    def register_adapter(self, channel: str, adapter: BackgroundMessengerAdapter) -> None:
        if getattr(adapter, "activates_window", False):
            raise VoiceMessengerRefusal("VOICE_WINDOW_FOCUS_FORBIDDEN")
        with self._lock:
            self._adapters[channel] = adapter

    def _resolve_adapter(self, channel: str) -> BackgroundMessengerAdapter:
        with self._lock:
            ad = self._adapters.get(channel)
            if ad is None and channel == "kakao":
                ad = self._adapters.get("kakao_companion") or self._adapters.get("kakao_desktop_bg")
        if ad is None:
            raise VoiceMessengerRefusal(
                "VOICE_CHANNEL_UNAVAILABLE",
                f"채널 '{channel}'의 백그라운드 어댑터가 등록되어 있지 않습니다.",
            )
        return ad

    def _escalate_to_r3_seal(
        self,
        *,
        matter_id: str,
        channel: str,
        room_id: str,
        recipient: str,
        exact_text: str,
        digest: str,
        reasons: list[str],
        contact_id: str | None = None,
        envelope_id: str | None = None,
    ) -> dict[str, Any]:
        """고위험 메시지를 음성 단독 발송 차단 후 본체 R3 도장 결재 카드로 승격한다."""
        notice = "중요 정보 또는 단체방 메시지는 화면 도장 확인이 필요합니다."
        self.reader.speak_serial(notice)

        seal_effect_id = f"eff:vseal:{secrets.token_hex(5)}"
        draft_card: dict[str, Any] = {
            "effect_id": seal_effect_id,
            "matter_id": matter_id,
            "cls": "R3",
            "verb": "voice_messenger.send",
            "channel": channel,
            "room_id": room_id,
            "recipient": recipient,
            "body": exact_text,
            "digest": digest,
            "state": "draft",
            "requires_seal": True,
            "reasons": list(reasons),
            "created_at": now_ts(),
        }

        # 메인 장부(Ledger)에 유효한 봉투와 검증 연락처가 있으면 실제 R3 effect 초안으로도 등록
        if self.ledger is not None and contact_id and envelope_id:
            try:
                eff = self.ledger.propose_effect(
                    matter_id=matter_id,
                    contact_id=contact_id,
                    envelope_id=envelope_id,
                    verb="voice_messenger.send",
                    cls="R3",
                    occ=f"vmsg-{now_ts()}",
                    purpose=f"백그라운드 음성 메신저 고위험 발송 ({recipient})",
                    body=exact_text,
                    fact_refs=[],
                    carried=[{"ref": "수신자", "kind": "메신저", "integ": 3, "value": f"{recipient} ({channel})"}],
                    actor="steward",
                )
                draft_card["effect_id"] = eff["id"]
                draft_card["ledger_effect"] = eff
            except Exception:
                # 봉투 미등록 시에도 안전 승격 기록은 반드시 유지
                pass

        if self.ledger is not None:
            try:
                self.ledger.append_event(
                    "steward",
                    "gate",
                    "voice_messenger_escalated_r3_seal",
                    matter_id,
                    {"effect_id": draft_card["effect_id"], "reasons": reasons, "digest": digest[:16]},
                )
            except Exception:
                pass

        with self._lock:
            self._seal_drafts.append(draft_card)
        return draft_card

    def prepare_challenge(
        self,
        *,
        matter_id: str,
        channel: str,
        room_id: str,
        recipient: str,
        exact_text: str,
        reply_to: str | None = None,
        member_count: int = 2,
        is_broadcast: bool = False,
        verified_room: bool = True,
        contact_id: str | None = None,
        envelope_id: str | None = None,
    ) -> VoiceReadBackChallenge:
        ch = _sanitize_text(channel, "channel")
        rid = _sanitize_text(room_id, "room_id")
        rec = _sanitize_text(recipient, "recipient")
        body = _sanitize_text(exact_text, "exact_text")
        if not body:
            raise VoiceMessengerRefusal("VOICE_MESSENGER_INVALID", "보낼 메시지 본문이 비어 있습니다.")

        payload = {
            "channel": ch,
            "room_id": rid,
            "recipient": rec,
            "exact_text": body,
            "reply_to": reply_to or "",
        }
        digest = _sha256_hex(_canonical_json(payload))

        # 고위험 판정: 민감정보·대규모 단체방·미검증 대상은 음성 단독 발송 원천 차단 → R3 본체 도장 승격!
        high_risk, reasons = assess_message_risk(
            exact_text=body,
            member_count=member_count,
            is_broadcast=is_broadcast,
            verified_room=verified_room,
        )
        if high_risk:
            seal_card = self._escalate_to_r3_seal(
                matter_id=matter_id,
                channel=ch,
                room_id=rid,
                recipient=rec,
                exact_text=body,
                digest=digest,
                reasons=reasons,
                contact_id=contact_id,
                envelope_id=envelope_id,
            )
            raise VoiceMessengerRefusal(
                "VOICE_HIGH_RISK_REQUIRES_SEAL",
                "중요 정보 또는 단체방·미검증 대상 메시지는 음성만으로 발송할 수 없어 본체 R3 도장 결재로 전환했습니다.",
                context={
                    "reasons": reasons,
                    "seal_effect": seal_card,
                    "requires_seal": True,
                    "digest": digest,
                },
            )

        now = time.time()
        cid = f"vch:{secrets.token_hex(6)}"
        ch_lbl = _channel_label(ch)
        readback = f"{rec}({ch_lbl})에게 ‘{body}’라고 보낼까요?"
        challenge = VoiceReadBackChallenge(
            challenge_id=cid,
            matter_id=matter_id,
            channel=ch,
            room_id=rid,
            recipient=rec,
            exact_text=body,
            reply_to=reply_to,
            digest=digest,
            readback_prompt=readback,
            created_at=now,
            expires_at=now + self.challenge_ttl_sec,
            member_count=int(member_count),
            is_broadcast=bool(is_broadcast),
            verified_room=bool(verified_room),
        )
        with self._lock:
            self._challenges[cid] = challenge

        # 창을 띄우지 않고 온디바이스 음성으로 복창
        self.reader.speak_serial(readback)
        return challenge

    def cancel_challenge(self, challenge_id: str, *, reason: str = "cancelled_by_owner") -> dict[str, Any]:
        with self._lock:
            ch = self._challenges.get(challenge_id)
            if ch is None:
                raise VoiceMessengerRefusal("VOICE_MESSENGER_INVALID", f"확인 ID를 찾을 수 없습니다: {challenge_id}")
            if ch.state != "pending":
                raise VoiceMessengerRefusal(
                    "VOICE_CONFIRM_REPLAYED",
                    f"이미 처리된 확인입니다(state={ch.state}).",
                )
            ch.state = "cancelled"
        self.reader.speak_serial("전송을 취소했습니다.")
        return {"ok": True, "challenge_id": challenge_id, "state": "cancelled", "reason": reason, "sent": False}

    def confirm_voice_challenge(
        self,
        challenge_id: str,
        spoken_answer: str | None = None,
        *,
        audio_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """사용자의 후속 음성(또는 오디오 파일 전사)으로 1회성 복창 확답을 판정하고 백그라운드 전송한다."""
        transcribed_from_audio = False
        answer_text = spoken_answer or ""
        if audio_path is not None:
            stt_res = self._stt_fn(str(audio_path))
            if not stt_res.get("ok"):
                raise VoiceMessengerRefusal(
                    "VOICE_CONFIRM_AMBIGUOUS",
                    f"온디바이스 음성 인식 실패: {stt_res.get('error', 'stt_failed')}",
                )
            answer_text = str(stt_res.get("text") or "").strip()
            transcribed_from_audio = True

        verdict, reason = classify_voice_confirmation(answer_text)

        # 상태 전이 원자 선점 (6스레드 경합에서도 오직 1스레드만 pending -> dispatching 통과!)
        with self._lock:
            ch = self._challenges.get(challenge_id)
            if ch is None:
                raise VoiceMessengerRefusal("VOICE_MESSENGER_INVALID", f"확인 ID를 찾을 수 없습니다: {challenge_id}")
            now = time.time()
            if ch.state != "pending":
                raise VoiceMessengerRefusal(
                    "VOICE_CONFIRM_REPLAYED",
                    f"이미 소비된 복창 확인입니다(state={ch.state}). 중복 발송이 차단됩니다.",
                    context={"challenge_id": challenge_id, "state": ch.state},
                )
            if now >= ch.expires_at:
                ch.state = "expired"
                raise VoiceMessengerRefusal(
                    "VOICE_CONFIRM_EXPIRED",
                    "복창 확인 제한 시간(30초)이 지나 전송이 차단되었습니다.",
                    context={"challenge_id": challenge_id},
                )
            if verdict == "cancelled":
                ch.state = "cancelled"
                cancel_out = True
            elif verdict == "ambiguous":
                cancel_out = False
            else:
                # 긍정 확답 → 즉시 원자 소비 예약 (동시 경합 2번째 스레드는 state != 'pending'으로 차단)
                ch.state = "dispatching"
                cancel_out = False

        if verdict == "cancelled":
            self.reader.speak_serial("전송을 취소했습니다.")
            raise VoiceMessengerRefusal(
                "VOICE_CONFIRM_CANCELLED",
                f"취소/부정 발화가 감지되어 발송을 즉시 중단했습니다({reason}).",
                context={"challenge_id": challenge_id, "spoken_answer": answer_text, "reason": reason, "sent": False},
            )

        if verdict == "ambiguous":
            raise VoiceMessengerRefusal(
                "VOICE_CONFIRM_AMBIGUOUS",
                f"확답이 불분명하여 발송을 보류했습니다('{answer_text}'). '응 보내' 또는 '취소'로 답해 주세요.",
                context={"challenge_id": challenge_id, "spoken_answer": answer_text, "reason": reason, "sent": False},
            )

        # 고위험 재확인 (방어적 이중 잠금)
        high_risk, risk_reasons = assess_message_risk(
            exact_text=ch.exact_text,
            member_count=ch.member_count,
            is_broadcast=ch.is_broadcast,
            verified_room=ch.verified_room,
        )
        if high_risk:
            with self._lock:
                ch.state = "escalated_seal"
            seal_card = self._escalate_to_r3_seal(
                matter_id=ch.matter_id,
                channel=ch.channel,
                room_id=ch.room_id,
                recipient=ch.recipient,
                exact_text=ch.exact_text,
                digest=ch.digest,
                reasons=risk_reasons,
            )
            raise VoiceMessengerRefusal(
                "VOICE_HIGH_RISK_REQUIRES_SEAL",
                "고위험 메시지로 판별되어 본체 R3 도장 확인으로 전환했습니다.",
                context={"reasons": risk_reasons, "seal_effect": seal_card, "requires_seal": True},
            )

        # 물리 분리 독립 증인 SQLite CAS 선점 (재시작·동시 경합에서도 중복 발송 0건)
        slot_key = f"voice_msg:{ch.challenge_id}:{ch.digest[:16]}"
        claim = self.witness.reserve_before_send(slot_key, ch.challenge_id, ch.digest)
        if not claim.granted:
            with self._lock:
                ch.state = "sent"
            raise VoiceMessengerRefusal(
                "VOICE_CONFIRM_REPLAYED",
                f"독립 증인이 이미 이 전송 슬롯을 선점했습니다({claim.reason}).",
                context={"challenge_id": ch.challenge_id, "witness_seq": claim.seq},
            )

        adapter = self._resolve_adapter(ch.channel)
        idempotency_key = _sha256_hex(f"{slot_key}|{claim.seq}")
        try:
            send_res = adapter.send_background(
                room_id=ch.room_id,
                recipient=ch.recipient,
                text=ch.exact_text,
                idempotency_key=idempotency_key,
                reply_to=ch.reply_to,
            )
            self.witness.mark_outcome(slot_key, ch.challenge_id, "confirmed")
        except Exception as exc:
            self.witness.mark_outcome(slot_key, ch.challenge_id, "failed")
            with self._lock:
                ch.state = "failed"
            if isinstance(exc, VoiceMessengerRefusal):
                raise
            raise VoiceMessengerRefusal(
                "VOICE_CHANNEL_UNAVAILABLE",
                f"백그라운드 메신저 전송 실패: {exc}",
                context={"challenge_id": ch.challenge_id, "witness_seq": claim.seq},
            ) from None

        with self._lock:
            ch.state = "sent"
            ch.witness_seq = claim.seq

        if self.ledger is not None:
            try:
                self.ledger.append_event(
                    "owner",
                    "voice_confirm",
                    "voice_messenger_sent",
                    ch.matter_id,
                    {
                        "challenge_id": ch.challenge_id,
                        "channel": ch.channel,
                        "room_id": ch.room_id,
                        "recipient": ch.recipient,
                        "digest": ch.digest[:16],
                        "witness_seq": claim.seq,
                    },
                )
            except Exception:
                pass

        self.reader.speak_serial("보냈습니다.")
        return {
            "ok": True,
            "sent": True,
            "challenge_id": ch.challenge_id,
            "channel": ch.channel,
            "room_id": ch.room_id,
            "recipient": ch.recipient,
            "exact_text": ch.exact_text,
            "digest": ch.digest,
            "witness_seq": claim.seq,
            "spoken_answer": answer_text,
            "transcribed_from_audio": transcribed_from_audio,
            "window_activated": False,
            "delivery": send_res,
            "feedback_tts": "보냈습니다.",
        }

    def list_pending_challenges(self) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock:
            out: list[dict[str, Any]] = []
            for ch in self._challenges.values():
                if ch.state == "pending" and now >= ch.expires_at:
                    ch.state = "expired"
                if ch.state == "pending":
                    out.append(ch.to_dict())
            return out

    def list_seal_drafts(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._seal_drafts)


# ---------------------------------------------------------------------------
# 5. 통합 파사드 (`KordelVoiceMessengerRelay`)
# ---------------------------------------------------------------------------

class KordelVoiceMessengerRelay:
    """화면 무노출 백그라운드 음성 메신저 통합 중계기."""

    def __init__(
        self,
        state_dir: str | Path,
        *,
        ledger: Ledger | None = None,
        read_mode: str = "announce_sender",
        tts_fn: Callable[[str], dict[str, Any]] | None = None,
        stt_fn: Callable[[str], dict[str, Any]] | None = None,
        play_audio: bool = False,
        challenge_ttl_sec: float = DEFAULT_CHALLENGE_TTL_SEC,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.ledger = ledger

        self.reader = InboundVoiceReader(
            read_mode=read_mode,
            tts_fn=tts_fn,
            play_audio=play_audio,
        )
        self.gate = VoiceReadBackGate(
            self.state_dir / "voice_messenger_witness.db",
            reader=self.reader,
            ledger=ledger,
            challenge_ttl_sec=challenge_ttl_sec,
            stt_fn=stt_fn,
        )

    def register_adapter(self, channel: str, adapter: BackgroundMessengerAdapter) -> None:
        self.gate.register_adapter(channel, adapter)

    def set_mode(
        self,
        *,
        read_mode: str | None = None,
        dnd: bool | None = None,
        allowed_rooms: list[str] | None = None,
        muted_rooms: list[str] | None = None,
    ) -> dict[str, Any]:
        policy = self.reader.set_policy(
            read_mode=read_mode,
            dnd=dnd,
            allowed_rooms=allowed_rooms,
            muted_rooms=muted_rooms,
        )
        return {"ok": True, "policy": policy}

    def ingest_incoming(self, **kwargs: Any) -> dict[str, Any]:
        return self.reader.ingest_incoming(**kwargs)

    def read_unread(self, *, room_id: str | None = None, limit: int = 5) -> dict[str, Any]:
        return self.reader.read_unread(room_id=room_id, limit=limit)

    def prepare_reply(
        self,
        *,
        spoken_text: str,
        matter_id: str = "m:default",
        mode: str = "verbatim",
        channel: str | None = None,
        room_id: str | None = None,
        recipient: str | None = None,
        reply_to: str | None = None,
        member_count: int | None = None,
        is_broadcast: bool | None = None,
        verified_room: bool | None = None,
        contact_id: str | None = None,
        envelope_id: str | None = None,
    ) -> dict[str, Any]:
        extracted = extract_verbatim_body(spoken_text, mode=mode)
        active = self.reader.get_active_reply_target()
        if not recipient and extracted["recipient_hint"]:
            matched = self.reader.find_recent_target_by_sender(extracted["recipient_hint"])
            if matched:
                active = matched

        resolved_channel = channel or extracted["channel_hint"] or (active["channel"] if active else None)
        resolved_room = room_id or (active["room_id"] if active else None)
        resolved_recipient = recipient or extracted["recipient_hint"] or (active["sender"] if active else None)
        resolved_reply_to = reply_to if reply_to is not None else (active.get("reply_to") if active else None)
        resolved_members = int(member_count) if member_count is not None else int(active.get("member_count", 2) if active else 2)
        resolved_broadcast = bool(is_broadcast) if is_broadcast is not None else bool(active.get("is_broadcast", False) if active else False)
        if verified_room is not None:
            resolved_verified = bool(verified_room)
        elif active is not None:
            resolved_verified = bool(active.get("verified_room", True))
        else:
            # 최근 검증 방 없이 임의 신규 수신자를 직접 부른 경우 미검증으로 간주 → R3 도장 승격!
            resolved_verified = False

        if not resolved_channel or not resolved_room or not resolved_recipient:
            if not resolved_recipient:
                raise VoiceMessengerRefusal(
                    "VOICE_NO_REPLY_TARGET",
                    "답장할 상대방이나 최근 대화방이 없습니다.",
                )
            resolved_channel = resolved_channel or "kakao_companion"
            resolved_room = resolved_room or f"unverified:{resolved_recipient}"
            resolved_verified = False

        challenge = self.gate.prepare_challenge(
            matter_id=matter_id,
            channel=resolved_channel,
            room_id=resolved_room,
            recipient=resolved_recipient,
            exact_text=extracted["exact_text"],
            reply_to=resolved_reply_to,
            member_count=resolved_members,
            is_broadcast=resolved_broadcast,
            verified_room=resolved_verified,
            contact_id=contact_id,
            envelope_id=envelope_id,
        )
        return {
            "ok": True,
            "status": "awaiting_voice_confirmation",
            "extraction": extracted,
            "challenge": challenge.to_dict(),
            "window_activated": False,
        }

    def confirm_reply(
        self,
        *,
        challenge_id: str,
        spoken_answer: str | None = None,
        audio_path: str | Path | None = None,
    ) -> dict[str, Any]:
        return self.gate.confirm_voice_challenge(
            challenge_id,
            spoken_answer,
            audio_path=audio_path,
        )

    def cancel_reply(self, *, challenge_id: str) -> dict[str, Any]:
        return self.gate.cancel_challenge(challenge_id)

    def status(self) -> dict[str, Any]:
        return {
            "ok": True,
            "policy": self.reader.policy_snapshot(),
            "active_reply_target": self.reader.get_active_reply_target(),
            "recent_messages": self.reader.recent_messages(limit=8),
            "pending_challenges": self.gate.list_pending_challenges(),
            "seal_drafts": self.gate.list_seal_drafts(),
            "witness_claims": self.gate.witness.count_claims(),
            "channels": sorted(self.gate._adapters.keys()),
            "window_activated": False,
        }

    def handle_mcp_call(self, args: dict[str, Any]) -> dict[str, Any]:
        action = str(args.get("action") or "").strip()
        if action == "status":
            return self.status()
        if action == "set_mode":
            return self.set_mode(
                read_mode=args.get("read_mode"),
                dnd=args.get("dnd"),
                allowed_rooms=args.get("allowed_rooms"),
                muted_rooms=args.get("muted_rooms"),
            )
        if action == "ingest_incoming":
            return self.ingest_incoming(
                channel=str(args.get("channel") or "kakao_companion"),
                room_id=str(args.get("room_id") or ""),
                sender=str(args.get("sender") or ""),
                text=str(args.get("text") or ""),
                reply_to=args.get("reply_to"),
                member_count=int(args.get("member_count", 2)),
                is_broadcast=bool(args.get("is_broadcast", False)),
                verified_room=bool(args.get("verified_room", True)),
            )
        if action == "read_unread":
            return self.read_unread(room_id=args.get("room_id"))
        if action == "prepare_reply":
            return self.prepare_reply(
                spoken_text=str(args.get("spoken_text") or args.get("text") or ""),
                matter_id=str(args.get("matter_id") or "m:default"),
                mode=str(args.get("mode") or "verbatim"),
                channel=args.get("channel"),
                room_id=args.get("room_id"),
                recipient=args.get("recipient"),
                reply_to=args.get("reply_to"),
                member_count=args.get("member_count"),
                is_broadcast=args.get("is_broadcast"),
                verified_room=args.get("verified_room"),
                contact_id=args.get("contact_id"),
                envelope_id=args.get("envelope_id"),
            )
        if action == "confirm_reply":
            cid = str(args.get("challenge_id") or "").strip()
            if not cid:
                raise VoiceMessengerRefusal("VOICE_MESSENGER_INVALID", "challenge_id가 필요합니다.")
            return self.confirm_reply(
                challenge_id=cid,
                spoken_answer=args.get("spoken_answer"),
                audio_path=args.get("audio_path"),
            )
        if action == "cancel_reply":
            cid = str(args.get("challenge_id") or "").strip()
            if not cid:
                raise VoiceMessengerRefusal("VOICE_MESSENGER_INVALID", "challenge_id가 필요합니다.")
            return self.cancel_reply(challenge_id=cid)
        raise VoiceMessengerRefusal("VOICE_MESSENGER_INVALID", f"지원하지 않는 action입니다: {action}")
