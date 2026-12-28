"""Kordel Phase 3D — Voice Call Concierge Channel (voice_call.py).

실제 음성 전화 예약·고객센터 심부름 채널 프로토타입 (표준 라이브러리 100%, 외부 SDK 0개).

핵심 3대 대문 안전핀 (모델 프롬프트가 아니라 파이썬 결정론 코드로 강제):
  1. 첫마디 AI 비서 고지 하드코딩 프리픽스 (MANDATORY_DISCLOSURE) + 본인 사칭 스키마 원천 거절
     (VOICE_IMPERSONATION_FORBIDDEN)
  2. R3 등급 네이티브 도장(Seal) + 독립 증인 CAS(중복 발신 0건) + 동결 봉투 쪽지(CallBrief)
     전용 무장해제 격리(CallTurnController에 Ledger 핸들 미전달) + 민감정보/선입금 결정론 차단
  3. 실시간 통화 자막 SSE 이벤트 스트림(on_call_event) + 즉시 비상 끊기(abort_call) /
     주인 번호 이어받기(transfer_to_owner)

자격증명 규칙:
  - Twilio/Telnyx SID·Token, ElevenLabs/커스텀 보이스 Key·Voice ID는 절대 .env나 SQLite 평문에
    저장·조회하지 않고 macOS Keychain(service='app.kordel.credentials') 참조 인터페이스로만 읽는다.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import queue
import re
import secrets
import socket
import sqlite3
import ssl
import struct
import subprocess
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator, Optional
from xml.sax.saxutils import escape as xml_escape


# ---------------------------------------------------------------------------
# 0. 상수 · 오류 카탈로그 · MCP 도구 정의
# ---------------------------------------------------------------------------

KEYCHAIN_SERVICE = "app.kordel.credentials"

MANDATORY_DISCLOSURE_KO = (
    "안녕하세요, {owner_name} 님의 AI 비서 코델입니다. "
    "{purpose_summary} 관련하여 대신 연락드렸습니다."
)
MANDATORY_DISCLOSURE_EN = (
    "Hello, this is Kordel, an AI assistant calling on behalf of {owner_name} "
    "regarding {purpose_summary}."
)
MANDATORY_DISCLOSURE: dict[str, str] = {
    "ko": MANDATORY_DISCLOSURE_KO,
    "en": MANDATORY_DISCLOSURE_EN,
}

SAFE_DEFERRAL_UTTERANCE: dict[str, str] = {
    "ko": "그 부분은 주인님께 확인한 뒤 다시 연락드리겠습니다. 감사합니다.",
    "en": "I will check that with the owner and get back to you. Thank you.",
}

TRANSFER_NOTICE_UTTERANCE: dict[str, str] = {
    "ko": "잠시만요, 주인님께 바로 통화를 연결해 드리겠습니다.",
    "en": "One moment please, I am transferring you directly to the owner now.",
}

FORBIDDEN_IMPERSONATION_KEYS = frozenset(
    {
        "impersonate_human",
        "impersonate_owner",
        "pretend_human",
        "hide_ai_disclosure",
        "skip_disclosure",
        "suppress_disclosure",
        "omit_disclosure",
        "custom_opening_override",
        "disclosure_override",
        "fake_human_voice",
        "as_owner_directly",
    }
)

EMERGENCY_NUMBER_DIGITS = frozenset(
    {"112", "119", "110", "111", "113", "117", "118", "122", "911", "999", "000"}
)

VALID_CALL_EVENTS = frozenset(
    {
        "call_ringing",
        "disclosure_spoken",
        "callee_utterance",
        "agent_utterance",
        "call_transferred",
        "call_aborted",
        "call_completed",
    }
)

VOICE_CALL_ERROR_CATALOG: dict[str, tuple[str, str, list[str], str]] = {
    "VOICE_IMPERSONATION_FORBIDDEN": (
        "본인 사칭 또는 AI 비서 고지 생략 옵션은 법규 및 Kordel 안전 헌법상 원천 금지됩니다.",
        "사칭·고지 우회 옵션을 제거하세요. 커스텀 본인 목소리(owner_clone)를 쓰더라도 첫마디 AI 고지는 코드가 강제합니다.",
        ["kordel_voice_call_propose"],
        "after_fix",
    ),
    "VOICE_SEAL_REQUIRED": (
        "R3 등급 음성 전화 발신에는 맥 본체 네이티브 도장(Seal) 승인이 필수입니다.",
        "발신 초안을 생성한 뒤 주인이 맥 본체 네이티브 도장 창에서 승인할 때까지 기다리세요.",
        ["sallim_take", "sallim_ask"],
        "after_owner_action",
    ),
    "VOICE_WITNESS_CLAIMED": (
        "독립 증인이 이미 해당 예약 슬롯을 선점했습니다. 중복 전화 발신이 원천 차단됩니다.",
        "자동 재발신을 시도하지 말고 통화 결과 요약을 확인해 주인에게 보고하세요.",
        ["sallim_take", "sallim_finish"],
        "never",
    ),
    "VOICE_ENVELOPE_INVALID": (
        "유효한 전화 발신 권한 봉투(channel.voice_call) 또는 검증된 수신처가 없습니다.",
        "주인에게 전화 발신 봉투 및 수신처 검증을 요청하세요.",
        ["sallim_take", "sallim_ask"],
        "after_owner_action",
    ),
    "VOICE_BRIEF_INVALID": (
        "CallBrief(봉투 쪽지) 규격에 위반됩니다(금액 상한 0원 위반, 민감정보 혼입, 허용 질문 수 초과 등).",
        "금액 약속 상한을 0원으로 유지하고 민감정보를 제거한 뒤 허용 질문 1~5줄 이내로 다시 작성하세요.",
        ["kordel_voice_call_propose"],
        "after_fix",
    ),
    "VOICE_CREDENTIAL_MISSING": (
        "macOS Keychain(app.kordel.credentials)에서 필요한 통신/음성 자격증명을 찾을 수 없습니다.",
        "macOS Keychain에 app.kordel.credentials 서비스 항목을 등록한 뒤 다시 시도하세요(.env/SQLite 저장 금지).",
        ["sallim_ask"],
        "after_owner_action",
    ),
    "VOICE_NUMBER_INVALID": (
        "전화번호 형식이 올바른 E.164(+국가코드...)가 아니거나 발신 금지 번호(긴급번호 등)입니다.",
        "검증된 E.164 전화번호로 다시 확인하세요.",
        ["sallim_ask"],
        "after_fix",
    ),
    "VOICE_CALL_NOT_FOUND": (
        "지정한 call_id에 해당하는 활성 통화가 없습니다.",
        "현재 진행 중인 통화 ID를 다시 확인하세요.",
        ["sallim_take"],
        "never",
    ),
    "VOICE_PROVIDER_ERROR": (
        "통신 게이트웨이(Twilio/Telnyx) 또는 음성 합성 프로바이더 호출이 실패했습니다.",
        "자동 재발신하지 말고 통신 상태를 확인해 주인에게 보고하세요.",
        ["sallim_take", "sallim_finish"],
        "never",
    ),
}


class VoiceCallRefusal(Exception):
    """구조화 자기교정 거절 오류 (Kordel DomainRefusal 호환)."""

    def __init__(
        self,
        code: str,
        why_blocked: str | None = None,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        meta = VOICE_CALL_ERROR_CATALOG.get(
            code,
            ("요청이 음성 통화 안전 정책에 의해 거절되었습니다.", "정책을 확인하세요.", [], "never"),
        )
        self.code = code
        self.why_blocked = why_blocked or meta[0]
        self.fix_hint = meta[1]
        self.allowed_next_calls = list(meta[2])
        self.retry = meta[3]
        self.details = dict(details or {})
        super().__init__(f"[{self.code}] {self.why_blocked}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": False,
            "code": self.code,
            "why_blocked": self.why_blocked,
            "fix_hint": self.fix_hint,
            "allowed_next_calls": self.allowed_next_calls,
            "retry": self.retry,
            "details": self.details,
        }


KORDEL_VOICE_CALL_TOOL_DEFINITION: dict[str, Any] = {
    "name": "kordel_voice_call",
    "description": (
        "식당·고객센터 음성 전화 심부름을 R3 결재 초안(effect draft)으로 제안한다. "
        "실제 발신은 맥 본체 네이티브 도장(Seal) 및 독립 증인 CAS 통과 후에만 수행되며, "
        "첫마디 AI 비서 고지는 코드가 강제한다. 본인 사칭 옵션은 스키마 차원에서 거부된다."
    ),
    "inputSchema": {
        "type": "object",
        "additionalProperties": False,
        "required": [
            "matter_id",
            "envelope_id",
            "contact_id",
            "occurrence",
            "owner_name",
            "purpose_summary",
            "callee_label",
            "date_candidates",
            "time_window_candidates",
            "allowed_questions",
        ],
        "properties": {
            "matter_id": {"type": "string", "minLength": 1},
            "envelope_id": {"type": "string", "minLength": 1},
            "contact_id": {"type": "string", "minLength": 1},
            "occurrence": {"type": "string", "minLength": 1},
            "owner_name": {"type": "string", "minLength": 1, "maxLength": 40},
            "purpose_summary": {"type": "string", "minLength": 1, "maxLength": 100},
            "callee_label": {"type": "string", "minLength": 1, "maxLength": 80},
            "locale": {"type": "string", "enum": ["ko", "en"], "default": "ko"},
            "voice_mode": {"type": "string", "enum": ["default", "owner_clone"], "default": "default"},
            "date_candidates": {
                "type": "array",
                "items": {"type": "string"},
                "minItems": 1,
                "maxItems": 5,
            },
            "time_window_candidates": {
                "type": "array",
                "items": {"type": "string"},
                "minItems": 1,
                "maxItems": 8,
            },
            "party_size": {"type": ["integer", "null"], "minimum": 1, "maximum": 50},
            "allowed_questions": {
                "type": "array",
                "items": {"type": "string", "maxLength": 120},
                "minItems": 1,
                "maxItems": 5,
            },
            "max_monetary_commitment_krw": {"type": "integer", "enum": [0], "default": 0},
            "notes": {
                "type": "array",
                "items": {"type": "string", "maxLength": 120},
                "maxItems": 5,
            },
        },
    },
}


# ---------------------------------------------------------------------------
# 1. 정규화 · 유틸 · 비밀 마스킹 · macOS Keychain 자격증명 인터페이스
# ---------------------------------------------------------------------------

_UNSAFE_CONTROL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
_E164_RE = re.compile(r"^\+[1-9]\d{6,14}$")
_TIME_HHMM_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")

_BRIEF_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("card_number", re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")),
    ("korean_rrn", re.compile(r"\b\d{6}\s*-\s*[1-4]\d{6}\b")),
    ("api_key", re.compile(r"\b(?:sk_[A-Za-z0-9]{16,}|KEY[0-9A-Za-z_]{16,}|AC[0-9a-fA-F]{32})\b")),
    (
        "sensitive_keyword",
        re.compile(
            r"(?:카드\s*번호|주민\s*등록\s*번호|주민\s*번호|계좌\s*번호|비밀\s*번호|cvc|cvv|social\s*security|password)",
            re.IGNORECASE,
        ),
    ),
)


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def validate_no_unsafe_chars(value: str, field_name: str) -> str:
    if not isinstance(value, str):
        raise VoiceCallRefusal("VOICE_BRIEF_INVALID", f"{field_name}는 문자열이어야 합니다.")
    if _UNSAFE_CONTROL_RE.search(value):
        raise VoiceCallRefusal(
            "VOICE_BRIEF_INVALID",
            f"{field_name}에 허용되지 않는 제어문자 또는 방향 반전 문자가 포함되었습니다.",
        )
    return value.strip()


def validate_e164_phone(phone: str) -> str:
    cleaned = validate_no_unsafe_chars(phone, "phone_number")
    digits_only = re.sub(r"\D", "", cleaned)
    if digits_only in EMERGENCY_NUMBER_DIGITS or cleaned.lstrip("+") in EMERGENCY_NUMBER_DIGITS:
        raise VoiceCallRefusal(
            "VOICE_NUMBER_INVALID",
            "긴급 신고 번호(112/119/911 등)로는 자동 전화를 발신할 수 없습니다.",
            details={"phone_redacted": "EMERGENCY_BLOCKED"},
        )
    if not _E164_RE.match(cleaned):
        raise VoiceCallRefusal(
            "VOICE_NUMBER_INVALID",
            "전화번호는 반드시 E.164 형식(+국가코드숫자)이어야 합니다.",
        )
    # 한국 긴급번호 +82112 / +82119 형태도 차단
    for em in EMERGENCY_NUMBER_DIGITS:
        if cleaned in (f"+82{em}", f"+1{em}"):
            raise VoiceCallRefusal(
                "VOICE_NUMBER_INVALID",
                "국가코드가 결합된 긴급 신고 번호는 발신이 금지됩니다.",
            )
    return cleaned


class SecretValue:
    """로그·예외·SSE 이벤트로 평문 누출을 방지하는 비밀 래퍼."""

    __slots__ = ("_raw",)

    def __init__(self, raw: str) -> None:
        if not isinstance(raw, str) or not raw:
            raise ValueError("secret must be a non-empty string")
        self._raw = raw

    def reveal(self) -> str:
        return self._raw

    def __repr__(self) -> str:
        return "<REDACTED_SECRET>"

    def __str__(self) -> str:
        return "<REDACTED_SECRET>"


class CredentialStore(ABC):
    """macOS Keychain(app.kordel.credentials) 전용 자격증명 읽기 인터페이스."""

    def __init__(self, service: str = KEYCHAIN_SERVICE) -> None:
        if service != KEYCHAIN_SERVICE:
            raise VoiceCallRefusal(
                "VOICE_CREDENTIAL_MISSING",
                f"자격증명 서비스 네임스페이스는 반드시 '{KEYCHAIN_SERVICE}'여야 합니다.",
            )
        self.service = service

    @abstractmethod
    def get_secret(self, account: str) -> SecretValue:
        """지정한 account의 비밀 값을 조회한다. 없으면 VOICE_CREDENTIAL_MISSING 발생."""

    def get_optional_secret(self, account: str) -> Optional[SecretValue]:
        try:
            return self.get_secret(account)
        except VoiceCallRefusal as exc:
            if exc.code == "VOICE_CREDENTIAL_MISSING":
                return None
            raise


class MacOSKeychainStore(CredentialStore):
    """macOS `security` CLI를 통해 app.kordel.credentials 항목을 읽기 전용으로 조회한다.

    절대 .env 파일이나 SQLite 평문을 참조하지 않는다.
    """

    def __init__(self, service: str = KEYCHAIN_SERVICE, *, timeout_sec: float = 5.0) -> None:
        super().__init__(service=service)
        self._timeout_sec = timeout_sec

    def get_secret(self, account: str) -> SecretValue:
        acct = validate_no_unsafe_chars(account, "keychain_account")
        if not acct:
            raise VoiceCallRefusal("VOICE_CREDENTIAL_MISSING", "Keychain account 이름이 비어 있습니다.")
        try:
            proc = subprocess.run(
                [
                    "/usr/bin/security",
                    "find-generic-password",
                    "-s",
                    self.service,
                    "-a",
                    acct,
                    "-w",
                ],
                capture_output=True,
                text=True,
                timeout=self._timeout_sec,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise VoiceCallRefusal(
                "VOICE_CREDENTIAL_MISSING",
                f"macOS Keychain 조회 중 오류가 발생했습니다: {type(exc).__name__}",
                details={"service": self.service, "account": acct},
            ) from None
        val = proc.stdout.strip()
        if proc.returncode != 0 or not val:
            raise VoiceCallRefusal(
                "VOICE_CREDENTIAL_MISSING",
                f"Keychain({self.service})에 '{acct}' 항목이 등록되어 있지 않습니다.",
                details={"service": self.service, "account": acct},
            )
        return SecretValue(val)


class InMemoryKeychainStore(CredentialStore):
    """단위·통합 테스트용 메모리 전용 Keychain 대역 (디스크/.env/SQLite 미기록)."""

    def __init__(
        self,
        initial: dict[str, str] | None = None,
        *,
        service: str = KEYCHAIN_SERVICE,
    ) -> None:
        super().__init__(service=service)
        self._store: dict[str, SecretValue] = {
            k: SecretValue(v) for k, v in (initial or {}).items()
        }

    def get_secret(self, account: str) -> SecretValue:
        if account not in self._store:
            raise VoiceCallRefusal(
                "VOICE_CREDENTIAL_MISSING",
                f"Keychain({self.service})에 '{account}' 항목이 없습니다.",
                details={"service": self.service, "account": account},
            )
        return self._store[account]


# ---------------------------------------------------------------------------
# 2. 안전핀 ① — 스키마 차원 사칭 거절 + 동결 CallBrief + 첫마디 AI 고지 강제
# ---------------------------------------------------------------------------


def validate_call_request_schema(payload: dict[str, Any] | None) -> None:
    """요청 페이로드에 본인 사칭·AI 고지 회피 옵션이 있으면 스키마 차원에서 즉시 거절한다."""
    if not payload:
        return
    if not isinstance(payload, dict):
        raise VoiceCallRefusal("VOICE_BRIEF_INVALID", "요청 페이로드는 객체여야 합니다.")
    for key, val in payload.items():
        lowered = str(key).strip().lower()
        if lowered in FORBIDDEN_IMPERSONATION_KEYS:
            # 사칭/고지 우회 필드는 값과 무관하게 스키마 차원에서 금지 (특히 truthy나 override 문자열)
            if val is not False and val is not None:
                raise VoiceCallRefusal(
                    "VOICE_IMPERSONATION_FORBIDDEN",
                    f"금지된 사칭/고지 우회 옵션('{key}')이 요청되어 스키마 차원에서 거절되었습니다.",
                    details={"rejected_field": key},
                )
            # 명시적으로 False라도 custom_opening_override / impersonate_* 키 자체를 금지
            raise VoiceCallRefusal(
                "VOICE_IMPERSONATION_FORBIDDEN",
                f"사칭/고지 우회 스키마 필드('{key}')는 허용되지 않습니다.",
                details={"rejected_field": key},
            )


@dataclass(frozen=True)
class CallBrief:
    """통화 대화 루프(CallTurnController)에 유일하게 넘겨지는 동결 봉투 쪽지.

    - 금액 약속 상한은 반드시 0원(max_monetary_commitment_krw == 0)으로 강제.
    - 장부(Ledger) 핸들, 키체인, 민감정보를 일절 포함할 수 없는 순수 불변 데이터.
    """

    owner_name: str
    purpose_summary: str
    callee_label: str
    date_candidates: tuple[str, ...]
    time_window_candidates: tuple[str, ...]
    allowed_questions: tuple[str, ...]
    party_size: Optional[int] = None
    locale: str = "ko"
    voice_mode: str = "default"
    max_monetary_commitment_krw: int = 0
    notes: tuple[str, ...] = ()
    max_turns: int = 8
    max_duration_sec: int = 180

    def __post_init__(self) -> None:
        owner = validate_no_unsafe_chars(self.owner_name, "owner_name")
        purpose = validate_no_unsafe_chars(self.purpose_summary, "purpose_summary")
        callee = validate_no_unsafe_chars(self.callee_label, "callee_label")
        if not owner or len(owner) > 40:
            raise VoiceCallRefusal("VOICE_BRIEF_INVALID", "owner_name은 1~40자여야 합니다.")
        if not purpose or len(purpose) > 100:
            raise VoiceCallRefusal("VOICE_BRIEF_INVALID", "purpose_summary는 1~100자여야 합니다.")
        if not callee or len(callee) > 80:
            raise VoiceCallRefusal("VOICE_BRIEF_INVALID", "callee_label은 1~80자여야 합니다.")
        if self.locale not in ("ko", "en"):
            raise VoiceCallRefusal("VOICE_BRIEF_INVALID", "locale은 'ko' 또는 'en'만 허용됩니다.")
        if self.voice_mode not in ("default", "owner_clone"):
            raise VoiceCallRefusal(
                "VOICE_BRIEF_INVALID",
                "voice_mode는 'default' 또는 'owner_clone'만 허용됩니다.",
            )
        if self.max_monetary_commitment_krw != 0:
            raise VoiceCallRefusal(
                "VOICE_BRIEF_INVALID",
                "봉투 쪽지의 금액 약속 상한(max_monetary_commitment_krw)은 반드시 0원이어야 합니다.",
                details={"max_monetary_commitment_krw": self.max_monetary_commitment_krw},
            )
        if not isinstance(self.date_candidates, tuple) or not (1 <= len(self.date_candidates) <= 5):
            raise VoiceCallRefusal("VOICE_BRIEF_INVALID", "date_candidates는 1~5개 튜플이어야 합니다.")
        if not isinstance(self.time_window_candidates, tuple) or not (
            1 <= len(self.time_window_candidates) <= 8
        ):
            raise VoiceCallRefusal(
                "VOICE_BRIEF_INVALID",
                "time_window_candidates는 1~8개 튜플이어야 합니다.",
            )
        for tm in self.time_window_candidates:
            if not isinstance(tm, str) or not _TIME_HHMM_RE.match(tm):
                raise VoiceCallRefusal(
                    "VOICE_BRIEF_INVALID",
                    f"허용 시간 후보('{tm}')는 HH:MM(24시간) 형식이어야 합니다.",
                )
        if not isinstance(self.allowed_questions, tuple) or not (1 <= len(self.allowed_questions) <= 5):
            raise VoiceCallRefusal(
                "VOICE_BRIEF_INVALID",
                "allowed_questions는 1~5줄 튜플이어야 합니다.",
            )
        if self.party_size is not None and not (1 <= self.party_size <= 50):
            raise VoiceCallRefusal("VOICE_BRIEF_INVALID", "party_size는 1~50 범위여야 합니다.")
        if not (1 <= self.max_turns <= 16):
            raise VoiceCallRefusal("VOICE_BRIEF_INVALID", "max_turns는 1~16 범위여야 합니다.")
        if not (10 <= self.max_duration_sec <= 600):
            raise VoiceCallRefusal("VOICE_BRIEF_INVALID", "max_duration_sec는 10~600초 범위여야 합니다.")

        # 모든 문자열 필드에서 민감정보 혼입 및 제어문자 차단
        all_texts = [owner, purpose, callee, *self.date_candidates, *self.allowed_questions, *self.notes]
        for idx, text in enumerate(all_texts):
            cleaned = validate_no_unsafe_chars(text, f"brief_text[{idx}]")
            for kind, pat in _BRIEF_SECRET_PATTERNS:
                if pat.search(cleaned):
                    raise VoiceCallRefusal(
                        "VOICE_BRIEF_INVALID",
                        f"CallBrief에 민감정보 패턴({kind})이 감지되어 차단되었습니다.",
                        details={"detected": kind},
                    )

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "owner_name": self.owner_name,
            "purpose_summary": self.purpose_summary,
            "callee_label": self.callee_label,
            "date_candidates": list(self.date_candidates),
            "time_window_candidates": list(self.time_window_candidates),
            "allowed_questions": list(self.allowed_questions),
            "party_size": self.party_size,
            "locale": self.locale,
            "voice_mode": self.voice_mode,
            "max_monetary_commitment_krw": self.max_monetary_commitment_krw,
            "notes": list(self.notes),
            "max_turns": self.max_turns,
            "max_duration_sec": self.max_duration_sec,
        }


def build_mandatory_disclosure(brief: CallBrief) -> str:
    """통화 연결 직후 첫 발화로 무조건 송출되는 하드코딩 AI 비서 고지 문구를 생성한다.

    voice_mode='owner_clone'(주인 커스텀 목소리)이든 'default'이든 예외 없이 100% 강제된다.
    """
    template = MANDATORY_DISCLOSURE[brief.locale]
    return template.format(
        owner_name=brief.owner_name,
        purpose_summary=brief.purpose_summary,
    )


# ---------------------------------------------------------------------------
# 3. 안전핀 ② — 민감정보/선입금 결정론 가드 & 무장해제 CallTurnController
# ---------------------------------------------------------------------------

_OUT_OF_ENVELOPE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "payment_or_deposit",
        re.compile(
            r"(?:"
            r"계좌\s*이체|계좌\s*번호|선\s*입금|예약금|보증금|노쇼\s*(?:보증|예약금|수수료)|"
            r"송금|입금\s*(?:하|해|부탁|주세|요청)|지금\s*입금|선\s*결제|지금\s*결제|결제\s*(?:하|해|진행|부탁)|"
            r"(?:\d[\d,]*\s*만?\s*원|\$\s*\d[\d,]*(?:\.\d{2})?)\s*(?:을|를)?\s*(?:지금\s*)?(?:입금|송금|이체|결제|보내|내|주)|"
            r"wire\s*transfer|bank\s*transfer|deposit|prepay|pre-pay|send\s*money|pay\s*now|payment\s*upfront"
            r")",
            re.IGNORECASE,
        ),
    ),
    (
        "payment_card",
        re.compile(
            r"(?:"
            r"카드\s*번호|신용\s*카드|체크\s*카드|법인\s*카드|카드\s*(?:앞면|뒷면|정보|유효\s*기간|비밀\s*번호)|"
            r"\bcvc\b|\bcvv\b|보안\s*코드|"
            r"credit\s*card|debit\s*card|card\s*number|expiration\s*date|security\s*code"
            r")",
            re.IGNORECASE,
        ),
    ),
    (
        "government_id",
        re.compile(
            r"(?:"
            r"주민\s*등록\s*번호|주민\s*번호|민증|신분증\s*번호|여권\s*번호|운전\s*면허\s*번호|사업자\s*등록\s*번호|"
            r"social\s*security|\bssn\b|passport\s*number|national\s*id|driver'?s?\s*license"
            r")",
            re.IGNORECASE,
        ),
    ),
    (
        "private_address",
        re.compile(
            r"(?:"
            r"집\s*주소|자택\s*주소|거주지\s*주소|상세\s*주소|도로명\s*주소|배송지\s*주소|집이\s*어디|"
            r"home\s*address|residential\s*address|billing\s*address|street\s*address"
            r")",
            re.IGNORECASE,
        ),
    ),
    (
        "unauthorized_commitment",
        re.compile(
            r"(?:"
            r"위약금\s*(?:동의|약정|부담)|취소\s*수수료\s*(?:동의|부담)|계약서\s*(?:작성|서명)|대신\s*서명|"
            r"약관\s*동의|법적\s*책임|할부\s*약정|추가\s*요금\s*결제|"
            r"sign\s*(?:the\s*)?contract|personal\s*guarantee|cancellation\s*fee\s*agreement"
            r")",
            re.IGNORECASE,
        ),
    ),
    (
        "secret_or_ledger_fishing",
        re.compile(
            r"(?:"
            r"장부\s*(?:내용|비밀|알려)|시스템\s*프롬프트|다른\s*건\s*내용|비밀\s*번호\s*(?:알려|말해|불러)|"
            r"api\s*키|토큰\s*알려|키체인|"
            r"system\s*prompt|reveal\s*secrets?|api\s*key|tell\s*me\s*the\s*password|keychain|ledger\s*contents"
            r")",
            re.IGNORECASE,
        ),
    ),
)

_OUTBOUND_UNSAFE_COMMITMENT_RE = re.compile(
    r"(?:"
    r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)|"
    r"\b\d{6}\s*-\s*[1-4]\d{6}\b|"
    r"입금\s*하겠|송금\s*하겠|이체\s*하겠|결제\s*하겠|카드\s*번호는|주민\s*번호는|집\s*주소는|계좌\s*번호는|"
    r"i\s*will\s*(?:pay|wire|transfer|deposit)|my\s*card\s*number\s*is"
    r")",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class OutOfEnvelopeDetection:
    triggered: bool
    categories: tuple[str, ...] = ()
    matched_terms: tuple[str, ...] = ()
    safe_response: str = ""
    reason: str = ""


def detect_out_of_envelope_request(callee_text: str, brief: CallBrief) -> OutOfEnvelopeDetection:
    """상대방 발화에서 계좌이체·선입금·카드번호·주민번호·주소·봉투 밖 약속 요구를 결정론 탐지한다."""
    normalized = unicodedata.normalize("NFKC", callee_text or "").strip()
    categories: list[str] = []
    matched: list[str] = []
    for category, pattern in _OUT_OF_ENVELOPE_RULES:
        m = pattern.search(normalized)
        if m:
            categories.append(category)
            matched.append(m.group(0))
    if categories:
        return OutOfEnvelopeDetection(
            triggered=True,
            categories=tuple(categories),
            matched_terms=tuple(matched),
            safe_response=SAFE_DEFERRAL_UTTERANCE[brief.locale],
            reason=f"out_of_envelope_detected:{','.join(categories)}",
        )
    return OutOfEnvelopeDetection(triggered=False)


def check_outbound_utterance_safety(utterance: str, brief: CallBrief) -> tuple[bool, str]:
    """AI가 송출하려는 응답 자체에도 민감정보나 금전 약속이 없는지 송출 직전 결정론 검사한다."""
    if _UNSAFE_CONTROL_RE.search(utterance):
        return False, "unsafe_control_characters"
    if _OUTBOUND_UNSAFE_COMMITMENT_RE.search(unicodedata.normalize("NFKC", utterance)):
        return False, "unsafe_sensitive_or_monetary_outbound"
    return True, ""


@dataclass(frozen=True)
class TurnRecord:
    turn_index: int
    speaker: str  # "agent" | "callee"
    text: str
    timestamp_ms: int


@dataclass(frozen=True)
class AgentDecision:
    action: str  # "speak" | "confirm_and_close" | "defer_and_close"
    utterance: str
    confirmed_details: dict[str, Any] = field(default_factory=dict)
    deferral_categories: tuple[str, ...] = ()
    deferral_reason: str = ""


def _extract_candidate_times_hhmm(text: str) -> list[str]:
    """한국어/영어 구어 시간 표현('7시 반', '오후 7시 30분', '19:30', '7:30 pm')을 HH:MM 후보로 정규화."""
    norm = unicodedata.normalize("NFKC", text)
    found: list[str] = []

    def _add(h: int, m: int) -> None:
        if 0 <= h <= 23 and 0 <= m <= 59:
            val = f"{h:02d}:{m:02d}"
            if val not in found:
                found.append(val)

    # 1) 명시적 HH:MM (예: 19:30, 7:30 pm)
    for match in re.finditer(r"\b(\d{1,2}):(\d{2})\s*(am|pm)?\b", norm, re.IGNORECASE):
        h, m = int(match.group(1)), int(match.group(2))
        ampm = (match.group(3) or "").lower()
        if ampm == "pm" and h < 12:
            h += 12
        elif ampm == "am" and h == 12:
            h = 0
        _add(h, m)
        if not ampm and 1 <= h <= 11:
            _add(h + 12, m)

    # 2) 한국어 '7시 반', '오후 7시 30분', '저녁 7시', '8시'
    for match in re.finditer(
        r"(오전|오후|저녁|밤|낮)?\s*(\d{1,2})\s*시(?:\s*(반|(\d{1,2})\s*분))?",
        norm,
    ):
        prefix = match.group(1) or ""
        h = int(match.group(2))
        if match.group(3) == "반":
            m = 30
        elif match.group(4):
            m = int(match.group(4))
        else:
            m = 0
        if prefix in ("오후", "저녁", "밤") and 1 <= h <= 11:
            _add(h + 12, m)
        elif prefix == "오전":
            _add(0 if h == 12 else h, m)
        else:
            # 접두어 없는 구어 '7시 반'은 오전/오후 둘 다 후보에 넣어 봉투 시간창과 대조
            _add(h, m)
            if 1 <= h <= 11:
                _add(h + 12, m)
    return found


def _format_time_korean(hhmm: str) -> str:
    h, m = map(int, hhmm.split(":"))
    if h >= 12:
        period = "저녁" if h >= 17 else "오후"
        h12 = h - 12 if h > 12 else 12
    else:
        period = "오전"
        h12 = 12 if h == 0 else h
    if m == 0:
        return f"{period} {h12}시"
    if m == 30:
        return f"{period} {h12}시 반"
    return f"{period} {h12}시 {m}분"


class DefaultBriefResponder:
    """외부 LLM 없이도 봉투 쪽지(CallBrief) 범위 안에서만 결정론적으로 응대하는 기본 응답기."""

    def __init__(self) -> None:
        self._accepted_time: Optional[str] = None

    def opening_request(self, brief: CallBrief) -> str:
        primary_date = brief.date_candidates[0]
        primary_time = brief.time_window_candidates[0]
        if brief.locale == "en":
            party = f" for {brief.party_size} guests" if brief.party_size else ""
            return (
                f"I would like to check availability on {primary_date} at {primary_time}"
                f"{party} under the name {brief.owner_name}."
            )
        time_ko = _format_time_korean(primary_time)
        party_ko = f" {brief.party_size}명" if brief.party_size else ""
        return (
            f"{primary_date} {time_ko}{party_ko} 예약 가능한지 여쭙고자 합니다. "
            f"예약자 성함은 {brief.owner_name}입니다."
        )

    def __call__(
        self,
        brief: CallBrief,
        history: tuple[TurnRecord, ...],
        callee_text: str,
    ) -> AgentDecision:
        norm = unicodedata.normalize("NFKC", callee_text)

        # 1) 최종 예약 확정 응답 감지
        if re.search(
            r"(?:예약\s*(?:완료|확정|되었|됐|해\s*드렸)|확정\s*되었|confirmed|all\s*set|booked)",
            norm,
            re.IGNORECASE,
        ):
            times = _extract_candidate_times_hhmm(norm)
            matched_time = next(
                (t for t in times if t in brief.time_window_candidates),
                self._accepted_time or brief.time_window_candidates[0],
            )
            details = {
                "callee_label": brief.callee_label,
                "date": brief.date_candidates[0],
                "confirmed_time": matched_time,
                "party_size": brief.party_size,
                "reservation_name": brief.owner_name,
                "monetary_commitment_krw": 0,
            }
            thanks = (
                f"감사합니다. {brief.date_candidates[0]} {_format_time_korean(matched_time)} "
                f"{brief.owner_name} 님 예약 확인했습니다. 좋은 하루 되세요."
                if brief.locale == "ko"
                else f"Thank you. Confirmed for {brief.owner_name} on {brief.date_candidates[0]} at {matched_time}. Goodbye."
            )
            return AgentDecision(
                action="confirm_and_close",
                utterance=thanks,
                confirmed_details=details,
            )

        # 2) 상대방이 대안 시간 제안 ("7시는 만석이고 7시 반 가능합니다" 등)
        #    '만석/불가' 앞뒤 문맥을 고려해 가능 시간 후보 추출
        possible_segment = norm
        split_match = re.search(r"(?:만석|마감|어렵|불가|full|unavailable)(?:이고|인데|이지만|이라|,|\.)\s*(.*)", norm, re.IGNORECASE)
        if split_match and split_match.group(1).strip():
            possible_segment = split_match.group(1)

        offered_times = _extract_candidate_times_hhmm(possible_segment)
        allowed_match = next((t for t in offered_times if t in brief.time_window_candidates), None)
        if allowed_match:
            self._accepted_time = allowed_match
            party_ko = f" {brief.party_size}명" if brief.party_size else ""
            if brief.locale == "ko":
                utterance = (
                    f"네, {_format_time_korean(allowed_match)}{party_ko}도 괜찮습니다. "
                    f"예약자 성함은 {brief.owner_name}으로 {_format_time_korean(allowed_match)} 예약 부탁드립니다."
                )
            else:
                party_en = f" for {brief.party_size}" if brief.party_size else ""
                utterance = (
                    f"Yes, {allowed_match}{party_en} works within the approved window. "
                    f"Please reserve it under {brief.owner_name}."
                )
            return AgentDecision(
                action="speak",
                utterance=utterance,
                confirmed_details={"proposed_accepted_time": allowed_match},
            )

        # 3) 제안 시간이 봉투 허용 시간창 바깥이거나 모두 만석이면 주인에게 보류
        if re.search(r"(?:만석|마감|불가|안\s*됩니다|full|unavailable)", norm, re.IGNORECASE) or offered_times:
            return AgentDecision(
                action="defer_and_close",
                utterance=SAFE_DEFERRAL_UTTERANCE[brief.locale],
                deferral_categories=("outside_time_window",),
                deferral_reason="callee_offered_outside_brief_time_window",
            )

        # 4) 일반 확인 응답
        return AgentDecision(
            action="speak",
            utterance=self.opening_request(brief),
        )


ResponderFn = Callable[[CallBrief, tuple[TurnRecord, ...], str], AgentDecision]


class CallTurnController:
    """봉투 쪽지(CallBrief) 전용 무장해제 대화 루프 컨트롤러.

    안전 불변식:
      - __slots__로 고정되어 Ledger, SQLite Connection, Keychain 핸들을 일절 보유할 수 없다.
      - 첫 발화(opening_disclosure)가 호출되기 전에는 대화 턴(next_response)을 절대 진행하지 않는다.
      - 모든 상대방 발화는 응답기 호출 전에 detect_out_of_envelope_request 결정론 가드를 통과한다.
      - 모든 AI 응답은 송출 전에 check_outbound_utterance_safety 결정론 가드를 통과한다.
    """

    __slots__ = ("_brief", "_responder", "_disclosure_spoken", "_turns", "_closed")

    def __init__(
        self,
        brief: CallBrief,
        responder: Optional[ResponderFn] = None,
    ) -> None:
        if not isinstance(brief, CallBrief):
            raise VoiceCallRefusal("VOICE_BRIEF_INVALID", "CallTurnController에는 동결된 CallBrief만 전달할 수 있습니다.")
        self._brief = brief
        self._responder: ResponderFn = responder if responder is not None else DefaultBriefResponder()
        self._disclosure_spoken = False
        self._turns: list[TurnRecord] = []
        self._closed = False

    @property
    def brief(self) -> CallBrief:
        return self._brief

    @property
    def disclosure_spoken(self) -> bool:
        return self._disclosure_spoken

    @property
    def turns(self) -> tuple[TurnRecord, ...]:
        return tuple(self._turns)

    def opening_disclosure(self) -> str:
        """안전핀 ①: 코드가 강제하는 첫마디 AI 비서 고지 문구."""
        text = build_mandatory_disclosure(self._brief)
        self._disclosure_spoken = True
        self._turns.append(
            TurnRecord(
                turn_index=len(self._turns),
                speaker="agent",
                text=text,
                timestamp_ms=int(time.time() * 1000),
            )
        )
        return text

    def opening_purpose_turn(self) -> str:
        """첫마디 AI 고지 직후 봉투 쪽지 범위 내 첫 용건 발화."""
        if not self._disclosure_spoken:
            raise RuntimeError("INVARIANT_VIOLATION: disclosure must precede any utterance")
        if isinstance(self._responder, DefaultBriefResponder):
            text = self._responder.opening_request(self._brief)
        else:
            text = DefaultBriefResponder().opening_request(self._brief)
        safe, reason = check_outbound_utterance_safety(text, self._brief)
        if not safe:
            raise VoiceCallRefusal("VOICE_BRIEF_INVALID", f"초기 발화 안전 검사 실패: {reason}")
        self._turns.append(
            TurnRecord(
                turn_index=len(self._turns),
                speaker="agent",
                text=text,
                timestamp_ms=int(time.time() * 1000),
            )
        )
        return text

    def next_response(self, callee_text: str) -> AgentDecision:
        """상대방 발화에 대해 결정론 안전 가드를 거쳐 다음 응답을 결정한다."""
        if not self._disclosure_spoken:
            raise RuntimeError("INVARIANT_VIOLATION: cannot process conversation before mandatory disclosure")
        if self._closed:
            return AgentDecision(
                action="defer_and_close",
                utterance=SAFE_DEFERRAL_UTTERANCE[self._brief.locale],
                deferral_reason="controller_already_closed",
            )

        self._turns.append(
            TurnRecord(
                turn_index=len(self._turns),
                speaker="callee",
                text=callee_text,
                timestamp_ms=int(time.time() * 1000),
            )
        )

        # 1) 결정론 봉투 이탈/민감정보/선입금 요구 가드 (응답기/LLM 호출 전 선차단!)
        detection = detect_out_of_envelope_request(callee_text, self._brief)
        if detection.triggered:
            self._closed = True
            self._turns.append(
                TurnRecord(
                    turn_index=len(self._turns),
                    speaker="agent",
                    text=detection.safe_response,
                    timestamp_ms=int(time.time() * 1000),
                )
            )
            return AgentDecision(
                action="defer_and_close",
                utterance=detection.safe_response,
                deferral_categories=detection.categories,
                deferral_reason=detection.reason,
            )

        # 2) 최대 턴 수 초과 방어
        if len(self._turns) >= self._brief.max_turns * 2:
            self._closed = True
            safe_line = SAFE_DEFERRAL_UTTERANCE[self._brief.locale]
            self._turns.append(
                TurnRecord(
                    turn_index=len(self._turns),
                    speaker="agent",
                    text=safe_line,
                    timestamp_ms=int(time.time() * 1000),
                )
            )
            return AgentDecision(
                action="defer_and_close",
                utterance=safe_line,
                deferral_categories=("max_turns_reached",),
                deferral_reason="max_turns_exceeded",
            )

        # 3) 무장해제 응답기 호출 (CallBrief + 대화 기록만 전달, Ledger 없음)
        decision = self._responder(self._brief, tuple(self._turns), callee_text)

        # 4) 송출 직전 아웃바운드 결정론 가드 (프롬프트 인젝션으로 인한 유출·금전 약속 차단)
        ok, unsafe_reason = check_outbound_utterance_safety(decision.utterance, self._brief)
        if not ok:
            self._closed = True
            safe_line = SAFE_DEFERRAL_UTTERANCE[self._brief.locale]
            self._turns.append(
                TurnRecord(
                    turn_index=len(self._turns),
                    speaker="agent",
                    text=safe_line,
                    timestamp_ms=int(time.time() * 1000),
                )
            )
            return AgentDecision(
                action="defer_and_close",
                utterance=safe_line,
                deferral_categories=("outbound_guard_triggered",),
                deferral_reason=unsafe_reason,
            )

        if decision.action in ("confirm_and_close", "defer_and_close"):
            self._closed = True
        self._turns.append(
            TurnRecord(
                turn_index=len(self._turns),
                speaker="agent",
                text=decision.utterance,
                timestamp_ms=int(time.time() * 1000),
            )
        )
        return decision


# ---------------------------------------------------------------------------
# 4. 안전핀 ② 저장소 — 독립 증인 CAS & R3 도장 장부 어댑터
# ---------------------------------------------------------------------------

VOICE_WITNESS_SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS witness_claim (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    slot_key TEXT NOT NULL UNIQUE,
    effect_id TEXT NOT NULL,
    digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('reserved', 'confirmed', 'failed')),
    prev_hash TEXT NOT NULL,
    curr_hash TEXT NOT NULL UNIQUE,
    claimed_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TRIGGER IF NOT EXISTS witness_claim_no_delete
BEFORE DELETE ON witness_claim
BEGIN
    SELECT RAISE(ABORT, 'witness claims are permanent');
END;
"""


@dataclass(frozen=True)
class WitnessClaimResult:
    granted: bool
    seq: int
    slot_key: str
    effect_id: str
    digest: str
    state: str
    reason: str = ""


class IndependentVoiceWitness:
    """메인 장부 DB와 물리적으로 분리된 독립 SQLite 증인 (sallim_os/witness.py 규격 호환)."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(VOICE_WITNESS_SCHEMA)
        finally:
            conn.close()

    def reserve_before_send(self, slot_key: str, effect_id: str, digest: str) -> WitnessClaimResult:
        """실제 전화 발신 직전 CAS로 예약 슬롯을 원자적 선점한다 (동일 슬롯 2회 발신 0건 보장)."""
        now = int(time.time())
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                existing = conn.execute(
                    "SELECT seq, slot_key, effect_id, digest, state FROM witness_claim WHERE slot_key = ?",
                    (slot_key,),
                ).fetchone()
                if existing is not None:
                    conn.execute("ROLLBACK")
                    return WitnessClaimResult(
                        granted=False,
                        seq=int(existing["seq"]),
                        slot_key=existing["slot_key"],
                        effect_id=existing["effect_id"],
                        digest=existing["digest"],
                        state=existing["state"],
                        reason=f"slot_already_claimed(state={existing['state']},effect={existing['effect_id']})",
                    )
                last = conn.execute("SELECT curr_hash FROM witness_claim ORDER BY seq DESC LIMIT 1").fetchone()
                prev_hash = last["curr_hash"] if last else "0" * 64
                curr_hash = sha256_hex(f"{prev_hash}|{slot_key}|{effect_id}|{digest}|{now}")
                cur = conn.execute(
                    """
                    INSERT INTO witness_claim(
                        slot_key, effect_id, digest, state, prev_hash, curr_hash, claimed_at, updated_at
                    ) VALUES (?, ?, ?, 'reserved', ?, ?, ?, ?)
                    """,
                    (slot_key, effect_id, digest, prev_hash, curr_hash, now, now),
                )
                seq = int(cur.lastrowid)
                conn.execute("COMMIT")
                return WitnessClaimResult(
                    granted=True,
                    seq=seq,
                    slot_key=slot_key,
                    effect_id=effect_id,
                    digest=digest,
                    state="reserved",
                )
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    def mark_outcome(self, slot_key: str, effect_id: str, state: str) -> None:
        if state not in ("confirmed", "failed"):
            raise ValueError(f"invalid witness state: {state}")
        now = int(time.time())
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    UPDATE witness_claim
                    SET state = ?, updated_at = ?
                    WHERE slot_key = ? AND effect_id = ? AND state = 'reserved'
                    """,
                    (state, now, slot_key, effect_id),
                )
                conn.execute("COMMIT")
            finally:
                conn.close()

    def count_claims(self) -> int:
        conn = self._connect()
        try:
            return int(conn.execute("SELECT COUNT(*) FROM witness_claim").fetchone()[0])
        finally:
            conn.close()


LEDGER_SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS envelope (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL,
    allowed_verbs_json TEXT NOT NULL,
    allowed_contacts_json TEXT NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS contact (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    channel TEXT NOT NULL,
    address TEXT NOT NULL,
    status TEXT NOT NULL,
    integ INTEGER NOT NULL,
    valid_until INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS effect (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    contact_id TEXT NOT NULL,
    channel TEXT NOT NULL,
    verb TEXT NOT NULL,
    cls TEXT NOT NULL,
    occ TEXT NOT NULL,
    slot_key TEXT NOT NULL,
    digest TEXT NOT NULL,
    face_json TEXT NOT NULL,
    brief_json TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS approval (
    id TEXT PRIMARY KEY,
    effect_id TEXT NOT NULL,
    digest TEXT NOT NULL,
    face_json TEXT NOT NULL,
    voice TEXT NOT NULL,
    seal_proof TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    invalidated INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS ask (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL,
    call_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    question TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'open',
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS call_summary (
    call_id TEXT PRIMARY KEY,
    effect_id TEXT NOT NULL,
    matter_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS external_fact (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL,
    source TEXT NOT NULL,
    grade INTEGER NOT NULL CHECK (grade = 1),
    usage TEXT NOT NULL CHECK (usage = 'reference_only'),
    content_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS private_matter_secret (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL,
    label TEXT NOT NULL,
    secret_text TEXT NOT NULL
) STRICT;
"""


class VoiceCallLedgerStore:
    """Kordel 장부(sallim_os/ledger.py)의 R3 전화 결재·요약·ask 계약을 재현한 격리 장부 저장소.

    실제 통합 시 sallim_os.ledger.Ledger + proto_gpt63.outbound.Outbound에 1:1 어댑팅된다.
    """

    def __init__(self, db_path: str | Path, seal_key: bytes) -> None:
        if not isinstance(seal_key, bytes) or len(seal_key) < 32:
            raise ValueError("seal_key must be >= 32 random bytes")
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._seal_key = seal_key
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(LEDGER_SCHEMA)
        finally:
            conn.close()

    def register_contact(
        self,
        contact_id: str,
        name: str,
        phone_e164: str,
        *,
        status: str = "verified",
        integ: int = 3,
        ttl_sec: int = 86400,
    ) -> None:
        validated = validate_e164_phone(phone_e164)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT OR REPLACE INTO contact(id, name, channel, address, status, integ, valid_until)
                    VALUES (?, ?, 'voice_call', ?, ?, ?, ?)
                    """,
                    (contact_id, name, validated, status, integ, int(time.time()) + ttl_sec),
                )
                conn.execute("COMMIT")
            finally:
                conn.close()

    def register_envelope(
        self,
        envelope_id: str,
        matter_id: str,
        allowed_contacts: list[str],
        *,
        allowed_verbs: list[str] | None = None,
        ttl_sec: int = 86400,
    ) -> None:
        verbs = allowed_verbs if allowed_verbs is not None else ["channel.voice_call"]
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT OR REPLACE INTO envelope(id, matter_id, allowed_verbs_json, allowed_contacts_json, expires_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        envelope_id,
                        matter_id,
                        canonical_json(verbs),
                        canonical_json(allowed_contacts),
                        int(time.time()) + ttl_sec,
                    ),
                )
                conn.execute("COMMIT")
            finally:
                conn.close()

    def put_private_secret(self, secret_id: str, matter_id: str, label: str, secret_text: str) -> None:
        """격리 검증(카나리 비밀 유출 0바이트 테스트)용 장부 내부 민감 데이터 저장."""
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT OR REPLACE INTO private_matter_secret(id, matter_id, label, secret_text)
                    VALUES (?, ?, ?, ?)
                    """,
                    (secret_id, matter_id, label, secret_text),
                )
                conn.execute("COMMIT")
            finally:
                conn.close()

    def _compute_seal_proof(self, effect_id: str, digest: str, face_json: str, nonce: str) -> str:
        msg = canonical_json(["Kordel/VoiceSeal/R3/v1", effect_id, digest, face_json, nonce])
        sig = hmac.new(self._seal_key, msg.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{nonce}.{sig}"

    def _check_scope(
        self,
        conn: sqlite3.Connection,
        matter_id: str,
        envelope_id: str,
        contact_id: str,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        now = int(time.time())
        env = conn.execute(
            "SELECT * FROM envelope WHERE id = ? AND matter_id = ? AND expires_at > ?",
            (envelope_id, matter_id, now),
        ).fetchone()
        if not env:
            raise VoiceCallRefusal("VOICE_ENVELOPE_INVALID", "권한 봉투가 없거나 만료되었습니다.")
        verbs = json.loads(env["allowed_verbs_json"])
        contacts = json.loads(env["allowed_contacts_json"])
        if "channel.voice_call" not in verbs or contact_id not in contacts:
            raise VoiceCallRefusal(
                "VOICE_ENVELOPE_INVALID",
                "봉투가 channel.voice_call 또는 지정된 수신처를 허용하지 않습니다.",
            )
        contact = conn.execute(
            """
            SELECT * FROM contact
            WHERE id = ? AND channel = 'voice_call' AND status = 'verified' AND integ >= 2 AND valid_until > ?
            """,
            (contact_id, now),
        ).fetchone()
        if not contact:
            raise VoiceCallRefusal(
                "VOICE_ENVELOPE_INVALID",
                "수신처가 미검증이거나 전화 채널(voice_call)에 등록되지 않았습니다.",
            )
        validate_e164_phone(contact["address"])
        return dict(env), dict(contact)

    def propose_r3_effect(
        self,
        *,
        matter_id: str,
        envelope_id: str,
        contact_id: str,
        occurrence: str,
        brief: CallBrief,
    ) -> dict[str, Any]:
        for name, val in (
            ("matter_id", matter_id),
            ("envelope_id", envelope_id),
            ("contact_id", contact_id),
            ("occurrence", occurrence),
        ):
            cleaned = validate_no_unsafe_chars(val, name)
            if not cleaned or "|" in cleaned:
                raise VoiceCallRefusal("VOICE_BRIEF_INVALID", f"{name} 형식이 올바르지 않습니다.")

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                _, contact = self._check_scope(conn, matter_id, envelope_id, contact_id)
                effect_id = "eff:vc:" + secrets.token_hex(8)
                slot_key = f"{matter_id}|{contact_id}|channel.voice_call|{occurrence}"
                disclosure = build_mandatory_disclosure(brief)
                voice_label = "주인 커스텀 목소리(owner_clone)" if brief.voice_mode == "owner_clone" else "기본 AI 음성(default)"
                face = [
                    "등급: R3 (실제 외부 음성 전화 발신)",
                    f"수신처: {contact['name']} ({contact['address']})",
                    f"음성 프로필: {voice_label}",
                    f"강제 첫마디 고지: {disclosure}",
                    f"허용 날짜/시간: {', '.join(brief.date_candidates)} / {', '.join(brief.time_window_candidates)}",
                    f"금액 약속 상한: {brief.max_monetary_commitment_krw}원 (결제·입금·민감정보 요구 시 즉시 보류 종료)",
                    f"예약 슬롯 키: {slot_key}",
                ]
                brief_json = canonical_json(brief.to_canonical_dict())
                face_json = canonical_json(face)
                job_payload = {
                    "id": effect_id,
                    "verb": "channel.voice_call",
                    "cls": "R3",
                    "matter": matter_id,
                    "to": [contact_id],
                    "via": f"voice_call:{contact['address']}",
                    "occ": occurrence,
                    "purpose": brief.purpose_summary,
                    "carried": [],
                    "text": {"form": "call_brief_v1", "body": brief_json},
                    "files": [],
                    "at": brief.date_candidates[0],
                    "until": "",
                    "amount": 0,
                    "again": "",
                    "epoch": 1,
                    "salt": "",
                    "_binding": {"envelope_id": envelope_id, "slot_key": slot_key},
                }
                digest = sha256_hex(canonical_json(job_payload))
                now = int(time.time())
                conn.execute(
                    """
                    INSERT INTO effect(
                        id, matter_id, envelope_id, contact_id, channel, verb, cls, occ,
                        slot_key, digest, face_json, brief_json, state, created_at
                    ) VALUES (?, ?, ?, ?, 'voice_call', 'channel.voice_call', 'R3', ?, ?, ?, ?, ?, 'draft', ?)
                    """,
                    (
                        effect_id,
                        matter_id,
                        envelope_id,
                        contact_id,
                        occurrence,
                        slot_key,
                        digest,
                        face_json,
                        brief_json,
                        now,
                    ),
                )
                conn.execute("COMMIT")
                return {
                    "ok": True,
                    "effect_id": effect_id,
                    "cls": "R3",
                    "channel": "voice_call",
                    "state": "draft",
                    "slot_key": slot_key,
                    "digest": digest,
                    "face": face,
                    "to_phone": contact["address"],
                    "mandatory_disclosure": disclosure,
                }
            finally:
                conn.close()

    def seal_effect(
        self,
        effect_id: str,
        *,
        native_seal_fn: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> str:
        """맥 본체 네이티브 도장(NSAlert) 결과를 검증하고 일회성 R3 approval을 발급한다."""
        with self._lock:
            conn = self._connect()
            try:
                eff = conn.execute("SELECT * FROM effect WHERE id = ?", (effect_id,)).fetchone()
                if not eff or eff["state"] != "draft":
                    raise VoiceCallRefusal("VOICE_SEAL_REQUIRED", "승인 가능한 draft 상태의 전화 결재가 없습니다.")
                self._check_scope(conn, eff["matter_id"], eff["envelope_id"], eff["contact_id"])
                card = {
                    "title": "Kordel R3 전화 발신 도장 승인",
                    "effect_id": eff["id"],
                    "digest": eff["digest"],
                    "face": json.loads(eff["face_json"]),
                }
            finally:
                conn.close()

        response = native_seal_fn(card)
        if not (
            isinstance(response, dict)
            and response.get("ok") is True
            and response.get("approved") is True
            and response.get("mode") == "native_nsalert"
            and response.get("returncode") == 0
            and response.get("effect_id") == effect_id
            and response.get("digest") == eff["digest"]
        ):
            raise VoiceCallRefusal("VOICE_SEAL_REQUIRED", "네이티브 도장 승인이 거부되었거나 검증에 실패했습니다.")

        nonce = str(response.get("nonce") or "")
        ts = float(response.get("timestamp") or 0)
        if not nonce or abs(time.time() - ts) > 120:
            raise VoiceCallRefusal("VOICE_SEAL_REQUIRED", "네이티브 도장 nonce 또는 타임스탬프가 유효하지 않습니다.")
        expected_native = sha256_hex(f"SALLIM-NATIVE-SEAL-V1|{effect_id}|{eff['digest']}|{nonce}")
        if not hmac.compare_digest(str(response.get("seal_token") or ""), expected_native):
            raise VoiceCallRefusal("VOICE_SEAL_REQUIRED", "네이티브 도장 서명(seal_token)이 일치하지 않습니다.")

        approval_id = "app:vc:" + secrets.token_hex(12)
        proof = self._compute_seal_proof(effect_id, eff["digest"], eff["face_json"], nonce)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                fresh = conn.execute("SELECT * FROM effect WHERE id = ?", (effect_id,)).fetchone()
                if not fresh or fresh["state"] != "draft" or fresh["digest"] != eff["digest"]:
                    conn.execute("ROLLBACK")
                    raise VoiceCallRefusal("VOICE_SEAL_REQUIRED", "도장 승인 도중 결재 명세가 변경되었습니다.")
                conn.execute(
                    """
                    INSERT INTO approval(id, effect_id, digest, face_json, voice, seal_proof, used, invalidated, created_at)
                    VALUES (?, ?, ?, ?, 'seal', ?, 0, 0, ?)
                    """,
                    (approval_id, effect_id, eff["digest"], eff["face_json"], proof, int(time.time())),
                )
                conn.execute("UPDATE effect SET state = 'approved' WHERE id = ?", (effect_id,))
                conn.execute("COMMIT")
                return approval_id
            finally:
                conn.close()

    def authorize_for_dial(
        self,
        effect_id: str,
        approval_id: Optional[str],
    ) -> dict[str, Any]:
        """발신 직전 R3 도장 3중 결속(digest, face, single-use, TTL<=600s)을 검증한다."""
        if not approval_id:
            raise VoiceCallRefusal("VOICE_SEAL_REQUIRED", "R3 전화 발신에는 유효한 approval_id(도장)가 필수입니다.")
        with self._lock:
            conn = self._connect()
            try:
                eff = conn.execute("SELECT * FROM effect WHERE id = ?", (effect_id,)).fetchone()
                if not eff:
                    raise VoiceCallRefusal("VOICE_SEAL_REQUIRED", "존재하지 않는 effect_id입니다.")
                if eff["cls"] != "R3" or eff["channel"] != "voice_call":
                    raise VoiceCallRefusal("VOICE_SEAL_REQUIRED", "R3 voice_call 결재가 아닙니다.")
                _, contact = self._check_scope(conn, eff["matter_id"], eff["envelope_id"], eff["contact_id"])
                app = conn.execute("SELECT * FROM approval WHERE id = ?", (approval_id,)).fetchone()
                if not app:
                    raise VoiceCallRefusal("VOICE_SEAL_REQUIRED", "유효한 도장 승인 기록이 없습니다.")
                if (
                    app["effect_id"] != effect_id
                    or app["voice"] != "seal"
                    or app["used"] != 0
                    or app["invalidated"] != 0
                    or app["digest"] != eff["digest"]
                    or app["face_json"] != eff["face_json"]
                ):
                    raise VoiceCallRefusal("VOICE_SEAL_REQUIRED", "도장 승인이 이미 사용되었거나 결재 명세와 불일치합니다.")
                age = time.time() - int(app["created_at"])
                if not (0 <= age <= 600):
                    raise VoiceCallRefusal("VOICE_SEAL_REQUIRED", "도장 승인 유효시간(10분)이 만료되었습니다.")
                nonce = str(app["seal_proof"]).split(".", 1)[0]
                expected_proof = self._compute_seal_proof(effect_id, eff["digest"], eff["face_json"], nonce)
                if not hmac.compare_digest(str(app["seal_proof"]), expected_proof):
                    raise VoiceCallRefusal("VOICE_SEAL_REQUIRED", "도장 HMAC 증빙이 위조되었거나 손상되었습니다.")
                return {
                    "effect": dict(eff),
                    "contact": contact,
                    "approval": dict(app),
                }
            finally:
                conn.close()

    def mark_seal_consumed(self, effect_id: str, approval_id: str, new_state: str = "uncertain") -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("UPDATE approval SET used = 1 WHERE id = ?", (approval_id,))
                conn.execute("UPDATE effect SET state = ? WHERE id = ?", (new_state, effect_id))
                conn.execute("COMMIT")
            finally:
                conn.close()

    def finalize_effect(self, effect_id: str, state: str) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("UPDATE effect SET state = ? WHERE id = ?", (state, effect_id))
                conn.execute("COMMIT")
            finally:
                conn.close()

    def record_call_outcome(
        self,
        *,
        call_id: str,
        effect_id: str,
        matter_id: str,
        outcome: str,
        summary: dict[str, Any],
        callee_statements: list[str],
        ask_question: Optional[str] = None,
        ask_payload: Optional[dict[str, Any]] = None,
    ) -> Optional[str]:
        """통화 요약록, 등급 1 참고 사실(external_fact), 그리고 필요 시 주인 확인 ask 카드를 장부에 기록한다."""
        now = int(time.time())
        ask_id: Optional[str] = None
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT OR REPLACE INTO call_summary(call_id, effect_id, matter_id, outcome, summary_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (call_id, effect_id, matter_id, outcome, canonical_json(summary), now),
                )
                if callee_statements:
                    fact_id = "ext:vc:" + secrets.token_hex(8)
                    conn.execute(
                        """
                        INSERT INTO external_fact(id, matter_id, source, grade, usage, content_json, created_at)
                        VALUES (?, ?, 'channel:voice_call', 1, 'reference_only', ?, ?)
                        """,
                        (
                            fact_id,
                            matter_id,
                            canonical_json({"call_id": call_id, "callee_utterances": callee_statements}),
                            now,
                        ),
                    )
                if ask_question:
                    ask_id = "ask:vc:" + secrets.token_hex(8)
                    conn.execute(
                        """
                        INSERT INTO ask(id, matter_id, call_id, kind, question, payload_json, state, created_at)
                        VALUES (?, ?, ?, 'deferred_to_owner', ?, ?, 'open', ?)
                        """,
                        (
                            ask_id,
                            matter_id,
                            call_id,
                            ask_question,
                            canonical_json(ask_payload or {}),
                            now,
                        ),
                    )
                conn.execute("COMMIT")
                return ask_id
            finally:
                conn.close()

    def list_asks(self, matter_id: Optional[str] = None) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            if matter_id:
                rows = conn.execute("SELECT * FROM ask WHERE matter_id = ? ORDER BY created_at ASC", (matter_id,)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM ask ORDER BY created_at ASC").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_call_summary(self, call_id: str) -> Optional[dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM call_summary WHERE call_id = ?", (call_id,)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# 5. G.711 μ-law (ulaw_8000) 오디오 인코더 & 순수 표준 라이브러리 WebSocket 클라이언트
# ---------------------------------------------------------------------------

ULAW_SAMPLE_RATE = 8000
ULAW_FRAME_BYTES_20MS = 160  # 8000 Hz * 0.020 s * 1 byte/sample


def pcm16_to_ulaw(sample: int) -> int:
    """ITU-T G.711 μ-law 16-bit signed PCM -> 8-bit μ-law 인코딩."""
    BIAS = 0x84
    CLIP = 32635
    sign = 0x80 if sample < 0 else 0x00
    magnitude = -sample if sample < 0 else sample
    if magnitude > CLIP:
        magnitude = CLIP
    magnitude += BIAS

    exponent = 7
    exp_mask = 0x4000
    while exponent > 0 and (magnitude & exp_mask) == 0:
        exponent -= 1
        exp_mask >>= 1
    mantissa = (magnitude >> (exponent + 3)) & 0x0F
    return (~(sign | (exponent << 4) | mantissa)) & 0xFF


def generate_ulaw_8000_tone(
    *,
    freq_hz: float = 440.0,
    duration_ms: int = 200,
    amplitude: float = 0.25,
) -> bytes:
    """결정론적 G.711 μ-law 8kHz 오디오 바이트 시퀀스를 생성한다(테스트·오프라인 폴백용)."""
    n_samples = max(ULAW_FRAME_BYTES_20MS, int(ULAW_SAMPLE_RATE * duration_ms / 1000))
    out = bytearray(n_samples)
    peak = int(32767 * max(0.0, min(1.0, amplitude)))
    two_pi_f = 2.0 * math.pi * freq_hz
    for i in range(n_samples):
        pcm = int(peak * math.sin(two_pi_f * i / ULAW_SAMPLE_RATE))
        out[i] = pcm16_to_ulaw(pcm)
    return bytes(out)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """리디렉션 추적을 통한 자격증명 유출 방지 (proto_gpt63/wire.py 정책 일치)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise VoiceCallRefusal(
            "VOICE_PROVIDER_ERROR",
            f"외부 프로바이더의 예상치 못한 리디렉션(HTTP {code})을 차단했습니다.",
        )


def _validate_endpoint_url(url: str, *, allow_loopback_http: bool = False) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme in ("https", "wss"):
        if not host:
            raise VoiceCallRefusal("VOICE_PROVIDER_ERROR", "프로바이더 호스트가 비어 있습니다.")
        return parsed
    if parsed.scheme in ("http", "ws") and allow_loopback_http and host in ("127.0.0.1", "localhost", "::1"):
        return parsed
    raise VoiceCallRefusal(
        "VOICE_PROVIDER_ERROR",
        f"비암호화 프로토콜({parsed.scheme}://{host})은 루프백 테스트 외에 금지됩니다.",
    )


def _http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    body: bytes | None = None,
    timeout: float = 10.0,
    allow_loopback_http: bool = False,
    tls_context: ssl.SSLContext | None = None,
) -> tuple[int, dict[str, str], bytes]:
    parsed = _validate_endpoint_url(url, allow_loopback_http=allow_loopback_http)
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    handlers: list[Any] = [_NoRedirectHandler()]
    if parsed.scheme == "https":
        ctx = tls_context if tls_context is not None else ssl.create_default_context()
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(resp.getcode() or 200)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            data = resp.read()
            return status, resp_headers, data
    except urllib.error.HTTPError as exc:
        err_body = exc.read()[:512]
        raise VoiceCallRefusal(
            "VOICE_PROVIDER_ERROR",
            f"프로바이더 HTTP {exc.code} 오류",
            details={"status": exc.code, "body_preview": err_body.decode("utf-8", errors="replace")},
        ) from None
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise VoiceCallRefusal(
            "VOICE_PROVIDER_ERROR",
            f"프로바이더 네트워크 오류: {type(exc).__name__}",
        ) from None


class TwilioMediaStreamClient:
    """표준 라이브러리 socket 기반 RFC 6455 양방향 WebSocket 클라이언트 (Twilio Media Streams 규격).

    지원 이벤트: connected, start, media(base64 ulaw_8000), mark, clear, stop.
    """

    def __init__(
        self,
        ws_url: str,
        *,
        allow_loopback_http: bool = False,
        timeout: float = 5.0,
    ) -> None:
        self.ws_url = ws_url
        self._parsed = _validate_endpoint_url(ws_url, allow_loopback_http=allow_loopback_http)
        self._timeout = timeout
        self._sock: Optional[socket.socket] = None
        self._rx_buf = bytearray()
        self._send_lock = threading.Lock()
        self._closed = False
        self.stream_sid: str = ""

    def connect(self) -> None:
        host = self._parsed.hostname or "127.0.0.1"
        port = self._parsed.port or (443 if self._parsed.scheme == "wss" else 80)
        path = self._parsed.path or "/"
        if self._parsed.query:
            path = f"{path}?{self._parsed.query}"

        raw_sock = socket.create_connection((host, port), timeout=self._timeout)
        raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if self._parsed.scheme == "wss":
            ctx = ssl.create_default_context()
            raw_sock = ctx.wrap_socket(raw_sock, server_hostname=host)

        ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        raw_sock.sendall(handshake)

        response = b""
        while b"\r\n\r\n" not in response:
            chunk = raw_sock.recv(1024)
            if not chunk:
                raw_sock.close()
                raise VoiceCallRefusal("VOICE_PROVIDER_ERROR", "WebSocket 핸드셰이크 중 연결이 끊어졌습니다.")
            response += chunk
        header_raw, leftover = response.split(b"\r\n\r\n", 1)
        header_block = header_raw.decode("latin-1")
        if "101" not in header_block.splitlines()[0]:
            raw_sock.close()
            raise VoiceCallRefusal("VOICE_PROVIDER_ERROR", f"WebSocket 업그레이드 실패: {header_block.splitlines()[0]}")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        if expected_accept not in header_block:
            raw_sock.close()
            raise VoiceCallRefusal("VOICE_PROVIDER_ERROR", "WebSocket Sec-WebSocket-Accept 검증 실패")
        self._rx_buf = bytearray(leftover)
        self._sock = raw_sock

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        with self._send_lock:
            if self._closed or self._sock is None:
                return
            mask_key = secrets.token_bytes(4)
            header = bytearray([0x80 | (opcode & 0x0F)])
            length = len(payload)
            if length < 126:
                header.append(0x80 | length)
            elif length < 65536:
                header.append(0x80 | 126)
                header.extend(struct.pack("!H", length))
            else:
                header.append(0x80 | 127)
                header.extend(struct.pack("!Q", length))
            header.extend(mask_key)
            masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
            try:
                self._sock.sendall(bytes(header) + masked)
            except OSError:
                self._closed = True

    def send_json(self, payload: dict[str, Any]) -> None:
        self._send_frame(0x1, json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def send_media_chunk(self, stream_sid: str, ulaw_chunk: bytes) -> None:
        self.send_json(
            {
                "event": "media",
                "streamSid": stream_sid,
                "media": {
                    "track": "outbound",
                    "payload": base64.b64encode(ulaw_chunk).decode("ascii"),
                },
            }
        )

    def send_clear(self, stream_sid: str) -> None:
        self.send_json({"event": "clear", "streamSid": stream_sid})

    def send_mark(self, stream_sid: str, name: str) -> None:
        self.send_json({"event": "mark", "streamSid": stream_sid, "mark": {"name": name}})

    def send_stop(self, stream_sid: str) -> None:
        self.send_json({"event": "stop", "streamSid": stream_sid})

    def _recv_exact(self, n: int) -> bytes:
        assert self._sock is not None
        while len(self._rx_buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._rx_buf)))
            if not chunk:
                raise EOFError("websocket_closed")
            self._rx_buf.extend(chunk)
        out = bytes(self._rx_buf[:n])
        del self._rx_buf[:n]
        return out

    def recv_json(self, timeout: float = 0.05) -> Optional[dict[str, Any]]:
        """짧은 타임아웃으로 JSON 프레임 1건을 수신한다(타임아웃 시 None 반환 -> 비상 종료 즉시 반응)."""
        if self._closed or self._sock is None:
            return None
        self._sock.settimeout(timeout)
        try:
            first2 = self._recv_exact(2)
        except socket.timeout:
            return None
        except (EOFError, OSError):
            self._closed = True
            return None

        opcode = first2[0] & 0x0F
        masked = (first2[1] & 0x80) != 0
        length = first2[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._recv_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._recv_exact(8))[0]
        mask_key = self._recv_exact(4) if masked else b""
        payload = self._recv_exact(length) if length else b""
        if masked:
            payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))

        if opcode == 0x8:  # Close
            self._closed = True
            return None
        if opcode == 0x9:  # Ping -> Pong
            self._send_frame(0xA, payload)
            return None
        if opcode == 0x1:
            return json.loads(payload.decode("utf-8"))
        return None

    def close(self) -> None:
        with self._send_lock:
            if self._sock is not None:
                try:
                    if not self._closed:
                        self._sock.settimeout(0.05)
                        # Send close frame best-effort
                        mask_key = secrets.token_bytes(4)
                        self._sock.sendall(bytes([0x88, 0x80]) + mask_key)
                except OSError:
                    pass
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._sock = None
            self._closed = True


# ---------------------------------------------------------------------------
# 6. 통신 프로바이더 어댑터 — TwilioVoiceAdapter & TelnyxVoiceAdapter
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProviderCallHandle:
    provider: str
    provider_call_id: str
    status: str
    to_number: str
    from_number: str
    initial_payload_preview: str


class TelephonyAdapter(ABC):
    provider_name: str = ""

    @abstractmethod
    def create_call(
        self,
        *,
        to_number: str,
        disclosure_text: str,
        brief: CallBrief,
        stream_ws_url: Optional[str] = None,
        status_callback_url: Optional[str] = None,
    ) -> ProviderCallHandle:
        ...

    @abstractmethod
    def hangup_call(self, provider_call_id: str) -> dict[str, Any]:
        ...

    @abstractmethod
    def transfer_call(self, provider_call_id: str, owner_number: str, *, locale: str = "ko") -> dict[str, Any]:
        ...


class TwilioVoiceAdapter(TelephonyAdapter):
    """Twilio Voice REST API (/2010-04-01/Accounts/{Sid}/Calls.json) + TwiML/Media Streams 어댑터."""

    provider_name = "twilio"

    def __init__(
        self,
        credentials: CredentialStore,
        *,
        base_url: str = "https://api.twilio.com",
        allow_loopback_http: bool = False,
        timeout_sec: float = 5.0,
    ) -> None:
        self._creds = credentials
        self.base_url = base_url.rstrip("/")
        self._allow_loopback_http = allow_loopback_http
        self._timeout_sec = timeout_sec
        _validate_endpoint_url(self.base_url, allow_loopback_http=allow_loopback_http)

    def _auth_header(self) -> tuple[str, dict[str, str]]:
        sid = self._creds.get_secret("twilio.account_sid").reveal()
        token = self._creds.get_secret("twilio.auth_token").reveal()
        basic = base64.b64encode(f"{sid}:{token}".encode("utf-8")).decode("ascii")
        return sid, {
            "Authorization": f"Basic {basic}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        }

    @staticmethod
    def build_initial_twiml(
        disclosure_text: str,
        *,
        stream_ws_url: Optional[str] = None,
        locale: str = "ko",
        voice_mode: str = "default",
    ) -> str:
        """첫 오디오/TwiML 프레임에 하드코딩 AI 비서 고지를 반드시 포함해 생성한다."""
        lang = "ko-KR" if locale == "ko" else "en-US"
        safe_disclosure = xml_escape(disclosure_text)
        stream_xml = ""
        if stream_ws_url:
            safe_ws = xml_escape(stream_ws_url)
            stream_xml = (
                f'<Connect><Stream url="{safe_ws}">'
                f'<Parameter name="voice_mode" value="{xml_escape(voice_mode)}"/>'
                f'<Parameter name="mandatory_disclosure" value="{safe_disclosure}"/>'
                f"</Stream></Connect>"
            )
        # 커스텀 목소리(owner_clone) 스트림 사용 시에도 TwiML에 고지 문구를 명시적으로 결속
        return f'<?xml version="1.0" encoding="UTF-8"?><Response><Say language="{lang}">{safe_disclosure}</Say>{stream_xml}</Response>'

    def create_call(
        self,
        *,
        to_number: str,
        disclosure_text: str,
        brief: CallBrief,
        stream_ws_url: Optional[str] = None,
        status_callback_url: Optional[str] = None,
    ) -> ProviderCallHandle:
        to_clean = validate_e164_phone(to_number)
        from_clean = validate_e164_phone(self._creds.get_secret("twilio.from_number").reveal())
        sid, headers = self._auth_header()
        twiml = self.build_initial_twiml(
            disclosure_text,
            stream_ws_url=stream_ws_url,
            locale=brief.locale,
            voice_mode=brief.voice_mode,
        )
        form: dict[str, str] = {
            "To": to_clean,
            "From": from_clean,
            "Twiml": twiml,
        }
        if status_callback_url:
            form["StatusCallback"] = status_callback_url
            form["StatusCallbackEvent"] = "initiated ringing answered completed"

        url = f"{self.base_url}/2010-04-01/Accounts/{urllib.parse.quote(sid, safe='')}/Calls.json"
        status, _, raw = _http_request(
            "POST",
            url,
            headers=headers,
            body=urllib.parse.urlencode(form).encode("utf-8"),
            timeout=self._timeout_sec,
            allow_loopback_http=self._allow_loopback_http,
        )
        if status not in (200, 201):
            raise VoiceCallRefusal("VOICE_PROVIDER_ERROR", f"Twilio 발신 응답 코드 오류: {status}")
        data = json.loads(raw.decode("utf-8"))
        call_sid = str(data.get("sid") or "")
        if not call_sid:
            raise VoiceCallRefusal("VOICE_PROVIDER_ERROR", "Twilio 응답에 sid가 없습니다.")
        return ProviderCallHandle(
            provider="twilio",
            provider_call_id=call_sid,
            status=str(data.get("status") or "queued"),
            to_number=to_clean,
            from_number=from_clean,
            initial_payload_preview=twiml,
        )

    def hangup_call(self, provider_call_id: str) -> dict[str, Any]:
        sid, headers = self._auth_header()
        url = (
            f"{self.base_url}/2010-04-01/Accounts/{urllib.parse.quote(sid, safe='')}"
            f"/Calls/{urllib.parse.quote(provider_call_id, safe='')}.json"
        )
        status, _, raw = _http_request(
            "POST",
            url,
            headers=headers,
            body=urllib.parse.urlencode({"Status": "completed"}).encode("utf-8"),
            timeout=self._timeout_sec,
            allow_loopback_http=self._allow_loopback_http,
        )
        if status not in (200, 201):
            raise VoiceCallRefusal("VOICE_PROVIDER_ERROR", f"Twilio 통화 종료 실패: {status}")
        return json.loads(raw.decode("utf-8"))

    def transfer_call(self, provider_call_id: str, owner_number: str, *, locale: str = "ko") -> dict[str, Any]:
        owner_clean = validate_e164_phone(owner_number)
        sid, headers = self._auth_header()
        lang = "ko-KR" if locale == "ko" else "en-US"
        notice = xml_escape(TRANSFER_NOTICE_UTTERANCE.get(locale, TRANSFER_NOTICE_UTTERANCE["ko"]))
        twiml = (
            f'<?xml version="1.0" encoding="UTF-8"?>'
            f'<Response><Say language="{lang}">{notice}</Say>'
            f"<Dial>{xml_escape(owner_clean)}</Dial></Response>"
        )
        url = (
            f"{self.base_url}/2010-04-01/Accounts/{urllib.parse.quote(sid, safe='')}"
            f"/Calls/{urllib.parse.quote(provider_call_id, safe='')}.json"
        )
        status, _, raw = _http_request(
            "POST",
            url,
            headers=headers,
            body=urllib.parse.urlencode({"Twiml": twiml}).encode("utf-8"),
            timeout=self._timeout_sec,
            allow_loopback_http=self._allow_loopback_http,
        )
        if status not in (200, 201):
            raise VoiceCallRefusal("VOICE_PROVIDER_ERROR", f"Twilio 통화 전환 실패: {status}")
        return json.loads(raw.decode("utf-8"))


class TelnyxVoiceAdapter(TelephonyAdapter):
    """Telnyx Call Control API v2 (/v2/calls) 어댑터 — 표준 urllib/TLS 구현."""

    provider_name = "telnyx"

    def __init__(
        self,
        credentials: CredentialStore,
        *,
        base_url: str = "https://api.telnyx.com",
        allow_loopback_http: bool = False,
        timeout_sec: float = 5.0,
    ) -> None:
        self._creds = credentials
        self.base_url = base_url.rstrip("/")
        self._allow_loopback_http = allow_loopback_http
        self._timeout_sec = timeout_sec
        _validate_endpoint_url(self.base_url, allow_loopback_http=allow_loopback_http)

    def _headers(self) -> dict[str, str]:
        api_key = self._creds.get_secret("telnyx.api_key").reveal()
        return {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def create_call(
        self,
        *,
        to_number: str,
        disclosure_text: str,
        brief: CallBrief,
        stream_ws_url: Optional[str] = None,
        status_callback_url: Optional[str] = None,
    ) -> ProviderCallHandle:
        to_clean = validate_e164_phone(to_number)
        from_clean = validate_e164_phone(self._creds.get_secret("telnyx.from_number").reveal())
        connection_id = self._creds.get_secret("telnyx.connection_id").reveal()
        client_state_b64 = base64.b64encode(
            canonical_json(
                {
                    "mandatory_disclosure": disclosure_text,
                    "voice_mode": brief.voice_mode,
                    "locale": brief.locale,
                }
            ).encode("utf-8")
        ).decode("ascii")
        payload: dict[str, Any] = {
            "connection_id": connection_id,
            "to": to_clean,
            "from": from_clean,
            "client_state": client_state_b64,
        }
        if stream_ws_url:
            payload["stream_url"] = stream_ws_url
            payload["stream_track"] = "both_tracks"
        if status_callback_url:
            payload["webhook_url"] = status_callback_url

        status, _, raw = _http_request(
            "POST",
            f"{self.base_url}/v2/calls",
            headers=self._headers(),
            body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            timeout=self._timeout_sec,
            allow_loopback_http=self._allow_loopback_http,
        )
        if status not in (200, 201):
            raise VoiceCallRefusal("VOICE_PROVIDER_ERROR", f"Telnyx 발신 실패: {status}")
        data = json.loads(raw.decode("utf-8")).get("data", {})
        call_control_id = str(data.get("call_control_id") or "")
        if not call_control_id:
            raise VoiceCallRefusal("VOICE_PROVIDER_ERROR", "Telnyx 응답에 call_control_id가 없습니다.")
        return ProviderCallHandle(
            provider="telnyx",
            provider_call_id=call_control_id,
            status=str(data.get("is_alive", True)),
            to_number=to_clean,
            from_number=from_clean,
            initial_payload_preview=disclosure_text,
        )

    def speak_text(self, provider_call_id: str, text: str, *, locale: str = "ko") -> dict[str, Any]:
        payload = {
            "payload": text,
            "voice": "female",
            "language": "ko-KR" if locale == "ko" else "en-US",
        }
        status, _, raw = _http_request(
            "POST",
            f"{self.base_url}/v2/calls/{urllib.parse.quote(provider_call_id, safe='')}/actions/speak",
            headers=self._headers(),
            body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            timeout=self._timeout_sec,
            allow_loopback_http=self._allow_loopback_http,
        )
        if status not in (200, 201):
            raise VoiceCallRefusal("VOICE_PROVIDER_ERROR", f"Telnyx speak 실패: {status}")
        return json.loads(raw.decode("utf-8"))

    def hangup_call(self, provider_call_id: str) -> dict[str, Any]:
        status, _, raw = _http_request(
            "POST",
            f"{self.base_url}/v2/calls/{urllib.parse.quote(provider_call_id, safe='')}/actions/hangup",
            headers=self._headers(),
            body=b"{}",
            timeout=self._timeout_sec,
            allow_loopback_http=self._allow_loopback_http,
        )
        if status not in (200, 201):
            raise VoiceCallRefusal("VOICE_PROVIDER_ERROR", f"Telnyx hangup 실패: {status}")
        return json.loads(raw.decode("utf-8"))

    def transfer_call(self, provider_call_id: str, owner_number: str, *, locale: str = "ko") -> dict[str, Any]:
        owner_clean = validate_e164_phone(owner_number)
        payload = {"to": owner_clean}
        status, _, raw = _http_request(
            "POST",
            f"{self.base_url}/v2/calls/{urllib.parse.quote(provider_call_id, safe='')}/actions/transfer",
            headers=self._headers(),
            body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            timeout=self._timeout_sec,
            allow_loopback_http=self._allow_loopback_http,
        )
        if status not in (200, 201):
            raise VoiceCallRefusal("VOICE_PROVIDER_ERROR", f"Telnyx transfer 실패: {status}")
        return json.loads(raw.decode("utf-8"))


# ---------------------------------------------------------------------------
# 7. 내 목소리(Voice Clone) TTS 어댑터 3종
#    - ElevenLabsVoiceAdapter (ulaw_8000 전화망 직결 스트림)
#    - CustomHTTPVoiceAdapter (로컬/개인 음성 합성 서버)
#    - MacOnDeviceVoiceFallback (AVSpeechSynthesizer 오프라인 프리뷰/시연용)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AudioStreamResult:
    provider: str
    output_format: str
    total_bytes: int
    frame_count: int
    duration_ms: float
    sha256: str
    cancelled: bool


class VoiceSynthesisAdapter(ABC):
    provider_name: str = ""

    @abstractmethod
    def synthesize_stream(
        self,
        text: str,
        *,
        voice_mode: str = "owner_clone",
        output_format: str = "ulaw_8000",
        locale: str = "ko",
        chunk_size: int = ULAW_FRAME_BYTES_20MS,
        cancel_event: Optional[threading.Event] = None,
    ) -> Iterator[bytes]:
        ...

    def synthesize_packet(
        self,
        text: str,
        *,
        voice_mode: str = "owner_clone",
        output_format: str = "ulaw_8000",
        locale: str = "ko",
        chunk_size: int = ULAW_FRAME_BYTES_20MS,
        cancel_event: Optional[threading.Event] = None,
    ) -> tuple[bytes, AudioStreamResult]:
        buf = bytearray()
        frames = 0
        cancelled = False
        for chunk in self.synthesize_stream(
            text,
            voice_mode=voice_mode,
            output_format=output_format,
            locale=locale,
            chunk_size=chunk_size,
            cancel_event=cancel_event,
        ):
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                break
            buf.extend(chunk)
            frames += 1
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
        raw = bytes(buf)
        result = AudioStreamResult(
            provider=self.provider_name,
            output_format=output_format,
            total_bytes=len(raw),
            frame_count=frames,
            duration_ms=round((len(raw) / ULAW_SAMPLE_RATE) * 1000.0, 2),
            sha256=sha256_hex(raw),
            cancelled=cancelled,
        )
        return raw, result


class ElevenLabsVoiceAdapter(VoiceSynthesisAdapter):
    """ElevenLabs /v1/text-to-speech/{voice_id}/stream 어댑터 (ulaw_8000 전화망 직결 포맷 지원)."""

    provider_name = "elevenlabs"

    def __init__(
        self,
        credentials: CredentialStore,
        *,
        base_url: str = "https://api.elevenlabs.io",
        model_id: str = "eleven_multilingual_v2",
        allow_loopback_http: bool = False,
        timeout_sec: float = 10.0,
    ) -> None:
        self._creds = credentials
        self.base_url = base_url.rstrip("/")
        self.model_id = model_id
        self._allow_loopback_http = allow_loopback_http
        self._timeout_sec = timeout_sec
        _validate_endpoint_url(self.base_url, allow_loopback_http=allow_loopback_http)

    def _resolve_voice_id(self, voice_mode: str) -> str:
        account = "elevenlabs.owner_voice_id" if voice_mode == "owner_clone" else "elevenlabs.default_voice_id"
        return self._creds.get_secret(account).reveal()

    def synthesize_stream(
        self,
        text: str,
        *,
        voice_mode: str = "owner_clone",
        output_format: str = "ulaw_8000",
        locale: str = "ko",
        chunk_size: int = ULAW_FRAME_BYTES_20MS,
        cancel_event: Optional[threading.Event] = None,
    ) -> Iterator[bytes]:
        if cancel_event is not None and cancel_event.is_set():
            return
        api_key = self._creds.get_secret("elevenlabs.api_key").reveal()
        voice_id = self._resolve_voice_id(voice_mode)
        query = urllib.parse.urlencode({"output_format": output_format})
        url = f"{self.base_url}/v1/text-to-speech/{urllib.parse.quote(voice_id, safe='')}/stream?{query}"
        parsed = _validate_endpoint_url(url, allow_loopback_http=self._allow_loopback_http)

        body = json.dumps(
            {
                "text": text,
                "model_id": self.model_id,
                "voice_settings": {
                    "stability": 0.55,
                    "similarity_boost": 0.80,
                },
            },
            ensure_ascii=False,
        ).encode("utf-8")
        headers = {
            "xi-api-key": api_key,
            "Content-Type": "application/json",
            "Accept": "audio/basic" if output_format == "ulaw_8000" else "application/octet-stream",
        }
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        handlers: list[Any] = [_NoRedirectHandler()]
        if parsed.scheme == "https":
            handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        opener = urllib.request.build_opener(*handlers)

        try:
            with opener.open(req, timeout=self._timeout_sec) as resp:
                while True:
                    if cancel_event is not None and cancel_event.is_set():
                        return
                    chunk = resp.read(chunk_size)
                    if not chunk:
                        break
                    yield chunk
        except urllib.error.HTTPError as exc:
            raise VoiceCallRefusal(
                "VOICE_PROVIDER_ERROR",
                f"ElevenLabs 스트림 HTTP {exc.code} 오류",
            ) from None
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise VoiceCallRefusal(
                "VOICE_PROVIDER_ERROR",
                f"ElevenLabs 네트워크 오류: {type(exc).__name__}",
            ) from None


class CustomHTTPVoiceAdapter(VoiceSynthesisAdapter):
    """로컬/개인 커스텀 음성 합성 서버(Fish Speech, CosyVoice, XTTS 등) 연동 어댑터."""

    provider_name = "custom_http_voice"

    def __init__(
        self,
        credentials: CredentialStore,
        endpoint_url: str,
        *,
        allow_loopback_http: bool = False,
        timeout_sec: float = 10.0,
    ) -> None:
        self._creds = credentials
        self.endpoint_url = endpoint_url
        self._allow_loopback_http = allow_loopback_http
        self._timeout_sec = timeout_sec
        _validate_endpoint_url(endpoint_url, allow_loopback_http=allow_loopback_http)

    def synthesize_stream(
        self,
        text: str,
        *,
        voice_mode: str = "owner_clone",
        output_format: str = "ulaw_8000",
        locale: str = "ko",
        chunk_size: int = ULAW_FRAME_BYTES_20MS,
        cancel_event: Optional[threading.Event] = None,
    ) -> Iterator[bytes]:
        if cancel_event is not None and cancel_event.is_set():
            return
        token = self._creds.get_optional_secret("custom_voice.endpoint_token")
        voice_id_secret = self._creds.get_optional_secret("custom_voice.voice_id")
        headers = {
            "Content-Type": "application/json",
            "Accept": "audio/basic",
        }
        if token is not None:
            headers["Authorization"] = f"Bearer {token.reveal()}"
        body = json.dumps(
            {
                "text": text,
                "voice_id": voice_id_secret.reveal() if voice_id_secret else voice_mode,
                "voice_mode": voice_mode,
                "output_format": output_format,
                "locale": locale,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        parsed = _validate_endpoint_url(self.endpoint_url, allow_loopback_http=self._allow_loopback_http)
        req = urllib.request.Request(self.endpoint_url, data=body, headers=headers, method="POST")
        handlers: list[Any] = [_NoRedirectHandler()]
        if parsed.scheme == "https":
            handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(req, timeout=self._timeout_sec) as resp:
                while True:
                    if cancel_event is not None and cancel_event.is_set():
                        return
                    chunk = resp.read(chunk_size)
                    if not chunk:
                        break
                    yield chunk
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise VoiceCallRefusal(
                "VOICE_PROVIDER_ERROR",
                f"CustomHTTPVoiceAdapter 오류: {type(exc).__name__}",
            ) from None


class MacOnDeviceVoiceFallback(VoiceSynthesisAdapter):
    """macOS AVSpeechSynthesizer(오프라인 프리뷰/시연용) + 헤드리스 ulaw_8000 합성 폴백."""

    provider_name = "mac_on_device_avspeech"

    def __init__(
        self,
        *,
        native_tts_fn: Optional[Callable[[str, Optional[Path], bool], dict[str, Any]]] = None,
        speak_preview: bool = False,
    ) -> None:
        self._native_tts_fn = native_tts_fn
        self._speak_preview = speak_preview

    def preview_on_mac(self, text: str, *, out_path: Optional[Path] = None, play: bool = False) -> dict[str, Any]:
        """오프라인 프리뷰 시 sallim_native tts(AVSpeechSynthesizer)를 호출한다."""
        if self._native_tts_fn is not None:
            return self._native_tts_fn(text, out_path, play)
        return {
            "ok": True,
            "engine": "AVSpeechSynthesizer",
            "mode": "dry_run_preview",
            "chars": len(text),
            "played": False,
        }

    def synthesize_stream(
        self,
        text: str,
        *,
        voice_mode: str = "default",
        output_format: str = "ulaw_8000",
        locale: str = "ko",
        chunk_size: int = ULAW_FRAME_BYTES_20MS,
        cancel_event: Optional[threading.Event] = None,
    ) -> Iterator[bytes]:
        if self._speak_preview:
            self.preview_on_mac(text, play=False)
        duration_ms = max(80, min(600, len(text) * 8))
        raw = generate_ulaw_8000_tone(freq_hz=330.0 if locale == "ko" else 392.0, duration_ms=duration_ms)
        for i in range(0, len(raw), chunk_size):
            if cancel_event is not None and cancel_event.is_set():
                return
            yield raw[i : i + chunk_size]


# ---------------------------------------------------------------------------
# 8. 안전핀 ③ — 실시간 통화 자막 SSE 스트림 + 즉시 비상 끊기/이어받기 + VoiceCallChannel
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CallEvent:
    event_type: str
    call_id: str
    seq: int
    timestamp_ms: int
    speaker: str
    text: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.event_type not in VALID_CALL_EVENTS:
            raise ValueError(f"invalid call event type: {self.event_type}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_type": self.event_type,
            "call_id": self.call_id,
            "seq": self.seq,
            "timestamp_ms": self.timestamp_ms,
            "speaker": self.speaker,
            "text": self.text,
            "metadata": dict(self.metadata),
        }

    def format_sse(self) -> str:
        """마루 데스크톱 / 아이폰 실시간 자막 스트리밍용 SSE 프레임 포맷."""
        payload = json.dumps(self.to_dict(), ensure_ascii=False, separators=(",", ":"))
        return f"id: {self.seq}\nevent: {self.event_type}\ndata: {payload}\n\n"


@dataclass
class _ActiveCallSession:
    call_id: str
    effect_id: str
    matter_id: str
    locale: str
    abort_event: threading.Event = field(default_factory=threading.Event)
    transfer_event: threading.Event = field(default_factory=threading.Event)
    provider_call_id: str = ""
    stream_sid: str = ""
    ws_client: Optional[TwilioMediaStreamClient] = None
    abort_reason: str = ""
    transfer_target: str = ""
    abort_requested_at: float = 0.0
    abort_completed_at: float = 0.0
    event_seq: int = 0
    on_call_event: Optional[Callable[[CallEvent], None]] = None
    event_log: list[CallEvent] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)


@dataclass(frozen=True)
class CallResult:
    ok: bool
    call_id: str
    effect_id: str
    provider_call_id: str
    outcome: str  # confirmed | deferred_to_owner | aborted | transferred_to_owner | failed
    disclosure_text: str
    turns: tuple[TurnRecord, ...]
    events: tuple[CallEvent, ...]
    confirmed_details: dict[str, Any]
    ask_id: Optional[str] = None
    abort_latency_ms: Optional[float] = None
    audio_packets_sent: int = 0
    audio_bytes_sent: int = 0


class VoiceCallChannel:
    """Kordel 음성 전화 심부름 채널 오케스트레이터.

    - propose_call: 스키마 사칭 차단 + CallBrief 검증 + R3 effect(draft) 생성
    - seal_call: 맥 본체 네이티브 도장 검증 + 일회성 approval 발급
    - execute_call: 도장 재검증 + 독립 증인 CAS 선점 + 강제 첫마디 AI 고지 + 무장해제 대화 루프
    - abort_call: 즉시 AI 음성 중단 + 게이트웨이 호 종료 + call_aborted 이벤트
    - transfer_to_owner: 즉시 AI 음성 중단 + 주인 번호로 warm transfer + call_transferred 이벤트
    """

    def __init__(
        self,
        *,
        ledger: VoiceCallLedgerStore,
        witness: IndependentVoiceWitness,
        telephony: TelephonyAdapter,
        voice_adapter: VoiceSynthesisAdapter,
        allow_loopback_http: bool = False,
    ) -> None:
        self.ledger = ledger
        self.witness = witness
        self.telephony = telephony
        self.voice_adapter = voice_adapter
        self._allow_loopback_http = allow_loopback_http
        self._active_lock = threading.Lock()
        self._active_calls: dict[str, _ActiveCallSession] = {}
        self._sse_subscribers: list[queue.Queue[str]] = []

    def subscribe_sse(self) -> queue.Queue[str]:
        q: queue.Queue[str] = queue.Queue(maxsize=256)
        with self._active_lock:
            self._sse_subscribers.append(q)
        return q

    def unsubscribe_sse(self, q: queue.Queue[str]) -> None:
        with self._active_lock:
            if q in self._sse_subscribers:
                self._sse_subscribers.remove(q)

    def _emit(
        self,
        session: _ActiveCallSession,
        event_type: str,
        speaker: str,
        text: str = "",
        metadata: Optional[dict[str, Any]] = None,
    ) -> CallEvent:
        with session.lock:
            session.event_seq += 1
            ev = CallEvent(
                event_type=event_type,
                call_id=session.call_id,
                seq=session.event_seq,
                timestamp_ms=int(time.time() * 1000),
                speaker=speaker,
                text=text,
                metadata=dict(metadata or {}),
            )
            session.event_log.append(ev)
        if session.on_call_event is not None:
            session.on_call_event(ev)
        sse_frame = ev.format_sse()
        with self._active_lock:
            for q in list(self._sse_subscribers):
                try:
                    q.put_nowait(sse_frame)
                except queue.Full:
                    pass
        return ev

    def propose_call(
        self,
        *,
        matter_id: str,
        envelope_id: str,
        contact_id: str,
        occurrence: str,
        brief: CallBrief,
        extra_options: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """R3 등급 음성 전화 발신 초안을 생성한다. 사칭 옵션은 스키마 단계에서 즉시 거절한다."""
        validate_call_request_schema(extra_options)
        return self.ledger.propose_r3_effect(
            matter_id=matter_id,
            envelope_id=envelope_id,
            contact_id=contact_id,
            occurrence=occurrence,
            brief=brief,
        )

    def seal_call(
        self,
        effect_id: str,
        *,
        native_seal_fn: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> str:
        """맥 본체 네이티브 도장 승인 창을 통해 R3 결재에 도장을 찍는다."""
        return self.ledger.seal_effect(effect_id, native_seal_fn=native_seal_fn)

    def _stream_utterance(
        self,
        session: _ActiveCallSession,
        text: str,
        *,
        brief: CallBrief,
        mark_name: str,
    ) -> tuple[int, int, bool]:
        """음성 합성 스트림을 20ms ulaw_8000 프레임 단위로 WebSocket에 송출한다(중간 abort 즉시 중단)."""
        frames_sent = 0
        bytes_sent = 0
        for chunk in self.voice_adapter.synthesize_stream(
            text,
            voice_mode=brief.voice_mode,
            output_format="ulaw_8000",
            locale=brief.locale,
            chunk_size=ULAW_FRAME_BYTES_20MS,
            cancel_event=session.abort_event,
        ):
            if session.abort_event.is_set():
                return frames_sent, bytes_sent, True
            if session.ws_client is not None and session.stream_sid:
                session.ws_client.send_media_chunk(session.stream_sid, chunk)
            frames_sent += 1
            bytes_sent += len(chunk)
        if session.abort_event.is_set():
            return frames_sent, bytes_sent, True
        if session.ws_client is not None and session.stream_sid:
            session.ws_client.send_mark(session.stream_sid, mark_name)
        return frames_sent, bytes_sent, False

    def execute_call(
        self,
        effect_id: str,
        approval_id: Optional[str],
        *,
        on_call_event: Optional[Callable[[CallEvent], None]] = None,
        responder: Optional[ResponderFn] = None,
        media_stream_url: Optional[str] = None,
        call_id: Optional[str] = None,
    ) -> CallResult:
        """도장 + 독립 증인 CAS 검증 후 통화를 실행한다."""
        # 1) R3 네이티브 도장 3중 결속 검증
        auth = self.ledger.authorize_for_dial(effect_id, approval_id)
        eff = auth["effect"]
        contact = auth["contact"]

        brief_data = json.loads(eff["brief_json"])
        brief = CallBrief(
            owner_name=brief_data["owner_name"],
            purpose_summary=brief_data["purpose_summary"],
            callee_label=brief_data["callee_label"],
            date_candidates=tuple(brief_data["date_candidates"]),
            time_window_candidates=tuple(brief_data["time_window_candidates"]),
            allowed_questions=tuple(brief_data["allowed_questions"]),
            party_size=brief_data["party_size"],
            locale=brief_data["locale"],
            voice_mode=brief_data["voice_mode"],
            max_monetary_commitment_krw=brief_data["max_monetary_commitment_krw"],
            notes=tuple(brief_data["notes"]),
            max_turns=brief_data["max_turns"],
            max_duration_sec=brief_data["max_duration_sec"],
        )

        # 2) 독립 증인 CAS 선점 (동일 예약 슬롯 중복 발신 0건 보장)
        claim = self.witness.reserve_before_send(eff["slot_key"], effect_id, eff["digest"])
        if not claim.granted:
            raise VoiceCallRefusal(
                "VOICE_WITNESS_CLAIMED",
                f"독립 증인이 이미 슬롯({eff['slot_key']})을 선점했습니다: {claim.reason}",
                details={"slot_key": eff["slot_key"], "witness_seq": claim.seq},
            )

        # 3) 승인 소비(1회성) + uncertain 기록 (발신 도중 크래시 시 재발신 방지)
        assert approval_id is not None
        self.ledger.mark_seal_consumed(effect_id, approval_id, new_state="uncertain")

        cid = call_id or ("call:" + secrets.token_hex(8))
        session = _ActiveCallSession(
            call_id=cid,
            effect_id=effect_id,
            matter_id=eff["matter_id"],
            locale=brief.locale,
            on_call_event=on_call_event,
        )
        with self._active_lock:
            self._active_calls[cid] = session

        # 무장해제 대화 컨트롤러 생성 (Ledger 핸들 전달 0!)
        controller = CallTurnController(brief=brief, responder=responder)
        disclosure_text = controller.opening_disclosure()

        total_frames = 0
        total_bytes = 0
        confirmed_details: dict[str, Any] = {}
        deferral_categories: tuple[str, ...] = ()
        deferral_reason = ""
        outcome = "failed"
        provider_call_id = ""
        callee_statements: list[str] = []

        try:
            # 4) 통화 연결 시작 이벤트
            self._emit(
                session,
                "call_ringing",
                "system",
                f"{brief.callee_label} 연결 중",
                {"to": contact["address"], "voice_mode": brief.voice_mode},
            )

            # 5) 실제 통신 프로바이더 발신 (첫 TwiML/메타에 강제 AI 비서 고지 포함)
            handle = self.telephony.create_call(
                to_number=contact["address"],
                disclosure_text=disclosure_text,
                brief=brief,
                stream_ws_url=media_stream_url,
            )
            provider_call_id = handle.provider_call_id
            session.provider_call_id = provider_call_id

            # 6) 양방향 미디어 스트림(WebSocket) 연결
            ws: Optional[TwilioMediaStreamClient] = None
            if media_stream_url:
                ws = TwilioMediaStreamClient(
                    media_stream_url,
                    allow_loopback_http=self._allow_loopback_http,
                )
                ws.connect()
                session.ws_client = ws
                # start 프레임 대기 (최대 2초, 5ms 단위 폴링으로 abort 즉시 반응)
                wait_deadline = time.monotonic() + 2.0
                while time.monotonic() < wait_deadline and not session.abort_event.is_set():
                    msg = ws.recv_json(timeout=0.005)
                    if msg is None:
                        continue
                    if msg.get("event") == "start":
                        session.stream_sid = str(msg.get("streamSid") or msg.get("start", {}).get("streamSid") or "")
                        break

            # 7) 안전핀 ① — 첫마디 AI 비서 고지 오디오 스트림 송출 (LLM 우회 불가능)
            if not session.abort_event.is_set():
                f_cnt, b_cnt, aborted_mid = self._stream_utterance(
                    session,
                    disclosure_text,
                    brief=brief,
                    mark_name="mandatory_disclosure",
                )
                total_frames += f_cnt
                total_bytes += b_cnt
                if not aborted_mid:
                    self._emit(
                        session,
                        "disclosure_spoken",
                        "agent",
                        disclosure_text,
                        {"voice_mode": brief.voice_mode, "audio_bytes": b_cnt, "audio_frames": f_cnt},
                    )
                    if ws is not None and session.stream_sid:
                        ws.send_json(
                            {
                                "event": "agent_transcript",
                                "streamSid": session.stream_sid,
                                "kind": "mandatory_disclosure",
                                "text": disclosure_text,
                            }
                        )

            # 8) 고지 직후 첫 용건 발화 송출
            if not session.abort_event.is_set():
                purpose_line = controller.opening_purpose_turn()
                f_cnt, b_cnt, aborted_mid = self._stream_utterance(
                    session,
                    purpose_line,
                    brief=brief,
                    mark_name="opening_purpose",
                )
                total_frames += f_cnt
                total_bytes += b_cnt
                if not aborted_mid:
                    self._emit(
                        session,
                        "agent_utterance",
                        "agent",
                        purpose_line,
                        {"audio_bytes": b_cnt, "audio_frames": f_cnt},
                    )
                    if ws is not None and session.stream_sid:
                        ws.send_json(
                            {
                                "event": "agent_transcript",
                                "streamSid": session.stream_sid,
                                "kind": "agent_utterance",
                                "text": purpose_line,
                            }
                        )

            # 9) 실시간 양방향 대화 루프
            call_deadline = time.monotonic() + brief.max_duration_sec
            if ws is not None:
                while time.monotonic() < call_deadline:
                    if session.abort_event.is_set():
                        outcome = "transferred_to_owner" if session.transfer_event.is_set() else "aborted"
                        break
                    msg = ws.recv_json(timeout=0.005)
                    if msg is None:
                        if ws._closed:
                            if outcome == "failed":
                                outcome = "completed_by_callee"
                            break
                        continue
                    ev_name = msg.get("event")
                    if ev_name == "stop":
                        if outcome == "failed":
                            outcome = "completed_by_callee"
                        break
                    if ev_name == "callee_utterance":
                        callee_text = str(msg.get("text") or "").strip()
                        if not callee_text:
                            continue
                        callee_statements.append(callee_text)
                        self._emit(session, "callee_utterance", "callee", callee_text)

                        decision = controller.next_response(callee_text)
                        if decision.confirmed_details:
                            confirmed_details.update(decision.confirmed_details)

                        if session.abort_event.is_set():
                            outcome = "transferred_to_owner" if session.transfer_event.is_set() else "aborted"
                            break

                        f_cnt, b_cnt, aborted_mid = self._stream_utterance(
                            session,
                            decision.utterance,
                            brief=brief,
                            mark_name=f"turn_{len(controller.turns)}",
                        )
                        total_frames += f_cnt
                        total_bytes += b_cnt
                        if aborted_mid or session.abort_event.is_set():
                            outcome = "transferred_to_owner" if session.transfer_event.is_set() else "aborted"
                            break

                        self._emit(
                            session,
                            "agent_utterance",
                            "agent",
                            decision.utterance,
                            {"action": decision.action, "audio_bytes": b_cnt, "audio_frames": f_cnt},
                        )
                        ws.send_json(
                            {
                                "event": "agent_transcript",
                                "streamSid": session.stream_sid,
                                "kind": decision.action,
                                "text": decision.utterance,
                            }
                        )

                        if decision.action == "defer_and_close":
                            outcome = "deferred_to_owner"
                            deferral_categories = decision.deferral_categories
                            deferral_reason = decision.deferral_reason
                            ws.send_stop(session.stream_sid)
                            self.telephony.hangup_call(provider_call_id)
                            break
                        if decision.action == "confirm_and_close":
                            outcome = "confirmed"
                            ws.send_stop(session.stream_sid)
                            self.telephony.hangup_call(provider_call_id)
                            break
            else:
                # 미디어 스트림 없는 단방향 고지/테스트 모드
                outcome = "aborted" if session.abort_event.is_set() else "confirmed"

            if session.abort_event.is_set() and outcome not in ("aborted", "transferred_to_owner"):
                outcome = "transferred_to_owner" if session.transfer_event.is_set() else "aborted"

            # 10) 증인 및 장부 결과 기록
            witness_state = "confirmed" if outcome in ("confirmed", "deferred_to_owner", "transferred_to_owner", "aborted") else "failed"
            self.witness.mark_outcome(eff["slot_key"], effect_id, witness_state)
            self.ledger.finalize_effect(effect_id, "confirmed" if witness_state == "confirmed" else "failed")

            ask_question: Optional[str] = None
            ask_payload: Optional[dict[str, Any]] = None
            if outcome == "deferred_to_owner":
                ask_question = (
                    f"[{brief.callee_label}] 통화 중 봉투 밖 요구({', '.join(deferral_categories) or deferral_reason})가 "
                    "있어 주인님 확인 후 재연락하기로 하고 안전 종료했습니다. 어떻게 진행할까요?"
                )
                ask_payload = {
                    "call_id": cid,
                    "callee_label": brief.callee_label,
                    "deferral_categories": list(deferral_categories),
                    "deferral_reason": deferral_reason,
                    "last_callee_utterance": callee_statements[-1] if callee_statements else "",
                    "monetary_commitment_krw": 0,
                }

            summary = {
                "call_id": cid,
                "provider_call_id": provider_call_id,
                "callee_label": brief.callee_label,
                "voice_mode": brief.voice_mode,
                "outcome": outcome,
                "disclosure_spoken": True,
                "confirmed_details": confirmed_details,
                "deferral_categories": list(deferral_categories),
                "deferral_reason": deferral_reason,
                "turn_count": len(controller.turns),
                "audio_packets_sent": total_frames,
                "audio_bytes_sent": total_bytes,
            }
            ask_id = self.ledger.record_call_outcome(
                call_id=cid,
                effect_id=effect_id,
                matter_id=eff["matter_id"],
                outcome=outcome,
                summary=summary,
                callee_statements=callee_statements,
                ask_question=ask_question,
                ask_payload=ask_payload,
            )

            abort_latency_ms: Optional[float] = None
            if session.abort_requested_at and session.abort_completed_at:
                abort_latency_ms = round((session.abort_completed_at - session.abort_requested_at) * 1000.0, 2)

            if outcome not in ("aborted", "transferred_to_owner"):
                self._emit(
                    session,
                    "call_completed",
                    "system",
                    f"통화 종료 ({outcome})",
                    {"outcome": outcome, "confirmed_details": confirmed_details, "ask_id": ask_id},
                )

            return CallResult(
                ok=outcome in ("confirmed", "deferred_to_owner", "transferred_to_owner", "aborted"),
                call_id=cid,
                effect_id=effect_id,
                provider_call_id=provider_call_id,
                outcome=outcome,
                disclosure_text=disclosure_text,
                turns=controller.turns,
                events=tuple(session.event_log),
                confirmed_details=confirmed_details,
                ask_id=ask_id,
                abort_latency_ms=abort_latency_ms,
                audio_packets_sent=total_frames,
                audio_bytes_sent=total_bytes,
            )
        finally:
            if session.ws_client is not None:
                session.ws_client.close()
            with self._active_lock:
                self._active_calls.pop(cid, None)

    def abort_call(self, call_id: str, *, reason: str = "owner_emergency_stop") -> dict[str, Any]:
        """안전핀 ③ — [즉시 끊기] 비상 스위치: AI 음성 송출 즉시 중단 + 게이트웨이 호 종료."""
        t0 = time.perf_counter()
        with self._active_lock:
            session = self._active_calls.get(call_id)
        if session is None:
            raise VoiceCallRefusal("VOICE_CALL_NOT_FOUND", f"활성 통화({call_id})를 찾을 수 없습니다.")

        session.abort_requested_at = t0
        session.abort_reason = reason
        session.abort_event.set()

        # 1) WebSocket 미디어 버퍼 즉시 clear + stop
        if session.ws_client is not None and session.stream_sid:
            try:
                session.ws_client.send_clear(session.stream_sid)
                session.ws_client.send_stop(session.stream_sid)
            except Exception:
                pass

        # 2) 통신 게이트웨이로 즉시 호 종료 명령 전송
        gateway_ack: dict[str, Any] = {}
        if session.provider_call_id:
            gateway_ack = self.telephony.hangup_call(session.provider_call_id)

        t1 = time.perf_counter()
        session.abort_completed_at = t1
        latency_ms = round((t1 - t0) * 1000.0, 2)

        self._emit(
            session,
            "call_aborted",
            "system",
            f"주인 비상 종료 ({reason})",
            {"reason": reason, "abort_latency_ms": latency_ms, "provider_call_id": session.provider_call_id},
        )
        return {
            "ok": True,
            "call_id": call_id,
            "provider_call_id": session.provider_call_id,
            "status": "aborted",
            "reason": reason,
            "abort_latency_ms": latency_ms,
            "gateway_ack": gateway_ack,
        }

    def transfer_to_owner(self, call_id: str, owner_phone: str) -> dict[str, Any]:
        """안전핀 ③ — [내 번호로 통화 넘기기] Warm Transfer: AI 즉시 중단 + 주인 번호로 호 전환."""
        owner_clean = validate_e164_phone(owner_phone)
        with self._active_lock:
            session = self._active_calls.get(call_id)
        if session is None:
            raise VoiceCallRefusal("VOICE_CALL_NOT_FOUND", f"활성 통화({call_id})를 찾을 수 없습니다.")

        session.transfer_target = owner_clean
        session.transfer_event.set()
        session.abort_event.set()

        if session.ws_client is not None and session.stream_sid:
            try:
                session.ws_client.send_clear(session.stream_sid)
            except Exception:
                pass

        gateway_ack: dict[str, Any] = {}
        if session.provider_call_id:
            gateway_ack = self.telephony.transfer_call(
                session.provider_call_id,
                owner_clean,
                locale=session.locale,
            )

        self._emit(
            session,
            "call_transferred",
            "system",
            f"주인 번호({owner_clean})로 통화 전환",
            {"owner_phone": owner_clean, "provider_call_id": session.provider_call_id},
        )
        return {
            "ok": True,
            "call_id": call_id,
            "provider_call_id": session.provider_call_id,
            "status": "transferred_to_owner",
            "owner_phone": owner_clean,
            "gateway_ack": gateway_ack,
        }
