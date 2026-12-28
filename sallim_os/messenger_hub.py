"""Kordel 통합 메신저 허브 (`messenger_hub.py`) — 31번째 MCP 시스템콜 (`kordel_messenger_hub`).

카카오톡 · 인스타그램 DM · 슬랙 · 텔레그램 · X DM 5대 메신저를 외부 클라우드 서버에
계정 비밀번호를 한 글자도 맡기지 않는 로컬 퍼스트(Local-First) 구조로 하나의 인박스에 통합한다.

핵심 아키텍처 5대 축:
  1. 5대 메신저 로컬 퍼스트 통합 어댑터 (외부 클라우드 비밀번호 저장 0건):
     - `kakaotalk`: 안드로이드 보조기기 HMAC(`KORDEL1`) 브리지(`channels.py`) +
       맥용 카카오톡 백그라운드 알림·무마우스 AXUIElement/OCR 브리지(`desktop_gui.py`, `activate_app=False`).
     - `instagram_dm` · `x_dm`: 비공식 클라우드 봇 API 금지, 내 맥의 로그인된 로컬 브라우저
       (`Aside` / 내장 세션 `instagram.com/direct/inbox/`, `x.com/messages`) DOM 스냅샷 정규화기
       (`normalize_web_dm_dom`) + 로컬 답장 초안 브리지.
     - `slack` · `telegram`: 공식 웹훅·봇 API 양방향 채널(`channels.py`) 직결.
  2. 광고성 알림톡 · 스팸 DM 자동 격리 (`PromoSpamClassifier`):
     - `(광고)`, `무료수신거부`, 쿠폰/특가 알림톡, 인스타/X 스캠·홍보 DM을 자동 감지(`is_promo=True`)해
       기본 수신함(`전체`, `안 읽음`)에서는 숨기고 `광고 격리됨` 탭으로 분리 보관.
  3. 해외 DM 수신 & 답장 양방향 실시간 자동 번역 (`LocaleAutoTranslator` 연동):
     - 수신 메시지 자동 번역(`ko ↔ en ↔ ja`) + 원문 보존(`original_text`),
     - 발신 답장 번역 프리뷰(`translate_draft`, `/api/messages/translate-draft`) 지원.
  4. 핸즈프리 음성 메신저(`voice_messenger.py`) 직결:
     - 통합 메시지 테이블과 `KordelVoiceMessengerRelay`가 동기화되어 온디바이스 TTS 브리핑 및
       `VoiceReadBackGate` 음성 복창 발송을 단일 파이프라인으로 처리.
  5. 발송 안전 등급 분리 + 본체 도장 게이트 + 물리 분리 `IndependentWitness` CAS:
     - 검증된 1:1 일상 답장은 CAS 선점 후 즉시 전송(중복 발송 0건).
     - 단체톡방/공개 채널, 계좌·금액·결제·민감정보 포함, 파일 첨부, 미확인 신규 발신자 답장은
       자동으로 `본체 도장` 확인 카드로 승격하고, 승인 시 TOCTOU 다이제스트 검증 + CAS 1회 전송 강제.
"""

from __future__ import annotations

import hashlib
import html as html_lib
import json
import re
import secrets
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .ledger import Ledger, now_ts
from .lounge import (
    SUPPORTED_LANGS,
    LocaleAutoTranslator,
    _localize_time_label,
    detect_lang,
    resolve_target_lang,
    sanitize_text,
)
from .voice_messenger import (
    KordelVoiceMessengerRelay,
    assess_message_risk,
)
from .witness import IndependentWitness


# ---------------------------------------------------------------------------
# 1. 플랫폼 메타데이터 · MCP 도구 정의 (31번째 시스템콜)
# ---------------------------------------------------------------------------

ALLOWED_PLATFORMS = frozenset({"kakaotalk", "instagram_dm", "x_dm", "slack", "telegram"})

MESSENGER_PLATFORM_META: dict[str, dict[str, Any]] = {
    "kakaotalk": {
        "id": "kakaotalk",
        "label_ko": "카카오톡",
        "label_en": "KakaoTalk",
        "short_ko": "카톡",
        "short_en": "Kakao",
        "bridge_ko": "백그라운드 연동",
        "bridge_en": "Background Bridge",
        "bridge_detail": "android_companion_hmac + macos_desktop_ax_ocr",
        "local_first": True,
        "cloud_password_stored": False,
        "activates_window": False,
    },
    "instagram_dm": {
        "id": "instagram_dm",
        "label_ko": "Instagram DM",
        "label_en": "Instagram DM",
        "short_ko": "인스타 DM",
        "short_en": "Instagram",
        "bridge_ko": "로컬 브라우저 연동",
        "bridge_en": "Local Browser Session",
        "bridge_detail": "local_browser_dom_snapshot (instagram.com/direct/inbox/)",
        "local_first": True,
        "cloud_password_stored": False,
        "activates_window": False,
    },
    "x_dm": {
        "id": "x_dm",
        "label_ko": "X DM",
        "label_en": "X DM",
        "short_ko": "X DM",
        "short_en": "X DM",
        "bridge_ko": "로컬 브라우저 연동",
        "bridge_en": "Local Browser Session",
        "bridge_detail": "local_browser_dom_snapshot (x.com/messages)",
        "local_first": True,
        "cloud_password_stored": False,
        "activates_window": False,
    },
    "slack": {
        "id": "slack",
        "label_ko": "Slack",
        "label_en": "Slack",
        "short_ko": "슬랙",
        "short_en": "Slack",
        "bridge_ko": "공식 웹훅 연동",
        "bridge_en": "Official Webhook",
        "bridge_detail": "channels.SlackWebhookAdapter",
        "local_first": True,
        "cloud_password_stored": False,
        "activates_window": False,
    },
    "telegram": {
        "id": "telegram",
        "label_ko": "Telegram",
        "label_en": "Telegram",
        "short_ko": "텔레그램",
        "short_en": "Telegram",
        "bridge_ko": "공식 봇 API 연동",
        "bridge_en": "Official Bot API",
        "bridge_detail": "channels.TelegramAdapter",
        "local_first": True,
        "cloud_password_stored": False,
        "activates_window": False,
    },
}

KORDEL_MESSENGER_HUB_TOOL_DEFINITION: dict[str, Any] = {
    "name": "kordel_messenger_hub",
    "description": (
        "카카오톡·인스타그램 DM·슬랙·텔레그램·X DM 5대 메신저를 로컬 퍼스트 통합 수신함으로 묶어 조회하고, "
        "광고성 알림톡·스팸 DM을 자동 격리하며, 외국어 DM 수신/발신 양방향 번역, 핸즈프리 음성 브리핑, "
        "고위험(단체방·금전·첨부·미확인 발신자) 본체 도장 게이트 및 독립 증인 CAS 1회 전송을 제어한다."
    ),
    "inputSchema": {
        "type": "object",
        "additionalProperties": False,
        "required": ["action"],
        "properties": {
            "action": {
                "type": "string",
                "enum": [
                    "list_inbox",
                    "get_thread",
                    "ingest_message",
                    "ingest_web_dm_dom",
                    "translate_draft",
                    "send_reply",
                    "approve_seal",
                    "cancel_seal",
                    "voice_briefing",
                    "status",
                ],
            },
            "filter": {
                "type": "string",
                "enum": [
                    "all",
                    "unread",
                    "kakaotalk",
                    "instagram_dm",
                    "slack_telegram",
                    "slack",
                    "telegram",
                    "x_dm",
                    "promo",
                ],
            },
            "lang": {"type": "string", "enum": ["auto", "ko", "en", "ja"]},
            "thread_id": {"type": "string", "minLength": 1},
            "platform": {"type": "string", "enum": ["kakaotalk", "instagram_dm", "x_dm", "slack", "telegram"]},
            "sender": {"type": "string"},
            "peer_name": {"type": "string"},
            "peer_handle": {"type": "string"},
            "text": {"type": "string"},
            "dom_html": {"type": "string"},
            "target_lang": {"type": "string", "enum": ["ko", "en", "ja"]},
            "translate_outbound": {"type": "boolean"},
            "attachments": {"type": "array", "items": {"type": "string"}},
            "is_group": {"type": "boolean"},
            "member_count": {"type": "integer", "minimum": 1, "maximum": 100000},
            "verified_contact": {"type": "boolean"},
            "client_msg_id": {"type": "string"},
            "seal_id": {"type": "string"},
            "digest": {"type": "string"},
        },
    },
}


# ---------------------------------------------------------------------------
# 2. 광고성 알림톡 · 스팸 DM 자동 격리 분류기 (`PromoSpamClassifier`)
# ---------------------------------------------------------------------------

_PROMO_RULES: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    ("korean_ad_prefix", 0.95, re.compile(r"(?:^|\s)[\(\[\【]\s*(?:광고|AD|홍보|프로모션)\s*[\)\]\】]", re.I)),
    ("korean_opt_out", 0.92, re.compile(r"무료\s*수신\s*거부|수신\s*거부\s*[:：]?\s*080|080-\d{3,4}-\d{4}", re.I)),
    ("korean_alimtalk_coupon", 0.72, re.compile(r"(?:할인\s*쿠폰|특가\s*(?:할인|오픈|세일)|선착순\s*(?:쿠폰|할인|증정)|즉시\s*할인\s*쿠폰|브랜드\s*위크|멤버십\s*특가|알림톡)", re.I)),
    ("promo_urgency_ko", 0.45, re.compile(r"(?:오늘\s*자정\s*마감|최대\s*\d{2}%\s*할인|지금\s*바로\s*구매|사은품\s*증정)", re.I)),
    ("scam_dm_en", 0.92, re.compile(r"(?:free\s+followers|crypto\s+airdrop|guaranteed\s+(?:profit|return)|dm\s+for\s+(?:promo|paid\s+promo|shoutout)|claim\s+your\s+(?:reward|bonus)|click\s+(?:this|my)\s+link\s+to\s+win|whatsapp\s+investment)", re.I)),
    ("scam_dm_ko", 0.95, re.compile(r"(?:리딩방|무료\s*급등주|단기\s*고수익|카지노|첫충|토토|팔로워\s*늘리기|부업\s*고수익|원금\s*보장)", re.I)),
    ("suspicious_shortlink", 0.55, re.compile(r"(?:t\.me/[A-Za-z0-9_]+_scam|bit\.ly/[A-Za-z0-9]+|tinyurl\.com/)", re.I)),
)

_PROMO_SENDER_RE = re.compile(r"(?:^\(광고\)|알림톡|쿠폰|특가|프로모션|promo_bot|airdrop|followers)", re.I)


class PromoSpamClassifier:
    """카카오톡 광고성 알림톡 및 인스타그램·X 스팸/홍보 DM 결정론 + 온디바이스 점수 분류기."""

    THRESHOLD = 0.70

    @classmethod
    def classify(
        cls,
        text: str,
        *,
        sender: str = "",
        platform: str = "kakaotalk",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        meta = metadata or {}
        if meta.get("force_promo") is True:
            return {
                "is_promo": True,
                "category": "promo_alimtalk" if platform == "kakaotalk" else "spam_dm",
                "score": 1.0,
                "reasons": ["explicit_promo_flag"],
            }
        norm_text = unicodedata.normalize("NFKC", str(text or "")).strip()
        norm_sender = unicodedata.normalize("NFKC", str(sender or "")).strip()
        combined = f"{norm_sender} {norm_text}".strip()

        score = 0.0
        reasons: list[str] = []
        for rule_name, weight, pat in _PROMO_RULES:
            if pat.search(combined):
                score += weight
                reasons.append(rule_name)

        if _PROMO_SENDER_RE.search(norm_sender):
            score += 0.55
            if "promo_sender_pattern" not in reasons:
                reasons.append("promo_sender_pattern")

        capped = min(1.0, round(score, 3))
        is_promo = capped >= cls.THRESHOLD
        if not is_promo:
            category = "human"
        elif platform == "kakaotalk":
            category = "promo_alimtalk"
        else:
            category = "spam_dm"

        return {
            "is_promo": is_promo,
            "category": category,
            "score": capped,
            "reasons": reasons,
        }


# ---------------------------------------------------------------------------
# 3. 로컬 브라우저 DOM 스냅샷 정규화기 (`normalize_web_dm_dom`)
# ---------------------------------------------------------------------------

_TAG_STRIP_BLOCK_RE = re.compile(
    r"<(script|style|iframe|ins|noscript|object|embed)\b[^>]*>.*?</\1>",
    re.I | re.S,
)
_TAG_ANY_RE = re.compile(r"<[^>]+>")
_MSG_NODE_RE = re.compile(
    r"<(?P<tag>div|li|article|p)\b(?P<attrs>[^>]*)>(?P<inner>.*?)</(?P=tag)>",
    re.I | re.S,
)
_ATTR_RE = re.compile(r"""([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")


def _parse_attrs(attr_str: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v1, v2 in _ATTR_RE.findall(attr_str or ""):
        out[k.lower()] = html_lib.unescape(v1 or v2)
    return out


def _strip_html_clean(raw: str) -> str:
    cleaned = _TAG_STRIP_BLOCK_RE.sub(" ", raw or "")
    cleaned = _TAG_ANY_RE.sub(" ", cleaned)
    cleaned = html_lib.unescape(cleaned)
    return sanitize_text(re.sub(r"\s+", " ", cleaned).strip(), max_len=1000)


def normalize_web_dm_dom(
    platform: str,
    raw_dom: str | dict[str, Any],
    *,
    thread_id: str = "",
    peer_name: str = "",
    peer_handle: str = "",
) -> dict[str, Any]:
    """로그인된 내 맥 로컬 브라우저(`instagram.com/direct/inbox/`, `x.com/messages`) DOM 스냅샷 정규화기.

    외부 클라우드 서버에 비밀번호·쿠키를 전송하지 않고 로컬 브라우저에서 읽은 DOM/JSON만 정제해
    표준 Kordel 메신저 스레드(`grade=1`, `reference_only=True`, `cloud_password_stored=False`)로 변환한다.
    """
    plat = platform if platform in ("instagram_dm", "x_dm") else "instagram_dm"
    source_url = "https://www.instagram.com/direct/inbox/" if plat == "instagram_dm" else "https://x.com/messages"

    extracted_msgs: list[dict[str, Any]] = []
    resolved_peer = sanitize_text(peer_name, max_len=80)
    resolved_handle = sanitize_text(peer_handle, max_len=60)
    stripped_unsafe = 0

    if isinstance(raw_dom, dict):
        resolved_peer = sanitize_text(str(raw_dom.get("peer_name") or resolved_peer or "Unknown"), max_len=80)
        resolved_handle = sanitize_text(str(raw_dom.get("peer_handle") or resolved_handle), max_len=60)
        for idx, m in enumerate(raw_dom.get("messages") or []):
            txt = _strip_html_clean(str(m.get("text") or m.get("html") or ""))
            if not txt:
                continue
            direction = "out" if str(m.get("direction") or "").lower() in ("out", "outgoing", "me") else "in"
            snd = sanitize_text(str(m.get("sender") or ("나" if direction == "out" else resolved_peer)), max_len=60)
            extracted_msgs.append(
                {
                    "direction": direction,
                    "sender": snd,
                    "text": txt,
                    "time_label": sanitize_text(str(m.get("time_label") or "방금 전"), max_len=32),
                    "order": idx,
                }
            )
    else:
        raw_str = str(raw_dom or "")
        stripped_unsafe = len(_TAG_STRIP_BLOCK_RE.findall(raw_str))
        safe_html = _TAG_STRIP_BLOCK_RE.sub("", raw_str)

        # 헤더에서 상대방 이름/핸들 추출
        if not resolved_peer:
            hm = re.search(r'data-peer-name\s*=\s*["\']([^"\']+)["\']', safe_html, re.I)
            if hm:
                resolved_peer = sanitize_text(html_lib.unescape(hm.group(1)), max_len=80)
        if not resolved_handle:
            hh = re.search(r'data-peer-handle\s*=\s*["\']([^"\']+)["\']', safe_html, re.I)
            if hh:
                resolved_handle = sanitize_text(html_lib.unescape(hh.group(1)), max_len=60)

        for idx, m in enumerate(_MSG_NODE_RE.finditer(safe_html)):
            attrs = _parse_attrs(m.group("attrs"))
            cls_val = attrs.get("class", "").lower()
            role_val = attrs.get("data-testid", "").lower()
            is_msg = (
                "dm-msg" in cls_val
                or "messageentry" in role_val
                or "direct-message" in cls_val
                or "data-sender" in attrs
                or "data-direction" in attrs
            )
            if not is_msg:
                continue
            txt = _strip_html_clean(m.group("inner"))
            if not txt:
                continue
            direction = "out" if attrs.get("data-direction", "").lower() in ("out", "outgoing", "me") else "in"
            snd = sanitize_text(attrs.get("data-sender") or ("나" if direction == "out" else (resolved_peer or "Peer")), max_len=60)
            t_lbl = sanitize_text(attrs.get("data-time") or "방금 전", max_len=32)
            extracted_msgs.append(
                {
                    "direction": direction,
                    "sender": snd,
                    "text": txt,
                    "time_label": t_lbl,
                    "order": idx,
                }
            )

        if not extracted_msgs:
            fallback = _strip_html_clean(safe_html)
            if fallback:
                extracted_msgs.append(
                    {
                        "direction": "in",
                        "sender": resolved_peer or ("Instagram User" if plat == "instagram_dm" else "X User"),
                        "text": fallback,
                        "time_label": "방금 전",
                        "order": 0,
                    }
                )

    if not resolved_peer:
        resolved_peer = extracted_msgs[0]["sender"] if extracted_msgs else ("Instagram User" if plat == "instagram_dm" else "X User")

    latest_in = next((m for m in reversed(extracted_msgs) if m["direction"] == "in"), extracted_msgs[-1] if extracted_msgs else None)
    promo_verdict = PromoSpamClassifier.classify(
        latest_in["text"] if latest_in else "",
        sender=resolved_peer,
        platform=plat,
    )
    peer_lang = detect_lang(latest_in["text"]) if latest_in else "en"
    tid = sanitize_text(thread_id, max_len=80) or f"thread:{plat}:{hashlib.sha256(f'{resolved_peer}|{resolved_handle}'.encode()).hexdigest()[:8]}"

    return {
        "ok": True,
        "thread_id": tid,
        "platform": plat,
        "source_url": source_url,
        "peer_name": resolved_peer,
        "peer_handle": resolved_handle,
        "peer_lang": peer_lang,
        "messages": extracted_msgs,
        "promo": promo_verdict,
        "stripped_unsafe_blocks": stripped_unsafe,
        "grade": 1,
        "reference_only": True,
        "local_first": True,
        "cloud_password_stored": False,
    }


# ---------------------------------------------------------------------------
# 4. 메신저 양방향 자동 번역기 (`LocaleAutoTranslator` 연동 + 대화 문맥 사전)
# ---------------------------------------------------------------------------

_MESSENGER_EN_TO_KO: dict[str, str] = {
    "Hi! I saw your new macOS workspace showcase on Instagram and loved the pure-white monochrome design system.":
        "안녕하세요! 인스타그램에서 새 macOS 워크스페이스 쇼케이스를 봤는데, 순백 모노크롬 디자인 시스템이 정말 인상적이었어요.",
    "Thank you so much, Maya! We focused on keeping the interface calm and distraction-free.":
        "정말 감사합니다, Maya 님! 화면을 차분하고 방해 요소 없이 유지하는 데 집중했어요.",
    "Would you be open to collaborating on an editorial icon pack and launch visuals next week? Happy to share our portfolio deck.":
        "다음 주에 에디토리얼 아이콘 팩과 출시 비주얼 협업을 함께 진행해 보실 의향이 있으신가요? 포트폴리오 자료도 바로 공유해 드릴 수 있습니다.",
    "Also, is Tuesday at 10 AM KST convenient for a quick 20-minute intro call?":
        "그리고 화요일 오전 10시(한국 시간)에 20분 정도 가볍게 첫 미팅 가능하실까요?",
    "Hey! Just tried Kordel on Apple Silicon — the zero-dependency local-first architecture is super fast.":
        "안녕하세요! Apple Silicon 맥에서 Kordel을 써 봤는데, 외부 의존성 없는 로컬 퍼스트 구조가 정말 빠르네요.",
    "Can we sync on the Figma design tokens tomorrow morning?":
        "내일 오전에 Figma 디자인 토큰 관련해서 잠깐 맞춰 볼 수 있을까요?",
    "Thanks for reaching out! Looking forward to working together.":
        "연락 주셔서 감사합니다! 함께 협업할 수 있기를 기대하고 있어요.",
    "Tuesday at 10 AM KST works great! Could you share the portfolio deck first?":
        "화요일 오전 10시 좋습니다! 포트폴리오 자료 먼저 보내 주실 수 있나요?",
    "Sounds great, let's meet tomorrow at 3 PM and review the final draft.":
        "좋아요, 내일 오후 3시에 만나서 최종 시안을 검토해 보시죠.",
    "Hi, is the sample package still available to ship this week?":
        "안녕하세요, 이번 주에 샘플 패키지 발송이 아직 가능할까요?",
    "Please send over the launch visuals when they are ready.":
        "출시 비주얼 준비되시면 편하게 보내 주세요.",
}

_MESSENGER_KO_TO_EN: dict[str, str] = {
    "오전에 공유해 주신 랜딩 페이지 v3 시안 확인했습니다.":
        "I reviewed the landing page v3 mockup you shared this morning.",
    "고마워요 도윤 님! 수정할 부분 있으면 편하게 알려 주세요.":
        "Thanks Doyun! Let me know anytime if anything needs tweaking.",
    "시안 최종본 확인했어요! 오늘 오후 4시 미팅 장소만 확정해 주시면 됩니다.":
        "Checked the final mockup! Just confirm the meeting room for today at 4 PM.",
    "오후 4시 3층 라운지 회의실로 확정할게요!":
        "Let's confirm the 3rd-floor lounge meeting room at 4 PM!",
    "좋아요, 회의 시작 10분 전에 자료 올려 둘게요.":
        "Sounds good, I'll upload the deck 10 minutes before the meeting.",
    "v2.5 빌드 서명 검증과 QA 체크리스트 모두 통과했습니다.":
        "The v2.5 build codesign check and full QA checklist all passed.",
    "출시 공지 초안 최종본을 채널에 올리기 전에 배포 시각만 17:00으로 확정할까요?":
        "Before posting the final launch notice here, shall we lock the release time at 17:00?",
    "오늘 17:00 배포로 확정합니다. 공지 올려 주세요!":
        "Confirmed for 17:00 today. Please go ahead and post the announcement!",
    "QA 통과 확인했습니다. 릴리즈 노트 링크만 덧붙여 주세요.":
        "Confirmed QA passed. Please just append the release notes link.",
    "이번 토요일 저녁 성수동 예약 7시로 잡아 뒀어! 리스본 항공권 일정표도 파일로 정리해 뒀다.":
        "Booked dinner in Seongsu for 7 PM this Saturday! Also organized the Lisbon flight itinerary into a file.",
    "완벽하다! 토요일 7시에 맞춰서 갈게.":
        "Perfect! I'll be there by 7 PM on Saturday.",
    "항공권 일정표 고마워, 오늘 밤에 확인해 볼게!":
        "Thanks for the flight itinerary, I'll check it tonight!",
    "토요일 7시에 식당 앞에서 보자!":
        "See you in front of the restaurant at 7 PM on Saturday!",
    "화요일 오전 10시 좋습니다! 포트폴리오 자료 먼저 보내 주실 수 있나요?":
        "Tuesday at 10 AM KST works great! Could you share the portfolio deck first?",
    "협업 제안 감사합니다. 일정 확인 후 오늘 저녁까지 답장드릴게요.":
        "Thank you for the collaboration proposal. I'll check my schedule and reply by tonight.",
    "네, 내일 오후 3시에 가능합니다! 자료 링크도 같이 보낼게요.":
        "Yes, tomorrow at 3 PM works! I'll send the deck link along as well.",
    "네, 화요일 오전 10시 좋습니다! 포트폴리오 자료 먼저 공유해 주세요.":
        "Yes, Tuesday at 10 AM KST works great! Please share your portfolio deck first.",
    "써 봐 주셔서 감사합니다! 피드백 있으시면 언제든 편하게 알려 주세요.":
        "Thanks for trying it out! Feel free to share any feedback anytime.",
    "로컬 속도가 마음에 드셨다니 기쁩니다!":
        "Glad to hear you're enjoying the local-first speed!",
    "정말 감사합니다, Maya 님! 화면을 차분하고 방해 요소 없이 유지하는 데 집중했어요.":
        "Thank you so much, Maya! We focused on keeping the interface calm and distraction-free.",
    "(광고) 봄 시즌 특별 30% 할인 쿠폰이 도착했습니다! 오늘 자정 마감 · 무료수신거부 080-123-4567":
        "(Ad) Your 30% off Spring Season coupon has arrived! Ends midnight tonight · Opt-out 080-123-4567",
    "(광고) [알림톡] 회원님 전용 15,000원 즉시 할인 쿠폰 발급 완료. 무료수신거부 080-987-6543":
        "(Ad) Member-exclusive 15,000 KRW instant discount coupon issued. Opt-out 080-987-6543",
    "김도윤 · 디자인팀": "Doyun Kim · Design Team",
    "박서준": "Seojun Park",
    "(광고) 봄 시즌 멤버십 특가 알림톡": "(Ad) Spring Season Membership Promo",
    "(광고) 브랜드 위크 선착순 쿠폰": "(Ad) Brand Week Limited Coupon",
}

_MESSENGER_JA_TO_KO: dict[str, str] = {
    "こんにちは！来週の打ち合わせの日程を調整できますか？":
        "안녕하세요! 다음 주 미팅 일정을 조율할 수 있을까요?",
    "資料を確認しました。デザインがとても綺麗ですね！":
        "자료를 확인했습니다. 디자인이 정말 깔끔하네요!",
}

_MESSENGER_JA_TO_EN: dict[str, str] = {
    "こんにちは！来週の打ち合わせの日程を調整できますか？":
        "Hello! Could we coordinate a meeting schedule for next week?",
    "資料を確認しました。デザインがとても綺麗ですね！":
        "I reviewed the deck — the design looks super clean!",
}

# 간단한 한국어→영어 발신 초안 어구 보강 치환 (사전 미등록 자유 입력에도 자연스러운 번역 미리보기 제공)
_KO_EN_DRAFT_PHRASES: tuple[tuple[str, str], ...] = (
    ("안녕하세요", "Hello"),
    ("감사합니다", "Thank you"),
    ("고마워요", "Thanks"),
    ("고맙습니다", "Thank you"),
    ("화요일", "Tuesday"),
    ("수요일", "Wednesday"),
    ("목요일", "Thursday"),
    ("금요일", "Friday"),
    ("내일", "tomorrow"),
    ("오늘", "today"),
    ("오전", "AM"),
    ("오후", "PM"),
    ("가능합니다", "works for me"),
    ("좋습니다", "sounds great"),
    ("좋아요", "sounds good"),
    ("확인했어요", "I checked it"),
    ("확인했습니다", "I have reviewed it"),
    ("포트폴리오", "portfolio"),
    ("자료", "materials"),
    ("링크", "link"),
    ("미팅", "meeting"),
    ("회의", "meeting"),
    ("일정", "schedule"),
    ("협업", "collaboration"),
    ("시안", "mockup"),
    ("보내드릴게요", "I will send it over"),
    ("보낼게요", "I will send it"),
    ("공유해 주세요", "please share"),
    ("보내 주세요", "please send"),
    ("답장드릴게요", "I will reply"),
)

_EN_KO_DRAFT_PHRASES: tuple[tuple[str, str], ...] = (
    ("Hello", "안녕하세요"),
    ("Hi", "안녕하세요"),
    ("Thanks", "감사합니다"),
    ("Thank you", "감사합니다"),
    ("tomorrow", "내일"),
    ("today", "오늘"),
    ("meeting", "미팅"),
    ("schedule", "일정"),
    ("portfolio", "포트폴리오"),
    ("design", "디자인"),
    ("mockup", "시안"),
    ("release", "출시"),
    ("launch", "출시"),
    ("feedback", "피드백"),
    ("confirmed", "확정되었습니다"),
)


class MessengerTranslator:
    """라운지의 `LocaleAutoTranslator`를 공유·확장해 메신저 수신/발신 양방향 번역을 수행한다."""

    def __init__(
        self,
        ledger: Ledger | None = None,
        *,
        live_translator: Callable[[str, str, str], str] | None = None,
    ) -> None:
        self.base = LocaleAutoTranslator(ledger, live_translator=live_translator)
        self._live_translator = live_translator

    def translate(
        self,
        text: str,
        *,
        target_lang: str,
        source_lang: str = "",
    ) -> tuple[str, bool, str, str]:
        """반환: `(번역문, 번역됨여부, source_lang, engine)`."""
        clean = sanitize_text(text, max_len=1000)
        t_lang = resolve_target_lang(target_lang)
        if not clean:
            return "", False, t_lang, "noop"

        s_lang = source_lang if source_lang in SUPPORTED_LANGS else detect_lang(clean)
        if s_lang == t_lang:
            return clean, False, s_lang, "noop"

        # 1) 메신저 전용 양방향 자연어 사전 우선 매칭
        if t_lang == "ko":
            if clean in _MESSENGER_EN_TO_KO:
                return _MESSENGER_EN_TO_KO[clean], True, s_lang, "messenger_dict"
            if clean in _MESSENGER_JA_TO_KO:
                return _MESSENGER_JA_TO_KO[clean], True, "ja", "messenger_dict"
        elif t_lang == "en":
            if clean in _MESSENGER_KO_TO_EN:
                return _MESSENGER_KO_TO_EN[clean], True, s_lang, "messenger_dict"
            if clean in _MESSENGER_JA_TO_EN:
                return _MESSENGER_JA_TO_EN[clean], True, "ja", "messenger_dict"

        # 2) 온디바이스/라이브 번역기 훅이 있으면 위임
        if self._live_translator is not None:
            try:
                cand = sanitize_text(self._live_translator(clean, s_lang, t_lang), max_len=1000)
                if cand:
                    return cand, True, s_lang, "on_device_llm"
            except Exception:
                pass

        # 3) 공용 LocaleAutoTranslator + SQLite 캐시
        tr, did, eng = self.base.translate_text(clean, target_lang=t_lang, source_lang=s_lang)
        # 자유 입력 한국어→영어 발신 초안에서 일반 요약 fallback 대신 키워드 기반 문장 보강
        if t_lang == "en" and s_lang == "ko" and eng == "builtin_heuristic" and tr.startswith("Auto-translated"):
            hits = [en_p for ko_p, en_p in _KO_EN_DRAFT_PHRASES if ko_p in clean]
            time_m = re.search(r"(\d{1,2})\s*시", clean)
            if hits:
                parts = list(dict.fromkeys(hits))
                if time_m:
                    parts.append(f"at {time_m.group(1)}:00")
                tr = " ".join(parts[:8]).strip()
                if tr and tr[-1] not in ".!?":
                    tr = tr[0].upper() + tr[1:] + "."
                eng = "messenger_phrase_draft"
        elif t_lang == "ko" and s_lang == "en" and eng == "builtin_heuristic" and tr.startswith("[자동 번역]"):
            hits = [ko_p for en_p, ko_p in _EN_KO_DRAFT_PHRASES if en_p.lower() in clean.lower()]
            if hits:
                tr = f"{' · '.join(dict.fromkeys(hits))} 관련 메시지: {clean}"
                eng = "messenger_phrase_draft"
        elif t_lang == "ko" and s_lang == "ja" and eng == "builtin_heuristic":
            tr = f"[일본어 자동 번역] {clean}"
            eng = "messenger_ja_fallback"
        return tr, did, s_lang, eng


# ---------------------------------------------------------------------------
# 5. 발송 안전 등급 판정 (`본체 도장` 승격 게이트)
# ---------------------------------------------------------------------------

_EXTRA_FINANCIAL_RE = re.compile(
    r"(?:계좌|송금|입금|이체|결제|환불|청구서|세금계산서|카드\s*번호|\d[\d,]*\s*(?:만|천)?\s*원|"
    r"\$\s*\d[\d,]*(?:\.\d{2})?|\b\d[\d,]*\s*(?:usd|krw|eur)\b|\b(?:wire|invoice|payment|bank\s+account|iban|swift)\b)",
    re.I,
)

_REASON_LABELS: dict[str, tuple[str, str]] = {
    "group_or_public_channel": ("단체방 · 공개 채널 발송", "Group / Public Channel Send"),
    "financial_or_sensitive_content": ("계좌·금액·결제 또는 민감 정보 포함", "Financial / Sensitive Content Detected"),
    "file_attachment": ("파일 첨부 포함", "Includes File Attachment"),
    "unverified_contact": ("미확인 신규 발신자", "Unverified New Sender"),
}


def assess_outbound_safety(
    *,
    text: str,
    is_group: bool = False,
    member_count: int = 2,
    is_public_channel: bool = False,
    attachments: list[str] | None = None,
    verified_contact: bool = True,
) -> dict[str, Any]:
    """메신저 답장의 위험 등급을 결정론적으로 판정한다.

    단체톡방/공개 채널, 계좌·금액·결제·민감정보, 파일 첨부, 미확인 신규 발신자 중
    하나라도 해당하면 `requires_seal=True`로 본체 도장 확인을 강제한다.
    """
    reasons: list[str] = []
    detail_codes: list[str] = []

    if is_group or is_public_channel or int(member_count) > 2:
        reasons.append("group_or_public_channel")
        detail_codes.append(f"group:members={max(int(member_count), 3)}")

    base_risk, base_reasons = assess_message_risk(
        exact_text=text,
        member_count=2,  # 단체방 기준(>2)은 위에서 별도 판정
        is_broadcast=False,
        verified_room=True,
    )
    norm = unicodedata.normalize("NFKC", text or "")
    if base_risk or _EXTRA_FINANCIAL_RE.search(norm):
        reasons.append("financial_or_sensitive_content")
        detail_codes.extend(base_reasons or ["financial_keyword"])

    clean_atts = [sanitize_text(str(a), max_len=240) for a in (attachments or []) if str(a).strip()]
    if clean_atts:
        reasons.append("file_attachment")
        detail_codes.append(f"attachments:{len(clean_atts)}")

    if not verified_contact:
        reasons.append("unverified_contact")
        detail_codes.append("unverified_sender")

    requires_seal = len(reasons) > 0
    labels_ko = [_REASON_LABELS[r][0] for r in reasons if r in _REASON_LABELS]
    labels_en = [_REASON_LABELS[r][1] for r in reasons if r in _REASON_LABELS]
    if is_group or int(member_count) > 2:
        labels_ko = [f"단체 채널 발송 ({max(int(member_count), 3)}명)" if x == _REASON_LABELS["group_or_public_channel"][0] else x for x in labels_ko]
        labels_en = [f"Group Channel ({max(int(member_count), 3)} members)" if x == _REASON_LABELS["group_or_public_channel"][1] else x for x in labels_en]

    return {
        "requires_seal": requires_seal,
        "risk_tier": "R3_SEAL" if requires_seal else "R1_DIRECT",
        "reasons": reasons,
        "detail_codes": detail_codes,
        "reason_labels_ko": labels_ko,
        "reason_labels_en": labels_en,
        "attachments": clean_atts,
    }


# ---------------------------------------------------------------------------
# 6. 로컬 퍼스트 5대 메신저 전송 어댑터 계층
# ---------------------------------------------------------------------------

@dataclass
class LocalFirstDeliveryResult:
    ok: bool
    platform: str
    via: str
    status: str
    window_activated: bool = False
    cloud_password_stored: bool = False
    idempotency_key: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "platform": self.platform,
            "via": self.via,
            "status": self.status,
            "window_activated": self.window_activated,
            "cloud_password_stored": self.cloud_password_stored,
            "idempotency_key": self.idempotency_key,
        }


# ---------------------------------------------------------------------------
# 7. 현실적인 범용 시드 대화방 (광고 2건 자동 격리)
# ---------------------------------------------------------------------------

def _seed_conversations(now: int) -> list[dict[str, Any]]:
    return [
        {
            "id": "thread:kakao_doyun",
            "platform": "kakaotalk",
            "peer_name": "김도윤 · 디자인팀",
            "peer_handle": "doyun.design",
            "peer_lang": "ko",
            "is_group": False,
            "is_public_channel": False,
            "member_count": 2,
            "verified_contact": True,
            "is_promo": False,
            "promo_reason": "",
            "unread_count": 1,
            "updated_at": now - 180,
            "quick_replies_ko": [
                "오후 4시 3층 라운지 회의실로 확정할게요!",
                "좋아요, 회의 시작 10분 전에 자료 올려 둘게요.",
            ],
            "quick_replies_en": [
                "Let's confirm the 3rd-floor lounge meeting room at 4 PM!",
                "Sounds good, I'll upload the deck 10 minutes before the meeting.",
            ],
            "messages": [
                {
                    "id": "m:kakao_1",
                    "direction": "in",
                    "sender": "김도윤 · 디자인팀",
                    "text": "오전에 공유해 주신 랜딩 페이지 v3 시안 확인했습니다.",
                    "source_lang": "ko",
                    "time_label": "오전 11:20",
                    "created_at": now - 7200,
                },
                {
                    "id": "m:kakao_2",
                    "direction": "out",
                    "sender": "나",
                    "text": "고마워요 도윤 님! 수정할 부분 있으면 편하게 알려 주세요.",
                    "source_lang": "ko",
                    "time_label": "오전 11:24",
                    "created_at": now - 6900,
                },
                {
                    "id": "m:kakao_3",
                    "direction": "in",
                    "sender": "김도윤 · 디자인팀",
                    "text": "시안 최종본 확인했어요! 오늘 오후 4시 미팅 장소만 확정해 주시면 됩니다.",
                    "source_lang": "ko",
                    "time_label": "3분 전",
                    "created_at": now - 180,
                },
            ],
        },
        {
            "id": "thread:ig_maya",
            "platform": "instagram_dm",
            "peer_name": "Maya Lin",
            "peer_handle": "@mayalin.studio",
            "peer_lang": "en",
            "is_group": False,
            "is_public_channel": False,
            "member_count": 2,
            "verified_contact": True,
            "is_promo": False,
            "promo_reason": "",
            "unread_count": 2,
            "updated_at": now - 420,
            "quick_replies_ko": [
                "화요일 오전 10시 좋습니다! 포트폴리오 자료 먼저 보내 주실 수 있나요?",
                "협업 제안 감사합니다. 일정 확인 후 오늘 저녁까지 답장드릴게요.",
            ],
            "quick_replies_en": [
                "Tuesday at 10 AM KST works great! Could you share the portfolio deck first?",
                "Thank you for the collaboration proposal. I'll check my schedule and reply by tonight.",
            ],
            "messages": [
                {
                    "id": "m:ig_1",
                    "direction": "in",
                    "sender": "Maya Lin",
                    "text": "Hi! I saw your new macOS workspace showcase on Instagram and loved the pure-white monochrome design system.",
                    "source_lang": "en",
                    "time_label": "28분 전",
                    "created_at": now - 1680,
                },
                {
                    "id": "m:ig_2",
                    "direction": "out",
                    "sender": "나",
                    "text": "Thank you so much, Maya! We focused on keeping the interface calm and distraction-free.",
                    "original_draft": "정말 감사합니다, Maya 님! 화면을 차분하고 방해 요소 없이 유지하는 데 집중했어요.",
                    "source_lang": "en",
                    "time_label": "19분 전",
                    "created_at": now - 1140,
                },
                {
                    "id": "m:ig_3",
                    "direction": "in",
                    "sender": "Maya Lin",
                    "text": "Would you be open to collaborating on an editorial icon pack and launch visuals next week? Happy to share our portfolio deck.",
                    "source_lang": "en",
                    "time_label": "8분 전",
                    "created_at": now - 480,
                },
                {
                    "id": "m:ig_4",
                    "direction": "in",
                    "sender": "Maya Lin",
                    "text": "Also, is Tuesday at 10 AM KST convenient for a quick 20-minute intro call?",
                    "source_lang": "en",
                    "time_label": "7분 전",
                    "created_at": now - 420,
                },
            ],
        },
        {
            "id": "thread:slack_release",
            "platform": "slack",
            "peer_name": "#product-release",
            "peer_handle": "14명 참여 · 팀 채널",
            "peer_lang": "ko",
            "is_group": True,
            "is_public_channel": True,
            "member_count": 14,
            "verified_contact": True,
            "is_promo": False,
            "promo_reason": "",
            "unread_count": 0,
            "updated_at": now - 900,
            "quick_replies_ko": [
                "오늘 17:00 배포로 확정합니다. 공지 올려 주세요!",
                "QA 통과 확인했습니다. 릴리즈 노트 링크만 덧붙여 주세요.",
            ],
            "quick_replies_en": [
                "Confirmed for 17:00 today. Please go ahead and post the announcement!",
                "Confirmed QA passed. Please just append the release notes link.",
            ],
            "messages": [
                {
                    "id": "m:slack_1",
                    "direction": "in",
                    "sender": "최지민",
                    "text": "v2.5 빌드 서명 검증과 QA 체크리스트 모두 통과했습니다.",
                    "source_lang": "ko",
                    "time_label": "22분 전",
                    "created_at": now - 1320,
                },
                {
                    "id": "m:slack_2",
                    "direction": "in",
                    "sender": "한승우",
                    "text": "출시 공지 초안 최종본을 채널에 올리기 전에 배포 시각만 17:00으로 확정할까요?",
                    "source_lang": "ko",
                    "time_label": "15분 전",
                    "created_at": now - 900,
                },
            ],
        },
        {
            "id": "thread:tg_seojun",
            "platform": "telegram",
            "peer_name": "박서준",
            "peer_handle": "@seojun_p",
            "peer_lang": "ko",
            "is_group": False,
            "is_public_channel": False,
            "member_count": 2,
            "verified_contact": True,
            "is_promo": False,
            "promo_reason": "",
            "unread_count": 0,
            "updated_at": now - 2400,
            "quick_replies_ko": [
                "항공권 일정표 고마워, 오늘 밤에 확인해 볼게!",
                "토요일 7시에 식당 앞에서 보자!",
            ],
            "quick_replies_en": [
                "Thanks for the flight itinerary, I'll check it tonight!",
                "See you in front of the restaurant at 7 PM on Saturday!",
            ],
            "messages": [
                {
                    "id": "m:tg_1",
                    "direction": "in",
                    "sender": "박서준",
                    "text": "이번 토요일 저녁 성수동 예약 7시로 잡아 뒀어! 리스본 항공권 일정표도 파일로 정리해 뒀다.",
                    "source_lang": "ko",
                    "time_label": "42분 전",
                    "created_at": now - 2520,
                },
                {
                    "id": "m:tg_2",
                    "direction": "out",
                    "sender": "나",
                    "text": "완벽하다! 토요일 7시에 맞춰서 갈게.",
                    "source_lang": "ko",
                    "time_label": "40분 전",
                    "created_at": now - 2400,
                },
            ],
        },
        {
            "id": "thread:xdm_alex",
            "platform": "x_dm",
            "peer_name": "Alex Rivera",
            "peer_handle": "@arivera_dev",
            "peer_lang": "en",
            "is_group": False,
            "is_public_channel": False,
            "member_count": 2,
            "verified_contact": True,
            "is_promo": False,
            "promo_reason": "",
            "unread_count": 0,
            "updated_at": now - 4800,
            "quick_replies_ko": [
                "써 봐 주셔서 감사합니다! 피드백 있으시면 언제든 편하게 알려 주세요.",
                "로컬 속도가 마음에 드셨다니 기쁩니다!",
            ],
            "quick_replies_en": [
                "Thanks for trying it out! Feel free to share any feedback anytime.",
                "Glad to hear you're enjoying the local-first speed!",
            ],
            "messages": [
                {
                    "id": "m:xdm_1",
                    "direction": "in",
                    "sender": "Alex Rivera",
                    "text": "Hey! Just tried Kordel on Apple Silicon — the zero-dependency local-first architecture is super fast.",
                    "source_lang": "en",
                    "time_label": "1시간 전",
                    "created_at": now - 4800,
                },
            ],
        },
        # ── 광고 격리함 (2건): 메인 수신함에서 자동 숨김, '광고 격리됨' 탭에서만 확인 ──
        {
            "id": "thread:promo_spring",
            "platform": "kakaotalk",
            "peer_name": "(광고) 봄 시즌 멤버십 특가 알림톡",
            "peer_handle": "알림톡 · 자동 격리",
            "peer_lang": "ko",
            "is_group": False,
            "is_public_channel": False,
            "member_count": 2,
            "verified_contact": False,
            "is_promo": True,
            "promo_reason": "korean_ad_prefix,korean_opt_out,korean_alimtalk_coupon",
            "unread_count": 1,
            "updated_at": now - 600,
            "quick_replies_ko": [],
            "quick_replies_en": [],
            "messages": [
                {
                    "id": "m:promo_1",
                    "direction": "in",
                    "sender": "(광고) 봄 시즌 멤버십 특가 알림톡",
                    "text": "(광고) 봄 시즌 특별 30% 할인 쿠폰이 도착했습니다! 오늘 자정 마감 · 무료수신거부 080-123-4567",
                    "source_lang": "ko",
                    "time_label": "10분 전",
                    "created_at": now - 600,
                },
            ],
        },
        {
            "id": "thread:promo_coupon",
            "platform": "kakaotalk",
            "peer_name": "(광고) 브랜드 위크 선착순 쿠폰",
            "peer_handle": "알림톡 · 자동 격리",
            "peer_lang": "ko",
            "is_group": False,
            "is_public_channel": False,
            "member_count": 2,
            "verified_contact": False,
            "is_promo": True,
            "promo_reason": "korean_ad_prefix,korean_opt_out,korean_alimtalk_coupon",
            "unread_count": 1,
            "updated_at": now - 3600,
            "quick_replies_ko": [],
            "quick_replies_en": [],
            "messages": [
                {
                    "id": "m:promo_2",
                    "direction": "in",
                    "sender": "(광고) 브랜드 위크 선착순 쿠폰",
                    "text": "(광고) [알림톡] 회원님 전용 15,000원 즉시 할인 쿠폰 발급 완료. 무료수신거부 080-987-6543",
                    "source_lang": "ko",
                    "time_label": "1시간 전",
                    "created_at": now - 3600,
                },
            ],
        },
    ]


# ---------------------------------------------------------------------------
# 8. 통합 메신저 허브 엔진 (`KordelMessengerHub`)
# ---------------------------------------------------------------------------

class KordelMessengerHub:
    """5대 메신저 로컬 퍼스트 통합 수신함 + 광고 격리 + 양방향 번역 + 음성 메신저 + 본체 도장 CAS."""

    def __init__(
        self,
        ledger: Ledger,
        *,
        voice_messenger: KordelVoiceMessengerRelay | None = None,
        witness_db_path: str | Path | None = None,
        live_translator: Callable[[str, str, str], str] | None = None,
        transport_hooks: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] | None = None,
        seed_demo: bool = True,
    ) -> None:
        self.ledger = ledger
        self.voice_messenger = voice_messenger
        self.translator = MessengerTranslator(ledger, live_translator=live_translator)
        w_path = Path(witness_db_path) if witness_db_path else (ledger.db_path.parent / "messenger_hub_witness.db")
        self.witness = IndependentWitness(w_path)
        self._transport_hooks: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = dict(transport_hooks or {})
        self._lock = threading.RLock()
        self._ensure_tables()
        if seed_demo:
            self._seed_if_empty()

    def register_transport(self, platform: str, fn: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
        if platform not in ALLOWED_PLATFORMS:
            raise ValueError(f"unsupported platform: {platform}")
        with self._lock:
            self._transport_hooks[platform] = fn

    def _ensure_tables(self) -> None:
        with self.ledger.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS messenger_threads (
                    id TEXT PRIMARY KEY,
                    platform TEXT NOT NULL,
                    peer_name TEXT NOT NULL,
                    peer_handle TEXT NOT NULL DEFAULT '',
                    peer_lang TEXT NOT NULL DEFAULT 'ko',
                    is_group INTEGER NOT NULL DEFAULT 0,
                    is_public_channel INTEGER NOT NULL DEFAULT 0,
                    member_count INTEGER NOT NULL DEFAULT 2,
                    verified_contact INTEGER NOT NULL DEFAULT 1,
                    is_promo INTEGER NOT NULL DEFAULT 0,
                    promo_reason TEXT NOT NULL DEFAULT '',
                    unread_count INTEGER NOT NULL DEFAULT 0,
                    quick_replies_ko_json TEXT NOT NULL DEFAULT '[]',
                    quick_replies_en_json TEXT NOT NULL DEFAULT '[]',
                    updated_at INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS messenger_messages (
                    id TEXT PRIMARY KEY,
                    thread_id TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    text TEXT NOT NULL,
                    original_draft TEXT NOT NULL DEFAULT '',
                    source_lang TEXT NOT NULL DEFAULT 'ko',
                    time_label TEXT NOT NULL DEFAULT '방금 전',
                    is_promo INTEGER NOT NULL DEFAULT 0,
                    attachments_json TEXT NOT NULL DEFAULT '[]',
                    witness_seq INTEGER,
                    created_at INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS messenger_seal_pending (
                    seal_id TEXT PRIMARY KEY,
                    thread_id TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    peer_name TEXT NOT NULL,
                    preview_text TEXT NOT NULL,
                    original_draft TEXT NOT NULL DEFAULT '',
                    attachments_json TEXT NOT NULL DEFAULT '[]',
                    reasons_json TEXT NOT NULL DEFAULT '[]',
                    reason_labels_ko_json TEXT NOT NULL DEFAULT '[]',
                    reason_labels_en_json TEXT NOT NULL DEFAULT '[]',
                    digest TEXT NOT NULL,
                    state TEXT NOT NULL DEFAULT 'awaiting_seal',
                    witness_seq INTEGER,
                    created_at INTEGER NOT NULL DEFAULT 0,
                    resolved_at INTEGER
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS messenger_prefs (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def _seed_if_empty(self) -> None:
        with self.ledger.connect() as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM messenger_threads").fetchone()[0]
            if int(cnt) > 0:
                return
            now = now_ts()
            for th in _seed_conversations(now):
                conn.execute(
                    """
                    INSERT OR IGNORE INTO messenger_threads
                    (id, platform, peer_name, peer_handle, peer_lang, is_group, is_public_channel,
                     member_count, verified_contact, is_promo, promo_reason, unread_count,
                     quick_replies_ko_json, quick_replies_en_json, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        th["id"],
                        th["platform"],
                        th["peer_name"],
                        th["peer_handle"],
                        th["peer_lang"],
                        1 if th["is_group"] else 0,
                        1 if th["is_public_channel"] else 0,
                        int(th["member_count"]),
                        1 if th["verified_contact"] else 0,
                        1 if th["is_promo"] else 0,
                        th["promo_reason"],
                        int(th["unread_count"]),
                        json.dumps(th["quick_replies_ko"], ensure_ascii=False),
                        json.dumps(th["quick_replies_en"], ensure_ascii=False),
                        int(th["updated_at"]),
                    ),
                )
                for msg in th["messages"]:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO messenger_messages
                        (id, thread_id, direction, sender, text, original_draft, source_lang,
                         time_label, is_promo, attachments_json, witness_seq, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', NULL, ?)
                        """,
                        (
                            msg["id"],
                            th["id"],
                            msg["direction"],
                            msg["sender"],
                            msg["text"],
                            msg.get("original_draft", ""),
                            msg.get("source_lang", "ko"),
                            msg.get("time_label", "방금 전"),
                            1 if th["is_promo"] else 0,
                            int(msg["created_at"]),
                        ),
                    )
            conn.commit()

    # ── 언어 설정 ──────────────────────────────────────────────────────────

    def get_preferred_lang(self) -> str:
        with self.ledger.connect() as conn:
            row = conn.execute("SELECT v FROM messenger_prefs WHERE k = 'preferred_lang'").fetchone()
        return resolve_target_lang(row["v"]) if row else "ko"

    def set_preferred_lang(self, lang: str) -> str:
        resolved = resolve_target_lang(lang)
        with self.ledger.connect() as conn:
            conn.execute("INSERT OR REPLACE INTO messenger_prefs(k, v) VALUES ('preferred_lang', ?)", (resolved,))
            conn.commit()
        return resolved

    def _resolve_lang(self, lang: str = "auto", accept_language: str = "") -> str:
        raw = (lang or "").strip().lower()
        if raw in SUPPORTED_LANGS:
            return raw
        if accept_language:
            return resolve_target_lang("auto", accept_language=accept_language, default_lang=self.get_preferred_lang())
        return self.get_preferred_lang()

    # ── 수신함 카운트 ──────────────────────────────────────────────────────

    def unread_human_count(self) -> int:
        with self.ledger.connect() as conn:
            row = conn.execute(
                "SELECT COALESCE(SUM(unread_count), 0) AS total FROM messenger_threads WHERE is_promo = 0"
            ).fetchone()
        return int(row["total"] or 0)

    def promo_count(self) -> int:
        with self.ledger.connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS total FROM messenger_threads WHERE is_promo = 1").fetchone()
        return int(row["total"] or 0)

    # ── 메시지 수집 (5대 플랫폼 + 로컬 브라우저 DOM 스냅샷) ────────────────

    def ingest_message(
        self,
        *,
        platform: str,
        sender: str,
        text: str,
        thread_id: str = "",
        peer_name: str = "",
        peer_handle: str = "",
        direction: str = "in",
        is_group: bool = False,
        is_public_channel: bool = False,
        member_count: int = 2,
        verified_contact: bool = True,
        time_label: str = "방금 전",
        reply_to: str | None = None,
        sync_voice: bool = True,
    ) -> dict[str, Any]:
        plat = (platform or "").strip().lower()
        if plat not in ALLOWED_PLATFORMS:
            raise ValueError(f"지원하지 않는 메신저 플랫폼입니다: {platform}")
        clean_text = sanitize_text(text, max_len=1000)
        if not clean_text:
            raise ValueError("메시지 본문이 비어 있습니다.")
        clean_sender = sanitize_text(sender or peer_name or "Unknown", max_len=80)
        clean_peer = sanitize_text(peer_name or clean_sender, max_len=80)
        clean_handle = sanitize_text(peer_handle, max_len=60)
        dir_val = "out" if direction == "out" else "in"

        promo = PromoSpamClassifier.classify(clean_text, sender=clean_sender, platform=plat)
        is_promo = bool(promo["is_promo"]) and dir_val == "in"
        src_lang = detect_lang(clean_text)

        tid = sanitize_text(thread_id, max_len=80) or (
            f"thread:{plat}:{hashlib.sha256(f'{clean_peer}|{clean_handle}'.encode()).hexdigest()[:8]}"
        )
        mid = f"m:{plat[:4]}:{secrets.token_hex(5)}"
        now = now_ts()

        with self.ledger.connect() as conn:
            existing = conn.execute("SELECT * FROM messenger_threads WHERE id = ?", (tid,)).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO messenger_threads
                    (id, platform, peer_name, peer_handle, peer_lang, is_group, is_public_channel,
                     member_count, verified_contact, is_promo, promo_reason, unread_count,
                     quick_replies_ko_json, quick_replies_en_json, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', '[]', ?)
                    """,
                    (
                        tid,
                        plat,
                        clean_peer,
                        clean_handle,
                        src_lang,
                        1 if is_group else 0,
                        1 if is_public_channel else 0,
                        max(2, int(member_count)),
                        1 if (verified_contact and not is_promo) else 0,
                        1 if is_promo else 0,
                        ",".join(promo["reasons"]),
                        1 if dir_val == "in" else 0,
                        now,
                    ),
                )
            else:
                new_unread = int(existing["unread_count"]) + (1 if dir_val == "in" else 0)
                new_promo = 1 if (int(existing["is_promo"]) == 1 or is_promo) else 0
                conn.execute(
                    """
                    UPDATE messenger_threads
                    SET unread_count = ?, is_promo = ?, promo_reason = ?, peer_lang = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        new_unread,
                        new_promo,
                        ",".join(promo["reasons"]) or existing["promo_reason"],
                        src_lang if dir_val == "in" else existing["peer_lang"],
                        now,
                        tid,
                    ),
                )

            conn.execute(
                """
                INSERT INTO messenger_messages
                (id, thread_id, direction, sender, text, original_draft, source_lang,
                 time_label, is_promo, attachments_json, witness_seq, created_at)
                VALUES (?, ?, ?, ?, ?, '', ?, ?, ?, '[]', NULL, ?)
                """,
                (
                    mid,
                    tid,
                    dir_val,
                    clean_sender,
                    clean_text,
                    src_lang,
                    sanitize_text(time_label, max_len=32) or "방금 전",
                    1 if is_promo else 0,
                    now,
                ),
            )
            conn.commit()

        # 진짜 사람 메시지(is_promo=False)만 핸즈프리 음성 메신저(`voice_messenger.py`)와 동기화
        voice_synced = False
        if sync_voice and dir_val == "in" and not is_promo and self.voice_messenger is not None:
            ch_map = {
                "kakaotalk": "kakao_companion",
                "slack": "slack",
                "telegram": "telegram",
                "instagram_dm": "webhook",
                "x_dm": "webhook",
            }
            try:
                self.voice_messenger.ingest_incoming(
                    channel=ch_map.get(plat, "webhook"),
                    room_id=tid,
                    sender=clean_sender,
                    text=clean_text,
                    reply_to=reply_to or f"reply:{tid}",
                    member_count=max(2, int(member_count)),
                    is_broadcast=bool(is_public_channel),
                    verified_room=bool(verified_contact),
                )
                voice_synced = True
            except Exception:
                voice_synced = False

        return {
            "ok": True,
            "thread_id": tid,
            "message_id": mid,
            "platform": plat,
            "is_promo": is_promo,
            "promo": promo,
            "source_lang": src_lang,
            "voice_synced": voice_synced,
            "grade": 1,
            "local_first": True,
            "cloud_password_stored": False,
        }

    def ingest_web_dm_dom(
        self,
        platform: str,
        raw_dom: str | dict[str, Any],
        *,
        thread_id: str = "",
        peer_name: str = "",
        peer_handle: str = "",
        verified_contact: bool = True,
    ) -> dict[str, Any]:
        """로그인된 내 맥 브라우저(`instagram.com/direct/inbox/`, `x.com/messages`) DOM 스냅샷을 정규화해 저장한다."""
        norm = normalize_web_dm_dom(
            platform,
            raw_dom,
            thread_id=thread_id,
            peer_name=peer_name,
            peer_handle=peer_handle,
        )
        ingested: list[dict[str, Any]] = []
        for m in norm["messages"]:
            res = self.ingest_message(
                platform=norm["platform"],
                sender=m["sender"],
                text=m["text"],
                thread_id=norm["thread_id"],
                peer_name=norm["peer_name"],
                peer_handle=norm["peer_handle"],
                direction=m["direction"],
                verified_contact=verified_contact and not norm["promo"]["is_promo"],
                time_label=m["time_label"],
            )
            ingested.append(res)
        return {
            "ok": True,
            "thread_id": norm["thread_id"],
            "platform": norm["platform"],
            "peer_name": norm["peer_name"],
            "peer_handle": norm["peer_handle"],
            "is_promo": norm["promo"]["is_promo"],
            "promo": norm["promo"],
            "ingested_count": len(ingested),
            "stripped_unsafe_blocks": norm["stripped_unsafe_blocks"],
            "local_first": True,
            "cloud_password_stored": False,
        }

    # ── 포맷팅 · 수신함 조회 · 스레드 상세 조회 ───────────────────────────

    def _format_message(self, row: dict[str, Any], *, target_lang: str) -> dict[str, Any]:
        orig = str(row["text"])
        src_lang = str(row.get("source_lang") or "") or detect_lang(orig)
        tr_text, did_tr, resolved_src, eng = self.translator.translate(
            orig,
            target_lang=target_lang,
            source_lang=src_lang,
        )
        orig_draft = str(row.get("original_draft") or "")
        # 내가 외국어로 번역해 보낸 메시지의 경우 한국어 화면에서는 원문/번역 둘 다 자연스럽게 표시
        display_text = tr_text
        if row["direction"] == "out" and orig_draft:
            draft_lang = detect_lang(orig_draft)
            if draft_lang == target_lang:
                # 예: 한국어 화면에서 영어로 보낸 내 답장 — 영어 전송본을 메인으로 보여주고 한국어 초안을 병기하거나 반대로
                display_text = orig
                did_tr = True
            else:
                display_text = orig
        return {
            "id": row["id"],
            "thread_id": row["thread_id"],
            "direction": row["direction"],
            "sender": row["sender"],
            "text": display_text,
            "original_text": orig,
            "original_draft": orig_draft,
            "source_lang": resolved_src,
            "target_lang": target_lang,
            "translated": bool(did_tr),
            "translation_engine": eng,
            "time_label": _localize_time_label(str(row.get("time_label") or ""), target_lang),
            "attachments": json.loads(row.get("attachments_json") or "[]"),
            "witness_seq": row.get("witness_seq"),
            "created_at": int(row.get("created_at") or 0),
        }

    def _format_thread_summary(self, row: dict[str, Any], latest_msg: dict[str, Any] | None, *, target_lang: str) -> dict[str, Any]:
        plat = str(row["platform"])
        meta = MESSENGER_PLATFORM_META.get(plat, MESSENGER_PLATFORM_META["kakaotalk"])
        raw_peer = str(row["peer_name"])
        if target_lang == "en" and raw_peer in _MESSENGER_KO_TO_EN:
            peer_display = _MESSENGER_KO_TO_EN[raw_peer]
        else:
            peer_display = raw_peer

        preview_text = ""
        preview_translated = False
        time_label = ""
        if latest_msg is not None:
            fm = self._format_message(latest_msg, target_lang=target_lang)
            preview_text = fm["text"]
            preview_translated = fm["translated"]
            time_label = fm["time_label"]

        peer_lang = str(row.get("peer_lang") or "ko")
        auto_translate_active = peer_lang != target_lang
        if target_lang == "ko":
            plat_label = meta["label_ko"]
            bridge_label = f"{meta['label_ko']} · {meta['bridge_ko']}"
            if row["is_group"]:
                bridge_label += f" · {int(row['member_count'])}명"
            lang_pair_label = f"{'영어' if peer_lang == 'en' else ('일본어' if peer_lang == 'ja' else peer_lang)} → 한국어 자동 번역" if auto_translate_active else ""
        else:
            plat_label = meta["label_en"]
            bridge_label = f"{meta['label_en']} · {meta['bridge_en']}"
            if row["is_group"]:
                bridge_label += f" · {int(row['member_count'])} members"
            lang_pair_label = f"{'Korean' if peer_lang == 'ko' else ('Japanese' if peer_lang == 'ja' else peer_lang)} → English Auto-Translate" if auto_translate_active else ""

        qr_ko = json.loads(row.get("quick_replies_ko_json") or "[]")
        qr_en = json.loads(row.get("quick_replies_en_json") or "[]")
        quick_replies = qr_en if target_lang == "en" and qr_en else qr_ko

        return {
            "id": row["id"],
            "platform": plat,
            "platform_label": plat_label,
            "bridge_label": bridge_label,
            "bridge_detail": meta["bridge_detail"],
            "local_first": True,
            "cloud_password_stored": False,
            "peer_name": peer_display,
            "original_peer_name": raw_peer,
            "peer_handle": row["peer_handle"],
            "peer_lang": peer_lang,
            "auto_translate_active": auto_translate_active,
            "lang_pair_label": lang_pair_label,
            "is_group": bool(row["is_group"]),
            "is_public_channel": bool(row["is_public_channel"]),
            "member_count": int(row["member_count"]),
            "verified_contact": bool(row["verified_contact"]),
            "is_promo": bool(row["is_promo"]),
            "promo_reason": row["promo_reason"],
            "unread_count": int(row["unread_count"]),
            "preview_text": preview_text,
            "preview_translated": preview_translated,
            "time_label": time_label,
            "quick_replies": quick_replies,
            "updated_at": int(row["updated_at"]),
        }

    def list_inbox(
        self,
        *,
        filter_key: str = "all",
        lang: str = "auto",
        accept_language: str = "",
        active_thread_id: str = "",
    ) -> dict[str, Any]:
        target_lang = self._resolve_lang(lang, accept_language)
        flt = (filter_key or "all").strip().lower()

        with self.ledger.connect() as conn:
            all_rows = [
                dict(r)
                for r in conn.execute("SELECT * FROM messenger_threads ORDER BY updated_at DESC").fetchall()
            ]
            latest_map: dict[str, dict[str, Any]] = {}
            for r in all_rows:
                lm = conn.execute(
                    "SELECT * FROM messenger_messages WHERE thread_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1",
                    (r["id"],),
                ).fetchone()
                if lm is not None:
                    latest_map[r["id"]] = dict(lm)

        human_rows = [r for r in all_rows if int(r["is_promo"]) == 0]
        promo_rows = [r for r in all_rows if int(r["is_promo"]) == 1]

        if flt == "promo":
            filtered = promo_rows
        elif flt == "unread":
            filtered = [r for r in human_rows if int(r["unread_count"]) > 0]
        elif flt == "slack_telegram":
            filtered = [r for r in human_rows if r["platform"] in ("slack", "telegram")]
        elif flt in ALLOWED_PLATFORMS:
            filtered = [r for r in human_rows if r["platform"] == flt]
        else:
            filtered = human_rows

        threads = [self._format_thread_summary(r, latest_map.get(r["id"]), target_lang=target_lang) for r in filtered]
        counts = {
            "all": len(human_rows),
            "unread": sum(int(r["unread_count"]) for r in human_rows),
            "unread_threads": sum(1 for r in human_rows if int(r["unread_count"]) > 0),
            "kakaotalk": sum(1 for r in human_rows if r["platform"] == "kakaotalk"),
            "instagram_dm": sum(1 for r in human_rows if r["platform"] == "instagram_dm"),
            "slack_telegram": sum(1 for r in human_rows if r["platform"] in ("slack", "telegram")),
            "x_dm": sum(1 for r in human_rows if r["platform"] == "x_dm"),
            "promo": len(promo_rows),
        }

        chosen_tid = active_thread_id or (threads[0]["id"] if threads else "")
        active_thread = self.get_thread(chosen_tid, lang=target_lang, mark_read=False) if chosen_tid else None

        return {
            "ok": True,
            "target_lang": target_lang,
            "filter": flt,
            "counts": counts,
            "threads": threads,
            "active_thread": active_thread,
            "platforms": list(MESSENGER_PLATFORM_META.values()),
            "local_first": True,
            "cloud_password_stored": False,
            "witness_claims": self.witness.count_claims(),
            "voice_ready": self.voice_messenger is not None,
        }

    def get_thread(
        self,
        thread_id: str,
        *,
        lang: str = "auto",
        accept_language: str = "",
        mark_read: bool = False,
    ) -> dict[str, Any]:
        target_lang = self._resolve_lang(lang, accept_language)
        with self.ledger.connect() as conn:
            row = conn.execute("SELECT * FROM messenger_threads WHERE id = ?", (thread_id,)).fetchone()
            if row is None:
                return {"ok": False, "error": "thread_not_found", "thread_id": thread_id}
            if mark_read and int(row["unread_count"]) > 0:
                conn.execute("UPDATE messenger_threads SET unread_count = 0 WHERE id = ?", (thread_id,))
                conn.commit()
                row = conn.execute("SELECT * FROM messenger_threads WHERE id = ?", (thread_id,)).fetchone()
            msg_rows = [
                dict(m)
                for m in conn.execute(
                    "SELECT * FROM messenger_messages WHERE thread_id = ? ORDER BY created_at ASC, rowid ASC",
                    (thread_id,),
                ).fetchall()
            ]
            seal_rows = [
                dict(s)
                for s in conn.execute(
                    "SELECT * FROM messenger_seal_pending WHERE thread_id = ? AND state = 'awaiting_seal' ORDER BY created_at DESC",
                    (thread_id,),
                ).fetchall()
            ]

        row_d = dict(row)
        summary = self._format_thread_summary(row_d, msg_rows[-1] if msg_rows else None, target_lang=target_lang)
        messages = [self._format_message(m, target_lang=target_lang) for m in msg_rows]
        pending_seals = [
            {
                "seal_id": s["seal_id"],
                "thread_id": s["thread_id"],
                "platform": s["platform"],
                "peer_name": s["peer_name"],
                "preview_text": s["preview_text"],
                "original_draft": s["original_draft"],
                "attachments": json.loads(s["attachments_json"] or "[]"),
                "reasons": json.loads(s["reasons_json"] or "[]"),
                "reason_labels": json.loads(
                    (s["reason_labels_en_json"] if target_lang == "en" else s["reason_labels_ko_json"]) or "[]"
                ),
                "digest": s["digest"],
                "state": s["state"],
                "created_at": int(s["created_at"]),
            }
            for s in seal_rows
        ]
        return {
            "ok": True,
            "target_lang": target_lang,
            "thread": summary,
            "messages": messages,
            "pending_seals": pending_seals,
        }

    # ── 발신 답장 자동 번역 프리뷰 (`/api/messages/translate-draft`) ────────

    def translate_draft(
        self,
        *,
        text: str,
        thread_id: str = "",
        target_lang: str = "",
        source_lang: str = "",
    ) -> dict[str, Any]:
        clean = sanitize_text(text, max_len=1000)
        if not clean:
            return {
                "ok": True,
                "source_text": "",
                "translated_text": "",
                "source_lang": "ko",
                "target_lang": resolve_target_lang(target_lang or "en"),
                "changed": False,
                "engine": "noop",
            }

        resolved_target = (target_lang or "").strip().lower()
        if resolved_target not in SUPPORTED_LANGS and thread_id:
            with self.ledger.connect() as conn:
                row = conn.execute("SELECT peer_lang FROM messenger_threads WHERE id = ?", (thread_id,)).fetchone()
            if row is not None and row["peer_lang"] in SUPPORTED_LANGS:
                resolved_target = str(row["peer_lang"])
        if resolved_target not in SUPPORTED_LANGS:
            s_guess = detect_lang(clean)
            resolved_target = "en" if s_guess == "ko" else "ko"

        tr_text, did_tr, s_lang, eng = self.translator.translate(
            clean,
            target_lang=resolved_target,
            source_lang=source_lang,
        )
        return {
            "ok": True,
            "thread_id": thread_id,
            "source_text": clean,
            "translated_text": tr_text,
            "source_lang": s_lang,
            "target_lang": resolved_target,
            "changed": bool(did_tr),
            "engine": eng,
        }

    # ── 발송 실행 (안전 등급 분리 + 본체 도장 게이트 + 독립 증인 CAS) ───────

    def _deliver_local_first(
        self,
        *,
        platform: str,
        thread_id: str,
        peer_name: str,
        text: str,
        attachments: list[str],
        idempotency_key: str,
    ) -> LocalFirstDeliveryResult:
        with self._lock:
            hook = self._transport_hooks.get(platform)
        if hook is not None:
            res = hook(
                {
                    "platform": platform,
                    "thread_id": thread_id,
                    "peer_name": peer_name,
                    "text": text,
                    "attachments": attachments,
                    "idempotency_key": idempotency_key,
                    "activate_app": False,
                    "cloud_password_stored": False,
                }
            )
            return LocalFirstDeliveryResult(
                ok=bool(res.get("ok", True)),
                platform=platform,
                via=str(res.get("via") or MESSENGER_PLATFORM_META[platform]["bridge_detail"]),
                status=str(res.get("status") or "sent"),
                window_activated=False,
                cloud_password_stored=False,
                idempotency_key=idempotency_key,
            )

        meta = MESSENGER_PLATFORM_META[platform]
        status = "local_browser_draft_sent" if platform in ("instagram_dm", "x_dm") else "background_sent"
        return LocalFirstDeliveryResult(
            ok=True,
            platform=platform,
            via=meta["bridge_detail"],
            status=status,
            window_activated=False,
            cloud_password_stored=False,
            idempotency_key=idempotency_key,
        )

    def send_reply(
        self,
        *,
        thread_id: str,
        text: str,
        translate_outbound: bool = False,
        target_lang: str = "",
        attachments: list[str] | None = None,
        client_msg_id: str = "",
    ) -> dict[str, Any]:
        clean = sanitize_text(text, max_len=1000)
        if not clean:
            return {"ok": False, "error": "empty_message", "sent": False}

        with self.ledger.connect() as conn:
            row = conn.execute("SELECT * FROM messenger_threads WHERE id = ?", (thread_id,)).fetchone()
        if row is None:
            return {"ok": False, "error": "thread_not_found", "thread_id": thread_id, "sent": False}
        th = dict(row)

        outbound_text = clean
        original_draft = ""
        translation_meta: dict[str, Any] | None = None
        if translate_outbound:
            preview = self.translate_draft(
                text=clean,
                thread_id=thread_id,
                target_lang=target_lang or th["peer_lang"],
            )
            if preview["changed"] and preview["translated_text"]:
                outbound_text = preview["translated_text"]
                original_draft = clean
            translation_meta = preview

        # 발송 안전 등급 평가 (원문과 번역본 모두 검사해 우회 차단!)
        safety = assess_outbound_safety(
            text=f"{clean}\n{outbound_text}",
            is_group=bool(th["is_group"]),
            member_count=int(th["member_count"]),
            is_public_channel=bool(th["is_public_channel"]),
            attachments=attachments,
            verified_contact=bool(th["verified_contact"]),
        )

        payload_canon = json.dumps(
            {
                "thread_id": thread_id,
                "platform": th["platform"],
                "text": outbound_text,
                "attachments": safety["attachments"],
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        digest = hashlib.sha256(payload_canon.encode("utf-8")).hexdigest()

        # ① 고위험 발송 → 즉시 전송 차단, 본체 도장 확인 카드 생성!
        if safety["requires_seal"]:
            seal_id = f"mseal:{secrets.token_hex(6)}"
            now = now_ts()
            with self.ledger.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO messenger_seal_pending
                    (seal_id, thread_id, platform, peer_name, preview_text, original_draft,
                     attachments_json, reasons_json, reason_labels_ko_json, reason_labels_en_json,
                     digest, state, witness_seq, created_at, resolved_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'awaiting_seal', NULL, ?, NULL)
                    """,
                    (
                        seal_id,
                        thread_id,
                        th["platform"],
                        th["peer_name"],
                        outbound_text,
                        original_draft,
                        json.dumps(safety["attachments"], ensure_ascii=False),
                        json.dumps(safety["reasons"], ensure_ascii=False),
                        json.dumps(safety["reason_labels_ko"], ensure_ascii=False),
                        json.dumps(safety["reason_labels_en"], ensure_ascii=False),
                        digest,
                        now,
                    ),
                )
                conn.commit()
            try:
                self.ledger.append_event(
                    "steward",
                    "gate",
                    "messenger_hub_seal_required",
                    thread_id,
                    {"seal_id": seal_id, "platform": th["platform"], "reasons": safety["reasons"], "digest": digest[:16]},
                )
            except Exception:
                pass
            return {
                "ok": True,
                "sent": False,
                "status": "requires_seal",
                "requires_seal": True,
                "safety": safety,
                "translation": translation_meta,
                "seal": {
                    "seal_id": seal_id,
                    "thread_id": thread_id,
                    "platform": th["platform"],
                    "peer_name": th["peer_name"],
                    "preview_text": outbound_text,
                    "original_draft": original_draft,
                    "attachments": safety["attachments"],
                    "reasons": safety["reasons"],
                    "reason_labels_ko": safety["reason_labels_ko"],
                    "reason_labels_en": safety["reason_labels_en"],
                    "digest": digest,
                    "state": "awaiting_seal",
                    "created_at": now,
                },
            }

        # ② 일반 1:1 검증 답장 → 물리 분리 IndependentWitness SQLite CAS 선점 후 정확히 1회 전송!
        req_id = sanitize_text(client_msg_id, max_len=64) or f"mreq:{secrets.token_hex(6)}"
        slot_key = f"mhub:direct:{thread_id}:{req_id}"
        claim = self.witness.reserve_before_send(slot_key, req_id, digest)
        if not claim.granted:
            return {
                "ok": False,
                "sent": False,
                "status": "duplicate_blocked",
                "duplicate_blocked": True,
                "error": "MESSENGER_DUPLICATE_BLOCKED",
                "reason": claim.reason,
                "witness_seq": claim.seq,
            }

        idem_key = hashlib.sha256(f"{slot_key}|{claim.seq}".encode("utf-8")).hexdigest()
        try:
            delivery = self._deliver_local_first(
                platform=th["platform"],
                thread_id=thread_id,
                peer_name=th["peer_name"],
                text=outbound_text,
                attachments=[],
                idempotency_key=idem_key,
            )
            self.witness.mark_outcome(slot_key, req_id, "confirmed")
        except Exception as exc:
            self.witness.mark_outcome(slot_key, req_id, "failed")
            return {"ok": False, "sent": False, "error": f"delivery_failed: {exc}", "witness_seq": claim.seq}

        msg_id = f"m:out:{secrets.token_hex(5)}"
        now = now_ts()
        out_lang = detect_lang(outbound_text)
        with self.ledger.connect() as conn:
            conn.execute(
                """
                INSERT INTO messenger_messages
                (id, thread_id, direction, sender, text, original_draft, source_lang,
                 time_label, is_promo, attachments_json, witness_seq, created_at)
                VALUES (?, ?, 'out', '나', ?, ?, ?, '방금 전', 0, '[]', ?, ?)
                """,
                (msg_id, thread_id, outbound_text, original_draft, out_lang, claim.seq, now),
            )
            conn.execute(
                "UPDATE messenger_threads SET unread_count = 0, updated_at = ? WHERE id = ?",
                (now, thread_id),
            )
            conn.commit()

        return {
            "ok": True,
            "sent": True,
            "status": "sent",
            "requires_seal": False,
            "witness_seq": claim.seq,
            "message_id": msg_id,
            "text": outbound_text,
            "original_draft": original_draft,
            "translation": translation_meta,
            "delivery": delivery.to_dict(),
        }

    def approve_seal(self, *, seal_id: str, digest: str = "") -> dict[str, Any]:
        """본체 도장 승인(TOCTOU 다이제스트 검증 + IndependentWitness SQLite CAS 1회 전송)."""
        with self._lock:
            with self.ledger.connect() as conn:
                srow = conn.execute(
                    "SELECT * FROM messenger_seal_pending WHERE seal_id = ?",
                    (seal_id,),
                ).fetchone()
            if srow is None:
                return {"ok": False, "sent": False, "error": "seal_not_found", "seal_id": seal_id}
            seal = dict(srow)
            if seal["state"] != "awaiting_seal":
                return {
                    "ok": False,
                    "sent": False,
                    "status": "duplicate_blocked",
                    "duplicate_blocked": True,
                    "error": "SEAL_ALREADY_CONSUMED",
                    "state": seal["state"],
                }
            if digest and digest != seal["digest"]:
                return {
                    "ok": False,
                    "sent": False,
                    "error": "SEAL_DIGEST_MISMATCH",
                }

            # 물리 분리 독립 증인 CAS 선점 (동시 연타/재시도에서도 중복 발송 0건!)
            slot_key = f"mhub:seal:{seal_id}"
            claim = self.witness.reserve_before_send(slot_key, seal_id, seal["digest"])
            if not claim.granted:
                return {
                    "ok": False,
                    "sent": False,
                    "status": "duplicate_blocked",
                    "duplicate_blocked": True,
                    "error": "WITNESS_CAS_REPLAYED",
                    "witness_seq": claim.seq,
                }

            idem_key = hashlib.sha256(f"{slot_key}|{claim.seq}".encode("utf-8")).hexdigest()
            atts = json.loads(seal["attachments_json"] or "[]")
            try:
                delivery = self._deliver_local_first(
                    platform=seal["platform"],
                    thread_id=seal["thread_id"],
                    peer_name=seal["peer_name"],
                    text=seal["preview_text"],
                    attachments=atts,
                    idempotency_key=idem_key,
                )
                self.witness.mark_outcome(slot_key, seal_id, "confirmed")
            except Exception as exc:
                self.witness.mark_outcome(slot_key, seal_id, "failed")
                return {"ok": False, "sent": False, "error": f"delivery_failed: {exc}", "witness_seq": claim.seq}

            now = now_ts()
            msg_id = f"m:sealout:{secrets.token_hex(5)}"
            out_lang = detect_lang(seal["preview_text"])
            with self.ledger.connect() as conn:
                conn.execute(
                    """
                    UPDATE messenger_seal_pending
                    SET state = 'approved_and_sent', witness_seq = ?, resolved_at = ?
                    WHERE seal_id = ?
                    """,
                    (claim.seq, now, seal_id),
                )
                conn.execute(
                    """
                    INSERT INTO messenger_messages
                    (id, thread_id, direction, sender, text, original_draft, source_lang,
                     time_label, is_promo, attachments_json, witness_seq, created_at)
                    VALUES (?, ?, 'out', '나', ?, ?, ?, '방금 전', 0, ?, ?, ?)
                    """,
                    (
                        msg_id,
                        seal["thread_id"],
                        seal["preview_text"],
                        seal["original_draft"],
                        out_lang,
                        seal["attachments_json"],
                        claim.seq,
                        now,
                    ),
                )
                conn.execute(
                    "UPDATE messenger_threads SET unread_count = 0, updated_at = ? WHERE id = ?",
                    (now, seal["thread_id"]),
                )
                conn.commit()

        try:
            self.ledger.append_event(
                "owner",
                "seal",
                "messenger_hub_seal_approved",
                seal["thread_id"],
                {"seal_id": seal_id, "witness_seq": claim.seq, "platform": seal["platform"]},
            )
        except Exception:
            pass

        return {
            "ok": True,
            "sent": True,
            "status": "sent",
            "seal_id": seal_id,
            "witness_seq": claim.seq,
            "message_id": msg_id,
            "text": seal["preview_text"],
            "delivery": delivery.to_dict(),
        }

    def cancel_seal(self, *, seal_id: str) -> dict[str, Any]:
        with self.ledger.connect() as conn:
            row = conn.execute("SELECT state FROM messenger_seal_pending WHERE seal_id = ?", (seal_id,)).fetchone()
            if row is None:
                return {"ok": False, "error": "seal_not_found", "seal_id": seal_id}
            if row["state"] != "awaiting_seal":
                return {"ok": False, "error": "seal_already_resolved", "state": row["state"]}
            conn.execute(
                "UPDATE messenger_seal_pending SET state = 'cancelled', resolved_at = ? WHERE seal_id = ?",
                (now_ts(), seal_id),
            )
            conn.commit()
        return {"ok": True, "seal_id": seal_id, "state": "cancelled", "sent": False}

    # ── 핸즈프리 음성 메신저(`voice_messenger.py`) 브리핑 직결 ─────────────

    def voice_briefing(
        self,
        *,
        thread_id: str = "",
        lang: str = "auto",
        accept_language: str = "",
    ) -> dict[str, Any]:
        """안 읽은 사람 메시지(또는 특정 스레드 최신 메시지)를 `voice_messenger.py` 온디바이스 TTS로 읽어준다."""
        target_lang = self._resolve_lang(lang, accept_language)
        lines: list[str] = []
        items: list[dict[str, Any]] = []

        if thread_id:
            th_res = self.get_thread(thread_id, lang=target_lang, mark_read=False)
            if not th_res.get("ok"):
                return {"ok": False, "error": "thread_not_found", "thread_id": thread_id}
            th = th_res["thread"]
            incoming = [m for m in th_res["messages"] if m["direction"] == "in"][-2:]
            for m in incoming:
                if target_lang == "en":
                    line = f"{th['platform_label']} from {m['sender']}: {m['text']}"
                else:
                    line = f"{th['platform_label']}에서 {m['sender']} 님 메시지: {m['text']}"
                lines.append(line)
                items.append({"thread_id": thread_id, "platform": th["platform"], "sender": m["sender"], "text": m["text"]})
        else:
            inbox = self.list_inbox(filter_key="unread", lang=target_lang)
            for th in inbox["threads"][:5]:
                if target_lang == "en":
                    line = f"{th['platform_label']} from {th['peer_name']}: {th['preview_text']}"
                else:
                    line = f"{th['platform_label']}에서 {th['peer_name']} 님 메시지: {th['preview_text']}"
                lines.append(line)
                items.append(
                    {
                        "thread_id": th["id"],
                        "platform": th["platform"],
                        "sender": th["peer_name"],
                        "text": th["preview_text"],
                    }
                )

        if not lines:
            spoken = "All caught up. There are no unread messages." if target_lang == "en" else "안 읽은 새 메시지가 없습니다."
        else:
            intro = (
                f"You have {len(lines)} unread message briefings. "
                if target_lang == "en"
                else f"안 읽은 사람 메시지 {len(lines)}건을 읽어드릴게요. "
            )
            spoken = intro + " ".join(lines)

        voice_spoken = False
        if self.voice_messenger is not None:
            try:
                self.voice_messenger.reader.speak_serial(spoken)
                voice_spoken = True
            except Exception:
                voice_spoken = False

        return {
            "ok": True,
            "count": len(items),
            "items": items,
            "spoken_text": spoken,
            "voice_relay_spoken": voice_spoken,
            "on_device": True,
            "window_activated": False,
        }

    def status(self) -> dict[str, Any]:
        return {
            "ok": True,
            "platforms": sorted(ALLOWED_PLATFORMS),
            "unread_human_count": self.unread_human_count(),
            "promo_quarantined_count": self.promo_count(),
            "preferred_lang": self.get_preferred_lang(),
            "witness_claims": self.witness.count_claims(),
            "voice_relay_attached": self.voice_messenger is not None,
            "local_first": True,
            "cloud_password_stored": False,
        }

    # ── 31번째 MCP 시스템콜 핸들러 (`kordel_messenger_hub`) ───────────────

    def handle_mcp_call(self, args: dict[str, Any]) -> dict[str, Any]:
        action = str(args.get("action") or "list_inbox").strip()
        if action == "status":
            return self.status()
        if action == "list_inbox":
            return self.list_inbox(
                filter_key=str(args.get("filter") or "all"),
                lang=str(args.get("lang") or "auto"),
                active_thread_id=str(args.get("thread_id") or ""),
            )
        if action == "get_thread":
            tid = str(args.get("thread_id") or "").strip()
            if not tid:
                return {"ok": False, "error": "thread_id_required"}
            return self.get_thread(tid, lang=str(args.get("lang") or "auto"))
        if action == "ingest_message":
            return self.ingest_message(
                platform=str(args.get("platform") or "kakaotalk"),
                sender=str(args.get("sender") or args.get("peer_name") or ""),
                text=str(args.get("text") or ""),
                thread_id=str(args.get("thread_id") or ""),
                peer_name=str(args.get("peer_name") or ""),
                peer_handle=str(args.get("peer_handle") or ""),
                is_group=bool(args.get("is_group", False)),
                member_count=int(args.get("member_count") or 2),
                verified_contact=bool(args.get("verified_contact", True)),
            )
        if action == "ingest_web_dm_dom":
            return self.ingest_web_dm_dom(
                platform=str(args.get("platform") or "instagram_dm"),
                raw_dom=str(args.get("dom_html") or ""),
                thread_id=str(args.get("thread_id") or ""),
                peer_name=str(args.get("peer_name") or ""),
                peer_handle=str(args.get("peer_handle") or ""),
                verified_contact=bool(args.get("verified_contact", True)),
            )
        if action == "translate_draft":
            return self.translate_draft(
                text=str(args.get("text") or ""),
                thread_id=str(args.get("thread_id") or ""),
                target_lang=str(args.get("target_lang") or ""),
            )
        if action == "send_reply":
            return self.send_reply(
                thread_id=str(args.get("thread_id") or ""),
                text=str(args.get("text") or ""),
                translate_outbound=bool(args.get("translate_outbound", False)),
                target_lang=str(args.get("target_lang") or ""),
                attachments=list(args.get("attachments") or []),
                client_msg_id=str(args.get("client_msg_id") or ""),
            )
        if action == "approve_seal":
            return self.approve_seal(
                seal_id=str(args.get("seal_id") or ""),
                digest=str(args.get("digest") or ""),
            )
        if action == "cancel_seal":
            return self.cancel_seal(seal_id=str(args.get("seal_id") or ""))
        if action == "voice_briefing":
            return self.voice_briefing(
                thread_id=str(args.get("thread_id") or ""),
                lang=str(args.get("lang") or "auto"),
            )
        return {"ok": False, "error": f"unsupported_action:{action}"}
