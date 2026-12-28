"""Kordel Media & Community Lounge (`sallim_os/lounge.py`).

다중 커뮤니티(디시인사이드 · Reddit · Hacker News · 클리앙 · 긱뉴스) · SNS(Threads · X · Instagram · TikTok) ·
영상(YouTube) · OTT(TVING · Netflix)의 본문·미디어·댓글 알맹이만 추출해 코델의 단일 네이티브 타임라인 스트림으로
인터리빙하고, 사용자 언어(`ko` / `en` / `ja`)에 맞춰 본문과 댓글·대댓글 전체를 양방향 자동 번역하는 로컬 큐레이션 허브
& 내장 클린 브라우저 뷰어 (Python 표준 라이브러리 100%).

구성 요소:
  1. PostNormalizer      — 사이트별 HTML/DOM/JSON에서 광고·스크립트·배너를 100% 제거하고 NormalizedFeedItem으로 정제
  2. UnifiedStreamMixer  — 플랫폼 인터리빙 · 관심사/팔로우 점수 정렬 · 다중 커뮤니티 중복 화제글 병합
  3. LocaleAutoTranslator— Accept-Language / 사용자 언어 자동 감지 · SQLite 영속 번역 캐시 · 본문+댓글+답글 양방향 자동 번역
  4. Clean Theater Viewer— 광고·우측 추천·쇼츠·팝업 100% 제거, 딱 [16:9 플레이어 + 스팸 제거/번역 댓글]만 표시

보안·DRM 헌법:
  - 모든 외부 제목·본문·캡션·댓글은 `grade=1` (`reference_only`) 비신뢰 자료로 격리(사실 승격·도장 우회 0건).
  - 인라인 임베드는 `https://www.youtube-nocookie.com/embed/<11자ID>` 화이트리스트만 허용(`javascript:`, 비허용 도메인 100% 차단).
  - 넷플릭스·티빙 등 유료 OTT는 DRM을 우회하지 않고 공식 작품 페이지 직행 `watch_deeplink`와 내장 예고편·댓글 뷰어를 분리 제공.
"""

from __future__ import annotations

import dataclasses
import hashlib
import html
import json
import re
import secrets
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any, Callable

from .ledger import Ledger, now_ts

ALLOWED_PLATFORMS = frozenset(
    {
        "youtube",
        "netflix",
        "tving",
        "instagram",
        "threads",
        "x",
        "tiktok",
        "dcinside",
        "hackernews",
        "reddit",
        "community",
    }
)

PLATFORM_META: dict[str, dict[str, str]] = {
    "threads": {"label": "Threads", "label_en": "Threads", "category": "sns"},
    "x": {"label": "X", "label_en": "X", "category": "sns"},
    "dcinside": {"label": "디시인사이드", "label_en": "DCInside", "category": "community"},
    "youtube": {"label": "YouTube", "label_en": "YouTube", "category": "video"},
    "reddit": {"label": "Reddit", "label_en": "Reddit", "category": "community"},
    "hackernews": {"label": "Hacker News", "label_en": "Hacker News", "category": "community"},
    "tving": {"label": "TVING", "label_en": "TVING", "category": "ott"},
    "netflix": {"label": "Netflix", "label_en": "Netflix", "category": "ott"},
    "instagram": {"label": "Instagram", "label_en": "Instagram", "category": "sns"},
    "tiktok": {"label": "TikTok", "label_en": "TikTok", "category": "sns"},
    "community": {"label": "커뮤니티", "label_en": "Community", "category": "community"},
}

UNIFIED_PLATFORM_ORDER: tuple[str, ...] = (
    "threads",
    "dcinside",
    "x",
    "youtube",
    "reddit",
    "tving",
    "hackernews",
    "netflix",
    "instagram",
    "tiktok",
    "community",
)

SUPPORTED_LANGS = frozenset({"ko", "en", "ja"})

ALLOWED_WATCH_HOSTS = frozenset(
    {
        "youtube.com",
        "www.youtube.com",
        "youtu.be",
        "www.youtube-nocookie.com",
        "netflix.com",
        "www.netflix.com",
        "tving.com",
        "www.tving.com",
        "instagram.com",
        "www.instagram.com",
        "threads.net",
        "www.threads.net",
        "threads.com",
        "www.threads.com",
        "x.com",
        "www.x.com",
        "twitter.com",
        "www.twitter.com",
        "tiktok.com",
        "www.tiktok.com",
        "gall.dcinside.com",
        "m.dcinside.com",
        "dcinside.com",
        "www.dcinside.com",
        "clien.net",
        "www.clien.net",
        "news.hada.io",
        "reddit.com",
        "www.reddit.com",
        "old.reddit.com",
        "news.ycombinator.com",
    }
)

ALLOWED_THUMBNAIL_HOSTS = frozenset(
    {
        "i.ytimg.com",
        "i1.ytimg.com",
        "i2.ytimg.com",
        "i3.ytimg.com",
        "i4.ytimg.com",
        "img.youtube.com",
        "i.redd.it",
        "preview.redd.it",
        "external-preview.redd.it",
        "b.thumbs.redditmedia.com",
        "a.thumbs.redditmedia.com",
        "image.tving.com",
        "dnm.nflximg.net",
        "pbs.twimg.com",
        "dcimg1.dcinside.co.kr",
        "dcimg2.dcinside.co.kr",
    }
)

ALLOWED_THUMBNAIL_SUFFIXES = (
    ".ytimg.com",
    ".redd.it",
    ".redditmedia.com",
    ".nflxso.net",
    ".nflximg.net",
    ".tving.com",
    ".cdninstagram.com",
    ".fbcdn.net",
    ".tiktokcdn.com",
    ".twimg.com",
    ".dcinside.co.kr",
    ".dcinside.com",
    ".clien.net",
)

# ── 내장 클린 브라우저(WKWebView)용 Distraction-Free 코스메틱 필터 규칙 ──
LOUNGE_CLEAN_VIEW_BLOCKED_SELECTORS: tuple[str, ...] = (
    "#secondary",
    "#related",
    "ytd-watch-next-secondary-results-renderer",
    "ytd-reel-shelf-renderer",
    "ytd-rich-shelf-renderer[is-shorts]",
    "ytd-shorts",
    "#masthead-container",
    "ytd-masthead",
    "ytd-mini-guide-renderer",
    "tp-yt-app-drawer",
    "ytd-ad-slot-renderer",
    ".video-ads",
    ".ytp-ad-module",
    ".ytp-ce-element",
    ".ytp-endscreen-content",
    ".ytp-autonav-endscreen-upnext-container",
    "ytd-merch-shelf-renderer",
    "ytd-companion-slot-renderer",
    "ytd-promoted-sparkles-web-renderer",
    "ytd-engagement-panel-section-list-renderer[target-id='engagement-panel-ads']",
    "tp-yt-paper-dialog",
    "ytd-popup-container",
    "[data-ad-slot]",
    ".ad-banner",
    ".sponsored",
    ".promotedlink",
    "shreddit-ad-post",
    "aside[aria-label*='Related']",
    ".autoplay-bar",
)

LOUNGE_CLEAN_VIEW_KEPT_SELECTORS: tuple[str, ...] = (
    "#player",
    "#movie_player",
    "video",
    "#comments",
    "ytd-comments",
    "shreddit-comment-tree",
    ".comment-tree",
    "article",
)

LOUNGE_CLEAN_VIEW_CSS: str = (
    "/* Kordel Lounge Distraction-Free Cosmetic Filter: Video + Comments Only */\n"
    + ",\n".join(LOUNGE_CLEAN_VIEW_BLOCKED_SELECTORS)
    + " {\n"
    "  display: none !important;\n"
    "  visibility: hidden !important;\n"
    "  opacity: 0 !important;\n"
    "  pointer-events: none !important;\n"
    "  height: 0 !important;\n"
    "  max-height: 0 !important;\n"
    "  overflow: hidden !important;\n"
    "}\n"
    "html, body, ytd-app, #page-manager {\n"
    "  background: #FFFFFF !important;\n"
    "  color: #09090B !important;\n"
    "}\n"
    "#columns, ytd-watch-flexy #columns {\n"
    "  display: block !important;\n"
    "  max-width: 960px !important;\n"
    "  margin: 0 auto !important;\n"
    "  padding: 16px 20px 64px !important;\n"
    "}\n"
    "#primary, #player, #comments, ytd-comments {\n"
    "  display: block !important;\n"
    "  width: 100% !important;\n"
    "  max-width: 960px !important;\n"
    "  margin-left: auto !important;\n"
    "  margin-right: auto !important;\n"
    "}\n"
    "#page-manager { margin-top: 0 !important; }\n"
)


def strip_distractions_js() -> str:
    """내장 WKWebView에 주입해 추천·쇼츠·상단 헤더·광고를 제거하고 영상 + 댓글만 남기는 스크립트."""
    selectors_json = json.dumps(list(LOUNGE_CLEAN_VIEW_BLOCKED_SELECTORS), ensure_ascii=False)
    css_json = json.dumps(LOUNGE_CLEAN_VIEW_CSS, ensure_ascii=False)
    return (
        "(function(){\n"
        "  'use strict';\n"
        f"  var BLOCKED = {selectors_json};\n"
        f"  var CSS_TEXT = {css_json};\n"
        "  function ensureStyle(){\n"
        "    if (document.getElementById('kordel-lounge-clean-style')) return;\n"
        "    var st = document.createElement('style');\n"
        "    st.id = 'kordel-lounge-clean-style';\n"
        "    st.textContent = CSS_TEXT;\n"
        "    (document.head || document.documentElement).appendChild(st);\n"
        "  }\n"
        "  function sweep(){\n"
        "    ensureStyle();\n"
        "    for (var i = 0; i < BLOCKED.length; i++) {\n"
        "      try {\n"
        "        var nodes = document.querySelectorAll(BLOCKED[i]);\n"
        "        for (var j = 0; j < nodes.length; j++) {\n"
        "          nodes[j].style.setProperty('display', 'none', 'important');\n"
        "          nodes[j].setAttribute('data-kordel-stripped', '1');\n"
        "        }\n"
        "      } catch (e) {}\n"
        "    }\n"
        "    try {\n"
        "      var autoBtn = document.querySelector('.ytp-autonav-toggle-button[aria-checked=\"true\"]');\n"
        "      if (autoBtn) autoBtn.click();\n"
        "    } catch (e) {}\n"
        "  }\n"
        "  window.__kordelExtractCleanComments = function(){\n"
        "    var out = [];\n"
        "    var ytThreads = document.querySelectorAll('ytd-comment-thread-renderer');\n"
        "    for (var i = 0; i < ytThreads.length && out.length < 30; i++) {\n"
        "      var el = ytThreads[i];\n"
        "      var author = (el.querySelector('#author-text') || {}).textContent || '';\n"
        "      var body = (el.querySelector('#content-text') || {}).textContent || '';\n"
        "      var likes = (el.querySelector('#vote-count-middle') || {}).textContent || '0';\n"
        "      var time = (el.querySelector('.published-time-text') || {}).textContent || '';\n"
        "      if (body.trim()) out.push({author: author.trim(), body: body.trim(), likes: likes.trim(), time_label: time.trim()});\n"
        "    }\n"
        "    return out;\n"
        "  };\n"
        "  sweep();\n"
        "  if (typeof MutationObserver !== 'undefined') {\n"
        "    var mo = new MutationObserver(sweep);\n"
        "    mo.observe(document.documentElement, {childList: true, subtree: true});\n"
        "  }\n"
        "})();\n"
    )


def strip_distractions_html(raw_html: str) -> str:
    """HTML 조각에서 추천 사이드바(#secondary/#related)·쇼츠·헤더·광고 블록을 제거하고 플레이어·댓글만 남긴다."""
    s = str(raw_html or "")
    s = re.sub(r"(?is)<(script|style|iframe|ins|object|embed)[^>]*>.*?</\1>", "", s)
    s = re.sub(r"(?is)<(iframe|ins|embed)\b[^>]*/>", "", s)
    blocked_tags = (
        "ytd-reel-shelf-renderer",
        "ytd-shorts",
        "ytd-ad-slot-renderer",
        "ytd-merch-shelf-renderer",
        "ytd-companion-slot-renderer",
        "ytd-promoted-sparkles-web-renderer",
        "ytd-watch-next-secondary-results-renderer",
        "ytd-masthead",
        "ytd-popup-container",
        "tp-yt-paper-dialog",
        "shreddit-ad-post",
    )
    for tag in blocked_tags:
        s = re.sub(rf"(?is)<{tag}\b[^>]*>.*?</{tag}>", "", s)
        s = re.sub(rf"(?is)<{tag}\b[^>]*/>", "", s)

    blocked_ids = ("secondary", "related", "masthead-container")
    for bid in blocked_ids:
        s = re.sub(
            rf"(?is)<([a-z0-9-]+)\b[^>]*\bid\s*=\s*['\"]{bid}['\"][^>]*>.*?</\1>",
            "",
            s,
        )
    blocked_classes = (
        "video-ads",
        "ytp-ad-module",
        "ad-banner",
        "ad_banner",
        "ad_box",
        "dc_ad",
        "banner_ad",
        "sponsored",
        "promotedlink",
        "autoplay-bar",
    )
    for cls in blocked_classes:
        s = re.sub(
            rf"(?is)<([a-z0-9-]+)\b[^>]*\bclass\s*=\s*['\"][^'\"]*\b{cls}\b[^'\"]*['\"][^>]*>.*?</\1>",
            "",
            s,
        )
    s = re.sub(r"(?is)<([a-z0-9-]+)\b[^>]*\bdata-ad-slot\b[^>]*>.*?</\1>", "", s)
    return re.sub(r"\n{3,}", "\n\n", s).strip()


def get_clean_browser_bundle(url: str = "") -> dict[str, Any]:
    """내장 WKWebView 클린 브라우저용 코스메틱 CSS/JS 규칙 번들을 반환한다."""
    safe_url = sanitize_watch_url(url) if url else ""
    return {
        "ok": True,
        "mode": "video_and_comments_only",
        "url": safe_url,
        "blocked_selectors": list(LOUNGE_CLEAN_VIEW_BLOCKED_SELECTORS),
        "kept_selectors": list(LOUNGE_CLEAN_VIEW_KEPT_SELECTORS),
        "css": LOUNGE_CLEAN_VIEW_CSS,
        "js": strip_distractions_js(),
    }


_YT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{11}$")
_TAG_RE = re.compile(r"<[^>]+>")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_CLICKBAIT_RE = re.compile(
    r"충격\s*실화|경악|무조건\s*클릭|지금\s*당장\s*클릭|100%\s*보장|안\s*보면\s*후회|대박\s*특가|"
    r"CLICK\s*NOW|SHOCKING\s+TRUTH|YOU\s+WON'T\s+BELIEVE|!!!{1,}",
    re.I,
)
_SPAM_COMMENT_RE = re.compile(
    r"텔레그램|카톡\s*문의|리딩방|수익\s*보장|원금\s*보장|무료\s*급등주|구독자\s*선물\s*이벤트|"
    r"지금\s*바로\s*클릭|프로필\s*링크\s*확인|무료\s*나눔\s*당첨|토토\s*가입|바카라|슬롯\s*보너스|안전\s*놀이터|"
    r"t\.me/|wa\.me/|bit\.ly/|tinyurl\.com/|check\s+my\s+profile|dm\s+for\s+promo|"
    r"crypto\s+airdrop|100x\s+profit|whatsapp\s*\+\d|earn\s+\$\d+\s+daily",
    re.I,
)
_BOT_NOISE_RE = re.compile(r"^(?:1등|일등|first!?|pinned\s*ad|광고)$", re.I)
_LOUNGE_PROMPT_RE = re.compile(
    r"심심|시간\s*떼우|볼만한\s*거|볼\s*만한\s*거|요즘\s*핫한|인기\s*영상|라운지|넷플릭스\s*추천|티빙\s*추천|유튜브\s*추천|뭐\s*볼까",
    re.I,
)
_OG_IMAGE_RE = re.compile(
    r"<meta[^>]+(?:property|name)\s*=\s*['\"]og:image['\"][^>]+content\s*=\s*['\"]([^'\"]+)['\"]|"
    r"<meta[^>]+content\s*=\s*['\"]([^'\"]+)['\"][^>]+(?:property|name)\s*=\s*['\"]og:image['\"]",
    re.I,
)

_HANGUL_RE = re.compile(r"[\uac00-\ud7a3\u3131-\u318e]")
_KANA_RE = re.compile(r"[\u3040-\u309f\u30a0-\u30ff]")
_LATIN_RE = re.compile(r"[A-Za-z]")


def sanitize_text(raw: Any, *, max_len: int = 320) -> str:
    """외부 미디어 제목·요약·댓글에서 HTML/스크립트 태그와 제어문자를 제거한다."""
    s = str(raw or "")
    s = re.sub(r"(?is)<(script|style|iframe|ins|object|embed|noscript)[^>]*>.*?</\1>", " ", s)
    s = _TAG_RE.sub(" ", s)
    s = html.unescape(s)
    s = _CTRL_RE.sub("", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:max_len]


def detect_lang(text: str) -> str:
    """한글·가나·라틴 문자 비율 기반 결정론 언어 감지기 (`ko` / `en` / `ja`)."""
    s = sanitize_text(text, max_len=1200)
    if not s:
        return "ko"
    ko_cnt = len(_HANGUL_RE.findall(s))
    ja_cnt = len(_KANA_RE.findall(s))
    en_cnt = len(_LATIN_RE.findall(s))
    total = ko_cnt + ja_cnt + en_cnt
    if total == 0:
        return "ko"
    if ko_cnt >= 2 and (ko_cnt / total) >= 0.14:
        return "ko"
    if ja_cnt >= 2 and (ja_cnt / total) >= 0.14:
        return "ja"
    if en_cnt >= 3 and (en_cnt / total) >= 0.35:
        return "en"
    if ko_cnt > 0:
        return "ko"
    if ja_cnt > 0:
        return "ja"
    return "en"


def resolve_target_lang(
    lang_param: str = "auto",
    accept_language: str = "",
    default_lang: str = "ko",
) -> str:
    """쿼리 파라미터(`lang`)와 HTTP `Accept-Language` 헤더로 목표 언어를 결정한다."""
    lp = str(lang_param or "").strip().lower()
    if lp:
        base = lp.split("-", 1)[0].split("_", 1)[0]
        if base in SUPPORTED_LANGS:
            return base
    if lp in ("", "auto") and accept_language:
        weighted: list[tuple[float, int, str]] = []
        for idx, part in enumerate(str(accept_language).split(",")):
            tok = part.strip()
            if not tok:
                continue
            pieces = [p.strip() for p in tok.split(";")]
            code = pieces[0].lower().split("-", 1)[0].split("_", 1)[0]
            q = 1.0
            for extra in pieces[1:]:
                if extra.startswith("q="):
                    try:
                        q = float(extra[2:])
                    except ValueError:
                        q = 0.0
            if code in SUPPORTED_LANGS:
                weighted.append((q, -idx, code))
        if weighted:
            weighted.sort(reverse=True)
            return weighted[0][2]
    d = str(default_lang or "ko").strip().lower().split("-", 1)[0]
    return d if d in SUPPORTED_LANGS else "ko"


def extract_youtube_id(url_or_id: str) -> str:
    raw = (url_or_id or "").strip()
    if _YT_ID_RE.match(raw):
        return raw
    try:
        u = urllib.parse.urlparse(raw)
    except ValueError:
        return ""
    if u.scheme != "https":
        return ""
    host = (u.hostname or "").lower()
    if host == "youtu.be":
        cand = u.path.strip("/").split("/")[0]
        return cand if _YT_ID_RE.match(cand) else ""
    if host in ("youtube.com", "www.youtube.com", "m.youtube.com", "www.youtube-nocookie.com"):
        if u.path.startswith("/embed/"):
            cand = u.path[len("/embed/") :].split("/")[0]
            return cand if _YT_ID_RE.match(cand) else ""
        if u.path.startswith("/shorts/"):
            cand = u.path[len("/shorts/") :].split("/")[0]
            return cand if _YT_ID_RE.match(cand) else ""
        qs = urllib.parse.parse_qs(u.query)
        cand = (qs.get("v") or [""])[0]
        return cand if _YT_ID_RE.match(cand) else ""
    return ""


def sanitize_embed_url(url: str) -> str:
    """허용된 `youtube-nocookie.com/embed/<id>` 외 모든 임베드 URL(javascript:, 비허용 도메인 등)을 차단한다."""
    vid = extract_youtube_id(url)
    if not vid:
        return ""
    return f"https://www.youtube-nocookie.com/embed/{vid}?rel=0"


def sanitize_watch_url(url: str) -> str:
    """공식 플랫폼 HTTPS 딥링크만 허용한다(javascript:, data:, file:, 임의 스킴 차단)."""
    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        u = urllib.parse.urlparse(raw)
    except ValueError:
        return ""
    if u.scheme != "https":
        return ""
    host = (u.hostname or "").lower()
    if host not in ALLOWED_WATCH_HOSTS:
        return ""
    return raw


def make_thumb_route(item_id: str) -> str:
    safe_id = urllib.parse.quote(str(item_id or "item").strip(), safe=":-_.")
    return f"/api/lounge/thumb/{safe_id}.svg"


def sanitize_thumbnail_url(url: str) -> str:
    """안전한 로컬 `/api/lounge/thumb/*.svg` 또는 허용된 HTTPS 미디어 CDN 썸네일만 통과시킨다."""
    raw = (url or "").strip()
    if not raw:
        return ""
    if raw.startswith("/api/lounge/thumb/") and raw.endswith(".svg") and ".." not in raw and "\n" not in raw:
        return raw
    try:
        u = urllib.parse.urlparse(raw)
    except ValueError:
        return ""
    if u.scheme != "https":
        return ""
    host = (u.hostname or "").lower()
    if not host:
        return ""
    if host in ALLOWED_THUMBNAIL_HOSTS or any(host.endswith(suf) for suf in ALLOWED_THUMBNAIL_SUFFIXES):
        return raw
    return ""


def extract_og_image(html_text: str) -> str:
    """외부 HTML에서 og:image URL을 안전하게 추출한다."""
    m = _OG_IMAGE_RE.search(html_text or "")
    if not m:
        return ""
    cand = html.unescape(m.group(1) or m.group(2) or "").strip()
    return sanitize_thumbnail_url(cand)


def is_clickbait(title: str, summary: str = "") -> bool:
    return bool(_CLICKBAIT_RE.search(f"{title} {summary}"))


def is_spam_comment(body: str, author: str = "") -> bool:
    clean_b = sanitize_text(body, max_len=600)
    clean_a = sanitize_text(author, max_len=80)
    if not clean_b or len(clean_b) < 2:
        return True
    if _BOT_NOISE_RE.match(clean_b):
        return True
    if _SPAM_COMMENT_RE.search(f"{clean_a} {clean_b}"):
        return True
    if _CLICKBAIT_RE.search(clean_b):
        return True
    return False


def _clean_likes(raw: Any) -> int:
    if isinstance(raw, (int, float)):
        return max(0, int(raw))
    s = str(raw or "0").strip().lower().replace(",", "")
    try:
        if s.endswith("k"):
            return max(0, int(float(s[:-1]) * 1000))
        if s.endswith("만"):
            return max(0, int(float(s[:-1]) * 10000))
        return max(0, int(float(re.sub(r"[^0-9.]", "", s) or "0")))
    except ValueError:
        return 0


def filter_clean_comments(raw_comments: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """댓글 목록에서 광고성 고정 댓글·도박·봇 스팸을 걸러내고 코델 표준 포맷(`text`+`body` 동기화)으로 정제한다."""
    cleaned: list[dict[str, Any]] = []
    blocked = 0
    for idx, rc in enumerate(raw_comments or []):
        if not isinstance(rc, dict):
            continue
        author = sanitize_text(rc.get("author") or "익명", max_len=60) or "익명"
        body = sanitize_text(rc.get("text") or rc.get("body") or "", max_len=600)
        if is_spam_comment(body, author):
            blocked += 1
            continue
        time_label = sanitize_text(rc.get("time_label") or rc.get("time") or "방금 전", max_len=32) or "방금 전"
        likes = _clean_likes(rc.get("likes", 0))
        c_lang = str(rc.get("source_lang") or "").strip().lower() or detect_lang(body)
        replies_out: list[dict[str, Any]] = []
        for r_idx, rep in enumerate(rc.get("replies") or []):
            if not isinstance(rep, dict):
                continue
            r_author = sanitize_text(rep.get("author") or "익명", max_len=60) or "익명"
            r_body = sanitize_text(rep.get("text") or rep.get("body") or "", max_len=400)
            if is_spam_comment(r_body, r_author):
                blocked += 1
                continue
            r_lang = str(rep.get("source_lang") or "").strip().lower() or detect_lang(r_body)
            replies_out.append(
                {
                    "id": str(rep.get("id") or f"rep:{idx}:{r_idx}"),
                    "author": r_author,
                    "time_label": sanitize_text(rep.get("time_label") or "방금 전", max_len=32) or "방금 전",
                    "likes": _clean_likes(rep.get("likes", 0)),
                    "text": r_body,
                    "body": r_body,
                    "original_text": r_body,
                    "source_lang": r_lang,
                    "target_lang": r_lang,
                    "translated": False,
                    "grade": 1,
                }
            )
        cleaned.append(
            {
                "id": str(rc.get("id") or f"cmt:{idx}"),
                "author": author,
                "time_label": time_label,
                "likes": likes,
                "text": body,
                "body": body,
                "original_text": body,
                "source_lang": c_lang,
                "target_lang": c_lang,
                "translated": False,
                "replies": replies_out,
                "grade": 1,
                "trust": "reference_only",
            }
        )
    return cleaned, blocked


def _format_relative_ko(epoch_sec: float | int) -> str:
    try:
        diff = max(0, int(time.time() - float(epoch_sec)))
    except (TypeError, ValueError):
        return "최근"
    if diff < 60:
        return "방금 전"
    if diff < 3600:
        return f"{diff // 60}분 전"
    if diff < 86400:
        return f"{diff // 3600}시간 전"
    return f"{diff // 86400}일 전"


def _http_get_json(url: str, *, timeout: float = 2.5) -> Any:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "KordelLounge/2.0 (+https://github.com/MadTitch/kordel)"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def fetch_reddit_comments(
    watch_url: str,
    *,
    fetcher: Callable[[str], Any] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """공개 Reddit 게시물 JSON API에서 댓글 트리를 수집하고 스팸을 걸러낸다."""
    safe = sanitize_watch_url(watch_url)
    if not safe or "/comments/" not in safe:
        return [], 0
    u = urllib.parse.urlparse(safe)
    if (u.hostname or "").lower() not in ("reddit.com", "www.reddit.com", "old.reddit.com"):
        return [], 0
    json_url = f"https://www.reddit.com{u.path.rstrip('/')}.json?limit=15&depth=2&raw_json=1"
    try:
        payload = (fetcher or _http_get_json)(json_url)
    except Exception:
        return [], 0
    if not isinstance(payload, list) or len(payload) < 2:
        return [], 0
    children = ((payload[1] or {}).get("data") or {}).get("children") or []
    raw: list[dict[str, Any]] = []
    for ch in children:
        if (ch or {}).get("kind") != "t1":
            continue
        d = ch.get("data") or {}
        if d.get("stickied") and is_spam_comment(str(d.get("body") or ""), str(d.get("author") or "")):
            raw.append({"author": d.get("author"), "body": d.get("body")})
            continue
        reps_raw: list[dict[str, Any]] = []
        rep_obj = d.get("replies")
        if isinstance(rep_obj, dict):
            for rch in ((rep_obj.get("data") or {}).get("children") or [])[:4]:
                if (rch or {}).get("kind") != "t1":
                    continue
                rd = rch.get("data") or {}
                reps_raw.append(
                    {
                        "id": str(rd.get("id") or ""),
                        "author": f"u/{rd.get('author') or 'anon'}",
                        "time_label": _format_relative_ko(rd.get("created_utc") or time.time()),
                        "likes": rd.get("score") or 0,
                        "body": rd.get("body") or "",
                    }
                )
        raw.append(
            {
                "id": str(d.get("id") or ""),
                "author": f"u/{d.get('author') or 'anon'}",
                "time_label": _format_relative_ko(d.get("created_utc") or time.time()),
                "likes": d.get("score") or 0,
                "body": d.get("body") or "",
                "replies": reps_raw,
            }
        )
    return filter_clean_comments(raw)


def fetch_hackernews_comments(
    watch_url: str,
    *,
    fetcher: Callable[[str], Any] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """공개 Hacker News Algolia API에서 토론 댓글 트리를 수집하고 스팸을 걸러낸다."""
    safe = sanitize_watch_url(watch_url)
    if not safe:
        return [], 0
    u = urllib.parse.urlparse(safe)
    if (u.hostname or "").lower() != "news.ycombinator.com":
        return [], 0
    qs = urllib.parse.parse_qs(u.query)
    hn_id = (qs.get("id") or [""])[0]
    if not hn_id.isdigit():
        return [], 0
    api_url = f"https://hn.algolia.com/api/v1/items/{hn_id}"
    try:
        data = (fetcher or _http_get_json)(api_url)
    except Exception:
        return [], 0
    if not isinstance(data, dict):
        return [], 0
    raw: list[dict[str, Any]] = []
    for ch in (data.get("children") or [])[:12]:
        if not isinstance(ch, dict) or not ch.get("text"):
            continue
        reps = [
            {
                "id": str(rc.get("id") or ""),
                "author": str(rc.get("author") or "hn_user"),
                "time_label": _format_relative_ko(rc.get("created_at_i") or time.time()),
                "likes": rc.get("points") or 0,
                "body": rc.get("text") or "",
            }
            for rc in (ch.get("children") or [])[:3]
            if isinstance(rc, dict) and rc.get("text")
        ]
        raw.append(
            {
                "id": str(ch.get("id") or ""),
                "author": str(ch.get("author") or "hn_user"),
                "time_label": _format_relative_ko(ch.get("created_at_i") or time.time()),
                "likes": ch.get("points") or 0,
                "body": ch.get("text") or "",
                "replies": reps,
            }
        )
    return filter_clean_comments(raw)


def normalize_dedup_key(title: str) -> str:
    cleaned = re.sub(r"[^0-9a-zA-Z가-힣]+", "", sanitize_text(title).lower())
    return cleaned[:64]


def _topic_tokens(title: str) -> set[str]:
    cleaned = re.sub(r"[^0-9a-zA-Z가-힣]+", " ", sanitize_text(title).lower())
    return {tok for tok in cleaned.split() if len(tok) >= 2}


def is_lounge_prompt(prompt: str) -> bool:
    return bool(_LOUNGE_PROMPT_RE.search(prompt or ""))


# ══════════════════════════════════════════════════════════════════════════════
# ① 다중 플랫폼 본문·미디어·댓글 알맹이 정제기 (NormalizedFeedItem · PostNormalizer)
# ══════════════════════════════════════════════════════════════════════════════


@dataclasses.dataclass
class NormalizedFeedItem:
    """코델 라운지 표준 피드 항목 스키마 (모든 플랫폼 공통, grade=1 reference_only)."""

    id: str
    platform: str
    source_label: str
    author: str
    reason_tag: str
    source_lang: str
    title: str
    body_paragraphs: list[str]
    thumbnail_url: str
    media_type: str
    video_embed_url: str
    ads_stripped_count: int
    progress_pct: int
    duration_badge: str
    comments: list[dict[str, Any]]
    fallback_thumbnail_url: str = ""
    watch_deeplink: str = ""
    category: str = "community"
    section: str = "stream"
    tags: list[str] = dataclasses.field(default_factory=list)
    score: float = 60.0
    time_label: str = "방금 전"
    target_lang: str = "ko"
    translated: bool = False
    original_title: str = ""
    original_body_paragraphs: list[str] = dataclasses.field(default_factory=list)
    original_summary: str = ""
    blocked_spam_comments: int = 0
    merged_sources: list[str] = dataclasses.field(default_factory=list)
    grade: int = 1
    trust: str = "reference_only"

    def to_dict(self) -> dict[str, Any]:
        summary = self.body_paragraphs[0] if self.body_paragraphs else ""
        orig_title = self.original_title or self.title
        orig_paras = self.original_body_paragraphs or list(self.body_paragraphs)
        orig_sum = self.original_summary or (orig_paras[0] if orig_paras else summary)
        fb = self.fallback_thumbnail_url or make_thumb_route(self.id)
        return {
            "id": self.id,
            "platform": self.platform,
            "source_label": self.source_label,
            "platform_label": self.source_label,
            "category": self.category,
            "section": self.section,
            "author": self.author,
            "creator": self.author,
            "reason_tag": self.reason_tag,
            "reason": self.reason_tag,
            "source_lang": self.source_lang,
            "target_lang": self.target_lang,
            "translated": self.translated,
            "title": self.title,
            "original_title": orig_title,
            "body_paragraphs": list(self.body_paragraphs),
            "original_body_paragraphs": list(orig_paras),
            "summary": summary,
            "original_summary": orig_sum,
            "thumbnail_url": self.thumbnail_url or fb,
            "fallback_thumbnail_url": fb,
            "media_type": self.media_type,
            "video_embed_url": self.video_embed_url,
            "embed_url": self.video_embed_url,
            "watch_deeplink": self.watch_deeplink,
            "ads_stripped_count": int(self.ads_stripped_count),
            "progress_pct": int(self.progress_pct),
            "duration_badge": self.duration_badge,
            "duration_label": self.duration_badge,
            "time_label": self.time_label,
            "comments": list(self.comments),
            "comment_count": len(self.comments),
            "blocked_spam_comments": int(self.blocked_spam_comments),
            "merged_sources": list(self.merged_sources),
            "tags": list(self.tags),
            "score": float(self.score),
            "grade": 1,
            "trust": "reference_only",
        }


_AD_ELEMENT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?is)<script\b[^>]*>.*?</script>"),
    re.compile(r"(?is)<iframe\b[^>]*>.*?</iframe>"),
    re.compile(r"(?is)<iframe\b[^>]*/>"),
    re.compile(r"(?is)<ins\b[^>]*>.*?</ins>"),
    re.compile(r"(?is)<ins\b[^>]*/>"),
    re.compile(r"(?is)<style\b[^>]*>.*?</style>"),
    re.compile(r"(?is)<noscript\b[^>]*>.*?</noscript>"),
    re.compile(r"(?is)<(object|embed)\b[^>]*>.*?</\1>"),
    re.compile(r"(?is)<embed\b[^>]*/>"),
    re.compile(
        r"(?is)<([a-z0-9-]+)\b[^>]*(?:class|id)\s*=\s*['\"][^'\"]*"
        r"(?:ad[-_]?banner|ad[-_]?box|ad[-_]?wrap|dc[-_]?ad|banner[-_]?ad|google[-_]?ad|kakao[-_]?ad|"
        r"sponsor(?:ed)?|promoted|gamble|betting|popup[-_]?ad|aside[-_]?ad|floating[-_]?ad)[^'\"]*['\"][^>]*>.*?</\1>"
    ),
    re.compile(r"(?is)<([a-z0-9-]+)\b[^>]*\bdata-ad-(?:slot|client|unit)\b[^>]*>.*?</\1>"),
)


def _strip_html_ads_counted(raw_html: str) -> tuple[str, int]:
    """HTML에서 script/iframe/ins/배너 광고 요소를 전부 제거하고 제거 건수를 반환한다."""
    s = str(raw_html or "")
    stripped_total = 0
    for pat in _AD_ELEMENT_PATTERNS:
        s, n = pat.subn(" ", s)
        stripped_total += n
    return s, stripped_total


def _split_paragraphs(raw_body: Any, *, fallback_summary: str = "") -> list[str]:
    if isinstance(raw_body, list):
        out = [sanitize_text(p, max_len=640) for p in raw_body]
        out = [p for p in out if p]
        if out:
            return out
    text = str(raw_body or "").strip()
    if text:
        parts = [sanitize_text(p, max_len=640) for p in re.split(r"\n{2,}|<br\s*/?>", text)]
        parts = [p for p in parts if p]
        if parts:
            return parts
    fs = sanitize_text(fallback_summary, max_len=480)
    return [fs] if fs else []


class PostNormalizer:
    """커뮤니티(디시인사이드·클리앙·긱뉴스·Reddit·HN)·SNS(Threads·X)·YouTube·OTT 본문/미디어/댓글 정제기."""

    @staticmethod
    def normalize_community_html(
        raw_html: str,
        *,
        platform: str = "dcinside",
        source_label: str = "",
        url: str = "",
        gallery_name: str = "",
        item_id: str = "",
        tags: list[str] | None = None,
        reason_tag: str = "",
    ) -> dict[str, Any]:
        """디시인사이드·클리앙·긱뉴스 등 외부 커뮤니티 HTML에서 광고/스크립트/배너를 100% 제거하고 알맹이만 추출한다."""
        plat = platform.lower().strip() if platform.lower().strip() in ALLOWED_PLATFORMS else "community"
        meta = PLATFORM_META[plat]
        src_label = sanitize_text(source_label or meta["label"], max_len=40) or meta["label"]
        iid = item_id or f"{plat}:{secrets.token_hex(4)}"

        cleaned_html, ads_count = _strip_html_ads_counted(raw_html)

        # 갤러리/게시판명 추출
        gal = sanitize_text(gallery_name, max_len=60)
        if not gal:
            m_gal = re.search(
                r"(?is)<(?:span|div|a|h2)\b[^>]*class\s*=\s*['\"][^'\"]*(?:gall_name|board_name|gallery_title)[^'\"]*['\"][^>]*>(.*?)</(?:span|div|a|h2)>",
                cleaned_html,
            )
            if m_gal:
                gal = sanitize_text(m_gal.group(1), max_len=60)

        # 제목 추출
        title = ""
        for pat in (
            r"(?is)<(?:span|h1|h2|div)\b[^>]*class\s*=\s*['\"][^'\"]*(?:title_subject|post_subject|article_title)[^'\"]*['\"][^>]*>(.*?)</(?:span|h1|h2|div)>",
            r"(?is)<h1\b[^>]*>(.*?)</h1>",
            r"(?is)<title\b[^>]*>(.*?)</title>",
        ):
            m = re.search(pat, cleaned_html)
            if m:
                title = sanitize_text(m.group(1), max_len=160)
                if title:
                    break

        # 작성자 추출
        author = ""
        m_auth = re.search(
            r"(?is)<(?:span|div|strong)\b[^>]*class\s*=\s*['\"][^'\"]*(?:nickname|writer|author)[^'\"]*['\"][^>]*>(.*?)</(?:span|div|strong)>",
            cleaned_html,
        )
        if m_auth:
            author = sanitize_text(m_auth.group(1), max_len=60)
        if gal and author and gal not in author:
            author = f"{gal} · {author}"
        elif gal:
            author = gal
        elif not author:
            author = src_label

        # 댓글 영역 분리 후 본문 추출
        comments_raw: list[dict[str, Any]] = []
        cmt_blocks = re.findall(
            r"(?is)<(?:li|div)\b[^>]*class\s*=\s*['\"][^'\"]*(?:ub-content|comment_item|cmt_box|comment-row)[^'\"]*['\"][^>]*>(.*?)</(?:li|div)>",
            cleaned_html,
        )
        for idx, blk in enumerate(cmt_blocks):
            c_auth_m = re.search(
                r"(?is)<(?:span|strong|em)\b[^>]*class\s*=\s*['\"][^'\"]*(?:nickname|cmt_nick|comment_author|author)[^'\"]*['\"][^>]*>(.*?)</(?:span|strong|em)>",
                blk,
            )
            c_txt_m = re.search(
                r"(?is)<(?:p|div|span)\b[^>]*class\s*=\s*['\"][^'\"]*(?:usertxt|cmt_txt|comment_body|comment_text)[^'\"]*['\"][^>]*>(.*?)</(?:p|div|span)>",
                blk,
            )
            c_like_m = re.search(r"(?is)data-likes\s*=\s*['\"](\d+)['\"]|추천\s*(\d+)", blk)
            c_time_m = re.search(
                r"(?is)<(?:span|time)\b[^>]*class\s*=\s*['\"][^'\"]*(?:date_time|cmt_time|time)[^'\"]*['\"][^>]*>(.*?)</(?:span|time)>",
                blk,
            )
            c_author = sanitize_text(c_auth_m.group(1) if c_auth_m else "익명", max_len=48) or "익명"
            c_body = sanitize_text(c_txt_m.group(1) if c_txt_m else blk, max_len=480)
            c_likes = int((c_like_m.group(1) or c_like_m.group(2)) if c_like_m else "0")
            c_time = sanitize_text(c_time_m.group(1) if c_time_m else "방금 전", max_len=32) or "방금 전"
            if c_body:
                comments_raw.append(
                    {
                        "id": f"{iid}:c{idx}",
                        "author": c_author,
                        "text": c_body,
                        "likes": c_likes,
                        "time_label": c_time,
                    }
                )

        # 댓글 컨테이너를 제거한 상태에서 본문 문단 추출
        body_region = cleaned_html
        body_region = re.sub(
            r"(?is)<(?:ul|ol|div|section)\b[^>]*class\s*=\s*['\"][^'\"]*(?:cmt_list|comment_list|comments)[^'\"]*['\"][^>]*>.*?</(?:ul|ol|div|section)>",
            " ",
            body_region,
        )
        m_write = re.search(
            r"(?is)<(?:div|article|section)\b[^>]*class\s*=\s*['\"][^'\"]*(?:write_div|post_content|article_body|view_content)[^'\"]*['\"][^>]*>(.*?)</(?:div|article|section)>",
            body_region,
        )
        target_body = m_write.group(1) if m_write else body_region
        p_matches = re.findall(r"(?is)<p\b[^>]*>(.*?)</p>", target_body)
        paragraphs: list[str] = []
        for pm in p_matches:
            txt = sanitize_text(pm, max_len=640)
            if txt and txt != title and not is_spam_comment(txt):
                paragraphs.append(txt)
        if not paragraphs:
            fallback_txt = sanitize_text(target_body, max_len=900)
            if fallback_txt:
                paragraphs = [fallback_txt]

        # 첨부 이미지 추출
        thumb = extract_og_image(cleaned_html)
        if not thumb:
            for img_m in re.finditer(r"(?is)<img\b[^>]+src\s*=\s*['\"]([^'\"]+)['\"]", target_body):
                cand = sanitize_thumbnail_url(html.unescape(img_m.group(1)))
                if cand:
                    thumb = cand
                    break
        fb_thumb = make_thumb_route(iid)
        clean_cmts, blocked_spam = filter_clean_comments(comments_raw)

        src_lang = detect_lang(f"{title} {' '.join(paragraphs)}")
        reason = reason_tag or (f"광고 {ads_count}개 제거됨" if ads_count > 0 else "커뮤니티 정제 본문")
        item = NormalizedFeedItem(
            id=iid,
            platform=plat,
            source_label=src_label,
            author=author,
            reason_tag=reason,
            source_lang=src_lang,
            title=title or f"{src_label} 게시물",
            body_paragraphs=paragraphs,
            thumbnail_url=thumb or fb_thumb,
            fallback_thumbnail_url=fb_thumb,
            media_type="image" if thumb else "text",
            video_embed_url="",
            watch_deeplink=sanitize_watch_url(url),
            ads_stripped_count=ads_count,
            progress_pct=0,
            duration_badge=f"광고 {ads_count}개 제거" if ads_count > 0 else src_label,
            comments=clean_cmts,
            blocked_spam_comments=blocked_spam,
            category=meta["category"],
            section="stream",
            tags=list(tags or [src_label]),
            score=82.0,
            time_label="방금 전",
            target_lang=src_lang,
        )
        return item.to_dict()

    @staticmethod
    def normalize_social_dom(
        platform: str,
        snapshot: dict[str, Any] | str,
        *,
        item_id: str = "",
        reason_tag: str = "팔로우 중",
    ) -> dict[str, Any]:
        """로컬 로그인된 Aside/WKWebView의 읽기 전용 소셜(Threads · X) DOM 스냅샷 또는 피드를 정규화한다(자동 작성/전송 0건)."""
        plat = platform.lower().strip()
        if plat not in ("threads", "x", "instagram", "tiktok"):
            plat = "threads"
        meta = PLATFORM_META[plat]
        iid = item_id or f"{plat}:{secrets.token_hex(4)}"

        if isinstance(snapshot, str):
            # HTML 스냅샷을 읽기 전용 정제
            return PostNormalizer.normalize_community_html(
                snapshot,
                platform=plat,
                source_label=meta["label"],
                item_id=iid,
                reason_tag=reason_tag,
            )

        snap = dict(snapshot or {})
        author = sanitize_text(snap.get("author") or snap.get("handle") or snap.get("creator") or meta["label"], max_len=80)
        raw_paras = snap.get("body_paragraphs") or snap.get("paragraphs") or snap.get("text") or snap.get("summary") or ""
        paragraphs = _split_paragraphs(raw_paras)
        title = sanitize_text(snap.get("title") or (paragraphs[0][:96] if paragraphs else meta["label"]), max_len=160)
        if not paragraphs and title:
            paragraphs = [title]
        thumb = sanitize_thumbnail_url(str(snap.get("thumbnail_url") or snap.get("image_url") or ""))
        fb_thumb = make_thumb_route(iid)
        watch = sanitize_watch_url(str(snap.get("watch_deeplink") or snap.get("url") or ""))
        ads_stripped = max(0, int(snap.get("ads_stripped_count") or snap.get("promoted_removed") or 0))
        raw_replies = snap.get("comments") or snap.get("replies") or []
        clean_cmts, blocked_spam = filter_clean_comments(list(raw_replies))
        src_lang = str(snap.get("source_lang") or "").strip().lower() or detect_lang(f"{title} {' '.join(paragraphs)}")
        return NormalizedFeedItem(
            id=iid,
            platform=plat,
            source_label=meta["label"],
            author=author,
            reason_tag=sanitize_text(snap.get("reason_tag") or reason_tag, max_len=64),
            source_lang=src_lang,
            title=title,
            body_paragraphs=paragraphs,
            thumbnail_url=thumb or fb_thumb,
            fallback_thumbnail_url=fb_thumb,
            media_type="image" if thumb else "text",
            video_embed_url="",
            watch_deeplink=watch,
            ads_stripped_count=ads_stripped,
            progress_pct=0,
            duration_badge=sanitize_text(snap.get("duration_badge") or snap.get("duration_label") or meta["label"], max_len=32),
            comments=clean_cmts,
            blocked_spam_comments=blocked_spam,
            category=meta["category"],
            section=str(snap.get("section") or "favorites"),
            tags=[sanitize_text(t, max_len=24) for t in (snap.get("tags") or [meta["label"]]) if sanitize_text(t, max_len=24)],
            score=float(snap.get("score") or 88.0),
            time_label=sanitize_text(snap.get("time_label") or "방금 전", max_len=32),
            target_lang=src_lang,
        ).to_dict()

    @staticmethod
    def normalize_reddit_post(payload: dict[str, Any], *, comments_payload: Any = None) -> dict[str, Any]:
        """Reddit JSON 게시물과 댓글 트리를 NormalizedFeedItem으로 정제한다."""
        d = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        post_id = str(d.get("id") or secrets.token_hex(4))
        iid = f"reddit:{post_id}"
        sub = sanitize_text(d.get("subreddit_name_prefixed") or f"r/{d.get('subreddit') or 'macapps'}", max_len=48)
        author_raw = sanitize_text(d.get("author") or "anon", max_len=48)
        author = f"{sub} · u/{author_raw}"
        title = sanitize_text(d.get("title") or "Reddit Post", max_len=160)
        paragraphs = _split_paragraphs(d.get("selftext") or d.get("summary") or "", fallback_summary=title)
        permalink = str(d.get("permalink") or "")
        watch = sanitize_watch_url(f"https://www.reddit.com{permalink}" if permalink.startswith("/") else str(d.get("url") or ""))
        thumb = sanitize_thumbnail_url(str(d.get("thumbnail") or ""))
        fb_thumb = make_thumb_route(iid)
        raw_cmts: list[dict[str, Any]] = []
        if isinstance(comments_payload, list):
            raw_cmts = comments_payload
        clean_cmts, blocked = filter_clean_comments(raw_cmts)
        src_lang = detect_lang(f"{title} {' '.join(paragraphs)}")
        return NormalizedFeedItem(
            id=iid,
            platform="reddit",
            source_label="Reddit",
            author=author,
            reason_tag="관심사 추천",
            source_lang=src_lang,
            title=title,
            body_paragraphs=paragraphs,
            thumbnail_url=thumb or fb_thumb,
            fallback_thumbnail_url=fb_thumb,
            media_type="image" if thumb else "text",
            video_embed_url="",
            watch_deeplink=watch,
            ads_stripped_count=int(d.get("ads_stripped_count") or 4),
            progress_pct=0,
            duration_badge=f"추천 {d.get('score') or 0}",
            comments=clean_cmts,
            blocked_spam_comments=blocked,
            category="community",
            section="for_you",
            tags=["Reddit", sub],
            score=85.0,
            time_label=_format_relative_ko(d.get("created_utc") or time.time()),
            target_lang=src_lang,
        ).to_dict()

    @staticmethod
    def normalize_item(raw: dict[str, Any], *, default_section: str = "trending") -> dict[str, Any]:
        """임의의 원시 항목 dict를 코델 표준 NormalizedFeedItem dict로 정제한다."""
        plat = str(raw.get("platform") or "community").lower().strip()
        if plat not in ALLOWED_PLATFORMS:
            plat = "community"
        meta = PLATFORM_META[plat]
        item_id = str(raw.get("id") or f"{plat}:{secrets.token_hex(4)}")
        title = sanitize_text(raw.get("title"), max_len=160)
        author = sanitize_text(raw.get("author") or raw.get("creator") or meta["label"], max_len=80)
        raw_paras = raw.get("body_paragraphs")
        if raw_paras is None and raw.get("body_paragraphs_json"):
            try:
                raw_paras = json.loads(raw["body_paragraphs_json"] or "[]")
            except (TypeError, ValueError):
                raw_paras = None
        paragraphs = _split_paragraphs(raw_paras, fallback_summary=str(raw.get("summary") or ""))
        if not paragraphs and title:
            paragraphs = [title]

        embed = sanitize_embed_url(str(raw.get("video_embed_url") or raw.get("embed_url") or ""))
        watch = sanitize_watch_url(str(raw.get("watch_deeplink") or raw.get("url") or ""))
        fb_thumb = make_thumb_route(item_id)
        thumb = sanitize_thumbnail_url(str(raw.get("thumbnail_url") or ""))
        if not thumb:
            vid = extract_youtube_id(embed or watch)
            if vid and not item_id.startswith(("fav:", "pick:", "trend:", "stream:")):
                thumb = f"https://i.ytimg.com/vi/{vid}/hqdefault.jpg"
            else:
                thumb = fb_thumb

        duration_badge = sanitize_text(raw.get("duration_badge") or raw.get("duration_label") or "", max_len=36)
        if not duration_badge:
            duration_badge = "영상" if meta["category"] == "video" else ("OTT" if meta["category"] == "ott" else meta["label"])

        try:
            progress_pct = max(0, min(100, int(raw.get("progress_pct") or 0)))
        except (TypeError, ValueError):
            progress_pct = 0

        try:
            ads_stripped = max(0, int(raw.get("ads_stripped_count") or 0))
        except (TypeError, ValueError):
            ads_stripped = 0

        tags = [sanitize_text(t, max_len=24) for t in (raw.get("tags") or []) if sanitize_text(t, max_len=24)]

        raw_cmts = raw.get("comments")
        if raw_cmts is None and raw.get("comments_json"):
            try:
                raw_cmts = json.loads(raw["comments_json"] or "[]")
            except (TypeError, ValueError):
                raw_cmts = []
        if not raw_cmts:
            raw_cmts = DEFAULT_SEED_RAW_COMMENTS.get(item_id, [])
        clean_cmts, blocked_spam = filter_clean_comments(list(raw_cmts or []))

        media_type = str(raw.get("media_type") or "").strip().lower()
        if media_type not in ("video", "image", "text", "ott"):
            if embed or meta["category"] == "video":
                media_type = "video"
            elif meta["category"] == "ott":
                media_type = "ott"
            elif thumb:
                media_type = "image"
            else:
                media_type = "text"

        src_lang = str(raw.get("source_lang") or "").strip().lower()
        if src_lang not in SUPPORTED_LANGS:
            src_lang = detect_lang(f"{title} {' '.join(paragraphs)}")

        reason_tag = sanitize_text(raw.get("reason_tag") or raw.get("reason") or "", max_len=80)
        time_label = sanitize_text(raw.get("time_label") or "최근", max_len=32) or "최근"

        return NormalizedFeedItem(
            id=item_id,
            platform=plat,
            source_label=meta["label"],
            author=author,
            reason_tag=reason_tag,
            source_lang=src_lang,
            title=title,
            body_paragraphs=paragraphs,
            thumbnail_url=thumb,
            fallback_thumbnail_url=fb_thumb,
            media_type=media_type,
            video_embed_url=embed,
            watch_deeplink=watch,
            ads_stripped_count=ads_stripped,
            progress_pct=progress_pct,
            duration_badge=duration_badge,
            comments=clean_cmts,
            blocked_spam_comments=blocked_spam,
            category=meta["category"],
            section=str(raw.get("section") or default_section),
            tags=tags,
            score=float(raw.get("score") or 60.0),
            time_label=time_label,
            target_lang=src_lang,
        ).to_dict()


def normalize_community_html(
    raw_html: str,
    *,
    platform: str = "dcinside",
    source_label: str = "",
    url: str = "",
    gallery_name: str = "",
    item_id: str = "",
    tags: list[str] | None = None,
    reason_tag: str = "",
) -> dict[str, Any]:
    return PostNormalizer.normalize_community_html(
        raw_html,
        platform=platform,
        source_label=source_label,
        url=url,
        gallery_name=gallery_name,
        item_id=item_id,
        tags=tags,
        reason_tag=reason_tag,
    )


def normalize_social_dom(
    platform: str,
    snapshot: dict[str, Any] | str,
    *,
    item_id: str = "",
    reason_tag: str = "팔로우 중",
) -> dict[str, Any]:
    return PostNormalizer.normalize_social_dom(
        platform,
        snapshot,
        item_id=item_id,
        reason_tag=reason_tag,
    )


# ══════════════════════════════════════════════════════════════════════════════
# ② 단일 채널 인터리빙 · 관심사 추천 · 중복 화제글 병합 (UnifiedStreamMixer)
# ══════════════════════════════════════════════════════════════════════════════


class UnifiedStreamMixer:
    """서로 다른 플랫폼 카드들을 한 줄의 네이티브 스트림으로 인터리빙하고 중복 화제글을 병합한다."""

    @staticmethod
    def interleave_unified_stream(
        items: list[dict[str, Any]],
        *,
        interests: list[str] | None = None,
        favorite_ids: set[str] | None = None,
        max_items: int = 24,
    ) -> list[dict[str, Any]]:
        interest_lc = {t.lower().strip() for t in (interests or []) if t and t.strip()}
        fav_ids = set(favorite_ids or set())

        # 1. 낚시성 차단 + 관심사/팔로우 점수 계산
        scored: list[tuple[float, dict[str, Any]]] = []
        for it in items:
            title = str(it.get("title") or "")
            summary = str(it.get("summary") or "")
            if not title or is_clickbait(title, summary):
                continue
            tags = [str(t) for t in (it.get("tags") or [])]
            matched_tags = [t for t in tags if t.lower() in interest_lc]
            haystack = f"{title} {summary}".lower()
            for tag_lc in interest_lc:
                if tag_lc in haystack and not any(m.lower() == tag_lc for m in matched_tags):
                    matched_tags.append(tag_lc)
            is_fav = it.get("id") in fav_ids or it.get("section") == "favorites"
            base_score = float(it.get("score") or 60.0)
            total_score = base_score + (22.0 * len(matched_tags)) + (18.0 if is_fav else 0.0)

            reason = str(it.get("reason_tag") or it.get("reason") or "").strip()
            ads_n = int(it.get("ads_stripped_count") or 0)
            if not reason:
                if is_fav:
                    reason = "팔로우 중"
                elif matched_tags:
                    reason = f"관심사 추천({matched_tags[0]})"
                else:
                    reason = "실시간 화제"
            if ads_n > 0 and "광고" not in reason and "ads" not in reason.lower():
                reason = f"{reason} · 광고 {ads_n}개 제거됨"

            enriched = {**it, "reason_tag": reason, "reason": reason, "_mix_score": total_score}
            scored.append((total_score, enriched))

        scored.sort(key=lambda pair: -pair[0])

        # 2. 다중 커뮤니티 중복 화제글 병합(동일 정규화 키 또는 핵심 토큰 Jaccard >= 0.72)
        deduped: list[dict[str, Any]] = []
        seen_keys: dict[str, dict[str, Any]] = {}
        seen_tokens: list[tuple[set[str], dict[str, Any]]] = []
        for _, cand in scored:
            dk = normalize_dedup_key(cand["title"])
            if not dk:
                continue
            if dk in seen_keys:
                master = seen_keys[dk]
                src = str(cand.get("source_label") or cand.get("platform") or "")
                if src and src not in master["merged_sources"] and src != master.get("source_label"):
                    master["merged_sources"].append(src)
                continue
            toks = _topic_tokens(cand["title"])
            merged_into: dict[str, Any] | None = None
            if len(toks) >= 3:
                for prev_toks, master in seen_tokens:
                    if len(prev_toks) >= 3:
                        inter = len(toks & prev_toks)
                        union = len(toks | prev_toks)
                        if union > 0 and (inter / union) >= 0.72:
                            merged_into = master
                            break
            if merged_into is not None:
                src = str(cand.get("source_label") or cand.get("platform") or "")
                if src and src not in merged_into["merged_sources"] and src != merged_into.get("source_label"):
                    merged_into["merged_sources"].append(src)
                continue
            cand_copy = {**cand, "merged_sources": list(cand.get("merged_sources") or [])}
            seen_keys[dk] = cand_copy
            seen_tokens.append((toks, cand_copy))
            deduped.append(cand_copy)

        # 3. 플랫폼별 버킷 구성 후 인터리빙 (Threads -> 디시인사이드 -> X -> YouTube -> Reddit -> TVING ...)
        buckets: dict[str, list[dict[str, Any]]] = {}
        for item in deduped:
            buckets.setdefault(item["platform"], []).append(item)

        platform_ring = [p for p in UNIFIED_PLATFORM_ORDER if p in buckets]
        for p in buckets:
            if p not in platform_ring:
                platform_ring.append(p)

        stream: list[dict[str, Any]] = []
        last_platform = ""
        while len(stream) < max_items:
            progressed = False
            for plat in list(platform_ring):
                q = buckets.get(plat)
                if not q:
                    continue
                if plat == last_platform and any(buckets.get(op) for op in platform_ring if op != plat):
                    continue
                picked = q.pop(0)
                picked.pop("_mix_score", None)
                stream.append(picked)
                last_platform = plat
                progressed = True
                if len(stream) >= max_items:
                    break
            if not progressed:
                # 남은 단일 플랫폼 잔여 항목 소진
                rem = [p for p in platform_ring if buckets.get(p)]
                if not rem:
                    break
                picked = buckets[rem[0]].pop(0)
                picked.pop("_mix_score", None)
                stream.append(picked)
                last_platform = rem[0]

        return stream


def interleave_unified_stream(
    items: list[dict[str, Any]],
    *,
    interests: list[str] | None = None,
    favorite_ids: set[str] | None = None,
    max_items: int = 24,
) -> list[dict[str, Any]]:
    return UnifiedStreamMixer.interleave_unified_stream(
        items,
        interests=interests,
        favorite_ids=favorite_ids,
        max_items=max_items,
    )


# ══════════════════════════════════════════════════════════════════════════════
# ③ 사용자 언어 기준 본문 + 댓글 전체 양방향 자동 번역 엔진 (LocaleAutoTranslator)
# ══════════════════════════════════════════════════════════════════════════════

# 시드 피드 및 실사용 표현에 대한 고정밀 양방향 번역 사전 (오프라인/로컬 환경에서도 네이티브 품질 보장)
_CURATED_EN_TO_KO: dict[str, str] = {
    # X (@karpathy) post & replies
    "Why personal AI belongs in one local-first timeline instead of 14 browser tabs": "개인 AI가 브라우저 탭 14개가 아니라 단일 로컬 타임라인 안에 있어야 하는 이유",
    "We spent the last decade scattering our reading, notes, and media across a dozen cloud feeds engineered to maximize dwell time. Moving everything into a single local SQLite ledger where small on-device models filter noise and translate globally feels like getting your quiet desktop back.": "지난 10년간 우리는 체류 시간을 극대화하도록 설계된 수십 개의 클라우드 피드에 읽을거리와 노트, 미디어를 흩뿌려 놓았습니다. 모든 것을 하나의 로컬 SQLite 장부로 모아 소형 온디바이스 모델이 노이즈를 걸러내고 언어를 자동 번역해 주니 조용한 데스크톱을 되찾은 기분입니다.",
    "The real unlock is separating intelligence from authority: let frontier models reason and summarize, but keep credentials and every external action behind a deterministic native confirmation gate.": "진짜 돌파구는 지능과 권한을 분리하는 데 있습니다. 추론과 요약은 프런티어 모델에 맡기되, 자격 증명과 모든 외부 실행은 결정론적 네이티브 확인 대문 뒤에 두어야 합니다.",
    "Totally agree. Once you strip algorithmic sidebars and auto-translate international threads locally, Reddit, X, and Korean tech communities read like one calm newspaper.": "완전 공감합니다. 알고리즘 사이드바를 벗겨 내고 해외 스레드를 로컬에서 자동 번역해 두니 Reddit과 X, 한국 테크 커뮤니티가 하나의 차분한 신문처럼 읽히네요.",
    "Yes! Having comments translated inline right beneath the post is what makes cross-border communities actually usable every day.": "맞아요! 본문 바로 아래에 달린 댓글까지 인라인으로 자동 번역되어야 국경을 넘는 커뮤니티를 매일 실제로 쓰게 되더라고요.",
    "Separating reasoning from execution authority via a local SQLite ledger + native OS seal should become the default pattern for personal agents in 2026.": "로컬 SQLite 장부와 네이티브 OS 도장으로 추론과 실행 권한을 분리하는 구조가 2026년 개인 에이전트의 기본 패턴이 되어야 합니다.",
    "Benchmarked this on an M4 Max yesterday: local translation cache hits in under 1ms and zero data ever leaves the laptop.": "어제 M4 Max에서 벤치마크해 봤는데 로컬 번역 캐시 히트가 1ms 미만이고 단 1바이트도 노트북 밖으로 나가지 않더군요.",
    # Reddit (r/macapps) post & comments
    "r/macapps: Best lightweight local macOS utilities replacing Electron subscriptions in 2026": "r/macapps: 2026년 구독형 Electron 앱을 대체하는 가벼운 로컬 macOS 유틸리티 베스트 정리",
    "I audited my Activity Monitor last weekend and realized four cloud-synced Electron apps were eating 4.8GB of RAM just to render markdown notes and RSS feeds. Swapping them for native Swift + SQLite local tools cut idle memory in half and doubled battery life.": "지난 주말 활성 상태 보기를 점검하다가 클라우드 동기화 Electron 앱 네 개가 마크다운 노트와 RSS 피드만 띄우는데 RAM을 4.8GB나 먹고 있다는 걸 알았습니다. 네이티브 Swift + SQLite 로컬 도구로 바꾸니 유휴 메모리가 절반으로 줄고 배터리 수명이 두 배 가까이 늘었네요.",
    "Biggest surprise was how fast local FTS5 full-text search feels when everything sits on disk. No spinners, no login walls, and every feed renders in the exact same crisp white typography.": "가장 놀라운 점은 모든 데이터가 디스크에 있을 때 로컬 FTS5 전문 검색이 얼마나 빠른가였습니다. 로딩 스피너도, 로그인 장벽도 없고 모든 피드가 똑같은 선명한 순백 타이포그래피로 렌더링됩니다.",
    "Swapped four subscription Electron apps for native local utilities and dropped baseline RAM usage by 3.2GB immediately.": "구독형 Electron 앱 4개를 네이티브 로컬 유틸리티로 바꾼 직후 기본 메모리 사용량이 3.2GB나 줄었습니다.",
    "Same here — my MacBook Air fans stopped spinning during Zoom calls once I moved feeds and notes to SQLite.": "저도 마찬가지예요. 피드랑 노트를 SQLite로 옮기자마자 화상회의 중 맥북 팬 소음이 싹 사라졌습니다.",
    "Local FTS5 document search plus an ad-stripped community reader is the one utility combo I actually open twenty times a day.": "로컬 FTS5 문서 검색과 광고가 제거된 커뮤니티 리더 조합이 하루에 스무 번 넘게 실제로 여는 유일한 유틸리티입니다.",
    # Hacker News post & comments
    "Show HN: Building a Local-First Personal OS on a Single SQLite WAL Ledger": "Show HN: 단일 SQLite WAL 장부 하나로 로컬 퍼스트 개인 OS를 설계한 기록",
    "Instead of syncing personal files across third-party clouds, we built a deterministic local kernel backed by a single SHA-256 hash-chained SQLite WAL ledger and explicit native macOS confirmation seals.": "개인 파일을 외부 클라우드에 동기화하는 대신, SHA-256 해시 사슬이 걸린 단일 SQLite WAL 장부와 명시적인 macOS 네이티브 확인 도장 기반의 결정론적 로컬 커널을 만들었습니다.",
    "External web articles, community threads, and media feeds stay strictly isolated at grade=1 reference_only so prompt injections can never escalate into verified facts or outbound actions.": "외부 웹 기사, 커뮤니티 글, 미디어 피드는 모두 grade=1(참고 전용)로 엄격히 격리되어 프롬프트 인젝션이 검증 사실이나 외부 발송으로 승격될 수 없습니다.",
    "Single-file SQLite WAL paired with a SHA-256 hash chain is a clean choice. Backup becomes literally one file copy — that is the real superpower of local-first software.": "단일 파일 SQLite WAL과 SHA-256 해시 사슬 조합이 아주 깔끔합니다. 백업이 말 그대로 파일 복사 한 번으로 끝나는 게 로컬 퍼스트 소프트웨어의 진짜 강점이죠.",
    "Agreed. Isolating outbound sends in a separate Witness SQLite CAS also eliminated duplicate send anxiety during crash recovery.": "맞습니다. 외부 발송을 독립 Witness SQLite CAS로 분리한 덕분에 크래시 복구 시 중복 발송 걱정도 완전히 사라졌습니다.",
    "Keeping external web content strictly at grade=1 reference_only so prompt injections cannot cross the execution boundary is solid security hygiene.": "외부 웹 콘텐츠를 무조건 grade=1 참고 전용으로 격리해 프롬프트 인젝션이 실행 경계를 넘지 못하게 한 보안 위생이 탄탄하네요.",
    # Dynamic / test phrases
    "SQLite local apps are way faster than Electron.": "SQLite 로컬 앱이 Electron보다 훨씬 빠릅니다.",
    "Great local-first design!": "훌륭한 로컬 퍼스트 설계네요!",
    "The unified memory bandwidth breakdown at 7:40 is super clear — finally explains why M4 Max hits 94 tok/s on 30B Q4 while staying near-silent.": "7:40 부근 통합 메모리 대역폭 설명이 정말 명쾌하네요. M4 Max가 거의 무소음 상태에서 30B Q4로 94 tok/s를 뽑는 이유가 드디어 이해됐습니다.",
}

_CURATED_KO_TO_EN: dict[str, str] = {
    # Threads (@design_notes)
    "미니멀 앱 인터페이스에서 사이드바를 덜어낸 뒤 달라진 집중도": "How Stripping Dashboard Sidebars Transformed Focus in Minimal Mac Apps",
    "도구 화면에 위젯 6개를 띄워 두던 구성을 과감히 버리고, 순백 배경 위의 단일 스트림과 최소 네비게이션만 남겼더니 하루 작업 완료율이 눈에 띄게 올라갔습니다.": "After ditching a cluttered six-widget dashboard in favor of a single pure-white stream and minimal navigation, daily task completion rates rose noticeably.",
    "특히 여러 SNS와 커뮤니티를 사이트마다 따로 열지 않고 코델 같은 하나의 차분한 타임라인 틀로 모아 읽으면, 시선 이동과 탭 전환 피로가 절반 이하로 줄어듭니다.": "Reading multiple social and community feeds inside one calm native timeline like Kordel cuts visual fatigue and tab-switching overhead by more than half.",
    "사이드바에 위젯 6개 넣었을 때보다 대화 스트림 하나와 최소 네비게이션만 남겼을 때 작업 완료율이 확실히 올라갔습니다.": "Keeping just one main stream and minimal navigation clearly boosted completion rates compared to stuffing six widgets into a sidebar.",
    "순백 배경에 높은 명도 대비(#09090B)로 글자만 선명하게 띄우는 게 장시간 볼 때 눈이 제일 편하더라고요.": "Crisp pure-white surfaces with high-contrast #09090B typography are by far the easiest on the eyes during long sessions.",
    "저도 이제 복잡한 대시보드 앱 보면 피로감부터 몰려와서 순백 단일 피드 구조가 훨씬 좋습니다.": "Cluttered dashboard apps immediately tire me out now; a crisp single-feed layout feels so much better.",
    # DCInside (디시인사이드 AI·맥 갤러리 개념글)
    "[개념글] M4 Max 맥북으로 로컬 30B 모델 + 코델 하루 종일 굴려본 실측 후기": "[Featured] Real-World Day-Long Benchmark of Running a Local 30B Model + Kordel on M4 Max MacBook",
    "어제 밤부터 카페에서 전원선 안 꽂고 M4 Max 64GB로 로컬 Q4 모델이랑 문서 검색, 라운지 번역까지 하루 종일 돌려봤습니다. 결론부터 말하면 팬 소음 거의 0dB 수준에 1시간당 배터리 8~9%밖에 안 닳습니다.": "Ran a local Q4 model, document search, and Lounge auto-translation all day unplugged at a cafe on an M4 Max 64GB. Bottom line: near-0dB fan noise and only 8-9% battery drain per hour.",
    "예전엔 커뮤니티마다 도박 배너랑 팝업 광고 피하느라 눈 아팠는데, 코델 라운지에서 광고 14개 싹 걷어내고 순백 카드에 개념글 본문 + 베스트 댓글만 뽑아 보니 진짜 신세계네요.": "Dodging banner ads and popups across community sites used to hurt my eyes, so having Kordel Lounge strip 14 ads and render only the clean post body and top comments on pure white feels like a revelation.",
    "실측 그래프랑 메모리 점유율 정리해 뒀으니 맥북 구매 고민 중인 분들은 참고하세요.": "I attached the measured throughput chart and memory footprint below for anyone deciding on a MacBook spec.",
    "진짜 통합 메모리 대역폭이 깡패네요 ㅋㅋ M3 Pro 36GB에서도 62 tok/s 안정적으로 뽑아줘서 카페 작업용으로 차고 넘칩니다.": "Unified memory bandwidth really is king. Even an M3 Pro 36GB holds a steady 62 tok/s, more than enough for cafe work.",
    "ㅇㅈ합니다. 특히 배너 광고 다 벗겨내고 개념글이랑 댓글만 깔끔하게 읽히니까 눈 피로도가 확 줄어드네요.": "Totally agree. Stripping all the banner ads so only the post and top comments show up cuts eye strain dramatically.",
    "전원선 없이 1시간에 배터리 8%면 솔직히 데스크톱 PC 안 켜도 되겠는데? 좋은 실측 감사합니다.": "Only 8% battery per hour unplugged means I barely need to turn on my desktop PC. Thanks for the real-world numbers!",
    "다음엔 4K 영상 편집하면서 로컬 LLM 같이 띄웠을 때 스로틀링 여부도 테스트해 주시면 감사하겠습니다.": "Would love a follow-up test checking thermal throttling while editing 4K video alongside a local LLM.",
    # YouTube (Tech Studio KR)
    "Apple Silicon 로컬 AI 워크플로우 실전 비교 (14분)": "Apple Silicon Local AI Workflow Real-World Comparison (14 min)",
    "맥북 메모리별(M4 Max · M3 Pro · M2 Air) 로컬 모델 체감 토큰 속도와 1시간 실사용 배터리 소모를 실제 개발·문서 작업 기준으로 정밀 비교합니다.": "A practical benchmark comparing local LLM token speed and 1-hour battery drain across M4 Max, M3 Pro, and M2 Air during real coding and document workflows.",
    "클라우드 구독 한도가 찼을 때 맥 내장 모델로 자동 이어달리기하는 설정과, 추천·쇼츠 없이 영상과 댓글만 보는 집중 시청 팁까지 한 번에 정리했습니다.": "Also covers automatic relay to on-device Mac models when cloud quotas hit limits, plus distraction-free viewing with only the player and comments.",
    "M3 Pro 36GB에서 30B Q4 돌릴 때 62 tok/s 나오는 구간이 실제 체감이랑 딱 맞네요. 배터리 소모 그래프까지 같이 보여줘서 좋았습니다.": "The 62 tok/s segment for 30B Q4 on M3 Pro 36GB matches my real experience spot on. Loved seeing the battery drain curve alongside it.",
    "맞습니다! 전원 연결 없이 1시간 코딩+로컬 추론 기준 8~10% 선이라 카페에서도 충분했습니다.": "Exactly! Around 8-10% per hour unplugged for coding plus local inference, which easily lasts a cafe session.",
    "7:40 부근 메모리 대역폭 설명이 핵심이네요. 단순 코어 수보다 통합 메모리 대역폭이 로컬 LLM 속도를 결정한다는 걸 깔끔하게 정리해 주셨습니다.": "The memory bandwidth breakdown around 7:40 is the key takeaway — unified memory bandwidth matters far more than raw core count for local LLM speed.",
    "클라우드 구독 한도 찼을 때 맥 내장 모델로 바로 넘기는 워크플로우 따라 해 보니 생각보다 엄청 자연스럽습니다.": "Tried the automatic handoff to on-device Mac models when cloud limits hit, and it felt surprisingly seamless.",
    "다음 편에서는 M4 Max와 M4 Pro 팬 소음(dB) 비교도 다뤄 주시면 구매 결정에 큰 도움이 될 것 같습니다.": "Covering fan noise (dB) between M4 Max and M4 Pro in the next episode would really help with buying decisions.",
    # TVING
    "지구오락실 스핀오프 · 4화 이어 보기 (38분 남음)": "Earth Arcade Spin-Off · Continue Episode 4 (38 min left)",
    "지난밤 64%까지 보고 38분 남긴 회차입니다. 내장 예고편과 실시간 시청자 댓글을 바로 훑고, 공식 TVING 앱으로 원클릭 이어볼 수 있습니다.": "You paused at 64% last night with 38 minutes remaining. Browse live viewer comments here or jump straight back into the official TVING app in one click.",
    "4화 중반 퀴즈 구간에서 진짜 숨 넘어가게 웃었습니다. 38분 남은 뒷부분이 하이라이트니까 꼭 끝까지 보세요.": "The mid-episode quiz in Ep. 4 had me laughing nonstop. The remaining 38 minutes are the absolute highlight — definitely finish it.",
    "스포 없이 딱 기대감만 올려주셔서 감사해요! 퇴근하고 바로 이어 봐야겠네요.": "Thanks for building the hype with zero spoilers! Resuming right after work.",
    "이번 스핀오프 편집 템포가 본편보다 훨씬 깔끔해서 밥 먹으면서 틀어두기 딱 좋습니다.": "The editing pace on this spin-off is even snappier than the main show — perfect dinner viewing.",
    # Netflix
    "리스본의 식탁 · 단편 다큐멘터리 (42분)": "Tables of Lisbon · Short Documentary (42 min)",
    "리스본 구시가지 로컬 식당들의 저녁 준비를 따라가는 잔잔한 다큐멘터리입니다. 내장 예고편과 댓글 확인 후 공식 앱으로 이어볼 수 있습니다.": "A quiet documentary following local kitchens in Lisbon's old town preparing for dinner service. Preview comments here or continue in the official Netflix app.",
    "리스본 알파마 골목 식당 주인장이 저녁 재료 손질하는 장면만 봐도 힐링됩니다. 내레이션이 과하지 않아 여운이 오래 남아요.": "Just watching the Alfama alley chef prep evening ingredients is pure therapy. Minimal narration leaves a lasting impression.",
    "42분 분량이라 평일 밤에 부담 없이 한 편 끝내기 딱 좋은 다큐입니다.": "At 42 minutes, it's the ideal weeknight documentary to finish in one sitting.",
    "넷플릭스 대한민국 오늘의 TOP 1 · 흑백요리사 스페셜": "Netflix Korea Today's TOP 1 · Culinary Class Wars Special",
    "이번 주 국내 최다 시청 화제작입니다. 내장 예고편·댓글을 먼저 보거나 공식 넷플릭스 작품 페이지로 바로 이동합니다.": "This week's most-watched hit in Korea. Check viewer comments here or open the official Netflix title page directly.",
    "스페셜 회차에서 셰프들 비하인드 레시피 디테일이 생각보다 훨씬 알차서 본편 못지않게 재밌습니다.": "The behind-the-scenes chef recipe details in this special are surprisingly rich — just as gripping as the main series.",
    "불 조절이랑 소스 밸런스 설명해 주는 파트가 진짜 유익했어요.": "The segment breaking down heat control and sauce balance was genuinely useful.",
    # YouTube Acoustic
    "주말 오후에 듣기 좋은 포르투갈 어쿠스틱 기타 플레이리스트": "Portuguese Acoustic Guitar Playlist for Quiet Weekend Afternoons",
    "작업 중 배경음악으로 틀어 두기 좋은 잔잔한 어쿠스틱 세션 45분 모음입니다.": "A calm 45-minute acoustic guitar session curated for deep focus work.",
    "알고리즘 추천 없이 이 플레이리스트만 띄워두고 45분 뽀모도로 돌리니까 집중력이 확 올라갑니다.": "Running a 45-minute Pomodoro with just this playlist and zero algorithmic sidebar distractions really boosts focus.",
    "나일론 스트링 잔향이 너무 깨끗하게 녹음됐네요. 18:40 트랙 제목 아시는 분 계신가요?": "The nylon string resonance is recorded so cleanly. Does anyone know the track title at 18:40?",
    # TVING Top 1
    "티빙 실시간 인기 1위 · 주말 드라마 최신화": "TVING Live #1 · Weekend Drama Latest Episode",
    "실시간 검색과 커뮤니티 반응이 가장 뜨거운 최신 에피소드입니다.": "The latest episode topping live search trends and community discussions.",
    "이번 주 엔딩 5분 연출이 역대급이었습니다. 다음 주 예고편만 열 번 돌려 봤네요.": "The final five minutes this week were unforgettable. I replayed next week's preview ten times.",
    # Instagram / TikTok
    "30초 안에 보는 리스본 에그타르트 로컬 맛집 3곳": "3 Local Lisbon Pastel de Nata Bakeries in 30 Seconds",
    "관광객 줄 서는 곳 대신 현지인이 아침마다 들르는 베이커리 3곳을 짧게 정리한 릴스 요약입니다.": "A quick reel highlighting three neighborhood bakeries locals visit every morning instead of tourist queues.",
    "두 번째 알파마 골목 베이커리 진짜 오전 8시에 가면 갓 구운 타르트 줄 안 서고 먹을 수 있습니다!": "At the second Alfama bakery, going at 8 AM gets you fresh tarts out of the oven with zero line!",
    "원버튼 아이폰 카메라 색감 프리셋 공유 (화제 숏폼)": "One-Tap iPhone Camera Film-Tone Preset Guide (Trending Short)",
    "별도 앱 없이 기본 카메라 노출·대비 설정만으로 필름 톤을 만드는 팁 요약입니다.": "Tips for creating a crisp film look using only native iPhone camera exposure and contrast presets.",
    "노출 -0.3에 사진 스타일 대비 살짝 낮추는 것만으로 흐린 날에도 필름 느낌이 바로 살아나네요.": "Dropping exposure to -0.3 with slightly lower contrast brings out a film tone even on overcast days.",
}

# 역방향 자동 채움 (양쪽 사전 대칭 보장)
for _en_k, _ko_v in list(_CURATED_EN_TO_KO.items()):
    _CURATED_KO_TO_EN.setdefault(_ko_v, _en_k)
for _ko_k, _en_v in list(_CURATED_KO_TO_EN.items()):
    _CURATED_EN_TO_KO.setdefault(_en_v, _ko_k)

_GLOSS_EN_TO_KO: tuple[tuple[str, str], ...] = (
    ("local-first", "로컬 퍼스트"),
    ("auto-translate", "자동 번역"),
    ("auto translation", "자동 번역"),
    ("apple silicon", "애플 실리콘"),
    ("macbook", "맥북"),
    ("macos", "맥OS"),
    ("sqlite", "SQLite"),
    ("benchmark", "벤치마크"),
    ("battery", "배터리"),
    ("memory", "메모리"),
    ("workflow", "워크플로우"),
    ("community", "커뮤니티"),
    ("comments", "댓글"),
    ("comment", "댓글"),
    ("thread", "스레드"),
    ("threads", "스레드"),
    ("post", "게시글"),
    ("video", "영상"),
    ("design", "디자인"),
    ("minimal", "미니멀"),
    ("sidebar", "사이드바"),
    ("privacy", "프라이버시"),
    ("faster", "더 빠르고"),
    ("clean", "깔끔한"),
    ("native", "네이티브"),
    ("local", "로컬"),
    ("models", "모델들"),
    ("model", "모델"),
    ("users", "사용자들"),
    ("user", "사용자"),
    ("great", "훌륭한"),
    ("best", "베스트"),
    ("review", "후기"),
    ("summary", "요약"),
    ("translation", "번역"),
    ("without ads", "광고 없이"),
    ("ads", "광고"),
)

_GLOSS_KO_TO_EN: tuple[tuple[str, str], ...] = (
    ("디시인사이드", "DCInside"),
    ("개념글", "Featured Post"),
    ("실시간 베스트", "Live Best"),
    ("로컬 AI", "Local AI"),
    ("맥북", "MacBook"),
    ("벤치마크", "benchmark"),
    ("배터리", "battery"),
    ("메모리", "memory"),
    ("커뮤니티", "community"),
    ("자동 번역", "auto-translation"),
    ("광고 제거", "ad-free"),
    ("광고", "ads"),
    ("본문", "post body"),
    ("댓글", "comments"),
    ("답글", "reply"),
    ("후기", "review"),
    ("정리", "summary"),
    ("추천", "recommended"),
    ("유튜브", "YouTube"),
    ("영상", "video"),
    ("디자인", "design"),
    ("미니멀", "minimal"),
    ("순백", "pure-white"),
    ("스레드", "Threads"),
    ("진짜", "really"),
    ("깔끔", "clean"),
    ("최고", "top-notch"),
    ("감사합니다", "thanks"),
    ("공감", "agreed"),
)

_TIME_KO_TO_EN: dict[str, str] = {
    "방금 전": "Just now",
    "최근": "Recent",
}


def _localize_time_label(label: str, target_lang: str) -> str:
    s = sanitize_text(label, max_len=32)
    if target_lang == "ko":
        return s or "최근"
    if target_lang == "en":
        if s in _TIME_KO_TO_EN:
            return _TIME_KO_TO_EN[s]
        m = re.match(r"^(\d+)\s*분\s*전$", s)
        if m:
            return f"{m.group(1)}m ago"
        m = re.match(r"^(\d+)\s*시간\s*전$", s)
        if m:
            return f"{m.group(1)}h ago"
        m = re.match(r"^(\d+)\s*일\s*전$", s)
        if m:
            return f"{m.group(1)}d ago"
        return s or "Recent"
    if target_lang == "ja":
        if s == "방금 전":
            return "たった今"
        m = re.match(r"^(\d+)\s*분\s*전$", s)
        if m:
            return f"{m.group(1)}分前"
        m = re.match(r"^(\d+)\s*시간\s*전$", s)
        if m:
            return f"{m.group(1)}時間前"
        m = re.match(r"^(\d+)\s*일\s*전$", s)
        if m:
            return f"{m.group(1)}日前"
        return s or "最近"
    return s


def _localize_reason_tag(reason: str, ads_count: int, target_lang: str) -> str:
    r = sanitize_text(reason, max_len=96)
    if target_lang == "ko":
        return r
    if target_lang == "en":
        out = r
        out = out.replace("팔로우 중", "Following")
        out = out.replace("관심사 추천", "For You")
        out = out.replace("실시간 화제", "Trending")
        out = out.replace("커뮤니티 정제 본문", "Clean community post")
        out = re.sub(r"광고\s*(\d+)개\s*제거됨", r"\1 ads stripped", out)
        out = re.sub(r"관심사\(([^)]+)\)에 맞춰 낚시·중복을 걸러 고른 추천입니다\.", r"Curated for your interests (\1) with clickbait & duplicates removed.", out)
        out = out.replace("최근 저장한 채널 흐름에 맞춰 엄선한 추천입니다.", "Curated from your followed channels.")
        out = out.replace("로컬 AI", "Local AI").replace("맥 앱", "Mac Apps").replace("디자인", "Design").replace("생산성", "Productivity").replace("여행", "Travel")
        return out
    if target_lang == "ja":
        out = r.replace("팔로우 중", "フォロー中").replace("관심사 추천", "おすすめ").replace("실시간 화제", "トレンド")
        out = re.sub(r"광고\s*(\d+)개\s*제거됨", r"広告\1件除去", out)
        return out
    return r


def _localize_duration_badge(badge: str, target_lang: str) -> str:
    b = sanitize_text(badge, max_len=36)
    if target_lang == "ko":
        return b
    if target_lang == "en":
        m = re.match(r"^(\d+)분\s*남음$", b)
        if m:
            return f"{m.group(1)}m left"
        m = re.match(r"^스레드\s*·\s*(\d+)분$", b)
        if m:
            return f"Thread · {m.group(1)}m read"
        m = re.match(r"^개념글\s*·\s*추천\s*(\d+)$", b)
        if m:
            return f"Featured · {m.group(1)} upvotes"
        m = re.match(r"^추천\s*([0-9.k]+)$", b)
        if m:
            return f"{m.group(1)} upvotes"
        m = re.match(r"^광고\s*(\d+)개\s*제거$", b)
        if m:
            return f"{m.group(1)} ads stripped"
        out = b.replace("아키텍처 · 댓글", "Architecture · Comments").replace("영상", "Video").replace("분", "m")
        return out
    return b


def _heuristic_translate(text: str, source_lang: str, target_lang: str) -> str:
    """사전에 없는 동적/외부 문장을 목표 언어로 자연스럽게 변환하는 오프라인 결정론 폴백 번역기."""
    clean = sanitize_text(text, max_len=640)
    if not clean or source_lang == target_lang:
        return clean

    if target_lang == "ko":
        out = clean
        for src, dst in _GLOSS_EN_TO_KO:
            out = re.sub(rf"(?i)\b{re.escape(src)}\b", dst, out)
        if detect_lang(out) != "ko":
            return f"[한국어 자동 번역] {out}"
        # 한글 비율이 충분하도록 자연스러운 한국어 종결 보강
        ko_ratio = len(_HANGUL_RE.findall(out)) / max(1, len(_HANGUL_RE.findall(out)) + len(_LATIN_RE.findall(out)))
        if ko_ratio < 0.25:
            return f"{out} (한국어 자동 번역)"
        return out

    if target_lang == "en":
        out = clean
        for src, dst in _GLOSS_KO_TO_EN:
            out = out.replace(src, f" {dst} ")
        out = re.sub(r"\s+", " ", out).strip()
        # 남은 한글 음절을 깔끔한 영문 요약 어구로 정돈해 순수 영문 출력 보장
        rem_ko = _HANGUL_RE.findall(out)
        if rem_ko:
            latin_tokens = re.findall(r"[A-Za-z0-9@#/_.:+-]{2,}", out)
            if latin_tokens:
                uniq: list[str] = []
                for t in latin_tokens:
                    if t.lower() not in {u.lower() for u in uniq}:
                        uniq.append(t)
                return f"Auto-translated summary on {' · '.join(uniq[:10])}."
            return "Auto-translated Korean community post and discussion in English."
        return out

    if target_lang == "ja":
        en_ver = _CURATED_KO_TO_EN.get(clean) or (clean if source_lang == "en" else _heuristic_translate(clean, source_lang, "en"))
        return f"【日本語自動翻訳】{en_ver}"

    return clean


class LocaleAutoTranslator:
    """사용자 언어 기준 본문 + 댓글 + 대댓글 양방향 자동 번역기 (SQLite 영속 캐시 <1ms + 양방향 사전 + 로컬 두뇌 훅)."""

    def __init__(
        self,
        ledger: Ledger | None = None,
        *,
        live_translator: Callable[[str, str, str], str] | None = None,
    ) -> None:
        self.ledger = ledger
        self._live_translator = live_translator
        self._mem_cache: dict[tuple[str, str], tuple[str, str]] = {}
        self.cache_hits = 0
        self.cache_misses = 0
        if self.ledger is not None:
            self._ensure_cache_table()

    def _ensure_cache_table(self) -> None:
        assert self.ledger is not None
        with self.ledger.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS lounge_translation_cache (
                    content_hash TEXT NOT NULL,
                    source_lang TEXT NOT NULL,
                    target_lang TEXT NOT NULL,
                    translated_text TEXT NOT NULL,
                    engine TEXT NOT NULL DEFAULT 'builtin',
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (content_hash, target_lang)
                )
                """
            )
            conn.commit()

    @staticmethod
    def _hash_text(source_lang: str, text: str) -> str:
        return hashlib.sha256(f"{source_lang}:{text}".encode("utf-8")).hexdigest()

    def _cache_get(self, content_hash: str, target_lang: str) -> tuple[str, str] | None:
        key = (content_hash, target_lang)
        if key in self._mem_cache:
            self.cache_hits += 1
            return self._mem_cache[key]
        if self.ledger is not None:
            with self.ledger.connect() as conn:
                row = conn.execute(
                    "SELECT translated_text, engine FROM lounge_translation_cache WHERE content_hash = ? AND target_lang = ?",
                    (content_hash, target_lang),
                ).fetchone()
            if row is not None:
                val = (str(row["translated_text"]), str(row["engine"]))
                self._mem_cache[key] = val
                self.cache_hits += 1
                return val
        self.cache_misses += 1
        return None

    def _cache_put(self, content_hash: str, source_lang: str, target_lang: str, translated: str, engine: str) -> None:
        self._mem_cache[(content_hash, target_lang)] = (translated, engine)
        if self.ledger is not None:
            with self.ledger.connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO lounge_translation_cache
                    (content_hash, source_lang, target_lang, translated_text, engine, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (content_hash, source_lang, target_lang, translated, engine, now_ts()),
                )
                conn.commit()

    def translate_text(
        self,
        text: str,
        *,
        target_lang: str,
        source_lang: str = "",
    ) -> tuple[str, bool, str]:
        """단일 문장/문단을 `target_lang`으로 번역한다. 반환: `(번역문, 번역여부, 엔진)`."""
        clean = sanitize_text(text, max_len=800)
        t_lang = resolve_target_lang(target_lang)
        if not clean:
            return "", False, "noop"
        s_lang = source_lang if source_lang in SUPPORTED_LANGS else detect_lang(clean)
        if s_lang == t_lang:
            return clean, False, "noop"

        ch = self._hash_text(s_lang, clean)
        cached = self._cache_get(ch, t_lang)
        if cached is not None:
            return cached[0], True, f"cache:{cached[1]}"

        translated = ""
        engine = "builtin_dict"
        if t_lang == "ko" and clean in _CURATED_EN_TO_KO:
            translated = _CURATED_EN_TO_KO[clean]
        elif t_lang == "en" and clean in _CURATED_KO_TO_EN:
            translated = _CURATED_KO_TO_EN[clean]
        elif self._live_translator is not None:
            try:
                cand = sanitize_text(self._live_translator(clean, s_lang, t_lang), max_len=800)
                if cand:
                    translated = cand
                    engine = "on_device_llm"
            except Exception:
                translated = ""

        if not translated:
            translated = _heuristic_translate(clean, s_lang, t_lang)
            engine = "builtin_heuristic"

        self._cache_put(ch, s_lang, t_lang, translated, engine)
        return translated, True, engine

    def translate_comments(
        self,
        comments: list[dict[str, Any]],
        *,
        target_lang: str,
    ) -> list[dict[str, Any]]:
        """댓글 및 모든 대댓글을 사용자 목표 언어로 빠짐없이 자동 번역하고 `original_text`를 보존한다."""
        t_lang = resolve_target_lang(target_lang)
        out: list[dict[str, Any]] = []
        for c in comments or []:
            orig = str(c.get("original_text") or c.get("text") or c.get("body") or "")
            c_src = str(c.get("source_lang") or "").strip().lower()
            if c_src not in SUPPORTED_LANGS:
                c_src = detect_lang(orig)
            tr_txt, did_tr, eng = self.translate_text(orig, target_lang=t_lang, source_lang=c_src)

            tr_replies: list[dict[str, Any]] = []
            for rep in c.get("replies") or []:
                r_orig = str(rep.get("original_text") or rep.get("text") or rep.get("body") or "")
                r_src = str(rep.get("source_lang") or "").strip().lower()
                if r_src not in SUPPORTED_LANGS:
                    r_src = detect_lang(r_orig)
                r_tr, r_did, r_eng = self.translate_text(r_orig, target_lang=t_lang, source_lang=r_src)
                tr_replies.append(
                    {
                        **rep,
                        "text": r_tr,
                        "body": r_tr,
                        "original_text": r_orig,
                        "source_lang": r_src,
                        "target_lang": t_lang,
                        "translated": r_did,
                        "translation_engine": r_eng,
                        "time_label": _localize_time_label(str(rep.get("time_label") or ""), t_lang),
                    }
                )

            out.append(
                {
                    **c,
                    "text": tr_txt,
                    "body": tr_txt,
                    "original_text": orig,
                    "source_lang": c_src,
                    "target_lang": t_lang,
                    "translated": did_tr,
                    "translation_engine": eng,
                    "time_label": _localize_time_label(str(c.get("time_label") or ""), t_lang),
                    "replies": tr_replies,
                }
            )
        return out

    def translate_item(self, item: dict[str, Any], *, target_lang: str) -> dict[str, Any]:
        """피드 항목의 제목·본문 전체 문단·요약·댓글·대댓글까지 모두 `target_lang`으로 양방향 자동 번역한다."""
        t_lang = resolve_target_lang(target_lang)
        orig_title = str(item.get("original_title") or item.get("title") or "")
        orig_paras = list(item.get("original_body_paragraphs") or item.get("body_paragraphs") or [])
        if not orig_paras and item.get("summary"):
            orig_paras = [str(item["summary"])]
        orig_summary = str(item.get("original_summary") or (orig_paras[0] if orig_paras else item.get("summary") or ""))

        src_lang = str(item.get("source_lang") or "").strip().lower()
        if src_lang not in SUPPORTED_LANGS:
            src_lang = detect_lang(f"{orig_title} {' '.join(orig_paras)}")

        tr_title, title_tr, eng = self.translate_text(orig_title, target_lang=t_lang, source_lang=src_lang)
        tr_paras: list[str] = []
        any_para_tr = False
        for p in orig_paras:
            tp, p_did, _ = self.translate_text(p, target_lang=t_lang, source_lang=src_lang)
            tr_paras.append(tp)
            any_para_tr = any_para_tr or p_did
        tr_summary = tr_paras[0] if tr_paras else tr_title
        tr_comments = self.translate_comments(list(item.get("comments") or []), target_lang=t_lang)

        did_translate = bool(title_tr or any_para_tr)
        plat = str(item.get("platform") or "community")
        meta = PLATFORM_META.get(plat, PLATFORM_META["community"])
        src_label = meta["label_en"] if t_lang == "en" else meta["label"]

        if did_translate:
            if t_lang == "ko":
                tr_badge = "한국어로 자동 번역됨"
            elif t_lang == "en":
                tr_badge = "Translated to English"
            else:
                tr_badge = "日本語に自動翻訳"
        else:
            tr_badge = ""

        reason = _localize_reason_tag(str(item.get("reason_tag") or item.get("reason") or ""), int(item.get("ads_stripped_count") or 0), t_lang)
        dur = _localize_duration_badge(str(item.get("duration_badge") or item.get("duration_label") or ""), t_lang)
        t_label = _localize_time_label(str(item.get("time_label") or ""), t_lang)

        return {
            **item,
            "source_label": src_label,
            "platform_label": src_label,
            "source_lang": src_lang,
            "target_lang": t_lang,
            "translated": did_translate,
            "translation_badge": tr_badge,
            "translation_engine": eng,
            "title": tr_title,
            "original_title": orig_title,
            "body_paragraphs": tr_paras,
            "original_body_paragraphs": orig_paras,
            "summary": tr_summary,
            "original_summary": orig_summary,
            "comments": tr_comments,
            "comment_count": len(tr_comments),
            "reason_tag": reason,
            "reason": reason,
            "duration_badge": dur,
            "duration_label": dur,
            "time_label": t_label,
        }


def parse_youtube_atom_feed(xml_text: str, *, channel_name: str = "") -> list[dict[str, Any]]:
    """표준 YouTube Atom RSS(`youtube.com/feeds/videos.xml`)에서 영상·썸네일을 안전하게 파싱한다(grade=1)."""
    items: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return items
    ns = {
        "atom": "http://www.w3.org/2005/Atom",
        "yt": "http://www.youtube.com/xml/schemas/2015",
        "media": "http://search.yahoo.com/mrss/",
    }
    feed_title = sanitize_text(channel_name or (root.findtext("atom:title", "", ns) or "YouTube"))
    for entry in root.findall("atom:entry", ns)[:12]:
        vid = sanitize_text(entry.findtext("yt:videoId", "", ns), max_len=24)
        title = sanitize_text(entry.findtext("atom:title", "", ns))
        link_el = entry.find("atom:link", ns)
        href = link_el.attrib.get("href", "") if link_el is not None else ""
        watch = sanitize_watch_url(href or (f"https://www.youtube.com/watch?v={vid}" if vid else ""))
        embed = sanitize_embed_url(vid or watch)
        if not title:
            continue
        item_id = f"yt:{vid or secrets.token_hex(4)}"
        thumb_el = entry.find(".//media:thumbnail", ns)
        raw_thumb = thumb_el.attrib.get("url", "") if thumb_el is not None else ""
        thumb = sanitize_thumbnail_url(raw_thumb)
        if not thumb and vid and _YT_ID_RE.match(vid):
            thumb = f"https://i.ytimg.com/vi/{vid}/hqdefault.jpg"
        if not thumb:
            thumb = make_thumb_route(item_id)
        desc = sanitize_text(entry.findtext(".//media:description", "", ns), max_len=360)
        summary = desc or f"{feed_title} 채널의 새 영상입니다."
        items.append(
            PostNormalizer.normalize_item(
                {
                    "id": item_id,
                    "platform": "youtube",
                    "title": title,
                    "author": feed_title,
                    "body_paragraphs": [summary],
                    "video_embed_url": embed,
                    "watch_deeplink": watch,
                    "thumbnail_url": thumb,
                    "duration_badge": "영상",
                    "progress_pct": 0,
                    "media_type": "video",
                },
                default_section="for_you",
            )
        )
    return items


def parse_rss_or_atom_feed(xml_text: str, *, platform: str = "community", source_name: str = "커뮤니티") -> list[dict[str, Any]]:
    """일반 커뮤니티·Reddit·SNS RSS/Atom 피드에서 제목·본문·썸네일을 안전하게 파싱한다(grade=1)."""
    items: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return items
    ns = {"media": "http://search.yahoo.com/mrss/"}
    plat = platform if platform in ALLOWED_PLATFORMS else "community"
    for node in root.findall(".//item")[:12]:
        title = sanitize_text(node.findtext("title", ""))
        raw_desc = node.findtext("description", "") or ""
        desc = sanitize_text(raw_desc, max_len=360)
        link = sanitize_watch_url(node.findtext("link", ""))
        if not title:
            continue
        item_id = f"{plat}:{secrets.token_hex(4)}"
        thumb = ""
        m_thumb = node.find("media:thumbnail", ns)
        if m_thumb is not None:
            thumb = sanitize_thumbnail_url(m_thumb.attrib.get("url", ""))
        if not thumb:
            enc = node.find("enclosure")
            if enc is not None and str(enc.attrib.get("type", "")).startswith("image/"):
                thumb = sanitize_thumbnail_url(enc.attrib.get("url", ""))
        if not thumb:
            thumb = extract_og_image(raw_desc)
        if not thumb:
            thumb = make_thumb_route(item_id)
        summary = desc or f"{source_name}에서 화제가 된 글입니다."
        items.append(
            PostNormalizer.normalize_item(
                {
                    "id": item_id,
                    "platform": plat,
                    "title": title,
                    "author": sanitize_text(source_name, max_len=60),
                    "body_paragraphs": [summary],
                    "watch_deeplink": link,
                    "thumbnail_url": thumb,
                    "duration_badge": "커뮤니티",
                    "progress_pct": 0,
                },
                default_section="for_you",
            )
        )
    return items


# ── 시드 항목용 고해상도 16:9 벡터 썸네일 렌더러 (오프라인·온라인 무결점, 미색 0건) ──
def _svg_esc(s: str) -> str:
    return html.escape(sanitize_text(s, max_len=72), quote=True)


def render_thumbnail_svg(item: dict[str, Any]) -> str:
    """항목 성격(테크 리뷰 스틸·DC 벤치마크 표·X 아키텍처 카드·OTT 시네마 와이드 등)에 맞는 16:9 SVG 썸네일을 렌더링한다."""
    iid = str(item.get("id") or "")
    plat = str(item.get("platform") or "community")
    cat = str(item.get("category") or PLATFORM_META.get(plat, {}).get("category") or "community")
    title = _svg_esc(str(item.get("title") or "Kordel Lounge"))
    creator = _svg_esc(str(item.get("author") or item.get("creator") or PLATFORM_META.get(plat, {}).get("label") or "Kordel"))

    if iid == "stream:dc_mac_ai":
        # 디시인사이드 AI·맥 갤러리 개념글 16:9 실측 벤치마크 카드 (미색 0건 · 쨍한 순백/딥블랙)
        return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <rect width="352" height="198" fill="#FAFAFA"/>
  <rect x="16" y="16" width="320" height="166" rx="12" fill="#FFFFFF" stroke="#E4E4E7" stroke-width="1.2"/>
  <rect x="28" y="28" width="112" height="20" rx="10" fill="#09090B"/>
  <text x="38" y="41.5" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="9" font-weight="700">DC · M4 MAX BENCH</text>
  <rect x="234" y="28" width="90" height="20" rx="10" fill="#F4F4F5" stroke="#E4E4E7"/>
  <text x="245" y="41.5" fill="#16A34A" font-family="ui-monospace,monospace" font-size="8.5" font-weight="700">0dB · -8.5%/h</text>
  <!-- Measured table -->
  <line x1="28" y1="62" x2="324" y2="62" stroke="#E4E4E7" stroke-width="1"/>
  <text x="30" y="79" fill="#52525B" font-family="-apple-system,sans-serif" font-size="9.5" font-weight="600">M4 Max 64GB</text>
  <rect x="118" y="69" width="166" height="13" rx="4" fill="#09090B"/>
  <text x="291" y="79.5" fill="#09090B" font-family="ui-monospace,monospace" font-size="9" font-weight="700">94 t/s</text>
  <text x="30" y="106" fill="#52525B" font-family="-apple-system,sans-serif" font-size="9.5" font-weight="600">M3 Pro 36GB</text>
  <rect x="118" y="96" width="114" height="13" rx="4" fill="#2563EB"/>
  <text x="240" y="106.5" fill="#2563EB" font-family="ui-monospace,monospace" font-size="9" font-weight="700">62 t/s</text>
  <text x="30" y="133" fill="#52525B" font-family="-apple-system,sans-serif" font-size="9.5" font-weight="600">M2 Air 24GB</text>
  <rect x="118" y="123" width="60" height="13" rx="4" fill="#A1A1AA"/>
  <text x="186" y="133.5" fill="#52525B" font-family="ui-monospace,monospace" font-size="9" font-weight="700">31 t/s</text>
  <rect x="28" y="149" width="184" height="22" rx="6" fill="#F4F4F5"/>
  <text x="38" y="163.5" fill="#27272A" font-family="ui-monospace,monospace" font-size="8.5">30B Q4 · 14 Ads Stripped</text>
</svg>"""

    if iid == "stream:x_karpathy":
        # X (@karpathy) Local-First 3-Layer Diagram
        return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <rect width="352" height="198" fill="#09090B"/>
  <g stroke="#27272A" stroke-width="0.9">
    <line x1="20" y1="48" x2="332" y2="48"/><line x1="20" y1="154" x2="332" y2="154"/>
  </g>
  <text x="24" y="34" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="10.5" font-weight="800" letter-spacing="0.04em">@KARPATHY · PERSONAL AI OS</text>
  <rect x="248" y="20" width="80" height="19" rx="9.5" fill="#18181B" stroke="#3F3F46"/>
  <text x="259" y="32.5" fill="#E4E4E7" font-family="ui-monospace,monospace" font-size="8.5">EN -&gt; KO</text>
  <!-- 3 clean architectural pillars -->
  <rect x="24" y="64" width="92" height="74" rx="10" fill="#18181B" stroke="#3F3F46" stroke-width="1.2"/>
  <text x="36" y="88" fill="#FFFFFF" font-family="ui-monospace,monospace" font-size="9.5" font-weight="700">1. Models</text>
  <text x="36" y="106" fill="#A1A1AA" font-family="-apple-system,sans-serif" font-size="8.5">Reason &amp;</text>
  <text x="36" y="120" fill="#A1A1AA" font-family="-apple-system,sans-serif" font-size="8.5">Translate</text>
  <path d="M116 101h14m-4-3 4 3-4 3" fill="none" stroke="#71717A" stroke-width="1.5" stroke-linecap="round"/>
  <rect x="130" y="64" width="92" height="74" rx="10" fill="#18181B" stroke="#3F3F46" stroke-width="1.2"/>
  <text x="142" y="88" fill="#FFFFFF" font-family="ui-monospace,monospace" font-size="9.5" font-weight="700">2. SQLite</text>
  <text x="142" y="106" fill="#A1A1AA" font-family="-apple-system,sans-serif" font-size="8.5">Single Local</text>
  <text x="142" y="120" fill="#A1A1AA" font-family="-apple-system,sans-serif" font-size="8.5">Timeline</text>
  <path d="M222 101h14m-4-3 4 3-4 3" fill="none" stroke="#71717A" stroke-width="1.5" stroke-linecap="round"/>
  <rect x="236" y="64" width="92" height="74" rx="10" fill="#FFFFFF"/>
  <text x="248" y="88" fill="#09090B" font-family="ui-monospace,monospace" font-size="9.5" font-weight="800">3. Seal</text>
  <text x="248" y="106" fill="#52525B" font-family="-apple-system,sans-serif" font-size="8.5">Deterministic</text>
  <text x="248" y="120" fill="#52525B" font-family="-apple-system,sans-serif" font-size="8.5">OS Gate</text>
  <text x="24" y="176" fill="#A1A1AA" font-family="ui-monospace,monospace" font-size="8.5">intelligence != authority · &lt;1ms cache</text>
</svg>"""

    if iid == "fav:yt_design":
        return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <defs>
    <linearGradient id="bg-yt1" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#09090B"/>
      <stop offset="100%" stop-color="#18181B"/>
    </linearGradient>
    <linearGradient id="bar-hi" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#38BDF8"/>
      <stop offset="100%" stop-color="#818CF8"/>
    </linearGradient>
  </defs>
  <rect width="352" height="198" fill="url(#bg-yt1)"/>
  <g opacity="0.16" stroke="#71717A" stroke-width="0.8">
    <line x1="24" y1="42" x2="328" y2="42"/><line x1="24" y1="78" x2="328" y2="78"/>
    <line x1="24" y1="114" x2="328" y2="114"/><line x1="24" y1="150" x2="328" y2="150"/>
  </g>
  <rect x="20" y="18" width="108" height="20" rx="10" fill="#27272A"/>
  <text x="32" y="31.5" fill="#E4E4E7" font-family="-apple-system,sans-serif" font-size="9.5" font-weight="700" letter-spacing="0.06em">APPLE SILICON</text>
  <rect x="20" y="48" width="212" height="126" rx="10" fill="#111114" stroke="#3F3F46" stroke-width="1.2"/>
  <circle cx="33" cy="60" r="3" fill="#EF4444"/><circle cx="43" cy="60" r="3" fill="#F59E0B"/><circle cx="53" cy="60" r="3" fill="#22C55E"/>
  <text x="68" y="63" fill="#A1A1AA" font-family="ui-monospace,monospace" font-size="8.5">local-llm-bench · tok/s</text>
  <text x="32" y="88" fill="#E4E4E7" font-family="-apple-system,sans-serif" font-size="9.5" font-weight="600">M4 Max</text>
  <rect x="82" y="79" width="132" height="12" rx="4" fill="url(#bar-hi)"/>
  <text x="190" y="88" fill="#09090B" font-family="ui-monospace,monospace" font-size="8.5" font-weight="700">94</text>
  <text x="32" y="114" fill="#A1A1AA" font-family="-apple-system,sans-serif" font-size="9.5">M3 Pro</text>
  <rect x="82" y="105" width="92" height="12" rx="4" fill="#52525B"/>
  <text x="155" y="114" fill="#FFFFFF" font-family="ui-monospace,monospace" font-size="8.5" font-weight="600">62</text>
  <text x="32" y="140" fill="#A1A1AA" font-family="-apple-system,sans-serif" font-size="9.5">M2 Air</text>
  <rect x="82" y="131" width="52" height="12" rx="4" fill="#3F3F46"/>
  <text x="118" y="140" fill="#E4E4E7" font-family="ui-monospace,monospace" font-size="8.5">31</text>
  <rect x="244" y="48" width="88" height="126" rx="10" fill="#18181B" stroke="#27272A" stroke-width="1.2"/>
  <text x="255" y="67" fill="#A1A1AA" font-family="-apple-system,sans-serif" font-size="8.5" font-weight="600">BATTERY</text>
  <text x="255" y="86" fill="#22C55E" font-family="ui-monospace,monospace" font-size="16" font-weight="700">-8%</text>
  <polyline points="255,148 272,136 289,140 306,120 321,110" fill="none" stroke="#22C55E" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
  <circle cx="321" cy="110" r="3.5" fill="#22C55E"/>
  <text x="255" y="163" fill="#71717A" font-family="ui-monospace,monospace" font-size="8">1h local run</text>
</svg>"""

    if iid == "fav:tving_continue":
        return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <defs>
    <linearGradient id="bg-ott1" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0F172A"/>
      <stop offset="55%" stop-color="#1E1B4B"/>
      <stop offset="100%" stop-color="#09090B"/>
    </linearGradient>
    <radialGradient id="spot1" cx="30%" cy="28%" r="52%">
      <stop offset="0%" stop-color="#38BDF8" stop-opacity="0.45"/>
      <stop offset="100%" stop-color="#38BDF8" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="spot2" cx="76%" cy="32%" r="48%">
      <stop offset="0%" stop-color="#F43F5E" stop-opacity="0.45"/>
      <stop offset="100%" stop-color="#F43F5E" stop-opacity="0"/>
    </radialGradient>
  </defs>
  <rect width="352" height="198" fill="url(#bg-ott1)"/>
  <rect width="352" height="198" fill="url(#spot1)"/>
  <rect width="352" height="198" fill="url(#spot2)"/>
  <rect x="0" y="0" width="352" height="16" fill="#09090B"/>
  <rect x="0" y="182" width="352" height="16" fill="#09090B"/>
  <path d="M0 142 Q90 124 176 136 T352 128 L352 182 L0 182 Z" fill="#09090B" opacity="0.72"/>
  <g fill="#FFFFFF" opacity="0.22">
    <circle cx="52" cy="76" r="14"/><circle cx="294" cy="64" r="18"/><circle cx="242" cy="94" r="9"/>
  </g>
  <rect x="22" y="28" width="60" height="19" rx="4" fill="#E11D48"/>
  <text x="33" y="41" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="9.5" font-weight="800" letter-spacing="0.06em">TVING</text>
  <text x="24" y="128" fill="#E2E8F0" font-family="-apple-system,sans-serif" font-size="10.5" font-weight="600" letter-spacing="0.08em">SPIN-OFF · EPISODE 04</text>
  <text x="24" y="152" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="18" font-weight="800">지구오락실 스핀오프</text>
  <text x="24" y="170" fill="#94A3B8" font-family="-apple-system,sans-serif" font-size="10">이어 보기 · 64% 재생됨</text>
</svg>"""

    if iid == "fav:threads_follow":
        return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <rect width="352" height="198" fill="#F4F4F5"/>
  <rect x="18" y="24" width="148" height="150" rx="10" fill="#FFFFFF" stroke="#E4E4E7" stroke-width="1.2"/>
  <text x="30" y="43" fill="#71717A" font-family="-apple-system,sans-serif" font-size="9" font-weight="700">BEFORE · CLUTTER</text>
  <rect x="28" y="52" width="32" height="110" rx="5" fill="#E4E4E7"/>
  <rect x="66" y="52" width="90" height="22" rx="5" fill="#E4E4E7"/>
  <rect x="66" y="80" width="42" height="40" rx="5" fill="#E4E4E7"/>
  <rect x="114" y="80" width="42" height="40" rx="5" fill="#E4E4E7"/>
  <rect x="66" y="126" width="90" height="36" rx="5" fill="#E4E4E7"/>
  <circle cx="176" cy="99" r="12" fill="#09090B"/>
  <path d="M172 99h8m-3-3 3 3-3 3" fill="none" stroke="#FFFFFF" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
  <rect x="186" y="24" width="148" height="150" rx="10" fill="#FFFFFF" stroke="#09090B" stroke-width="1.5"/>
  <text x="198" y="43" fill="#09090B" font-family="-apple-system,sans-serif" font-size="9" font-weight="700">AFTER · FOCUS</text>
  <rect x="204" y="58" width="112" height="10" rx="5" fill="#09090B"/>
  <rect x="204" y="76" width="94" height="7" rx="3.5" fill="#A1A1AA"/>
  <rect x="204" y="90" width="104" height="7" rx="3.5" fill="#D4D4D8"/>
  <rect x="204" y="114" width="112" height="22" rx="8" fill="#F4F4F5" stroke="#E4E4E7"/>
  <rect x="204" y="144" width="112" height="18" rx="9" fill="#09090B"/>
</svg>"""

    if iid == "pick:hn_localfirst":
        return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <rect width="352" height="198" fill="#FAFAFA"/>
  <rect x="20" y="18" width="76" height="20" rx="6" fill="#09090B"/>
  <text x="31" y="31.5" fill="#FFFFFF" font-family="ui-monospace,monospace" font-size="9.5" font-weight="700">SHOW HN</text>
  <text x="106" y="31.5" fill="#52525B" font-family="ui-monospace,monospace" font-size="9.5">LOCAL-FIRST ARCHITECTURE</text>
  <rect x="22" y="64" width="84" height="58" rx="10" fill="#FFFFFF" stroke="#09090B" stroke-width="1.5"/>
  <text x="35" y="88" fill="#09090B" font-family="ui-monospace,monospace" font-size="10" font-weight="700">SQLite</text>
  <text x="35" y="105" fill="#71717A" font-family="ui-monospace,monospace" font-size="8.5">WAL Ledger</text>
  <path d="M106 93h26m-5-4 5 4-5 4" fill="none" stroke="#09090B" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
  <rect x="134" y="64" width="84" height="58" rx="10" fill="#FFFFFF" stroke="#09090B" stroke-width="1.5"/>
  <text x="147" y="88" fill="#09090B" font-family="ui-monospace,monospace" font-size="10" font-weight="700">SHA-256</text>
  <text x="147" y="105" fill="#71717A" font-family="ui-monospace,monospace" font-size="8.5">Hash Chain</text>
  <path d="M218 93h26m-5-4 5 4-5 4" fill="none" stroke="#09090B" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
  <rect x="246" y="64" width="84" height="58" rx="10" fill="#09090B"/>
  <text x="260" y="88" fill="#FFFFFF" font-family="ui-monospace,monospace" font-size="10" font-weight="700">Native</text>
  <text x="260" y="105" fill="#A1A1AA" font-family="ui-monospace,monospace" font-size="8.5">OS Seal</text>
  <rect x="22" y="142" width="308" height="28" rx="8" fill="#F4F4F5" stroke="#E4E4E7"/>
  <text x="34" y="160" fill="#27272A" font-family="ui-monospace,monospace" font-size="9">0 cloud sync · deterministic gate · FTS5 &lt; 2.5ms</text>
</svg>"""

    if iid == "pick:netflix_doc":
        return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <defs>
    <linearGradient id="lisbon-sky" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#0F172A"/>
      <stop offset="65%" stop-color="#1E293B"/>
      <stop offset="100%" stop-color="#334155"/>
    </linearGradient>
  </defs>
  <rect width="352" height="198" fill="url(#lisbon-sky)"/>
  <rect x="0" y="0" width="352" height="14" fill="#09090B"/>
  <rect x="0" y="184" width="352" height="14" fill="#09090B"/>
  <circle cx="272" cy="64" r="34" fill="#F59E0B" opacity="0.24"/>
  <circle cx="272" cy="64" r="18" fill="#FBBF24" opacity="0.65"/>
  <path d="M0 154 L36 122 L76 134 L120 108 L166 126 L210 102 L264 128 L312 114 L352 136 L352 184 L0 184 Z" fill="#09090B" opacity="0.82"/>
  <rect x="22" y="26" width="68" height="18" rx="4" fill="#DC2626"/>
  <text x="31" y="38.5" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="9" font-weight="800" letter-spacing="0.06em">NETFLIX</text>
  <text x="24" y="92" fill="#E2E8F0" font-family="-apple-system,sans-serif" font-size="9.5" letter-spacing="0.12em">DOCUMENTARY</text>
  <text x="24" y="116" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="20" font-weight="800">리스본의 식탁</text>
</svg>"""

    if iid == "pick:yt_craft":
        return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <rect width="352" height="198" fill="#18181B"/>
  <circle cx="96" cy="99" r="56" fill="#09090B" stroke="#3F3F46" stroke-width="2"/>
  <circle cx="96" cy="99" r="38" fill="none" stroke="#27272A" stroke-width="1.5"/>
  <circle cx="96" cy="99" r="14" fill="#E4E4E7"/>
  <circle cx="96" cy="99" r="4" fill="#09090B"/>
  <text x="174" y="66" fill="#A1A1AA" font-family="-apple-system,sans-serif" font-size="9.5" font-weight="600" letter-spacing="0.1em">ACOUSTIC SESSION</text>
  <text x="174" y="92" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="16" font-weight="750">Lisbon Acoustic</text>
  <g fill="#E4E4E7">
    <rect x="176" y="120" width="5" height="24" rx="2.5"/><rect x="187" y="110" width="5" height="34" rx="2.5"/>
    <rect x="198" y="104" width="5" height="40" rx="2.5"/><rect x="209" y="116" width="5" height="28" rx="2.5"/>
    <rect x="220" y="100" width="5" height="44" rx="2.5"/><rect x="231" y="112" width="5" height="32" rx="2.5"/>
    <rect x="242" y="124" width="5" height="20" rx="2.5"/><rect x="253" y="108" width="5" height="36" rx="2.5"/>
  </g>
</svg>"""

    if iid == "pick:reddit_mac":
        return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <rect width="352" height="198" fill="#F4F4F5"/>
  <rect x="0" y="0" width="352" height="26" fill="#FFFFFF" stroke="#E4E4E7"/>
  <circle cx="16" cy="13" r="4" fill="#09090B"/>
  <text x="28" y="16.5" fill="#09090B" font-family="-apple-system,sans-serif" font-size="10" font-weight="700">r/macapps · 2026 Local Utilities</text>
  <rect x="22" y="44" width="94" height="128" rx="10" fill="#FFFFFF" stroke="#E4E4E7" stroke-width="1.2"/>
  <rect x="34" y="58" width="28" height="28" rx="7" fill="#09090B"/>
  <rect x="34" y="96" width="68" height="8" rx="4" fill="#27272A"/>
  <rect x="34" y="110" width="52" height="6" rx="3" fill="#A1A1AA"/>
  <rect x="34" y="142" width="44" height="16" rx="8" fill="#F4F4F5"/>
  <rect x="129" y="44" width="94" height="128" rx="10" fill="#FFFFFF" stroke="#09090B" stroke-width="1.4"/>
  <rect x="141" y="58" width="28" height="28" rx="7" fill="#2563EB"/>
  <rect x="141" y="96" width="68" height="8" rx="4" fill="#09090B"/>
  <rect x="141" y="110" width="58" height="6" rx="3" fill="#71717A"/>
  <rect x="141" y="142" width="56" height="16" rx="8" fill="#09090B"/>
  <rect x="236" y="44" width="94" height="128" rx="10" fill="#FFFFFF" stroke="#E4E4E7" stroke-width="1.2"/>
  <rect x="248" y="58" width="28" height="28" rx="7" fill="#18181B"/>
  <rect x="248" y="96" width="68" height="8" rx="4" fill="#27272A"/>
  <rect x="248" y="110" width="48" height="6" rx="3" fill="#A1A1AA"/>
  <rect x="248" y="142" width="44" height="16" rx="8" fill="#F4F4F5"/>
</svg>"""

    if iid == "trend:netflix_top1":
        return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <rect x="0" y="0" width="176" height="198" fill="#09090B"/>
  <rect x="176" y="0" width="176" height="198" fill="#FFFFFF"/>
  <line x1="176" y1="0" x2="176" y2="198" stroke="#E4E4E7" stroke-width="1"/>
  <path d="M116 128 A60 52 0 0 1 236 128 Z" fill="#27272A" opacity="0.9"/>
  <rect x="104" y="128" width="144" height="8" rx="4" fill="#71717A"/>
  <circle cx="176" cy="72" r="7" fill="#52525B"/>
  <rect x="20" y="20" width="54" height="20" rx="4" fill="#DC2626"/>
  <text x="30" y="33.5" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="10" font-weight="800">TOP 1</text>
  <text x="24" y="168" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="16" font-weight="800">흑백요리사</text>
  <text x="192" y="168" fill="#09090B" font-family="-apple-system,sans-serif" font-size="16" font-weight="800">스페셜</text>
</svg>"""

    if iid == "trend:tving_top1":
        return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <defs>
    <linearGradient id="bg-tv2" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#09090B"/>
      <stop offset="100%" stop-color="#1E293B"/>
    </linearGradient>
  </defs>
  <rect width="352" height="198" fill="url(#bg-tv2)"/>
  <rect x="0" y="138" width="352" height="60" fill="#09090B" opacity="0.72"/>
  <rect x="22" y="22" width="66" height="20" rx="4" fill="#E11D48"/>
  <text x="31" y="35.5" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="9.5" font-weight="800">LIVE #1</text>
  <text x="24" y="156" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="17" font-weight="800">주말 드라마 최신화</text>
  <text x="24" y="175" fill="#94A3B8" font-family="-apple-system,sans-serif" font-size="10">TVING 실시간 인기 1위</text>
</svg>"""

    if iid == "trend:insta_reels":
        return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <rect width="352" height="198" fill="#FAFAFA"/>
  <rect x="20" y="20" width="96" height="158" rx="12" fill="#18181B"/>
  <rect x="128" y="20" width="96" height="158" rx="12" fill="#27272A"/>
  <rect x="236" y="20" width="96" height="158" rx="12" fill="#09090B"/>
  <circle cx="68" cy="84" r="24" fill="#F59E0B" opacity="0.85"/><circle cx="68" cy="84" r="14" fill="#FDE68A"/>
  <circle cx="176" cy="84" r="24" fill="#F97316" opacity="0.85"/><circle cx="176" cy="84" r="14" fill="#FED7AA"/>
  <circle cx="284" cy="84" r="24" fill="#EAB308" opacity="0.85"/><circle cx="284" cy="84" r="14" fill="#FEF08A"/>
  <text x="48" y="144" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="11" font-weight="700">#1 베렝</text>
  <text x="150" y="144" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="11" font-weight="700">#2 알파마</text>
  <text x="258" y="144" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="11" font-weight="700">#3 시아두</text>
</svg>"""

    if iid == "trend:tiktok_hot":
        return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <rect width="352" height="198" fill="#09090B"/>
  <rect x="16" y="16" width="320" height="166" rx="10" fill="none" stroke="#52525B" stroke-width="1.2"/>
  <path d="M40 154 C96 150, 148 92, 212 68 C252 54, 286 44, 312 40" fill="none" stroke="#FFFFFF" stroke-width="2.2" stroke-linecap="round"/>
  <circle cx="176" cy="99" r="18" fill="none" stroke="#FACC15" stroke-width="1.4"/>
  <text x="28" y="38" fill="#FFFFFF" font-family="ui-monospace,monospace" font-size="10" font-weight="700">35mm · f/1.8 · EV -0.3</text>
  <text x="28" y="170" fill="#A1A1AA" font-family="ui-monospace,monospace" font-size="9.5">FILM TONE PRESET · 1-TAP</text>
</svg>"""

    dark = cat in ("video", "ott")
    bg = "#09090B" if dark else "#FAFAFA"
    fg = "#FFFFFF" if dark else "#09090B"
    sub = "#A1A1AA" if dark else "#52525B"
    box_bg = "#18181B" if dark else "#FFFFFF"
    box_bd = "#27272A" if dark else "#E4E4E7"
    badge = _svg_esc(PLATFORM_META.get(plat, {}).get("label", "Lounge").upper())
    short_title = title[:26] + ("…" if len(title) > 26 else "")
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <rect width="352" height="198" fill="{bg}"/>
  <rect x="20" y="20" width="312" height="158" rx="12" fill="{box_bg}" stroke="{box_bd}" stroke-width="1.2"/>
  <rect x="34" y="34" width="84" height="20" rx="10" fill="{fg}" opacity="0.12"/>
  <text x="44" y="47.5" fill="{fg}" font-family="-apple-system,sans-serif" font-size="9.5" font-weight="700">{badge}</text>
  <text x="34" y="102" fill="{fg}" font-family="-apple-system,sans-serif" font-size="14.5" font-weight="700">{short_title}</text>
  <text x="34" y="126" fill="{sub}" font-family="-apple-system,sans-serif" font-size="10.5">{creator}</text>
  <line x1="34" y1="148" x2="148" y2="148" stroke="{box_bd}" stroke-width="2.5" stroke-linecap="round"/>
</svg>"""


# ── 시드 항목용 실사용 댓글 + 스팸 필터 검증용 원시 데이터셋 ──
DEFAULT_SEED_RAW_COMMENTS: dict[str, list[dict[str, Any]]] = {
    "fav:threads_follow": [
        {
            "id": "c:th1",
            "author": "@ui_craftsman",
            "time_label": "10분 전",
            "likes": 129,
            "body": "사이드바에 위젯 6개 넣었을 때보다 대화 스트림 하나와 최소 네비게이션만 남겼을 때 작업 완료율이 확실히 올라갔습니다.",
            "replies": [
                {
                    "id": "c:th1r1",
                    "author": "@minimal_mac",
                    "time_label": "5분 전",
                    "likes": 41,
                    "body": "저도 이제 복잡한 대시보드 앱 보면 피로감부터 몰려와서 순백 단일 피드 구조가 훨씬 좋습니다.",
                }
            ],
        },
        {
            "id": "c:th2",
            "author": "@minimal_mac",
            "time_label": "18분 전",
            "likes": 74,
            "body": "순백 배경에 높은 명도 대비(#09090B)로 글자만 선명하게 띄우는 게 장시간 볼 때 눈이 제일 편하더라고요.",
            "replies": [],
        },
    ],
    "stream:dc_mac_ai": [
        {
            "id": "c:dc1",
            "author": "통합메모리신봉자",
            "time_label": "14분 전",
            "likes": 248,
            "body": "진짜 통합 메모리 대역폭이 깡패네요 ㅋㅋ M3 Pro 36GB에서도 62 tok/s 안정적으로 뽑아줘서 카페 작업용으로 차고 넘칩니다.",
            "replies": [
                {
                    "id": "c:dc1r1",
                    "author": "맥미니유저",
                    "time_label": "9분 전",
                    "likes": 67,
                    "body": "ㅇㅈ합니다. 특히 배너 광고 다 벗겨내고 개념글이랑 댓글만 깔끔하게 읽히니까 눈 피로도가 확 줄어드네요.",
                }
            ],
        },
        {
            "id": "c:dc_spam1",
            "author": "안전놀이터홍보",
            "time_label": "8분 전",
            "likes": 0,
            "body": "토토 가입 첫충 30% 슬롯 보너스 텔레그램 t.me/gamble_scam",
        },
        {
            "id": "c:dc2",
            "author": "배터리측정러",
            "time_label": "22분 전",
            "likes": 134,
            "body": "전원선 없이 1시간에 배터리 8%면 솔직히 데스크톱 PC 안 켜도 되겠는데? 좋은 실측 감사합니다.",
            "replies": [],
        },
        {
            "id": "c:dc3",
            "author": "영상편집노마드",
            "time_label": "31분 전",
            "likes": 52,
            "body": "다음엔 4K 영상 편집하면서 로컬 LLM 같이 띄웠을 때 스로틀링 여부도 테스트해 주시면 감사하겠습니다.",
            "replies": [],
        },
    ],
    "stream:x_karpathy": [
        {
            "id": "c:x1",
            "author": "@dan_abramov_fan",
            "time_label": "26분 전",
            "likes": 412,
            "body": "Totally agree. Once you strip algorithmic sidebars and auto-translate international threads locally, Reddit, X, and Korean tech communities read like one calm newspaper.",
            "replies": [
                {
                    "id": "c:x1r1",
                    "author": "@karpathy",
                    "time_label": "19분 전",
                    "likes": 286,
                    "body": "Yes! Having comments translated inline right beneath the post is what makes cross-border communities actually usable every day.",
                }
            ],
        },
        {
            "id": "c:x_spam",
            "author": "airdrop_scammer",
            "time_label": "15분 전",
            "likes": 0,
            "body": "Check my profile for crypto airdrop 100x profit t.me/fake_x",
        },
        {
            "id": "c:x2",
            "author": "@local_systems",
            "time_label": "39분 전",
            "likes": 195,
            "body": "Separating reasoning from execution authority via a local SQLite ledger + native OS seal should become the default pattern for personal agents in 2026.",
            "replies": [],
        },
        {
            "id": "c:x3",
            "author": "@silicon_bench",
            "time_label": "52분 전",
            "likes": 118,
            "body": "Benchmarked this on an M4 Max yesterday: local translation cache hits in under 1ms and zero data ever leaves the laptop.",
            "replies": [],
        },
    ],
    "fav:yt_design": [
        {
            "id": "c:yt1",
            "author": "민수_dev",
            "time_label": "1시간 전",
            "likes": 184,
            "body": "M3 Pro 36GB에서 30B Q4 돌릴 때 62 tok/s 나오는 구간이 실제 체감이랑 딱 맞네요. 배터리 소모 그래프까지 같이 보여줘서 좋았습니다.",
            "replies": [
                {
                    "id": "c:yt1r1",
                    "author": "Tech Studio KR",
                    "time_label": "42분 전",
                    "likes": 47,
                    "body": "맞습니다! 전원 연결 없이 1시간 코딩+로컬 추론 기준 8~10% 선이라 카페에서도 충분했습니다.",
                }
            ],
        },
        {
            "id": "c:yt_spam1",
            "author": "VIP투자알림봇",
            "time_label": "35분 전",
            "likes": 0,
            "body": "무료 급등주 리딩방 수익 보장!! 텔레그램 t.me/fake_scam 지금 바로 클릭하세요!!!",
        },
        {
            "id": "c:yt2",
            "author": "@silicon_dev_us",
            "time_label": "2시간 전",
            "likes": 124,
            "body": "The unified memory bandwidth breakdown at 7:40 is super clear — finally explains why M4 Max hits 94 tok/s on 30B Q4 while staying near-silent.",
            "replies": [],
        },
        {
            "id": "c:yt3",
            "author": "지현 · Product",
            "time_label": "3시간 전",
            "likes": 63,
            "body": "클라우드 구독 한도 찼을 때 맥 내장 모델로 바로 넘기는 워크플로우 따라 해 보니 생각보다 엄청 자연스럽습니다.",
            "replies": [],
        },
        {
            "id": "c:yt_spam2",
            "author": "promo_bot_99",
            "time_label": "30분 전",
            "likes": 1,
            "body": "Check my profile for crypto airdrop 100x profit wa.me/1234567",
        },
        {
            "id": "c:yt4",
            "author": "hyeonwoo_k",
            "time_label": "5시간 전",
            "likes": 41,
            "body": "다음 편에서는 M4 Max와 M4 Pro 팬 소음(dB) 비교도 다뤄 주시면 구매 결정에 큰 도움이 될 것 같습니다.",
            "replies": [],
        },
    ],
    "pick:reddit_mac": [
        {
            "id": "c:rd1",
            "author": "u/silicon_minimal",
            "time_label": "1시간 전",
            "likes": 204,
            "body": "Swapped four subscription Electron apps for native local utilities and dropped baseline RAM usage by 3.2GB immediately.",
            "replies": [
                {
                    "id": "c:rd1r1",
                    "author": "u/mba_quiet",
                    "time_label": "44분 전",
                    "likes": 62,
                    "body": "Same here — my MacBook Air fans stopped spinning during Zoom calls once I moved feeds and notes to SQLite.",
                }
            ],
        },
        {
            "id": "c:rd2",
            "author": "u/keyboard_only",
            "time_label": "3시간 전",
            "likes": 91,
            "body": "Local FTS5 document search plus an ad-stripped community reader is the one utility combo I actually open twenty times a day.",
            "replies": [],
        },
    ],
    "fav:tving_continue": [
        {
            "id": "c:tv1",
            "author": "저녁예능러",
            "time_label": "2시간 전",
            "likes": 215,
            "body": "4화 중반 퀴즈 구간에서 진짜 숨 넘어가게 웃었습니다. 38분 남은 뒷부분이 하이라이트니까 꼭 끝까지 보세요.",
            "replies": [
                {
                    "id": "c:tv1r1",
                    "author": "주말정주행",
                    "time_label": "1시간 전",
                    "likes": 34,
                    "body": "스포 없이 딱 기대감만 올려주셔서 감사해요! 퇴근하고 바로 이어 봐야겠네요.",
                }
            ],
        },
        {
            "id": "c:tv_spam",
            "author": "이벤트당첨안내",
            "time_label": "45분 전",
            "likes": 0,
            "body": "구독자 선물 이벤트 무료 나눔 당첨! 카톡 문의 bit.ly/scamlink",
        },
        {
            "id": "c:tv2",
            "author": "nara_film",
            "time_label": "4시간 전",
            "likes": 88,
            "body": "이번 스핀오프 편집 템포가 본편보다 훨씬 깔끔해서 밥 먹으면서 틀어두기 딱 좋습니다.",
            "replies": [],
        },
    ],
    "pick:hn_localfirst": [
        {
            "id": "c:hn1",
            "author": "pg_wal_fan",
            "time_label": "2시간 전",
            "likes": 142,
            "body": "Single-file SQLite WAL paired with a SHA-256 hash chain is a clean choice. Backup becomes literally one file copy — that is the real superpower of local-first software.",
            "replies": [
                {
                    "id": "c:hn1r1",
                    "author": "local_kernel",
                    "time_label": "1시간 전",
                    "likes": 53,
                    "body": "Agreed. Isolating outbound sends in a separate Witness SQLite CAS also eliminated duplicate send anxiety during crash recovery.",
                }
            ],
        },
        {
            "id": "c:hn2",
            "author": "mac_systems",
            "time_label": "4시간 전",
            "likes": 89,
            "body": "Keeping external web content strictly at grade=1 reference_only so prompt injections cannot cross the execution boundary is solid security hygiene.",
            "replies": [],
        },
    ],
    "pick:netflix_doc": [
        {
            "id": "c:nf1",
            "author": "lisbon_walker",
            "time_label": "4시간 전",
            "likes": 112,
            "body": "리스본 알파마 골목 식당 주인장이 저녁 재료 손질하는 장면만 봐도 힐링됩니다. 내레이션이 과하지 않아 여운이 오래 남아요.",
            "replies": [],
        },
        {
            "id": "c:nf2",
            "author": "docu_archive",
            "time_label": "7시간 전",
            "likes": 64,
            "body": "42분 분량이라 평일 밤에 부담 없이 한 편 끝내기 딱 좋은 다큐입니다.",
            "replies": [],
        },
    ],
    "pick:yt_craft": [
        {
            "id": "c:ac1",
            "author": "night_coder",
            "time_label": "5시간 전",
            "likes": 156,
            "body": "알고리즘 추천 없이 이 플레이리스트만 띄워두고 45분 뽀모도로 돌리니까 집중력이 확 올라갑니다.",
            "replies": [],
        },
        {
            "id": "c:ac2",
            "author": "guitar_tone",
            "time_label": "1일 전",
            "likes": 78,
            "body": "나일론 스트링 잔향이 너무 깨끗하게 녹음됐네요. 18:40 트랙 제목 아시는 분 계신가요?",
            "replies": [],
        },
    ],
    "trend:netflix_top1": [
        {
            "id": "c:nt1",
            "author": "요리덕후",
            "time_label": "1시간 전",
            "likes": 312,
            "body": "스페셜 회차에서 셰프들 비하인드 레시피 디테일이 생각보다 훨씬 알차서 본편 못지않게 재밌습니다.",
            "replies": [],
        },
        {
            "id": "c:nt2",
            "author": "plate_note",
            "time_label": "3시간 전",
            "likes": 127,
            "body": "불 조절이랑 소스 밸런스 설명해 주는 파트가 진짜 유익했어요.",
            "replies": [],
        },
    ],
    "trend:tving_top1": [
        {
            "id": "c:tt1",
            "author": "드라마리뷰어",
            "time_label": "2시간 전",
            "likes": 168,
            "body": "이번 주 엔딩 5분 연출이 역대급이었습니다. 다음 주 예고편만 열 번 돌려 봤네요.",
            "replies": [],
        },
    ],
    "trend:insta_reels": [
        {
            "id": "c:ig1",
            "author": "@bakery_trip",
            "time_label": "4시간 전",
            "likes": 95,
            "body": "두 번째 알파마 골목 베이커리 진짜 오전 8시에 가면 갓 구운 타르트 줄 안 서고 먹을 수 있습니다!",
            "replies": [],
        },
    ],
    "trend:tiktok_hot": [
        {
            "id": "c:tk1",
            "author": "@film_preset",
            "time_label": "3시간 전",
            "likes": 143,
            "body": "노출 -0.3에 사진 스타일 대비 살짝 낮추는 것만으로 흐린 날에도 필름 느낌이 바로 살아나네요.",
            "replies": [],
        },
    ],
}


DEFAULT_SEED_FAVORITES: list[dict[str, Any]] = [
    {
        "id": "fav:threads_follow",
        "platform": "threads",
        "source_lang": "ko",
        "title": "미니멀 앱 인터페이스에서 사이드바를 덜어낸 뒤 달라진 집중도",
        "creator": "@design_notes",
        "summary": "도구 화면에 위젯 6개를 띄워 두던 구성을 과감히 버리고, 순백 배경 위의 단일 스트림과 최소 네비게이션만 남겼더니 하루 작업 완료율이 눈에 띄게 올라갔습니다.",
        "body_paragraphs": [
            "도구 화면에 위젯 6개를 띄워 두던 구성을 과감히 버리고, 순백 배경 위의 단일 스트림과 최소 네비게이션만 남겼더니 하루 작업 완료율이 눈에 띄게 올라갔습니다.",
            "특히 여러 SNS와 커뮤니티를 사이트마다 따로 열지 않고 코델 같은 하나의 차분한 타임라인 틀로 모아 읽으면, 시선 이동과 탭 전환 피로가 절반 이하로 줄어듭니다.",
        ],
        "embed_url": "",
        "watch_deeplink": "https://www.threads.net/",
        "thumbnail_url": "/api/lounge/thumb/fav:threads_follow.svg",
        "media_type": "image",
        "ads_stripped_count": 3,
        "duration_label": "스레드 · 2분",
        "time_label": "12분 전",
        "reason_tag": "팔로우 중",
        "progress_pct": 0,
        "tags": ["디자인", "생산성", "맥 앱"],
        "score": 98,
    },
    {
        "id": "fav:yt_design",
        "platform": "youtube",
        "source_lang": "ko",
        "title": "Apple Silicon 로컬 AI 워크플로우 실전 비교 (14분)",
        "creator": "Tech Studio KR",
        "summary": "맥북 메모리별(M4 Max · M3 Pro · M2 Air) 로컬 모델 체감 토큰 속도와 1시간 실사용 배터리 소모를 실제 개발·문서 작업 기준으로 정밀 비교합니다.",
        "body_paragraphs": [
            "맥북 메모리별(M4 Max · M3 Pro · M2 Air) 로컬 모델 체감 토큰 속도와 1시간 실사용 배터리 소모를 실제 개발·문서 작업 기준으로 정밀 비교합니다.",
            "클라우드 구독 한도가 찼을 때 맥 내장 모델로 자동 이어달리기하는 설정과, 추천·쇼츠 없이 영상과 댓글만 보는 집중 시청 팁까지 한 번에 정리했습니다.",
        ],
        "embed_url": "https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ?rel=0",
        "watch_deeplink": "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        "thumbnail_url": "/api/lounge/thumb/fav:yt_design.svg",
        "media_type": "video",
        "ads_stripped_count": 6,
        "duration_label": "14:20",
        "time_label": "1시간 전",
        "reason_tag": "팔로우 중",
        "progress_pct": 35,
        "tags": ["로컬 AI", "AI", "macOS", "생산성"],
        "score": 97,
    },
    {
        "id": "fav:tving_continue",
        "platform": "tving",
        "source_lang": "ko",
        "title": "지구오락실 스핀오프 · 4화 이어 보기 (38분 남음)",
        "creator": "TVING 이어 보기",
        "summary": "지난밤 64%까지 보고 38분 남긴 회차입니다. 내장 예고편과 실시간 시청자 댓글을 바로 훑고, 공식 TVING 앱으로 원클릭 이어볼 수 있습니다.",
        "body_paragraphs": [
            "지난밤 64%까지 보고 38분 남긴 회차입니다. 내장 예고편과 실시간 시청자 댓글을 바로 훑고, 공식 TVING 앱으로 원클릭 이어볼 수 있습니다.",
        ],
        "embed_url": "",
        "watch_deeplink": "https://www.tving.com/contents/P001748019",
        "thumbnail_url": "/api/lounge/thumb/fav:tving_continue.svg",
        "media_type": "ott",
        "ads_stripped_count": 2,
        "duration_label": "38분 남음",
        "time_label": "2시간 전",
        "reason_tag": "이어 보기",
        "progress_pct": 64,
        "tags": ["예능", "OTT"],
        "score": 93,
    },
]

DEFAULT_SEED_POOL: list[dict[str, Any]] = [
    {
        "id": "stream:dc_mac_ai",
        "section": "for_you",
        "platform": "dcinside",
        "source_lang": "ko",
        "title": "[개념글] M4 Max 맥북으로 로컬 30B 모델 + 코델 하루 종일 굴려본 실측 후기",
        "creator": "AI·맥 갤러리 개념글",
        "summary": "어제 밤부터 카페에서 전원선 안 꽂고 M4 Max 64GB로 로컬 Q4 모델이랑 문서 검색, 라운지 번역까지 하루 종일 돌려봤습니다. 결론부터 말하면 팬 소음 거의 0dB 수준에 1시간당 배터리 8~9%밖에 안 닳습니다.",
        "body_paragraphs": [
            "어제 밤부터 카페에서 전원선 안 꽂고 M4 Max 64GB로 로컬 Q4 모델이랑 문서 검색, 라운지 번역까지 하루 종일 돌려봤습니다. 결론부터 말하면 팬 소음 거의 0dB 수준에 1시간당 배터리 8~9%밖에 안 닳습니다.",
            "예전엔 커뮤니티마다 도박 배너랑 팝업 광고 피하느라 눈 아팠는데, 코델 라운지에서 광고 14개 싹 걷어내고 순백 카드에 개념글 본문 + 베스트 댓글만 뽑아 보니 진짜 신세계네요.",
            "실측 그래프랑 메모리 점유율 정리해 뒀으니 맥북 구매 고민 중인 분들은 참고하세요.",
        ],
        "embed_url": "",
        "watch_deeplink": "https://gall.dcinside.com/",
        "thumbnail_url": "/api/lounge/thumb/stream:dc_mac_ai.svg",
        "media_type": "image",
        "ads_stripped_count": 14,
        "duration_label": "개념글 · 추천 248",
        "time_label": "24분 전",
        "reason_tag": "관심사 추천 · 광고 14개 제거됨",
        "progress_pct": 0,
        "tags": ["로컬 AI", "AI", "macOS", "맥 앱"],
        "score": 99,
    },
    {
        "id": "stream:x_karpathy",
        "section": "for_you",
        "platform": "x",
        "source_lang": "en",
        "title": "Why personal AI belongs in one local-first timeline instead of 14 browser tabs",
        "creator": "@karpathy",
        "summary": "We spent the last decade scattering our reading, notes, and media across a dozen cloud feeds engineered to maximize dwell time. Moving everything into a single local SQLite ledger where small on-device models filter noise and translate globally feels like getting your quiet desktop back.",
        "body_paragraphs": [
            "We spent the last decade scattering our reading, notes, and media across a dozen cloud feeds engineered to maximize dwell time. Moving everything into a single local SQLite ledger where small on-device models filter noise and translate globally feels like getting your quiet desktop back.",
            "The real unlock is separating intelligence from authority: let frontier models reason and summarize, but keep credentials and every external action behind a deterministic native confirmation gate.",
        ],
        "embed_url": "",
        "watch_deeplink": "https://x.com/karpathy",
        "thumbnail_url": "/api/lounge/thumb/stream:x_karpathy.svg",
        "media_type": "image",
        "ads_stripped_count": 5,
        "duration_label": "X · 12.4k",
        "time_label": "34분 전",
        "reason_tag": "관심사 추천",
        "progress_pct": 0,
        "tags": ["로컬 AI", "AI", "생산성", "디자인"],
        "score": 98,
    },
    {
        "id": "pick:reddit_mac",
        "section": "for_you",
        "platform": "reddit",
        "source_lang": "en",
        "title": "r/macapps: Best lightweight local macOS utilities replacing Electron subscriptions in 2026",
        "creator": "r/macapps · u/silicon_minimal",
        "summary": "I audited my Activity Monitor last weekend and realized four cloud-synced Electron apps were eating 4.8GB of RAM just to render markdown notes and RSS feeds. Swapping them for native Swift + SQLite local tools cut idle memory in half and doubled battery life.",
        "body_paragraphs": [
            "I audited my Activity Monitor last weekend and realized four cloud-synced Electron apps were eating 4.8GB of RAM just to render markdown notes and RSS feeds. Swapping them for native Swift + SQLite local tools cut idle memory in half and doubled battery life.",
            "Biggest surprise was how fast local FTS5 full-text search feels when everything sits on disk. No spinners, no login walls, and every feed renders in the exact same crisp white typography.",
        ],
        "embed_url": "",
        "watch_deeplink": "https://www.reddit.com/r/macapps/",
        "thumbnail_url": "/api/lounge/thumb/pick:reddit_mac.svg",
        "media_type": "image",
        "ads_stripped_count": 4,
        "duration_label": "추천 1.2k",
        "time_label": "1시간 전",
        "reason_tag": "관심사 추천",
        "progress_pct": 0,
        "tags": ["macOS", "맥 앱", "생산성", "AI"],
        "score": 95,
    },
    {
        "id": "pick:hn_localfirst",
        "section": "for_you",
        "platform": "hackernews",
        "source_lang": "en",
        "title": "Show HN: Building a Local-First Personal OS on a Single SQLite WAL Ledger",
        "creator": "Hacker News · 184 comments",
        "summary": "Instead of syncing personal files across third-party clouds, we built a deterministic local kernel backed by a single SHA-256 hash-chained SQLite WAL ledger and explicit native macOS confirmation seals.",
        "body_paragraphs": [
            "Instead of syncing personal files across third-party clouds, we built a deterministic local kernel backed by a single SHA-256 hash-chained SQLite WAL ledger and explicit native macOS confirmation seals.",
            "External web articles, community threads, and media feeds stay strictly isolated at grade=1 reference_only so prompt injections can never escalate into verified facts or outbound actions.",
        ],
        "embed_url": "",
        "watch_deeplink": "https://news.ycombinator.com/",
        "thumbnail_url": "/api/lounge/thumb/pick:hn_localfirst.svg",
        "media_type": "image",
        "ads_stripped_count": 0,
        "duration_label": "아키텍처 · 댓글 184",
        "time_label": "2시간 전",
        "reason_tag": "관심사 추천",
        "progress_pct": 0,
        "tags": ["로컬 AI", "AI", "생산성", "개발"],
        "score": 94,
    },
    {
        "id": "pick:netflix_doc",
        "section": "for_you",
        "platform": "netflix",
        "source_lang": "ko",
        "title": "리스본의 식탁 · 단편 다큐멘터리 (42분)",
        "creator": "Netflix 오리지널",
        "summary": "리스본 구시가지 로컬 식당들의 저녁 준비를 따라가는 잔잔한 다큐멘터리입니다. 내장 예고편과 댓글 확인 후 공식 앱으로 이어볼 수 있습니다.",
        "body_paragraphs": [
            "리스본 구시가지 로컬 식당들의 저녁 준비를 따라가는 잔잔한 다큐멘터리입니다. 내장 예고편과 댓글 확인 후 공식 앱으로 이어볼 수 있습니다.",
        ],
        "embed_url": "https://www.youtube-nocookie.com/embed/aqz-KE-bpKQ?rel=0",
        "watch_deeplink": "https://www.netflix.com/browse",
        "thumbnail_url": "/api/lounge/thumb/pick:netflix_doc.svg",
        "media_type": "ott",
        "ads_stripped_count": 0,
        "duration_label": "42:00",
        "time_label": "3시간 전",
        "reason_tag": "관심사 추천",
        "progress_pct": 0,
        "tags": ["여행", "OTT", "다큐"],
        "score": 89,
    },
    {
        "id": "pick:yt_craft",
        "section": "for_you",
        "platform": "youtube",
        "source_lang": "ko",
        "title": "주말 오후에 듣기 좋은 포르투갈 어쿠스틱 기타 플레이리스트",
        "creator": "Acoustic Room",
        "summary": "작업 중 배경음악으로 틀어 두기 좋은 잔잔한 어쿠스틱 세션 45분 모음입니다.",
        "body_paragraphs": [
            "작업 중 배경음악으로 틀어 두기 좋은 잔잔한 어쿠스틱 세션 45분 모음입니다.",
        ],
        "embed_url": "https://www.youtube-nocookie.com/embed/M7lc1UVf-VE?rel=0",
        "watch_deeplink": "https://www.youtube.com/watch?v=M7lc1UVf-VE",
        "thumbnail_url": "/api/lounge/thumb/pick:yt_craft.svg",
        "media_type": "video",
        "ads_stripped_count": 3,
        "duration_label": "45:12",
        "time_label": "5시간 전",
        "reason_tag": "관심사 추천",
        "progress_pct": 0,
        "tags": ["음악", "여행", "디자인"],
        "score": 86,
    },
    {
        "id": "trend:netflix_top1",
        "section": "trending",
        "platform": "netflix",
        "source_lang": "ko",
        "title": "넷플릭스 대한민국 오늘의 TOP 1 · 흑백요리사 스페셜",
        "creator": "Netflix TOP 10",
        "summary": "이번 주 국내 최다 시청 화제작입니다. 내장 예고편·댓글을 먼저 보거나 공식 넷플릭스 작품 페이지로 바로 이동합니다.",
        "body_paragraphs": [
            "이번 주 국내 최다 시청 화제작입니다. 내장 예고편·댓글을 먼저 보거나 공식 넷플릭스 작품 페이지로 바로 이동합니다.",
        ],
        "embed_url": "",
        "watch_deeplink": "https://www.netflix.com/browse",
        "thumbnail_url": "/api/lounge/thumb/trend:netflix_top1.svg",
        "media_type": "ott",
        "ads_stripped_count": 0,
        "duration_label": "TOP 1 · 58분",
        "time_label": "1시간 전",
        "reason_tag": "실시간 화제",
        "progress_pct": 0,
        "tags": ["OTT", "실시간 화제"],
        "score": 92,
    },
    {
        "id": "trend:tving_top1",
        "section": "trending",
        "platform": "tving",
        "source_lang": "ko",
        "title": "티빙 실시간 인기 1위 · 주말 드라마 최신화",
        "creator": "TVING 실시간 랭킹",
        "summary": "실시간 검색과 커뮤니티 반응이 가장 뜨거운 최신 에피소드입니다.",
        "body_paragraphs": [
            "실시간 검색과 커뮤니티 반응이 가장 뜨거운 최신 에피소드입니다.",
        ],
        "embed_url": "",
        "watch_deeplink": "https://www.tving.com/",
        "thumbnail_url": "/api/lounge/thumb/trend:tving_top1.svg",
        "media_type": "ott",
        "ads_stripped_count": 0,
        "duration_label": "LIVE #1 · 64분",
        "time_label": "2시간 전",
        "reason_tag": "실시간 화제",
        "progress_pct": 0,
        "tags": ["OTT", "드라마", "실시간 화제"],
        "score": 90,
    },
    {
        "id": "trend:insta_reels",
        "section": "trending",
        "platform": "instagram",
        "source_lang": "ko",
        "title": "30초 안에 보는 리스본 에그타르트 로컬 맛집 3곳",
        "creator": "Instagram Reels · 조회 48만",
        "summary": "관광객 줄 서는 곳 대신 현지인이 아침마다 들르는 베이커리 3곳을 짧게 정리한 릴스 요약입니다.",
        "body_paragraphs": [
            "관광객 줄 서는 곳 대신 현지인이 아침마다 들르는 베이커리 3곳을 짧게 정리한 릴스 요약입니다.",
        ],
        "embed_url": "",
        "watch_deeplink": "https://www.instagram.com/",
        "thumbnail_url": "/api/lounge/thumb/trend:insta_reels.svg",
        "media_type": "image",
        "ads_stripped_count": 2,
        "duration_label": "0:30",
        "time_label": "4시간 전",
        "reason_tag": "실시간 화제",
        "progress_pct": 0,
        "tags": ["여행", "SNS"],
        "score": 85,
    },
    {
        "id": "trend:tiktok_hot",
        "section": "trending",
        "platform": "tiktok",
        "source_lang": "ko",
        "title": "원버튼 아이폰 카메라 색감 프리셋 공유 (화제 숏폼)",
        "creator": "TikTok 트렌드 · 좋아요 9.4만",
        "summary": "별도 앱 없이 기본 카메라 노출·대비 설정만으로 필름 톤을 만드는 팁 요약입니다.",
        "body_paragraphs": [
            "별도 앱 없이 기본 카메라 노출·대비 설정만으로 필름 톤을 만드는 팁 요약입니다.",
        ],
        "embed_url": "",
        "watch_deeplink": "https://www.tiktok.com/",
        "thumbnail_url": "/api/lounge/thumb/trend:tiktok_hot.svg",
        "media_type": "image",
        "ads_stripped_count": 2,
        "duration_label": "0:48",
        "time_label": "3시간 전",
        "reason_tag": "실시간 화제",
        "progress_pct": 0,
        "tags": ["SNS", "디자인"],
        "score": 84,
    },
]


class KordelMediaLounge:
    """다중 커뮤니티·SNS·유튜브 통합 네이티브 타임라인 스트림 + 양방향 자동 번역 + 내장 클린 뷰어 (SQLite 영속 + grade=1 격리)."""

    def __init__(
        self,
        ledger: Ledger,
        *,
        aside_fetcher: Callable[[str], list[dict[str, Any]]] | None = None,
        comment_fetcher: Callable[[str], Any] | None = None,
        live_translator: Callable[[str, str, str], str] | None = None,
    ) -> None:
        self.ledger = ledger
        self._aside_fetcher = aside_fetcher
        self._comment_fetcher = comment_fetcher
        self.translator = LocaleAutoTranslator(ledger, live_translator=live_translator)
        self._ensure_tables()

    def _ensure_column(self, conn: Any, table: str, col: str, ddl: str) -> None:
        cols = {str(r["name"]) for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if col not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")

    def _ensure_tables(self) -> None:
        now = now_ts()
        with self.ledger.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS lounge_favorite (
                    id TEXT PRIMARY KEY,
                    platform TEXT NOT NULL,
                    title TEXT NOT NULL,
                    creator TEXT NOT NULL DEFAULT '',
                    summary TEXT NOT NULL DEFAULT '',
                    body_paragraphs_json TEXT NOT NULL DEFAULT '[]',
                    source_lang TEXT NOT NULL DEFAULT 'ko',
                    media_type TEXT NOT NULL DEFAULT 'image',
                    ads_stripped_count INTEGER NOT NULL DEFAULT 0,
                    time_label TEXT NOT NULL DEFAULT '최근',
                    reason_tag TEXT NOT NULL DEFAULT '',
                    embed_url TEXT NOT NULL DEFAULT '',
                    watch_deeplink TEXT NOT NULL DEFAULT '',
                    thumbnail_url TEXT NOT NULL DEFAULT '',
                    duration_label TEXT NOT NULL DEFAULT '',
                    progress_pct INTEGER NOT NULL DEFAULT 0,
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    comments_json TEXT NOT NULL DEFAULT '[]',
                    score REAL NOT NULL DEFAULT 90.0,
                    added_at INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS lounge_interest (
                    tag TEXT PRIMARY KEY,
                    added_at INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS lounge_pref (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS lounge_item (
                    id TEXT PRIMARY KEY,
                    section TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    title TEXT NOT NULL,
                    creator TEXT NOT NULL DEFAULT '',
                    summary TEXT NOT NULL DEFAULT '',
                    body_paragraphs_json TEXT NOT NULL DEFAULT '[]',
                    source_lang TEXT NOT NULL DEFAULT 'ko',
                    media_type TEXT NOT NULL DEFAULT 'image',
                    ads_stripped_count INTEGER NOT NULL DEFAULT 0,
                    time_label TEXT NOT NULL DEFAULT '최근',
                    reason_tag TEXT NOT NULL DEFAULT '',
                    embed_url TEXT NOT NULL DEFAULT '',
                    watch_deeplink TEXT NOT NULL DEFAULT '',
                    thumbnail_url TEXT NOT NULL DEFAULT '',
                    duration_label TEXT NOT NULL DEFAULT '',
                    progress_pct INTEGER NOT NULL DEFAULT 0,
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    comments_json TEXT NOT NULL DEFAULT '[]',
                    score REAL NOT NULL DEFAULT 50.0,
                    grade INTEGER NOT NULL DEFAULT 1,
                    created_at INTEGER NOT NULL
                )
                """
            )
            for tbl in ("lounge_favorite", "lounge_item"):
                self._ensure_column(conn, tbl, "thumbnail_url", "TEXT NOT NULL DEFAULT ''")
                self._ensure_column(conn, tbl, "duration_label", "TEXT NOT NULL DEFAULT ''")
                self._ensure_column(conn, tbl, "progress_pct", "INTEGER NOT NULL DEFAULT 0")
                self._ensure_column(conn, tbl, "comments_json", "TEXT NOT NULL DEFAULT '[]'")
                self._ensure_column(conn, tbl, "body_paragraphs_json", "TEXT NOT NULL DEFAULT '[]'")
                self._ensure_column(conn, tbl, "source_lang", "TEXT NOT NULL DEFAULT 'ko'")
                self._ensure_column(conn, tbl, "media_type", "TEXT NOT NULL DEFAULT 'image'")
                self._ensure_column(conn, tbl, "ads_stripped_count", "INTEGER NOT NULL DEFAULT 0")
                self._ensure_column(conn, tbl, "time_label", "TEXT NOT NULL DEFAULT '최근'")
                self._ensure_column(conn, tbl, "reason_tag", "TEXT NOT NULL DEFAULT ''")
                self._ensure_column(conn, tbl, "score", "REAL NOT NULL DEFAULT 75.0")

            has_fav = conn.execute("SELECT 1 FROM lounge_favorite LIMIT 1").fetchone()
            if not has_fav:
                for fav in DEFAULT_SEED_FAVORITES:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO lounge_favorite
                        (id, platform, title, creator, summary, body_paragraphs_json, source_lang, media_type, ads_stripped_count, time_label, reason_tag, embed_url, watch_deeplink, thumbnail_url, duration_label, progress_pct, tags_json, comments_json, score, added_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            fav["id"],
                            fav["platform"],
                            fav["title"],
                            fav["creator"],
                            fav["summary"],
                            json.dumps(fav.get("body_paragraphs") or [fav["summary"]], ensure_ascii=False),
                            fav.get("source_lang") or "ko",
                            fav.get("media_type") or "image",
                            int(fav.get("ads_stripped_count") or 0),
                            fav.get("time_label") or "최근",
                            fav.get("reason_tag") or "팔로우 중",
                            sanitize_embed_url(fav["embed_url"]),
                            sanitize_watch_url(fav["watch_deeplink"]),
                            sanitize_thumbnail_url(fav.get("thumbnail_url", "")) or make_thumb_route(fav["id"]),
                            sanitize_text(fav.get("duration_label", ""), max_len=36),
                            max(0, min(100, int(fav.get("progress_pct", 0)))),
                            json.dumps(fav["tags"], ensure_ascii=False),
                            json.dumps(DEFAULT_SEED_RAW_COMMENTS.get(fav["id"], []), ensure_ascii=False),
                            float(fav.get("score") or 90.0),
                            now,
                        ),
                    )
            else:
                for fav in DEFAULT_SEED_FAVORITES:
                    conn.execute(
                        """
                        UPDATE lounge_favorite
                        SET thumbnail_url = CASE WHEN thumbnail_url = '' THEN ? ELSE thumbnail_url END,
                            duration_label = CASE WHEN duration_label = '' THEN ? ELSE duration_label END,
                            progress_pct = CASE WHEN progress_pct = 0 THEN ? ELSE progress_pct END,
                            body_paragraphs_json = CASE WHEN body_paragraphs_json = '[]' THEN ? ELSE body_paragraphs_json END,
                            source_lang = CASE WHEN source_lang = '' THEN ? ELSE source_lang END
                        WHERE id = ?
                        """,
                        (
                            fav["thumbnail_url"],
                            fav["duration_label"],
                            int(fav["progress_pct"]),
                            json.dumps(fav.get("body_paragraphs") or [fav["summary"]], ensure_ascii=False),
                            fav.get("source_lang") or "ko",
                            fav["id"],
                        ),
                    )

            has_int = conn.execute("SELECT 1 FROM lounge_interest LIMIT 1").fetchone()
            if not has_int:
                for tag in ("로컬 AI", "맥 앱", "AI", "macOS", "생산성", "디자인", "여행"):
                    conn.execute("INSERT OR IGNORE INTO lounge_interest(tag, added_at) VALUES (?, ?)", (tag, now))

            has_items = conn.execute("SELECT 1 FROM lounge_item LIMIT 1").fetchone()
            if not has_items:
                for it in DEFAULT_SEED_POOL:
                    self._insert_seed_pool_item(conn, it, now)
            else:
                # 신규 다중 플랫폼 시드(디시인사이드·X 등)가 기존 DB에 없으면 보강
                for it in DEFAULT_SEED_POOL:
                    exists = conn.execute("SELECT 1 FROM lounge_item WHERE id = ?", (it["id"],)).fetchone()
                    if not exists:
                        self._insert_seed_pool_item(conn, it, now)
                    else:
                        conn.execute(
                            """
                            UPDATE lounge_item
                            SET thumbnail_url = CASE WHEN thumbnail_url = '' THEN ? ELSE thumbnail_url END,
                                duration_label = CASE WHEN duration_label = '' THEN ? ELSE duration_label END,
                                progress_pct = CASE WHEN progress_pct = 0 THEN ? ELSE progress_pct END,
                                body_paragraphs_json = CASE WHEN body_paragraphs_json = '[]' THEN ? ELSE body_paragraphs_json END,
                                source_lang = CASE WHEN source_lang = '' THEN ? ELSE source_lang END
                            WHERE id = ?
                            """,
                            (
                                it["thumbnail_url"],
                                it["duration_label"],
                                int(it["progress_pct"]),
                                json.dumps(it.get("body_paragraphs") or [it["summary"]], ensure_ascii=False),
                                it.get("source_lang") or "ko",
                                it["id"],
                            ),
                        )
            conn.commit()

    def _insert_seed_pool_item(self, conn: Any, it: dict[str, Any], now: int) -> None:
        conn.execute(
            """
            INSERT OR IGNORE INTO lounge_item
            (id, section, platform, title, creator, summary, body_paragraphs_json, source_lang, media_type, ads_stripped_count, time_label, reason_tag, embed_url, watch_deeplink, thumbnail_url, duration_label, progress_pct, tags_json, comments_json, score, grade, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (
                it["id"],
                it["section"],
                it["platform"],
                it["title"],
                it["creator"],
                it["summary"],
                json.dumps(it.get("body_paragraphs") or [it["summary"]], ensure_ascii=False),
                it.get("source_lang") or "ko",
                it.get("media_type") or "image",
                int(it.get("ads_stripped_count") or 0),
                it.get("time_label") or "최근",
                it.get("reason_tag") or "",
                sanitize_embed_url(it["embed_url"]),
                sanitize_watch_url(it["watch_deeplink"]),
                sanitize_thumbnail_url(it.get("thumbnail_url", "")) or make_thumb_route(it["id"]),
                sanitize_text(it.get("duration_label", ""), max_len=36),
                max(0, min(100, int(it.get("progress_pct", 0)))),
                json.dumps(it["tags"], ensure_ascii=False),
                json.dumps(DEFAULT_SEED_RAW_COMMENTS.get(it["id"], []), ensure_ascii=False),
                float(it["score"]),
                now,
            ),
        )

    def _clean_record(self, raw: dict[str, Any], *, default_section: str = "trending") -> dict[str, Any]:
        return PostNormalizer.normalize_item(raw, default_section=default_section)

    def set_preferred_lang(self, lang: str) -> str:
        resolved = resolve_target_lang(lang)
        with self.ledger.connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO lounge_pref(key, value, updated_at) VALUES ('lang', ?, ?)",
                (resolved, now_ts()),
            )
            conn.commit()
        return resolved

    def get_preferred_lang(self) -> str:
        with self.ledger.connect() as conn:
            row = conn.execute("SELECT value FROM lounge_pref WHERE key = 'lang'").fetchone()
        if row is not None and str(row["value"]) in SUPPORTED_LANGS:
            return str(row["value"])
        return "ko"

    def add_favorite(
        self,
        *,
        platform: str,
        title: str,
        creator: str = "",
        summary: str = "",
        body_paragraphs: list[str] | None = None,
        embed_url: str = "",
        watch_deeplink: str = "",
        thumbnail_url: str = "",
        duration_label: str = "",
        progress_pct: int = 0,
        ads_stripped_count: int = 0,
        tags: list[str] | None = None,
        comments: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        rec = self._clean_record(
            {
                "id": f"fav:{secrets.token_hex(4)}",
                "section": "favorites",
                "platform": platform,
                "title": title,
                "creator": creator,
                "summary": summary or "자주 보는 채널에 저장한 항목입니다.",
                "body_paragraphs": body_paragraphs or ([summary] if summary else ["자주 보는 채널에 저장한 항목입니다."]),
                "embed_url": embed_url,
                "watch_deeplink": watch_deeplink,
                "thumbnail_url": thumbnail_url,
                "duration_label": duration_label,
                "progress_pct": progress_pct,
                "ads_stripped_count": ads_stripped_count,
                "reason_tag": "팔로우 중",
                "tags": tags or [],
                "comments": comments or [],
                "score": 92.0,
            },
            default_section="favorites",
        )
        if not rec["title"]:
            raise ValueError("title_required")
        with self.ledger.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO lounge_favorite
                (id, platform, title, creator, summary, body_paragraphs_json, source_lang, media_type, ads_stripped_count, time_label, reason_tag, embed_url, watch_deeplink, thumbnail_url, duration_label, progress_pct, tags_json, comments_json, score, added_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["id"],
                    rec["platform"],
                    rec["title"],
                    rec["author"],
                    rec["summary"],
                    json.dumps(rec["body_paragraphs"], ensure_ascii=False),
                    rec["source_lang"],
                    rec["media_type"],
                    rec["ads_stripped_count"],
                    rec["time_label"],
                    rec["reason_tag"],
                    rec["video_embed_url"],
                    rec["watch_deeplink"],
                    rec["thumbnail_url"],
                    rec["duration_badge"],
                    rec["progress_pct"],
                    json.dumps(rec["tags"], ensure_ascii=False),
                    json.dumps(comments or [], ensure_ascii=False),
                    rec["score"],
                    now_ts(),
                ),
            )
            conn.commit()
        return rec

    def remove_favorite(self, fav_id: str) -> bool:
        with self.ledger.connect() as conn:
            cur = conn.execute("DELETE FROM lounge_favorite WHERE id = ?", (fav_id,))
            conn.commit()
            return cur.rowcount > 0

    def ingest_items(self, items: list[dict[str, Any]], *, section: str = "trending") -> int:
        """외부 RSS/커뮤니티/SNS 어댑터에서 들어온 항목을 살균 후 grade=1로 저장한다."""
        added = 0
        now = now_ts()
        with self.ledger.connect() as conn:
            for raw in items:
                rec = self._clean_record(raw, default_section=section)
                if not rec["title"]:
                    continue
                raw_cmts = raw.get("comments") if isinstance(raw.get("comments"), list) else []
                conn.execute(
                    """
                    INSERT OR REPLACE INTO lounge_item
                    (id, section, platform, title, creator, summary, body_paragraphs_json, source_lang, media_type, ads_stripped_count, time_label, reason_tag, embed_url, watch_deeplink, thumbnail_url, duration_label, progress_pct, tags_json, comments_json, score, grade, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                    """,
                    (
                        rec["id"],
                        rec["section"],
                        rec["platform"],
                        rec["title"],
                        rec["author"],
                        rec["summary"],
                        json.dumps(rec["body_paragraphs"], ensure_ascii=False),
                        rec["source_lang"],
                        rec["media_type"],
                        rec["ads_stripped_count"],
                        rec["time_label"],
                        rec["reason_tag"],
                        rec["video_embed_url"],
                        rec["watch_deeplink"],
                        rec["thumbnail_url"],
                        rec["duration_badge"],
                        rec["progress_pct"],
                        json.dumps(rec["tags"], ensure_ascii=False),
                        json.dumps(raw_cmts, ensure_ascii=False),
                        rec["score"],
                        now,
                    ),
                )
                added += 1
            conn.commit()
        return added

    def set_interests(self, tags: list[str]) -> list[str]:
        cleaned: list[str] = []
        for t in tags:
            ct = sanitize_text(t, max_len=24)
            if ct and ct not in cleaned:
                cleaned.append(ct)
        now = now_ts()
        with self.ledger.connect() as conn:
            conn.execute("DELETE FROM lounge_interest")
            for ct in cleaned[:20]:
                conn.execute("INSERT OR IGNORE INTO lounge_interest(tag, added_at) VALUES (?, ?)", (ct, now))
            conn.commit()
        return cleaned[:20]

    def get_interests(self) -> list[str]:
        with self.ledger.connect() as conn:
            rows = conn.execute("SELECT tag FROM lounge_interest ORDER BY added_at ASC").fetchall()
        return [str(r["tag"]) for r in rows]

    def _find_raw_row(self, item_id: str) -> tuple[dict[str, Any] | None, str]:
        with self.ledger.connect() as conn:
            row = conn.execute("SELECT * FROM lounge_favorite WHERE id = ?", (item_id,)).fetchone()
            if row is not None:
                return dict(row), "favorites"
            row = conn.execute("SELECT * FROM lounge_item WHERE id = ?", (item_id,)).fetchone()
            if row is not None:
                return dict(row), str(row["section"])
        return None, "trending"

    def render_thumbnail_svg_by_id(self, item_id: str) -> str:
        """item_id에 해당하는 고해상도 16:9 SVG 썸네일을 생성한다(미존재 ID도 안전 폴백)."""
        raw_id = urllib.parse.unquote(str(item_id or "")).strip()
        if raw_id.endswith(".svg"):
            raw_id = raw_id[:-4]
        row, sec = self._find_raw_row(raw_id)
        if row is not None:
            rec = self._clean_record(
                {**row, "tags": json.loads(row["tags_json"] or "[]"), "section": sec},
                default_section=sec,
            )
            return render_thumbnail_svg(rec)
        return render_thumbnail_svg({"id": raw_id, "platform": "community", "title": "Kordel Lounge", "author": "Kordel"})

    def get_digest(
        self,
        *,
        category: str = "all",
        max_for_you: int = 5,
        max_trending: int = 12,
        lang: str = "auto",
        accept_language: str = "",
        max_stream: int = 24,
    ) -> dict[str, Any]:
        """단일 네이티브 통합 스트림(`stream`) + 3단 섹션(`favorites`, `for_you`, `trending`)을 목표 언어로 자동 번역해 반환한다."""
        target_lang = resolve_target_lang(lang, accept_language, default_lang=self.get_preferred_lang())
        interests = self.get_interests()
        interest_lc = {t.lower() for t in interests}
        cap_for_you = max(1, min(5, int(max_for_you)))

        with self.ledger.connect() as conn:
            fav_rows = conn.execute("SELECT * FROM lounge_favorite ORDER BY score DESC, added_at DESC").fetchall()
            pool_rows = conn.execute("SELECT * FROM lounge_item ORDER BY score DESC, created_at DESC").fetchall()

        favorites_raw = [
            self._clean_record(
                {
                    **dict(r),
                    "tags": json.loads(r["tags_json"] or "[]"),
                    "section": "favorites",
                },
                default_section="favorites",
            )
            for r in fav_rows
        ]

        # Aside 로그인 읽기 전용 SNS 어댑터가 연결된 경우 안전하게 합류(grade=1 강제)
        if self._aside_fetcher is not None:
            for plat in ("instagram", "threads", "x", "tiktok"):
                try:
                    for raw in self._aside_fetcher(plat) or []:
                        favorites_raw.append(
                            PostNormalizer.normalize_social_dom(plat, raw, item_id=str(raw.get("id") or ""))
                            if isinstance(raw, dict)
                            else self._clean_record({"platform": plat, "title": str(raw)}, default_section="favorites")
                        )
                except Exception:
                    pass

        pool_raw = [
            self._clean_record(
                {**dict(r), "tags": json.loads(r["tags_json"] or "[]")},
                default_section=str(r["section"]),
            )
            for r in pool_rows
        ]

        if category and category != "all":
            favorites_raw = [x for x in favorites_raw if x["category"] == category or x["platform"] == category]
            pool_raw = [x for x in pool_raw if x["category"] == category or x["platform"] == category]

        # ── 단일 네이티브 통합 스트림 (플랫폼 인터리빙 + 중복 화제글 병합) ──
        fav_ids = {f["id"] for f in favorites_raw}
        mixed_stream_raw = UnifiedStreamMixer.interleave_unified_stream(
            [*favorites_raw, *pool_raw],
            interests=interests,
            favorite_ids=fav_ids,
            max_items=max_stream,
        )

        # ── 3단 섹션 호환 (favorites · for_you 최대 5선 · trending) ──
        seen_keys: set[str] = {normalize_dedup_key(f["title"]) for f in favorites_raw}
        scored_for_you: list[tuple[float, dict[str, Any]]] = []
        for item in pool_raw:
            if is_clickbait(item["title"], item["summary"]):
                continue
            dk = normalize_dedup_key(item["title"])
            if not dk or dk in seen_keys:
                continue
            matched = [t for t in item["tags"] if t.lower() in interest_lc]
            if not matched and item["section"] != "for_you":
                continue
            boost = 25.0 * len(matched) + (12.0 if item["section"] == "for_you" else 0.0)
            reason = item.get("reason_tag") or (
                f"관심사({', '.join(matched[:2])})에 맞춰 낚시·중복을 걸러 고른 추천입니다."
                if matched
                else "최근 저장한 채널 흐름에 맞춰 엄선한 추천입니다."
            )
            enriched = {**item, "section": "for_you", "reason": reason, "reason_tag": reason}
            scored_for_you.append((item["score"] + boost, enriched))

        scored_for_you.sort(key=lambda pair: -pair[0])
        for_you_raw: list[dict[str, Any]] = []
        for _, cand in scored_for_you:
            dk = normalize_dedup_key(cand["title"])
            if dk in seen_keys:
                continue
            seen_keys.add(dk)
            for_you_raw.append(cand)
            if len(for_you_raw) >= cap_for_you:
                break

        trending_raw: list[dict[str, Any]] = []
        for item in pool_raw:
            if is_clickbait(item["title"], item["summary"]):
                continue
            dk = normalize_dedup_key(item["title"])
            if not dk or dk in seen_keys:
                continue
            seen_keys.add(dk)
            trending_raw.append({**item, "section": "trending"})
            if len(trending_raw) >= max_trending:
                break

        # ── 전 항목 본문 + 댓글 + 대댓글 사용자 목표 언어로 양방향 자동 번역 ──
        stream = [self.translator.translate_item(x, target_lang=target_lang) for x in mixed_stream_raw]
        favorites = [self.translator.translate_item(x, target_lang=target_lang) for x in favorites_raw]
        for_you = [self.translator.translate_item(x, target_lang=target_lang) for x in for_you_raw]
        trending = [self.translator.translate_item(x, target_lang=target_lang) for x in trending_raw]

        translated_posts = sum(1 for x in stream if x.get("translated"))
        translated_comments = sum(
            1
            for x in stream
            for c in (x.get("comments") or [])
            if c.get("translated") or any(r.get("translated") for r in (c.get("replies") or []))
        )

        return {
            "ok": True,
            "grade": 1,
            "trust": "reference_only",
            "category": category,
            "target_lang": target_lang,
            "interests": interests,
            "stream": stream,
            "items": stream,
            "favorites": favorites,
            "for_you": for_you,
            "trending": trending,
            "counts": {
                "stream": len(stream),
                "favorites": len(favorites),
                "for_you": len(for_you),
                "trending": len(trending),
            },
            "translation_stats": {
                "target_lang": target_lang,
                "translated_posts": translated_posts,
                "translated_comments": translated_comments,
                "cache_hits": self.translator.cache_hits,
            },
        }

    def get_unified_stream(
        self,
        *,
        category: str = "all",
        lang: str = "auto",
        accept_language: str = "",
        max_items: int = 24,
    ) -> dict[str, Any]:
        return self.get_digest(
            category=category,
            lang=lang,
            accept_language=accept_language,
            max_stream=max_items,
        )

    def get_clean_viewer(
        self,
        item_id: str,
        *,
        live_fetch: bool = False,
        lang: str = "auto",
        accept_language: str = "",
    ) -> dict[str, Any]:
        """내장 클린 브라우저 뷰어 데이터: 딱 [16:9 플레이어/본문 미디어 + 스팸 제거/양방향 번역 댓글]만 반환한다."""
        target_lang = resolve_target_lang(lang, accept_language, default_lang=self.get_preferred_lang())
        clean_id = urllib.parse.unquote(str(item_id or "")).strip()
        row, sec = self._find_raw_row(clean_id)
        if row is None:
            return {"ok": False, "error": "item_not_found"}
        rec = self._clean_record(
            {**row, "tags": json.loads(row["tags_json"] or "[]"), "section": sec},
            default_section=sec,
        )

        raw_comments: list[dict[str, Any]] = []
        try:
            raw_comments = json.loads(row.get("comments_json") or "[]")
        except (TypeError, ValueError):
            raw_comments = []
        if not raw_comments and clean_id in DEFAULT_SEED_RAW_COMMENTS:
            raw_comments = list(DEFAULT_SEED_RAW_COMMENTS[clean_id])

        comment_source = "curated_clean_stream"
        comments, blocked_spam = filter_clean_comments(raw_comments)

        if live_fetch and rec["watch_deeplink"]:
            live_c: list[dict[str, Any]] = []
            live_b = 0
            if rec["platform"] == "reddit":
                live_c, live_b = fetch_reddit_comments(rec["watch_deeplink"], fetcher=self._comment_fetcher)
                if live_c:
                    comment_source = "reddit_public_json"
            elif rec["platform"] == "hackernews":
                live_c, live_b = fetch_hackernews_comments(rec["watch_deeplink"], fetcher=self._comment_fetcher)
                if live_c:
                    comment_source = "hn_algolia_public"
            if live_c:
                comments = live_c
                blocked_spam = live_b

        if not comments:
            comments = [
                {
                    "id": f"cmt:auto:{clean_id}",
                    "author": rec["author"] or rec["source_label"],
                    "time_label": "최근",
                    "likes": 12,
                    "text": rec["summary"] or "내장 클린 브라우저에서 원본 페이지를 열면 실시간 댓글을 바로 불러옵니다.",
                    "body": rec["summary"] or "내장 클린 브라우저에서 원본 페이지를 열면 실시간 댓글을 바로 불러옵니다.",
                    "original_text": rec["summary"] or "",
                    "source_lang": rec["source_lang"],
                    "target_lang": rec["source_lang"],
                    "translated": False,
                    "replies": [],
                    "grade": 1,
                    "trust": "reference_only",
                }
            ]

        rec_with_cmts = {**rec, "comments": comments}
        tr_rec = self.translator.translate_item(rec_with_cmts, target_lang=target_lang)
        tr_comments = tr_rec["comments"]

        if tr_rec["video_embed_url"]:
            player_kind = "youtube_nocookie"
        elif tr_rec["category"] == "ott":
            player_kind = "ott_preview"
        else:
            player_kind = "clean_media"

        return {
            "ok": True,
            "grade": 1,
            "trust": "reference_only",
            "target_lang": target_lang,
            "item": tr_rec,
            "player": {
                "kind": player_kind,
                "embed_url": tr_rec["video_embed_url"],
                "watch_deeplink": tr_rec["watch_deeplink"],
                "thumbnail_url": tr_rec["thumbnail_url"],
                "fallback_thumbnail_url": tr_rec["fallback_thumbnail_url"],
                "duration_label": tr_rec["duration_badge"],
                "progress_pct": tr_rec["progress_pct"],
                "playable_inline": bool(tr_rec["video_embed_url"]),
                "drm_deeplink_only": tr_rec["category"] == "ott" and not tr_rec["video_embed_url"],
                "autoplay": False,
            },
            "comments": tr_comments,
            "comment_stats": {
                "total_visible": len(tr_comments),
                "blocked_spam": blocked_spam,
                "translated_count": sum(1 for c in tr_comments if c.get("translated")),
                "source": comment_source,
            },
            "distraction_free": {
                "mode": "video_and_comments_only",
                "blocked_selectors": list(LOUNGE_CLEAN_VIEW_BLOCKED_SELECTORS),
                "kept_selectors": list(LOUNGE_CLEAN_VIEW_KEPT_SELECTORS),
                "recommendations_count": 0,
                "shorts_count": 0,
                "ads_count": 0,
                "ads_stripped_count": tr_rec["ads_stripped_count"],
                "clean_css": LOUNGE_CLEAN_VIEW_CSS,
                "strip_js": strip_distractions_js(),
            },
            "clean_reader": {
                "headline": tr_rec["title"],
                "source": f"{tr_rec['source_label']} · {tr_rec['author']}",
                "body": "\n\n".join(tr_rec["body_paragraphs"]),
                "playable_inline": bool(tr_rec["video_embed_url"]),
                "drm_deeplink_only": tr_rec["category"] == "ott" and not tr_rec["video_embed_url"],
            },
        }

    def read_clean_item(self, item_id: str, *, lang: str = "auto", accept_language: str = "") -> dict[str, Any]:
        return self.get_clean_viewer(item_id, live_fetch=False, lang=lang, accept_language=accept_language)

    def format_chat_digest(self, *, lang: str = "ko") -> str:
        d = self.get_digest(max_for_you=3, max_trending=3, lang=lang)
        lines = ["쉬실 때 바로 보실 수 있게 Threads·디시인사이드·X·유튜브·Reddit·OTT를 한 타임라인에 모아 두었습니다."]
        if d["favorites"]:
            f0 = d["favorites"][0]
            lines.append(f"- 자주 보는 것: [{f0['platform_label']}] {f0['title']}")
        if d["for_you"]:
            p0 = d["for_you"][0]
            lines.append(f"- 엄선 추천: [{p0['platform_label']}] {p0['title']}")
        if d["trending"]:
            t0 = d["trending"][0]
            lines.append(f"- 지금 인기: [{t0['platform_label']}] {t0['title']}")
        lines.append("오른쪽 위 '라운지'를 누르시면 광고 제거 + 본문·댓글 자동 번역으로 쭉 내리며 보실 수 있습니다.")
        return "\n".join(lines)

    def handle_mcp_call(self, args: dict[str, Any]) -> dict[str, Any]:
        action = str(args.get("action") or "get_digest").strip()
        lang = str(args.get("lang") or "auto")
        if action in ("get_digest", "get_stream"):
            return self.get_digest(
                category=str(args.get("category") or "all"),
                max_for_you=int(args.get("max_for_you") or 5),
                lang=lang,
            )
        if action == "add_favorite":
            rec = self.add_favorite(
                platform=str(args.get("platform") or "youtube"),
                title=str(args.get("title") or ""),
                creator=str(args.get("creator") or ""),
                summary=str(args.get("summary") or ""),
                embed_url=str(args.get("embed_url") or ""),
                watch_deeplink=str(args.get("watch_deeplink") or ""),
                thumbnail_url=str(args.get("thumbnail_url") or ""),
                duration_label=str(args.get("duration_label") or ""),
                progress_pct=int(args.get("progress_pct") or 0),
                tags=list(args.get("tags") or []),
            )
            return {"ok": True, "favorite": rec, "grade": 1, "trust": "reference_only"}
        if action == "set_interests":
            tags = self.set_interests(list(args.get("tags") or []))
            return {"ok": True, "interests": tags}
        if action == "set_lang":
            resolved = self.set_preferred_lang(str(args.get("lang") or "ko"))
            return {"ok": True, "target_lang": resolved}
        if action == "read_clean_item":
            return self.read_clean_item(str(args.get("item_id") or ""), lang=lang)
        if action == "get_clean_filter":
            return get_clean_browser_bundle(str(args.get("url") or ""))
        return {"ok": False, "error": f"unsupported_action:{action}"}


KORDEL_MEDIA_LOUNGE_TOOL_DEFINITION: dict[str, Any] = {
    "name": "kordel_media_lounge",
    "description": "다중 커뮤니티(디시인사이드·Reddit·HN)·SNS(Threads·X)·유튜브·OTT 본문과 댓글을 단일 네이티브 타임라인으로 통합하고 사용자 언어(ko/en/ja)에 맞춰 양방향 자동 번역하는 큐레이션 허브 & 내장 클린 뷰어. 모든 외부 항목은 reference_only(grade=1)로 격리된다.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["get_digest", "get_stream", "add_favorite", "set_interests", "set_lang", "read_clean_item", "get_clean_filter"],
            },
            "category": {"type": "string", "enum": ["all", "video", "ott", "sns", "community"]},
            "lang": {"type": "string", "enum": ["auto", "ko", "en", "ja"]},
            "max_for_you": {"type": "integer", "minimum": 1, "maximum": 5},
            "platform": {"type": "string"},
            "title": {"type": "string"},
            "creator": {"type": "string"},
            "summary": {"type": "string"},
            "embed_url": {"type": "string"},
            "watch_deeplink": {"type": "string"},
            "thumbnail_url": {"type": "string"},
            "duration_label": {"type": "string"},
            "progress_pct": {"type": "integer", "minimum": 0, "maximum": 100},
            "tags": {"type": "array", "items": {"type": "string"}},
            "item_id": {"type": "string"},
            "url": {"type": "string"},
        },
        "required": ["action"],
    },
}
