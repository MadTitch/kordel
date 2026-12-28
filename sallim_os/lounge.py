"""Kordel Media & Community Lounge (`sallim_os/lounge.py`).

유튜브 · OTT(넷플릭스/티빙) · SNS(인스타/쓰레드/틱톡) · 커뮤니티(Hacker News/Reddit/RSS)를
한 채널 안에서 3단 구조로 모아 보고, 클릭 시 광고·추천·쇼츠 없이 딱 [영상 + 댓글]만
보여 주는 로컬 큐레이션 허브 & 내장 클린 브라우저 뷰어 (표준 라이브러리 100%).

  1. favorites — 자주 보는 채널 · 이어 보기 (16:9 썸네일 · 재생 시간 배지 · 이어보기 진행바)
  2. for_you   — 무한 스크롤 없이 관심사 기반으로 낚시·중복을 걸러낸 엄선 추천 3~5선
  3. trending  — 지금 많이 보는 유튜브 · OTT 화제작 · 커뮤니티 · SNS 인기 토픽 통합 스트림
  4. clean_view — 내장 클린 브라우저 뷰어 (광고·우측 추천·쇼츠·팝업 100% 제거, 영상 + 스팸 필터링된 댓글만)

보안·DRM 헌법:
  - 모든 외부 제목·본문·캡션·댓글은 `grade=1` (`reference_only`) 비신뢰 자료로 격리(사실 승격·도장 우회 0건).
  - 인라인 임베드는 `https://www.youtube-nocookie.com/embed/<11자ID>` 화이트리스트만 허용(`javascript:`, 비허용 도메인 100% 차단).
  - 넷플릭스·티빙 등 유료 OTT는 DRM을 우회하지 않고 공식 작품 페이지 직행 `watch_deeplink`와 내장 예고편·댓글 뷰어를 분리 제공.
"""

from __future__ import annotations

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
        "tiktok",
        "hackernews",
        "reddit",
        "community",
    }
)

PLATFORM_META: dict[str, dict[str, str]] = {
    "youtube": {"label": "YouTube", "category": "video"},
    "netflix": {"label": "Netflix", "category": "ott"},
    "tving": {"label": "TVING", "category": "ott"},
    "instagram": {"label": "Instagram", "category": "sns"},
    "threads": {"label": "Threads", "category": "sns"},
    "tiktok": {"label": "TikTok", "category": "sns"},
    "hackernews": {"label": "Hacker News", "category": "community"},
    "reddit": {"label": "Reddit", "category": "community"},
    "community": {"label": "커뮤니티", "category": "community"},
}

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
        "tiktok.com",
        "www.tiktok.com",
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
    s = re.sub(r"(?is)<(script|style|iframe|object|embed)[^>]*>.*?</\1>", "", s)
    # 커스텀 태그(쇼츠·광고·굿즈·팝업·헤더) 제거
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

    # blocked IDs / classes 컨테이너 제거
    blocked_ids = ("secondary", "related", "masthead-container")
    for bid in blocked_ids:
        s = re.sub(
            rf"(?is)<([a-z0-9-]+)\b[^>]*\bid\s*=\s*['\"]{bid}['\"][^>]*>.*?</\1>",
            "",
            s,
        )
    blocked_classes = ("video-ads", "ytp-ad-module", "ad-banner", "sponsored", "promotedlink", "autoplay-bar")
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
    r"지금\s*바로\s*클릭|프로필\s*링크\s*확인|무료\s*나눔\s*당첨|"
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


def sanitize_text(raw: Any, *, max_len: int = 320) -> str:
    """외부 미디어 제목·요약·댓글에서 HTML/스크립트 태그와 제어문자를 제거한다."""
    s = str(raw or "")
    s = re.sub(r"(?is)<(script|style|iframe|object|embed)[^>]*>.*?</\1>", " ", s)
    s = _TAG_RE.sub(" ", s)
    s = html.unescape(s)
    s = _CTRL_RE.sub("", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:max_len]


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
    """댓글 목록에서 광고성 고정 댓글·봇 스팸을 걸러내고 안전한 순백 스트림 포맷으로 정제한다."""
    cleaned: list[dict[str, Any]] = []
    blocked = 0
    for idx, rc in enumerate(raw_comments or []):
        if not isinstance(rc, dict):
            continue
        author = sanitize_text(rc.get("author") or "익명", max_len=60) or "익명"
        body = sanitize_text(rc.get("body") or rc.get("text") or "", max_len=600)
        if is_spam_comment(body, author):
            blocked += 1
            continue
        time_label = sanitize_text(rc.get("time_label") or rc.get("time") or "방금 전", max_len=32) or "방금 전"
        likes = _clean_likes(rc.get("likes", 0))
        replies_out: list[dict[str, Any]] = []
        for r_idx, rep in enumerate(rc.get("replies") or []):
            if not isinstance(rep, dict):
                continue
            r_author = sanitize_text(rep.get("author") or "익명", max_len=60) or "익명"
            r_body = sanitize_text(rep.get("body") or rep.get("text") or "", max_len=400)
            if is_spam_comment(r_body, r_author):
                blocked += 1
                continue
            replies_out.append(
                {
                    "id": str(rep.get("id") or f"rep:{idx}:{r_idx}"),
                    "author": r_author,
                    "time_label": sanitize_text(rep.get("time_label") or "방금 전", max_len=32) or "방금 전",
                    "likes": _clean_likes(rep.get("likes", 0)),
                    "body": r_body,
                    "grade": 1,
                }
            )
        cleaned.append(
            {
                "id": str(rc.get("id") or f"cmt:{idx}"),
                "author": author,
                "time_label": time_label,
                "likes": likes,
                "body": body,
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
        headers={"User-Agent": "KordelLounge/1.0 (+https://github.com/MadTitch/kordel)"},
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


def is_lounge_prompt(prompt: str) -> bool:
    return bool(_LOUNGE_PROMPT_RE.search(prompt or ""))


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
        desc = sanitize_text(entry.findtext(".//media:description", "", ns), max_len=240)
        items.append(
            {
                "id": item_id,
                "platform": "youtube",
                "title": title,
                "creator": feed_title,
                "summary": desc or f"{feed_title} 채널의 새 영상입니다.",
                "embed_url": embed,
                "watch_deeplink": watch,
                "thumbnail_url": thumb,
                "fallback_thumbnail_url": make_thumb_route(item_id),
                "duration_label": "영상",
                "progress_pct": 0,
                "grade": 1,
                "trust": "reference_only",
            }
        )
    return items


def parse_rss_or_atom_feed(xml_text: str, *, platform: str = "community", source_name: str = "커뮤니티") -> list[dict[str, Any]]:
    """일반 커뮤니티·Reddit·SNS RSS/Atom 피드에서 제목·요약·썸네일을 안전하게 파싱한다(grade=1)."""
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
        desc = sanitize_text(raw_desc, max_len=240)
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
        items.append(
            {
                "id": item_id,
                "platform": plat,
                "title": title,
                "creator": sanitize_text(source_name, max_len=60),
                "summary": desc or f"{source_name}에서 화제가 된 글입니다.",
                "embed_url": "",
                "watch_deeplink": link,
                "thumbnail_url": thumb,
                "fallback_thumbnail_url": make_thumb_route(item_id),
                "duration_label": "커뮤니티",
                "progress_pct": 0,
                "grade": 1,
                "trust": "reference_only",
            }
        )
    return items


# ── 시드 항목용 고해상도 16:9 벡터 썸네일 렌더러 (오프라인·온라인 무결점, 미색 0건) ──
def _svg_esc(s: str) -> str:
    return html.escape(sanitize_text(s, max_len=72), quote=True)


def render_thumbnail_svg(item: dict[str, Any]) -> str:
    """항목 성격(테크 리뷰 스틸·OTT 시네마 와이드·UI 비교·아키텍처 다이어그램 등)에 맞는 16:9 SVG 썸네일을 렌더링한다."""
    iid = str(item.get("id") or "")
    plat = str(item.get("platform") or "community")
    cat = str(item.get("category") or PLATFORM_META.get(plat, {}).get("category") or "community")
    title = _svg_esc(str(item.get("title") or "Kordel Lounge"))
    creator = _svg_esc(str(item.get("creator") or PLATFORM_META.get(plat, {}).get("label") or "Kordel"))

    if iid == "fav:yt_design":
        # 테크 리뷰 영상 스틸: 맥북 화면 + 로컬 AI 토큰 속도 벤치마크 차트 + 배터리 곡선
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
  <!-- MacBook Display Mockup -->
  <rect x="20" y="48" width="212" height="126" rx="10" fill="#111114" stroke="#3F3F46" stroke-width="1.2"/>
  <circle cx="33" cy="60" r="3" fill="#EF4444"/><circle cx="43" cy="60" r="3" fill="#F59E0B"/><circle cx="53" cy="60" r="3" fill="#22C55E"/>
  <text x="68" y="63" fill="#A1A1AA" font-family="ui-monospace,monospace" font-size="8.5">local-llm-bench · tok/s</text>
  <!-- Bar chart -->
  <text x="32" y="88" fill="#E4E4E7" font-family="-apple-system,sans-serif" font-size="9.5" font-weight="600">M4 Max</text>
  <rect x="82" y="79" width="132" height="12" rx="4" fill="url(#bar-hi)"/>
  <text x="190" y="88" fill="#09090B" font-family="ui-monospace,monospace" font-size="8.5" font-weight="700">94</text>
  <text x="32" y="114" fill="#A1A1AA" font-family="-apple-system,sans-serif" font-size="9.5">M3 Pro</text>
  <rect x="82" y="105" width="92" height="12" rx="4" fill="#52525B"/>
  <text x="155" y="114" fill="#FFFFFF" font-family="ui-monospace,monospace" font-size="8.5" font-weight="600">62</text>
  <text x="32" y="140" fill="#A1A1AA" font-family="-apple-system,sans-serif" font-size="9.5">M2 Air</text>
  <rect x="82" y="131" width="52" height="12" rx="4" fill="#3F3F46"/>
  <text x="118" y="140" fill="#E4E4E7" font-family="ui-monospace,monospace" font-size="8.5">31</text>
  <!-- Battery curve card -->
  <rect x="244" y="48" width="88" height="126" rx="10" fill="#18181B" stroke="#27272A" stroke-width="1.2"/>
  <text x="255" y="67" fill="#A1A1AA" font-family="-apple-system,sans-serif" font-size="8.5" font-weight="600">BATTERY</text>
  <text x="255" y="86" fill="#22C55E" font-family="ui-monospace,monospace" font-size="16" font-weight="700">-8%</text>
  <polyline points="255,148 272,136 289,140 306,120 321,110" fill="none" stroke="#22C55E" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
  <circle cx="321" cy="110" r="3.5" fill="#22C55E"/>
  <text x="255" y="163" fill="#71717A" font-family="ui-monospace,monospace" font-size="8">1h local run</text>
</svg>"""

    if iid == "fav:tving_continue":
        # OTT 시네마 와이드 스틸: 스튜디오 조명 + 야간 스테이지 실루엣 + EP.04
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
  <!-- Cinema letterbox bars -->
  <rect x="0" y="0" width="352" height="16" fill="#09090B"/>
  <rect x="0" y="182" width="352" height="16" fill="#09090B"/>
  <!-- Stage horizon & city lights -->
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
        # 미니멀 UI 비교 프리뷰 (Before 복잡 대시보드 vs After 순백 집중 채팅)
        return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <rect width="352" height="198" fill="#F4F4F5"/>
  <!-- Before card -->
  <rect x="18" y="24" width="148" height="150" rx="10" fill="#FFFFFF" stroke="#E4E4E7" stroke-width="1.2"/>
  <text x="30" y="43" fill="#71717A" font-family="-apple-system,sans-serif" font-size="9" font-weight="700">BEFORE · CLUTTER</text>
  <rect x="28" y="52" width="32" height="110" rx="5" fill="#E4E4E7"/>
  <rect x="66" y="52" width="90" height="22" rx="5" fill="#E4E4E7"/>
  <rect x="66" y="80" width="42" height="40" rx="5" fill="#E4E4E7"/>
  <rect x="114" y="80" width="42" height="40" rx="5" fill="#E4E4E7"/>
  <rect x="66" y="126" width="90" height="36" rx="5" fill="#E4E4E7"/>
  <!-- Divider arrow -->
  <circle cx="176" cy="99" r="12" fill="#09090B"/>
  <path d="M172 99h8m-3-3 3 3-3 3" fill="none" stroke="#FFFFFF" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
  <!-- After card -->
  <rect x="186" y="24" width="148" height="150" rx="10" fill="#FFFFFF" stroke="#09090B" stroke-width="1.5"/>
  <text x="198" y="43" fill="#09090B" font-family="-apple-system,sans-serif" font-size="9" font-weight="700">AFTER · FOCUS</text>
  <rect x="204" y="58" width="112" height="10" rx="5" fill="#09090B"/>
  <rect x="204" y="76" width="94" height="7" rx="3.5" fill="#A1A1AA"/>
  <rect x="204" y="90" width="104" height="7" rx="3.5" fill="#D4D4D8"/>
  <rect x="204" y="114" width="112" height="22" rx="8" fill="#F4F4F5" stroke="#E4E4E7"/>
  <rect x="204" y="144" width="112" height="18" rx="9" fill="#09090B"/>
</svg>"""

    if iid == "pick:hn_localfirst":
        # 아키텍처 다이어그램 썸네일: SQLite WAL -> SHA-256 Chain -> Gate -> Native Seal
        return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <rect width="352" height="198" fill="#FAFAFA"/>
  <g fill="#D4D4D8">
    <circle cx="24" cy="24" r="1.2"/><circle cx="56" cy="24" r="1.2"/><circle cx="88" cy="24" r="1.2"/><circle cx="120" cy="24" r="1.2"/>
    <circle cx="24" cy="174" r="1.2"/><circle cx="56" cy="174" r="1.2"/><circle cx="328" cy="24" r="1.2"/><circle cx="328" cy="174" r="1.2"/>
  </g>
  <rect x="20" y="18" width="76" height="20" rx="6" fill="#09090B"/>
  <text x="31" y="31.5" fill="#FFFFFF" font-family="ui-monospace,monospace" font-size="9.5" font-weight="700">SHOW HN</text>
  <text x="106" y="31.5" fill="#52525B" font-family="ui-monospace,monospace" font-size="9.5">LOCAL-FIRST ARCHITECTURE</text>
  <!-- Architecture boxes -->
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
        # 리스본의 식탁 다큐멘터리 와이드 스틸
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
  <!-- Sunset glow & Lisbon rooftops silhouette -->
  <circle cx="272" cy="64" r="34" fill="#F59E0B" opacity="0.24"/>
  <circle cx="272" cy="64" r="18" fill="#FBBF24" opacity="0.65"/>
  <path d="M0 154 L36 122 L76 134 L120 108 L166 126 L210 102 L264 128 L312 114 L352 136 L352 184 L0 184 Z" fill="#09090B" opacity="0.82"/>
  <g fill="#FDE68A" opacity="0.85">
    <rect x="44" y="142" width="6" height="8" rx="1"/><rect x="56" y="142" width="6" height="8" rx="1"/>
    <rect x="132" y="130" width="6" height="8" rx="1"/><rect x="218" y="124" width="7" height="9" rx="1"/>
  </g>
  <rect x="22" y="26" width="68" height="18" rx="4" fill="#DC2626"/>
  <text x="31" y="38.5" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="9" font-weight="800" letter-spacing="0.06em">NETFLIX</text>
  <text x="24" y="92" fill="#E2E8F0" font-family="-apple-system,sans-serif" font-size="9.5" letter-spacing="0.12em">DOCUMENTARY</text>
  <text x="24" y="116" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="20" font-weight="800">리스본의 식탁</text>
</svg>"""

    if iid == "pick:yt_craft":
        # 어쿠스틱 기타 플레이리스트 스튜디오 웨이브폼 스틸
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
    <rect x="264" y="118" width="5" height="26" rx="2.5"/><rect x="275" y="128" width="5" height="16" rx="2.5"/>
  </g>
</svg>"""

    if iid == "pick:reddit_mac":
        # r/macapps 메뉴바·로컬 유틸리티 프리뷰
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
        # 흑백요리사 고대비 모노크롬 스플릿 스틸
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
        # 티빙 주말 드라마 야간 시네마 스틸
        return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <defs>
    <linearGradient id="bg-tv2" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#09090B"/>
      <stop offset="100%" stop-color="#1E293B"/>
    </linearGradient>
  </defs>
  <rect width="352" height="198" fill="url(#bg-tv2)"/>
  <g stroke="#38BDF8" stroke-opacity="0.28" stroke-width="1.4">
    <line x1="40" y1="20" x2="26" y2="90"/><line x1="120" y1="10" x2="104" y2="85"/>
    <line x1="240" y1="18" x2="224" y2="96"/><line x1="310" y1="14" x2="294" y2="88"/>
  </g>
  <rect x="0" y="138" width="352" height="60" fill="#09090B" opacity="0.72"/>
  <rect x="22" y="22" width="66" height="20" rx="4" fill="#E11D48"/>
  <text x="31" y="35.5" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="9.5" font-weight="800">LIVE #1</text>
  <text x="24" y="156" fill="#FFFFFF" font-family="-apple-system,sans-serif" font-size="17" font-weight="800">주말 드라마 최신화</text>
  <text x="24" y="175" fill="#94A3B8" font-family="-apple-system,sans-serif" font-size="10">TVING 실시간 인기 1위</text>
</svg>"""

    if iid == "trend:insta_reels":
        # 인스타 릴스 3컷 에디토리얼 스트립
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
        # 아이폰 카메라 색감 프리셋 뷰파인더 HUD
        return """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 352 198" width="352" height="198">
  <rect width="352" height="198" fill="#09090B"/>
  <g stroke="#3F3F46" stroke-width="0.9">
    <line x1="117" y1="16" x2="117" y2="182"/><line x1="235" y1="16" x2="235" y2="182"/>
    <line x1="16" y1="66" x2="336" y2="66"/><line x1="16" y1="132" x2="336" y2="132"/>
  </g>
  <rect x="16" y="16" width="320" height="166" rx="10" fill="none" stroke="#52525B" stroke-width="1.2"/>
  <path d="M40 154 C96 150, 148 92, 212 68 C252 54, 286 44, 312 40" fill="none" stroke="#FFFFFF" stroke-width="2.2" stroke-linecap="round"/>
  <circle cx="176" cy="99" r="18" fill="none" stroke="#FACC15" stroke-width="1.4"/>
  <text x="28" y="38" fill="#FFFFFF" font-family="ui-monospace,monospace" font-size="10" font-weight="700">35mm · f/1.8 · EV -0.3</text>
  <text x="28" y="170" fill="#A1A1AA" font-family="ui-monospace,monospace" font-size="9.5">FILM TONE PRESET · 1-TAP</text>
</svg>"""

    # 동적 항목용 고해상도 카테고리별 폴백 SVG 썸네일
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
    "fav:yt_design": [
        {
            "id": "c:yt1",
            "author": "민수_dev",
            "time_label": "2시간 전",
            "likes": 184,
            "body": "M3 Pro 36GB에서 30B Q4 돌릴 때 62 tok/s 나오는 구간이 실제 체감이랑 딱 맞네요. 배터리 소모 그래프까지 같이 보여줘서 좋았습니다.",
            "replies": [
                {
                    "id": "c:yt1r1",
                    "author": "Tech Studio KR",
                    "time_label": "1시간 전",
                    "likes": 47,
                    "body": "맞습니다! 전원 연결 없이 1시간 코딩+로컬 추론 기준 8~10% 선이라 카페에서도 충분했습니다.",
                }
            ],
        },
        {
            "id": "c:yt_spam1",
            "author": "VIP투자알림봇",
            "time_label": "1시간 전",
            "likes": 0,
            "body": "무료 급등주 리딩방 수익 보장!! 텔레그램 t.me/fake_scam 지금 바로 클릭하세요!!!",
        },
        {
            "id": "c:yt2",
            "author": "seoul_architect",
            "time_label": "4시간 전",
            "likes": 96,
            "body": "7:40 부근 메모리 대역폭 설명이 핵심이네요. 단순 코어 수보다 통합 메모리 대역폭이 로컬 LLM 속도를 결정한다는 걸 깔끔하게 정리해 주셨습니다.",
            "replies": [],
        },
        {
            "id": "c:yt3",
            "author": "지현 · Product",
            "time_label": "6시간 전",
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
            "time_label": "9시간 전",
            "likes": 41,
            "body": "다음 편에서는 M4 Max와 M4 Pro 팬 소음(dB) 비교도 다뤄 주시면 구매 결정에 큰 도움이 될 것 같습니다.",
            "replies": [],
        },
    ],
    "fav:tving_continue": [
        {
            "id": "c:tv1",
            "author": "저녁예능러",
            "time_label": "3시간 전",
            "likes": 215,
            "body": "4화 중반 퀴즈 구간에서 진짜 숨 넘어가게 웃었습니다. 38분 남은 뒷부분이 하이라이트니까 꼭 끝까지 보세요.",
            "replies": [
                {
                    "id": "c:tv1r1",
                    "author": "주말정주행",
                    "time_label": "2시간 전",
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
            "time_label": "5시간 전",
            "likes": 88,
            "body": "이번 스핀오프 편집 템포가 본편보다 훨씬 깔끔해서 밥 먹으면서 틀어두기 딱 좋습니다.",
            "replies": [],
        },
    ],
    "fav:threads_follow": [
        {
            "id": "c:th1",
            "author": "@ui_craftsman",
            "time_label": "1시간 전",
            "likes": 129,
            "body": "사이드바에 위젯 6개 넣었을 때보다 대화 스트림 하나와 최소 네비게이션만 남겼을 때 작업 완료율이 확실히 올라갔습니다.",
            "replies": [],
        },
        {
            "id": "c:th2",
            "author": "@minimal_mac",
            "time_label": "3시간 전",
            "likes": 74,
            "body": "순백 배경에 높은 명도 대비(#09090B)로 글자만 선명하게 띄우는 게 장시간 볼 때 눈이 제일 편하더라고요.",
            "replies": [],
        },
    ],
    "pick:hn_localfirst": [
        {
            "id": "c:hn1",
            "author": "pg_wal_fan",
            "time_label": "3시간 전",
            "likes": 142,
            "body": "SQLite WAL 단일 파일 + SHA-256 해시 사슬 조합이 인상적입니다. 백업이 단순 파일 복사 한 번으로 끝나는 게 로컬 퍼스트의 가장 큰 장점이죠.",
            "replies": [
                {
                    "id": "c:hn1r1",
                    "author": "local_kernel",
                    "time_label": "2시간 전",
                    "likes": 53,
                    "body": "맞습니다. 특히 외부 발송을 독립 Witness SQLite CAS로 분리한 덕분에 크래시 복구 시 중복 발송 걱정이 사라졌습니다.",
                }
            ],
        },
        {
            "id": "c:hn2",
            "author": "mac_systems",
            "time_label": "5시간 전",
            "likes": 89,
            "body": "외부 웹 콘텐츠를 무조건 grade=1 reference_only로 격리해 프롬프트 인젝션이 실행 권한을 넘지 못하게 한 설계가 깔끔합니다.",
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
    "pick:reddit_mac": [
        {
            "id": "c:rd1",
            "author": "u/silicon_minimal",
            "time_label": "2시간 전",
            "likes": 204,
            "body": "구독형 Electron 앱 4개를 네이티브 로컬 유틸리티로 바꾸고 나서 메모리 사용량이 3.2GB 줄었습니다.",
            "replies": [],
        },
        {
            "id": "c:rd2",
            "author": "u/keyboard_only",
            "time_label": "6시간 전",
            "likes": 91,
            "body": "창 전환 줄여주는 도구 리스트 중에서 로컬 FTS5 기반 문서 검색이 제일 쓸모 있었습니다.",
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
        "id": "fav:yt_design",
        "platform": "youtube",
        "title": "Apple Silicon 로컬 AI 워크플로우 실전 비교 (14분)",
        "creator": "Tech Studio KR",
        "summary": "맥북 메모리별 로컬 모델 체감 속도와 배터리 소모를 실제 작업 기준으로 비교합니다.",
        "embed_url": "https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ?rel=0",
        "watch_deeplink": "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        "thumbnail_url": "/api/lounge/thumb/fav:yt_design.svg",
        "duration_label": "14:20",
        "progress_pct": 35,
        "tags": ["AI", "macOS", "생산성"],
    },
    {
        "id": "fav:tving_continue",
        "platform": "tving",
        "title": "지구오락실 스핀오프 · 4화 이어 보기 (38분 남음)",
        "creator": "TVING 이어 보기",
        "summary": "지난밤 38분 남기고 멈춘 회차입니다. 내장 예고편·댓글을 먼저 보거나 공식 TVING 앱으로 바로 이어볼 수 있습니다.",
        "embed_url": "",
        "watch_deeplink": "https://www.tving.com/contents/P001748019",
        "thumbnail_url": "/api/lounge/thumb/fav:tving_continue.svg",
        "duration_label": "38분 남음",
        "progress_pct": 64,
        "tags": ["예능", "OTT"],
    },
    {
        "id": "fav:threads_follow",
        "platform": "threads",
        "title": "미니멀 앱 인터페이스에서 사이드바를 덜어낸 뒤 달라진 집중도",
        "creator": "@design_notes (팔로우)",
        "summary": "도구 화면을 채팅창 하나로 압축했을 때 작업 전환 피로가 크게 줄었다는 디자이너 스레드 요약입니다.",
        "embed_url": "",
        "watch_deeplink": "https://www.threads.net/",
        "thumbnail_url": "/api/lounge/thumb/fav:threads_follow.svg",
        "duration_label": "스레드 · 2분",
        "progress_pct": 0,
        "tags": ["디자인", "생산성"],
    },
]

DEFAULT_SEED_POOL: list[dict[str, Any]] = [
    {
        "id": "pick:hn_localfirst",
        "section": "for_you",
        "platform": "hackernews",
        "title": "Show HN: SQLite 하나로 로컬 퍼스트 개인 OS를 설계한 기록",
        "creator": "Hacker News · 댓글 184",
        "summary": "클라우드 동기화 대신 단일 로컬 장부와 명시적 승인 경계로 신뢰성을 높인 사례와 토론 핵심을 모았습니다.",
        "embed_url": "",
        "watch_deeplink": "https://news.ycombinator.com/",
        "thumbnail_url": "/api/lounge/thumb/pick:hn_localfirst.svg",
        "duration_label": "아키텍처 · 댓글 184",
        "progress_pct": 0,
        "tags": ["AI", "생산성", "개발"],
        "score": 96,
    },
    {
        "id": "pick:netflix_doc",
        "section": "for_you",
        "platform": "netflix",
        "title": "리스본의 식탁 · 단편 다큐멘터리 (42분)",
        "creator": "Netflix 오리지널",
        "summary": "리스본 구시가지 로컬 식당들의 저녁 준비를 따라가는 잔잔한 다큐멘터리입니다. 내장 예고편과 댓글 확인 후 공식 앱으로 이어볼 수 있습니다.",
        "embed_url": "https://www.youtube-nocookie.com/embed/aqz-KE-bpKQ?rel=0",
        "watch_deeplink": "https://www.netflix.com/browse",
        "thumbnail_url": "/api/lounge/thumb/pick:netflix_doc.svg",
        "duration_label": "42:00",
        "progress_pct": 0,
        "tags": ["여행", "OTT", "다큐"],
        "score": 92,
    },
    {
        "id": "pick:yt_craft",
        "section": "for_you",
        "platform": "youtube",
        "title": "주말 오후에 듣기 좋은 포르투갈 어쿠스틱 기타 플레이리스트",
        "creator": "Acoustic Room",
        "summary": "작업 중 배경음악으로 틀어 두기 좋은 잔잔한 어쿠스틱 세션 45분 모음입니다.",
        "embed_url": "https://www.youtube-nocookie.com/embed/M7lc1UVf-VE?rel=0",
        "watch_deeplink": "https://www.youtube.com/watch?v=M7lc1UVf-VE",
        "thumbnail_url": "/api/lounge/thumb/pick:yt_craft.svg",
        "duration_label": "45:12",
        "progress_pct": 0,
        "tags": ["음악", "여행", "디자인"],
        "score": 89,
    },
    {
        "id": "pick:reddit_mac",
        "section": "for_you",
        "platform": "reddit",
        "title": "r/macapps: 메뉴바·창 전환을 줄여주는 2026년 베스트 로컬 유틸리티 정리",
        "creator": "Reddit r/macapps · 추천 1.2k",
        "summary": "구독형 클라우드 앱 대신 맥 로컬에서 가볍게 돌아가는 생산성 도구 추천과 실사용 후기를 요약했습니다.",
        "embed_url": "",
        "watch_deeplink": "https://www.reddit.com/r/macapps/",
        "thumbnail_url": "/api/lounge/thumb/pick:reddit_mac.svg",
        "duration_label": "추천 1.2k",
        "progress_pct": 0,
        "tags": ["macOS", "생산성", "AI"],
        "score": 90,
    },
    {
        "id": "trend:netflix_top1",
        "section": "trending",
        "platform": "netflix",
        "title": "넷플릭스 대한민국 오늘의 TOP 1 · 흑백요리사 스페셜",
        "creator": "Netflix TOP 10",
        "summary": "이번 주 국내 최다 시청 화제작입니다. 내장 예고편·댓글을 먼저 보거나 공식 넷플릭스 작품 페이지로 바로 이동합니다.",
        "embed_url": "",
        "watch_deeplink": "https://www.netflix.com/browse",
        "thumbnail_url": "/api/lounge/thumb/trend:netflix_top1.svg",
        "duration_label": "TOP 1 · 58분",
        "progress_pct": 0,
        "tags": ["OTT", "화제"],
        "score": 99,
    },
    {
        "id": "trend:tving_top1",
        "section": "trending",
        "platform": "tving",
        "title": "티빙 실시간 인기 1위 · 주말 드라마 최신화",
        "creator": "TVING 실시간 랭킹",
        "summary": "실시간 검색과 커뮤니티 반응이 가장 뜨거운 최신 에피소드입니다.",
        "embed_url": "",
        "watch_deeplink": "https://www.tving.com/",
        "thumbnail_url": "/api/lounge/thumb/trend:tving_top1.svg",
        "duration_label": "LIVE #1 · 64분",
        "progress_pct": 0,
        "tags": ["OTT", "드라마"],
        "score": 95,
    },
    {
        "id": "trend:insta_reels",
        "section": "trending",
        "platform": "instagram",
        "title": "30초 안에 보는 리스본 에그타르트 로컬 맛집 3곳",
        "creator": "Instagram Reels · 조회 48만",
        "summary": "관광객 줄 서는 곳 대신 현지인이 아침마다 들르는 베이커리 3곳을 짧게 정리한 릴스 요약입니다.",
        "embed_url": "",
        "watch_deeplink": "https://www.instagram.com/",
        "thumbnail_url": "/api/lounge/thumb/trend:insta_reels.svg",
        "duration_label": "0:30",
        "progress_pct": 0,
        "tags": ["여행", "SNS"],
        "score": 91,
    },
    {
        "id": "trend:tiktok_hot",
        "section": "trending",
        "platform": "tiktok",
        "title": "원버튼 아이폰 카메라 색감 프리셋 공유 (화제 숏폼)",
        "creator": "TikTok 트렌드 · 좋아요 9.4만",
        "summary": "별도 앱 없이 기본 카메라 노출·대비 설정만으로 필름 톤을 만드는 팁 요약입니다.",
        "embed_url": "",
        "watch_deeplink": "https://www.tiktok.com/",
        "thumbnail_url": "/api/lounge/thumb/trend:tiktok_hot.svg",
        "duration_label": "0:48",
        "progress_pct": 0,
        "tags": ["SNS", "디자인"],
        "score": 88,
    },
]


class KordelMediaLounge:
    """유튜브 · OTT · SNS · 커뮤니티 통합 3단 큐레이션 허브 & 내장 클린 뷰어 (SQLite 영속 + grade=1 격리)."""

    def __init__(
        self,
        ledger: Ledger,
        *,
        aside_fetcher: Callable[[str], list[dict[str, Any]]] | None = None,
        comment_fetcher: Callable[[str], Any] | None = None,
    ) -> None:
        self.ledger = ledger
        self._aside_fetcher = aside_fetcher
        self._comment_fetcher = comment_fetcher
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
                    embed_url TEXT NOT NULL DEFAULT '',
                    watch_deeplink TEXT NOT NULL DEFAULT '',
                    thumbnail_url TEXT NOT NULL DEFAULT '',
                    duration_label TEXT NOT NULL DEFAULT '',
                    progress_pct INTEGER NOT NULL DEFAULT 0,
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    comments_json TEXT NOT NULL DEFAULT '[]',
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
                CREATE TABLE IF NOT EXISTS lounge_item (
                    id TEXT PRIMARY KEY,
                    section TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    title TEXT NOT NULL,
                    creator TEXT NOT NULL DEFAULT '',
                    summary TEXT NOT NULL DEFAULT '',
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

            has_fav = conn.execute("SELECT 1 FROM lounge_favorite LIMIT 1").fetchone()
            if not has_fav:
                for fav in DEFAULT_SEED_FAVORITES:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO lounge_favorite
                        (id, platform, title, creator, summary, embed_url, watch_deeplink, thumbnail_url, duration_label, progress_pct, tags_json, comments_json, added_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            fav["id"],
                            fav["platform"],
                            fav["title"],
                            fav["creator"],
                            fav["summary"],
                            sanitize_embed_url(fav["embed_url"]),
                            sanitize_watch_url(fav["watch_deeplink"]),
                            sanitize_thumbnail_url(fav.get("thumbnail_url", "")) or make_thumb_route(fav["id"]),
                            sanitize_text(fav.get("duration_label", ""), max_len=32),
                            max(0, min(100, int(fav.get("progress_pct", 0)))),
                            json.dumps(fav["tags"], ensure_ascii=False),
                            json.dumps(DEFAULT_SEED_RAW_COMMENTS.get(fav["id"], []), ensure_ascii=False),
                            now,
                        ),
                    )
            else:
                # 기존 시드 DB 업그레이드: 썸네일/길이/진행바가 비어 있으면 시드 기본값 보강
                for fav in DEFAULT_SEED_FAVORITES:
                    conn.execute(
                        """
                        UPDATE lounge_favorite
                        SET thumbnail_url = CASE WHEN thumbnail_url = '' THEN ? ELSE thumbnail_url END,
                            duration_label = CASE WHEN duration_label = '' THEN ? ELSE duration_label END,
                            progress_pct = CASE WHEN progress_pct = 0 THEN ? ELSE progress_pct END
                        WHERE id = ?
                        """,
                        (
                            fav["thumbnail_url"],
                            fav["duration_label"],
                            int(fav["progress_pct"]),
                            fav["id"],
                        ),
                    )

            has_int = conn.execute("SELECT 1 FROM lounge_interest LIMIT 1").fetchone()
            if not has_int:
                for tag in ("AI", "macOS", "생산성", "디자인", "여행"):
                    conn.execute("INSERT OR IGNORE INTO lounge_interest(tag, added_at) VALUES (?, ?)", (tag, now))

            has_items = conn.execute("SELECT 1 FROM lounge_item LIMIT 1").fetchone()
            if not has_items:
                for it in DEFAULT_SEED_POOL:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO lounge_item
                        (id, section, platform, title, creator, summary, embed_url, watch_deeplink, thumbnail_url, duration_label, progress_pct, tags_json, comments_json, score, grade, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                        """,
                        (
                            it["id"],
                            it["section"],
                            it["platform"],
                            it["title"],
                            it["creator"],
                            it["summary"],
                            sanitize_embed_url(it["embed_url"]),
                            sanitize_watch_url(it["watch_deeplink"]),
                            sanitize_thumbnail_url(it.get("thumbnail_url", "")) or make_thumb_route(it["id"]),
                            sanitize_text(it.get("duration_label", ""), max_len=32),
                            max(0, min(100, int(it.get("progress_pct", 0)))),
                            json.dumps(it["tags"], ensure_ascii=False),
                            json.dumps(DEFAULT_SEED_RAW_COMMENTS.get(it["id"], []), ensure_ascii=False),
                            float(it["score"]),
                            now,
                        ),
                    )
            else:
                for it in DEFAULT_SEED_POOL:
                    conn.execute(
                        """
                        UPDATE lounge_item
                        SET thumbnail_url = CASE WHEN thumbnail_url = '' THEN ? ELSE thumbnail_url END,
                            duration_label = CASE WHEN duration_label = '' THEN ? ELSE duration_label END,
                            progress_pct = CASE WHEN progress_pct = 0 THEN ? ELSE progress_pct END
                        WHERE id = ?
                        """,
                        (
                            it["thumbnail_url"],
                            it["duration_label"],
                            int(it["progress_pct"]),
                            it["id"],
                        ),
                    )
            conn.commit()

    def _clean_record(self, raw: dict[str, Any], *, default_section: str = "trending") -> dict[str, Any]:
        plat = str(raw.get("platform") or "community").lower().strip()
        if plat not in ALLOWED_PLATFORMS:
            plat = "community"
        meta = PLATFORM_META[plat]
        item_id = str(raw.get("id") or f"{plat}:{secrets.token_hex(4)}")
        title = sanitize_text(raw.get("title"), max_len=160)
        creator = sanitize_text(raw.get("creator") or meta["label"], max_len=80)
        summary = sanitize_text(raw.get("summary"), max_len=280)
        embed = sanitize_embed_url(str(raw.get("embed_url") or ""))
        watch = sanitize_watch_url(str(raw.get("watch_deeplink") or raw.get("url") or ""))
        fallback_thumb = make_thumb_route(item_id)
        thumb = sanitize_thumbnail_url(str(raw.get("thumbnail_url") or ""))
        if not thumb:
            vid = extract_youtube_id(embed or watch)
            if vid and not item_id.startswith(("fav:", "pick:", "trend:")):
                thumb = f"https://i.ytimg.com/vi/{vid}/hqdefault.jpg"
            else:
                thumb = fallback_thumb
        duration_label = sanitize_text(raw.get("duration_label") or "", max_len=32)
        if not duration_label:
            duration_label = "영상" if meta["category"] == "video" else ("OTT" if meta["category"] == "ott" else meta["label"])
        try:
            progress_pct = max(0, min(100, int(raw.get("progress_pct") or 0)))
        except (TypeError, ValueError):
            progress_pct = 0
        tags = [sanitize_text(t, max_len=24) for t in (raw.get("tags") or []) if sanitize_text(t, max_len=24)]
        raw_cmts = raw.get("comments")
        if raw_cmts is None and raw.get("comments_json"):
            try:
                raw_cmts = json.loads(raw["comments_json"] or "[]")
            except (TypeError, ValueError):
                raw_cmts = []
        if not raw_cmts:
            raw_cmts = DEFAULT_SEED_RAW_COMMENTS.get(item_id, [])
        clean_cmts, _ = filter_clean_comments(list(raw_cmts or []))
        return {
            "id": item_id,
            "section": str(raw.get("section") or default_section),
            "platform": plat,
            "platform_label": meta["label"],
            "category": meta["category"],
            "title": title,
            "creator": creator,
            "summary": summary,
            "embed_url": embed,
            "watch_deeplink": watch,
            "thumbnail_url": thumb,
            "fallback_thumbnail_url": fallback_thumb,
            "duration_label": duration_label,
            "progress_pct": progress_pct,
            "comment_count": len(clean_cmts),
            "tags": tags,
            "score": float(raw.get("score") or 60.0),
            "grade": 1,  # 외부 미디어·커뮤니티는 항상 reference_only(grade=1) 고정!
            "trust": "reference_only",
        }

    def add_favorite(
        self,
        *,
        platform: str,
        title: str,
        creator: str = "",
        summary: str = "",
        embed_url: str = "",
        watch_deeplink: str = "",
        thumbnail_url: str = "",
        duration_label: str = "",
        progress_pct: int = 0,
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
                "embed_url": embed_url,
                "watch_deeplink": watch_deeplink,
                "thumbnail_url": thumbnail_url,
                "duration_label": duration_label,
                "progress_pct": progress_pct,
                "tags": tags or [],
                "comments": comments or [],
            },
            default_section="favorites",
        )
        if not rec["title"]:
            raise ValueError("title_required")
        with self.ledger.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO lounge_favorite
                (id, platform, title, creator, summary, embed_url, watch_deeplink, thumbnail_url, duration_label, progress_pct, tags_json, comments_json, added_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["id"],
                    rec["platform"],
                    rec["title"],
                    rec["creator"],
                    rec["summary"],
                    rec["embed_url"],
                    rec["watch_deeplink"],
                    rec["thumbnail_url"],
                    rec["duration_label"],
                    rec["progress_pct"],
                    json.dumps(rec["tags"], ensure_ascii=False),
                    json.dumps(comments or [], ensure_ascii=False),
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
                    (id, section, platform, title, creator, summary, embed_url, watch_deeplink, thumbnail_url, duration_label, progress_pct, tags_json, comments_json, score, grade, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                    """,
                    (
                        rec["id"],
                        rec["section"],
                        rec["platform"],
                        rec["title"],
                        rec["creator"],
                        rec["summary"],
                        rec["embed_url"],
                        rec["watch_deeplink"],
                        rec["thumbnail_url"],
                        rec["duration_label"],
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
        return render_thumbnail_svg({"id": raw_id, "platform": "community", "title": "Kordel Lounge", "creator": "Kordel"})

    def get_digest(
        self,
        *,
        category: str = "all",
        max_for_you: int = 5,
        max_trending: int = 12,
    ) -> dict[str, Any]:
        """3단 통합 피드(favorites · for_you 최대 5선 · trending)를 중복·낚시 필터링하여 반환한다."""
        interests = self.get_interests()
        interest_lc = {t.lower() for t in interests}
        cap_for_you = max(1, min(5, int(max_for_you)))

        with self.ledger.connect() as conn:
            fav_rows = conn.execute("SELECT * FROM lounge_favorite ORDER BY added_at DESC").fetchall()
            pool_rows = conn.execute("SELECT * FROM lounge_item ORDER BY score DESC, created_at DESC").fetchall()

        favorites = [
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
            for plat in ("instagram", "threads", "tiktok"):
                try:
                    for raw in self._aside_fetcher(plat) or []:
                        favorites.append(self._clean_record({**raw, "platform": plat}, default_section="favorites"))
                except Exception:
                    pass

        pool = [
            self._clean_record(
                {**dict(r), "tags": json.loads(r["tags_json"] or "[]")},
                default_section=str(r["section"]),
            )
            for r in pool_rows
        ]

        if category and category != "all":
            favorites = [x for x in favorites if x["category"] == category or x["platform"] == category]
            pool = [x for x in pool if x["category"] == category or x["platform"] == category]

        seen_keys: set[str] = {normalize_dedup_key(f["title"]) for f in favorites}

        # ── for_you (엄선 추천 3~5선: 낚시성·중복 제거 + 관심사 매칭 + 한 줄 이유) ──
        scored_for_you: list[tuple[float, dict[str, Any]]] = []
        for item in pool:
            if is_clickbait(item["title"], item["summary"]):
                continue
            dk = normalize_dedup_key(item["title"])
            if not dk or dk in seen_keys:
                continue
            matched = [t for t in item["tags"] if t.lower() in interest_lc]
            if not matched and item["section"] != "for_you":
                continue
            boost = 25.0 * len(matched) + (12.0 if item["section"] == "for_you" else 0.0)
            reason = (
                f"관심사({', '.join(matched[:2])})에 맞춰 낚시·중복을 걸러 고른 추천입니다."
                if matched
                else "최근 저장한 채널 흐름에 맞춰 엄선한 추천입니다."
            )
            enriched = {**item, "section": "for_you", "reason": reason}
            scored_for_you.append((item["score"] + boost, enriched))

        scored_for_you.sort(key=lambda pair: -pair[0])
        for_you: list[dict[str, Any]] = []
        for _, cand in scored_for_you:
            dk = normalize_dedup_key(cand["title"])
            if dk in seen_keys:
                continue
            seen_keys.add(dk)
            for_you.append(cand)
            if len(for_you) >= cap_for_you:
                break

        # ── trending (지금 많이 보는 인기 · 화제: 낚시성·중복 제거) ──
        trending: list[dict[str, Any]] = []
        for item in pool:
            if is_clickbait(item["title"], item["summary"]):
                continue
            dk = normalize_dedup_key(item["title"])
            if not dk or dk in seen_keys:
                continue
            seen_keys.add(dk)
            trending.append({**item, "section": "trending"})
            if len(trending) >= max_trending:
                break

        return {
            "ok": True,
            "grade": 1,
            "trust": "reference_only",
            "category": category,
            "interests": interests,
            "favorites": favorites,
            "for_you": for_you,
            "trending": trending,
            "counts": {
                "favorites": len(favorites),
                "for_you": len(for_you),
                "trending": len(trending),
            },
        }

    def get_clean_viewer(self, item_id: str, *, live_fetch: bool = False) -> dict[str, Any]:
        """내장 클린 브라우저 뷰어 데이터: 딱 [16:9 플레이어/본문 미디어 + 스팸 필터링된 댓글]만 반환한다."""
        clean_id = urllib.parse.unquote(str(item_id or "")).strip()
        row, sec = self._find_raw_row(clean_id)
        if row is None:
            return {"ok": False, "error": "item_not_found"}
        rec = self._clean_record(
            {**row, "tags": json.loads(row["tags_json"] or "[]"), "section": sec},
            default_section=sec,
        )

        # 저장된/시드 원시 댓글 수집 + (옵션) 공개 API 실시간 수집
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
                    "author": rec["creator"] or rec["platform_label"],
                    "time_label": "최근",
                    "likes": 12,
                    "body": rec["summary"] or "내장 클린 브라우저에서 원본 페이지를 열면 실시간 댓글을 바로 불러옵니다.",
                    "replies": [],
                    "grade": 1,
                    "trust": "reference_only",
                }
            ]

        if rec["embed_url"]:
            player_kind = "youtube_nocookie"
        elif rec["category"] == "ott":
            player_kind = "ott_preview"
        else:
            player_kind = "clean_media"

        return {
            "ok": True,
            "grade": 1,
            "trust": "reference_only",
            "item": rec,
            "player": {
                "kind": player_kind,
                "embed_url": rec["embed_url"],
                "watch_deeplink": rec["watch_deeplink"],
                "thumbnail_url": rec["thumbnail_url"],
                "fallback_thumbnail_url": rec["fallback_thumbnail_url"],
                "duration_label": rec["duration_label"],
                "progress_pct": rec["progress_pct"],
                "playable_inline": bool(rec["embed_url"]),
                "drm_deeplink_only": rec["category"] == "ott" and not rec["embed_url"],
                "autoplay": False,
            },
            "comments": comments,
            "comment_stats": {
                "total_visible": len(comments),
                "blocked_spam": blocked_spam,
                "source": comment_source,
            },
            "distraction_free": {
                "mode": "video_and_comments_only",
                "blocked_selectors": list(LOUNGE_CLEAN_VIEW_BLOCKED_SELECTORS),
                "kept_selectors": list(LOUNGE_CLEAN_VIEW_KEPT_SELECTORS),
                "recommendations_count": 0,
                "shorts_count": 0,
                "ads_count": 0,
                "clean_css": LOUNGE_CLEAN_VIEW_CSS,
                "strip_js": strip_distractions_js(),
            },
            "clean_reader": {
                "headline": rec["title"],
                "source": f"{rec['platform_label']} · {rec['creator']}",
                "body": rec["summary"],
                "playable_inline": bool(rec["embed_url"]),
                "drm_deeplink_only": rec["category"] == "ott" and not rec["embed_url"],
            },
        }

    def read_clean_item(self, item_id: str) -> dict[str, Any]:
        return self.get_clean_viewer(item_id, live_fetch=False)

    def format_chat_digest(self) -> str:
        d = self.get_digest(max_for_you=3, max_trending=3)
        lines = ["쉬실 때 바로 보실 수 있게 유튜브·OTT·SNS·커뮤니티를 한곳에 추려 두었습니다."]
        if d["favorites"]:
            f0 = d["favorites"][0]
            lines.append(f"- 자주 보는 것: [{f0['platform_label']}] {f0['title']}")
        if d["for_you"]:
            p0 = d["for_you"][0]
            lines.append(f"- 엄선 추천: [{p0['platform_label']}] {p0['title']}")
        if d["trending"]:
            t0 = d["trending"][0]
            lines.append(f"- 지금 인기: [{t0['platform_label']}] {t0['title']}")
        lines.append("오른쪽 위 '라운지'를 누르시면 썸네일로 훑고 광고·추천 없이 영상과 댓글만 바로 보실 수 있습니다.")
        return "\n".join(lines)

    def handle_mcp_call(self, args: dict[str, Any]) -> dict[str, Any]:
        action = str(args.get("action") or "get_digest").strip()
        if action == "get_digest":
            return self.get_digest(
                category=str(args.get("category") or "all"),
                max_for_you=int(args.get("max_for_you") or 5),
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
        if action == "read_clean_item":
            return self.read_clean_item(str(args.get("item_id") or ""))
        if action == "get_clean_filter":
            return get_clean_browser_bundle(str(args.get("url") or ""))
        return {"ok": False, "error": f"unsupported_action:{action}"}


KORDEL_MEDIA_LOUNGE_TOOL_DEFINITION: dict[str, Any] = {
    "name": "kordel_media_lounge",
    "description": "유튜브·OTT(넷플릭스/티빙)·SNS·커뮤니티를 16:9 썸네일 3단 피드와 광고·추천 없는 내장 클린 뷰어(영상+댓글만)로 모아 보는 큐레이션 허브. 모든 외부 항목은 reference_only(grade=1)로 격리된다.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["get_digest", "add_favorite", "set_interests", "read_clean_item", "get_clean_filter"],
            },
            "category": {"type": "string", "enum": ["all", "video", "ott", "sns", "community"]},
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
