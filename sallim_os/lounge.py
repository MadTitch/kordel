"""Kordel Media & Community Lounge (`sallim_os/lounge.py`).

유튜브 · OTT(넷플릭스/티빙) · SNS(인스타/쓰레드/틱톡) · 커뮤니티(Hacker News/Reddit/RSS)를
한 채널 안에서 3단 구조로 모아 보는 로컬 큐레이션 허브 (표준 라이브러리 100%).

  1. favorites — 자주 보는 채널 · 이어 보기 (유튜브 Atom RSS · 커뮤니티 · SNS Aside 읽기 전용 · OTT 이어보기)
  2. for_you   — 무한 스크롤 없이 관심사 기반으로 낚시·중복을 걸러낸 엄선 추천 3~5선
  3. trending  — 지금 많이 보는 유튜브 · OTT 화제작 · 커뮤니티 · SNS 인기 토픽 통합 스트림

보안·DRM 헌법:
  - 모든 외부 제목·본문·캡션은 `grade=1` (`reference_only`) 비신뢰 자료로 격리(사실 승격·도장 우회 0건).
  - 인라인 임베드는 `https://www.youtube-nocookie.com/embed/<11자ID>` 화이트리스트만 허용(`javascript:`, 비허용 도메인 100% 차단).
  - 넷플릭스·티빙 등 유료 OTT는 DRM을 우회하지 않고 공식 작품 페이지 직행 `watch_deeplink`만 제공.
"""

from __future__ import annotations

import html
import json
import re
import secrets
import urllib.parse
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

_YT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{11}$")
_TAG_RE = re.compile(r"<[^>]+>")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_CLICKBAIT_RE = re.compile(
    r"충격\s*실화|경악|무조건\s*클릭|지금\s*당장\s*클릭|100%\s*보장|안\s*보면\s*후회|대박\s*특가|"
    r"CLICK\s*NOW|SHOCKING\s+TRUTH|YOU\s+WON'T\s+BELIEVE|!!!{1,}",
    re.I,
)
_LOUNGE_PROMPT_RE = re.compile(
    r"심심|시간\s*떼우|볼만한\s*거|볼\s*만한\s*거|요즘\s*핫한|인기\s*영상|라운지|넷플릭스\s*추천|티빙\s*추천|유튜브\s*추천|뭐\s*볼까",
    re.I,
)


def sanitize_text(raw: Any, *, max_len: int = 320) -> str:
    """외부 미디어 제목·요약에서 HTML/스크립트 태그와 제어문자를 제거한다."""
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


def is_clickbait(title: str, summary: str = "") -> bool:
    return bool(_CLICKBAIT_RE.search(f"{title} {summary}"))


def normalize_dedup_key(title: str) -> str:
    cleaned = re.sub(r"[^0-9a-zA-Z가-힣]+", "", sanitize_text(title).lower())
    return cleaned[:64]


def is_lounge_prompt(prompt: str) -> bool:
    return bool(_LOUNGE_PROMPT_RE.search(prompt or ""))


def parse_youtube_atom_feed(xml_text: str, *, channel_name: str = "") -> list[dict[str, Any]]:
    """표준 YouTube Atom RSS(`youtube.com/feeds/videos.xml`)를 안전하게 파싱한다(grade=1)."""
    items: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return items
    ns = {"atom": "http://www.w3.org/2005/Atom", "yt": "http://www.youtube.com/xml/schemas/2015"}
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
        items.append(
            {
                "id": f"yt:{vid or secrets.token_hex(4)}",
                "platform": "youtube",
                "title": title,
                "creator": feed_title,
                "summary": f"{feed_title} 채널의 새 영상입니다.",
                "embed_url": embed,
                "watch_deeplink": watch,
                "grade": 1,
                "trust": "reference_only",
            }
        )
    return items


def parse_rss_or_atom_feed(xml_text: str, *, platform: str = "community", source_name: str = "커뮤니티") -> list[dict[str, Any]]:
    """일반 커뮤니티 RSS/Atom 피드를 안전하게 파싱한다(grade=1)."""
    items: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return items
    plat = platform if platform in ALLOWED_PLATFORMS else "community"
    for node in root.findall(".//item")[:12]:
        title = sanitize_text(node.findtext("title", ""))
        desc = sanitize_text(node.findtext("description", ""), max_len=240)
        link = sanitize_watch_url(node.findtext("link", ""))
        if not title:
            continue
        items.append(
            {
                "id": f"{plat}:{secrets.token_hex(4)}",
                "platform": plat,
                "title": title,
                "creator": sanitize_text(source_name, max_len=60),
                "summary": desc or f"{source_name}에서 화제가 된 글입니다.",
                "embed_url": "",
                "watch_deeplink": link,
                "grade": 1,
                "trust": "reference_only",
            }
        )
    return items


DEFAULT_SEED_FAVORITES: list[dict[str, Any]] = [
    {
        "id": "fav:yt_design",
        "platform": "youtube",
        "title": "Apple Silicon 로컬 AI 워크플로우 실전 비교 (14분)",
        "creator": "Tech Studio KR",
        "summary": "맥북 메모리별 로컬 모델 체감 속도와 배터리 소모를 실제 작업 기준으로 비교합니다.",
        "embed_url": "https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ?rel=0",
        "watch_deeplink": "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        "tags": ["AI", "macOS", "생산성"],
    },
    {
        "id": "fav:tving_continue",
        "platform": "tving",
        "title": "지구오락실 스핀오프 · 4화 이어 보기 (38분 남음)",
        "creator": "TVING 이어 보기",
        "summary": "지난밤 38분 남기고 멈춘 회차입니다. 클릭하면 공식 TVING 작품 페이지로 바로 이동합니다.",
        "embed_url": "",
        "watch_deeplink": "https://www.tving.com/contents/P001748019",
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
        "tags": ["AI", "생산성", "개발"],
        "score": 96,
    },
    {
        "id": "pick:netflix_doc",
        "section": "for_you",
        "platform": "netflix",
        "title": "리스본의 식탁 · 단편 다큐멘터리 (42분)",
        "creator": "Netflix 오리지널",
        "summary": "리스본 구시가지 로컬 식당들의 저녁 준비를 따라가는 잔잔한 다큐멘터리입니다. 예고편 확인 후 바로 이동할 수 있습니다.",
        "embed_url": "https://www.youtube-nocookie.com/embed/aqz-KE-bpKQ?rel=0",
        "watch_deeplink": "https://www.netflix.com/browse",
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
        "tags": ["macOS", "생산성", "AI"],
        "score": 90,
    },
    {
        "id": "trend:netflix_top1",
        "section": "trending",
        "platform": "netflix",
        "title": "넷플릭스 대한민국 오늘의 TOP 1 · 흑백요리사 스페셜",
        "creator": "Netflix TOP 10",
        "summary": "이번 주 국내 최다 시청 화제작입니다. 공식 넷플릭스 작품 페이지로 한 번에 이동합니다.",
        "embed_url": "",
        "watch_deeplink": "https://www.netflix.com/browse",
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
        "tags": ["SNS", "디자인"],
        "score": 88,
    },
]


class KordelMediaLounge:
    """유튜브 · OTT · SNS · 커뮤니티 통합 3단 큐레이션 허브 (SQLite 영속 + grade=1 격리)."""

    def __init__(
        self,
        ledger: Ledger,
        *,
        aside_fetcher: Callable[[str], list[dict[str, Any]]] | None = None,
    ) -> None:
        self.ledger = ledger
        self._aside_fetcher = aside_fetcher
        self._ensure_tables()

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
                    tags_json TEXT NOT NULL DEFAULT '[]',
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
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    score REAL NOT NULL DEFAULT 50.0,
                    grade INTEGER NOT NULL DEFAULT 1,
                    created_at INTEGER NOT NULL
                )
                """
            )
            has_fav = conn.execute("SELECT 1 FROM lounge_favorite LIMIT 1").fetchone()
            if not has_fav:
                for fav in DEFAULT_SEED_FAVORITES:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO lounge_favorite
                        (id, platform, title, creator, summary, embed_url, watch_deeplink, tags_json, added_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            fav["id"],
                            fav["platform"],
                            fav["title"],
                            fav["creator"],
                            fav["summary"],
                            sanitize_embed_url(fav["embed_url"]),
                            sanitize_watch_url(fav["watch_deeplink"]),
                            json.dumps(fav["tags"], ensure_ascii=False),
                            now,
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
                        (id, section, platform, title, creator, summary, embed_url, watch_deeplink, tags_json, score, grade, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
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
                            json.dumps(it["tags"], ensure_ascii=False),
                            float(it["score"]),
                            now,
                        ),
                    )
            conn.commit()

    def _clean_record(self, raw: dict[str, Any], *, default_section: str = "trending") -> dict[str, Any]:
        plat = str(raw.get("platform") or "community").lower().strip()
        if plat not in ALLOWED_PLATFORMS:
            plat = "community"
        meta = PLATFORM_META[plat]
        title = sanitize_text(raw.get("title"), max_len=160)
        creator = sanitize_text(raw.get("creator") or meta["label"], max_len=80)
        summary = sanitize_text(raw.get("summary"), max_len=280)
        embed = sanitize_embed_url(str(raw.get("embed_url") or ""))
        watch = sanitize_watch_url(str(raw.get("watch_deeplink") or raw.get("url") or ""))
        tags = [sanitize_text(t, max_len=24) for t in (raw.get("tags") or []) if sanitize_text(t, max_len=24)]
        return {
            "id": str(raw.get("id") or f"{plat}:{secrets.token_hex(4)}"),
            "section": str(raw.get("section") or default_section),
            "platform": plat,
            "platform_label": meta["label"],
            "category": meta["category"],
            "title": title,
            "creator": creator,
            "summary": summary,
            "embed_url": embed,
            "watch_deeplink": watch,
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
        tags: list[str] | None = None,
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
                "tags": tags or [],
            },
            default_section="favorites",
        )
        if not rec["title"]:
            raise ValueError("title_required")
        with self.ledger.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO lounge_favorite
                (id, platform, title, creator, summary, embed_url, watch_deeplink, tags_json, added_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["id"],
                    rec["platform"],
                    rec["title"],
                    rec["creator"],
                    rec["summary"],
                    rec["embed_url"],
                    rec["watch_deeplink"],
                    json.dumps(rec["tags"], ensure_ascii=False),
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
                conn.execute(
                    """
                    INSERT OR REPLACE INTO lounge_item
                    (id, section, platform, title, creator, summary, embed_url, watch_deeplink, tags_json, score, grade, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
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
                        json.dumps(rec["tags"], ensure_ascii=False),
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

    def read_clean_item(self, item_id: str) -> dict[str, Any]:
        with self.ledger.connect() as conn:
            row = conn.execute("SELECT * FROM lounge_favorite WHERE id = ?", (item_id,)).fetchone()
            sec = "favorites"
            if row is None:
                row = conn.execute("SELECT * FROM lounge_item WHERE id = ?", (item_id,)).fetchone()
                sec = str(row["section"]) if row is not None else "trending"
        if row is None:
            return {"ok": False, "error": "item_not_found"}
        rec = self._clean_record(
            {**dict(row), "tags": json.loads(row["tags_json"] or "[]"), "section": sec},
            default_section=sec,
        )
        return {
            "ok": True,
            "item": rec,
            "clean_reader": {
                "headline": rec["title"],
                "source": f"{rec['platform_label']} · {rec['creator']}",
                "body": rec["summary"],
                "playable_inline": bool(rec["embed_url"]),
                "drm_deeplink_only": rec["category"] == "ott" and not rec["embed_url"],
            },
            "grade": 1,
            "trust": "reference_only",
        }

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
        lines.append("오른쪽 위 '라운지'를 누르시면 한 화면에서 바로 보실 수 있습니다.")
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
                tags=list(args.get("tags") or []),
            )
            return {"ok": True, "favorite": rec, "grade": 1, "trust": "reference_only"}
        if action == "set_interests":
            tags = self.set_interests(list(args.get("tags") or []))
            return {"ok": True, "interests": tags}
        if action == "read_clean_item":
            return self.read_clean_item(str(args.get("item_id") or ""))
        return {"ok": False, "error": f"unsupported_action:{action}"}


KORDEL_MEDIA_LOUNGE_TOOL_DEFINITION: dict[str, Any] = {
    "name": "kordel_media_lounge",
    "description": "유튜브·OTT(넷플릭스/티빙)·SNS·커뮤니티를 한 채널에 모은 3단 큐레이션 허브(자주 보는 것·엄선 추천 3~5선·실시간 인기). 모든 외부 항목은 reference_only(grade=1)로 격리된다.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["get_digest", "add_favorite", "set_interests", "read_clean_item"],
            },
            "category": {"type": "string", "enum": ["all", "video", "ott", "sns", "community"]},
            "max_for_you": {"type": "integer", "minimum": 1, "maximum": 5},
            "platform": {"type": "string"},
            "title": {"type": "string"},
            "creator": {"type": "string"},
            "summary": {"type": "string"},
            "embed_url": {"type": "string"},
            "watch_deeplink": {"type": "string"},
            "tags": {"type": "array", "items": {"type": "string"}},
            "item_id": {"type": "string"},
        },
        "required": ["action"],
    },
}
