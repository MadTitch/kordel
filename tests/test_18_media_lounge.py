"""졸업 시험 18: Kordel Media & Community Lounge (다중 플랫폼 단일 네이티브 인터리빙 스트림 · 커뮤니티 HTML 광고 100% 제거 · 본문+댓글 양방향 자동 번역[ko↔en] · 내장 클린 뷰어 · XSS/스팸 차단 · grade=1 격리)."""

from __future__ import annotations

import http.cookiejar
import json
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

from sallim_os.ledger import Ledger
from sallim_os.lounge import (
    LOUNGE_CLEAN_VIEW_CSS,
    KordelMediaLounge,
    LocaleAutoTranslator,
    PostNormalizer,
    UnifiedStreamMixer,
    detect_lang,
    extract_og_image,
    fetch_hackernews_comments,
    fetch_reddit_comments,
    filter_clean_comments,
    get_clean_browser_bundle,
    interleave_unified_stream,
    is_clickbait,
    is_lounge_prompt,
    is_spam_comment,
    normalize_community_html,
    normalize_social_dom,
    parse_rss_or_atom_feed,
    parse_youtube_atom_feed,
    resolve_target_lang,
    sanitize_embed_url,
    sanitize_text,
    sanitize_thumbnail_url,
    sanitize_watch_url,
    strip_distractions_html,
    strip_distractions_js,
)
from sallim_os.maru import MaruServer, seed_maru_demo
from sallim_os.mcp_server import SallimMCPDispatcher


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def run_suite_18() -> dict:
    checks: list[tuple[str, bool, str]] = []

    with tempfile.TemporaryDirectory(prefix="kordel-test-s18-") as tmpdir:
        tmp = Path(tmpdir).resolve()
        ledger = Ledger(tmp / "s18.db")
        seed_maru_demo(ledger, matter_id="m:lounge", force=True)

        # ── 1. 다중 플랫폼 단일 네이티브 인터리빙 스트림 · 3단 섹션 호환 · 중복 화제글 병합 · 썸네일 · grade=1 ──
        aside_mock = lambda plat: (
            [{"id": "aside:ig1", "title": "팔로우한 디자인 스튜디오 릴스", "creator": "@studio_kr", "summary": "미니멀 타이포 노트", "watch_deeplink": "https://www.instagram.com/p/abc"}]
            if plat == "instagram"
            else []
        )
        lounge = KordelMediaLounge(ledger, aside_fetcher=aside_mock)
        lounge.set_interests(["로컬 AI", "맥 앱", "AI", "디자인", "여행", "macOS"])

        yt_atom = """<?xml version="1.0" encoding="UTF-8"?>
        <feed xmlns="http://www.w3.org/2005/Atom" xmlns:yt="http://www.youtube.com/xml/schemas/2015" xmlns:media="http://search.yahoo.com/mrss/">
          <title>Kordel Design Lab</title>
          <entry>
            <yt:videoId>jNQXAC9IVRw</yt:videoId>
            <title>맥북 로컬 AI 아키텍처 정리 (10분)</title>
            <link rel="alternate" href="https://www.youtube.com/watch?v=jNQXAC9IVRw"/>
            <media:group>
              <media:thumbnail url="https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg"/>
            </media:group>
          </entry>
          <entry>
            <yt:videoId>aqz-KE-bpKQ</yt:videoId>
            <title>Apple Silicon 온디바이스 추론 벤치마크</title>
            <link rel="alternate" href="https://www.youtube.com/watch?v=aqz-KE-bpKQ"/>
          </entry>
        </feed>"""
        parsed_yt = parse_youtube_atom_feed(yt_atom)

        comm_rss = """<?xml version="1.0" encoding="UTF-8"?>
        <rss version="2.0" xmlns:media="http://search.yahoo.com/mrss/"><channel><title>Dev Digest</title>
          <item><title>로컬 SQLite로 개인 OS 만들기</title><description>핵심 설계 요약</description><link>https://news.ycombinator.com/item?id=1</link><media:thumbnail url="https://i.redd.it/sample_preview.jpg"/></item>
          <item><title>충격 실화!!! 지금 당장 클릭 안 보면 후회 100% 보장!!!</title><description>스팸 낚시</description><link>https://news.ycombinator.com/item?id=2</link></item>
          <item><title>로컬 SQLite로 개인 OS 만들기</title><description>중복 제목 테스트</description><link>https://news.ycombinator.com/item?id=3</link></item>
        </channel></rss>"""
        parsed_rss = parse_rss_or_atom_feed(comm_rss, platform="hackernews", source_name="Hacker News")

        extra_picks = [
            {"id": f"p:extra{i}", "section": "for_you", "platform": "youtube", "title": f"관심사 맞춤 AI 디자인 영상 {i}", "tags": ["AI", "디자인"], "score": 80 - i}
            for i in range(1, 7)
        ]
        lounge.ingest_items([*parsed_yt, *parsed_rss, *extra_picks], section="for_you")
        digest = lounge.get_digest(max_for_you=5, lang="ko")

        stream = digest["stream"]
        top6_plats = [x["platform"] for x in stream[:6]]
        # 상위 6개 카드에서 연속으로 같은 플랫폼이 붙지 않고 다양한 플랫폼이 인터리빙되어야 함
        no_adjacent_same_top6 = all(top6_plats[i] != top6_plats[i + 1] for i in range(len(top6_plats) - 1))
        required_stream_plats = {"threads", "dcinside", "x", "youtube", "reddit", "tving"}
        stream_plats_all = {x["platform"] for x in stream}

        all_items = [*stream, *digest["favorites"], *digest["for_you"], *digest["trending"]]
        titles_all = [x["title"] for x in all_items]
        no_clickbait = all("충격 실화" not in t and "무조건 클릭" not in t for t in titles_all)
        no_dup_sqlite = sum(1 for x in stream if "로컬 SQLite로 개인 OS 만들기" in x["title"]) <= 1
        all_grade_1 = all(x["grade"] == 1 and x["trust"] == "reference_only" for x in all_items)
        all_have_schema = all(
            isinstance(x.get("body_paragraphs"), list)
            and len(x["body_paragraphs"]) >= 1
            and bool(x.get("thumbnail_url"))
            and bool(x.get("fallback_thumbnail_url"))
            and isinstance(x.get("comments"), list)
            and bool(x.get("source_label"))
            and bool(x.get("author"))
            for x in stream
        )
        tving_prog = next((x for x in digest["favorites"] if x["id"] == "fav:tving_continue"), {})

        # 중복 화제글 병합 단위 검증
        merged_check = interleave_unified_stream(
            [
                PostNormalizer.normalize_item({"id": "dup:1", "platform": "dcinside", "title": "M4 맥북 로컬 AI 실측 벤치마크", "score": 95}),
                PostNormalizer.normalize_item({"id": "dup:2", "platform": "reddit", "title": "M4 맥북 로컬 AI 실측 벤치마크", "score": 80}),
                PostNormalizer.normalize_item({"id": "dup:3", "platform": "x", "title": "Local-first architecture note", "score": 90}),
            ]
        )

        feed_ok = (
            len(parsed_yt) == 2
            and parsed_yt[0]["embed_url"] == "https://www.youtube-nocookie.com/embed/jNQXAC9IVRw?rel=0"
            and parsed_yt[0]["thumbnail_url"] == "https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg"
            and parsed_yt[1]["thumbnail_url"] == "https://i.ytimg.com/vi/aqz-KE-bpKQ/hqdefault.jpg"
            and parsed_rss[0]["thumbnail_url"] == "https://i.redd.it/sample_preview.jpg"
            and extract_og_image('<meta property="og:image" content="https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg">')
            == "https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg"
            and no_adjacent_same_top6
            and required_stream_plats.issubset(stream_plats_all)
            and top6_plats[:5] == ["threads", "dcinside", "x", "youtube", "reddit"]
            and len(merged_check) == 2
            and "Reddit" in merged_check[0].get("merged_sources", [])
            and len(digest["favorites"]) >= 4
            and 1 <= len(digest["for_you"]) <= 5
            and len(digest["trending"]) >= 2
            and is_clickbait("충격 실화!!! 지금 당장 클릭")
            and no_clickbait
            and no_dup_sqlite
            and all_grade_1
            and all_have_schema
            and tving_prog.get("progress_pct") == 64
            and tving_prog.get("duration_label") == "38분 남음"
        )
        checks.append(
            (
                "다중 플랫폼 단일 네이티브 인터리빙 스트림(Threads→디시→X→YouTube→Reddit→TVING) · 중복 병합 · 표준 스키마 · grade=1",
                feed_ok,
                f"top6={top6_plats}, schema_ok={all_have_schema}, merged={len(merged_check)}, counts={digest['counts']}",
            )
        )

        # ── 2. normalize_community_html 광고/스크립트/iframe/ins/배너 100% 제거 & 본문+댓글 추출 + normalize_social_dom ──
        dirty_dc_html = """
        <html>
        <head>
          <script>window.evilTracker = true; alert("ad");</script>
          <meta property="og:image" content="https://dcimg1.dcinside.co.kr/viewimage.php?id=macbench.png"/>
        </head>
        <body>
          <div class="ad_banner"><a href="https://gamble.example">안전놀이터 첫충 30%</a></div>
          <iframe src="https://ads.example/banner.html"></iframe>
          <ins class="adsbygoogle" data-ad-slot="12345">구글 광고 배너</ins>
          <div class="dc_ad">도박 배너 광고 2</div>
          <span class="gall_name">AI·맥 갤러리</span>
          <span class="title_subject">M4 맥북 로컬 번역 실사용 정리</span>
          <span class="nickname">실리콘유저</span>
          <div class="write_div">
            <p>광고 하나 없이 개념글 본문 첫 번째 문단만 깔끔하게 뽑혀 나옵니다.</p>
            <script>document.write('malicious');</script>
            <p>두 번째 문단에는 메모리 대역폭 실측 수치가 들어 있습니다.</p>
            <div class="sponsor">스폰서 광고 박스</div>
          </div>
          <ul class="cmt_list">
            <li class="ub-content">
              <span class="nickname">맥개발자</span>
              <p class="usertxt">본문이랑 댓글만 남으니까 진짜 쾌적하네요.</p>
              <span class="date_time">5분 전</span>
            </li>
            <li class="ub-content">
              <span class="nickname">홍보봇</span>
              <p class="usertxt">토토 가입 첫충 30% 텔레그램 t.me/gamble_scam</p>
              <span class="date_time">2분 전</span>
            </li>
          </ul>
        </body>
        </html>
        """
        dc_norm = normalize_community_html(
            dirty_dc_html,
            platform="dcinside",
            url="https://gall.dcinside.com/board/view/?id=mac&no=123",
        )
        dc_joined = " ".join(dc_norm["body_paragraphs"])
        dc_cmts = dc_norm["comments"]

        social_norm = normalize_social_dom(
            "x",
            {
                "author": "@karpathy",
                "title": "Local models on Mac are awesome",
                "paragraphs": ["Running a local model on MacBook with SQLite cache works cleanly."],
                "promoted_removed": 3,
                "url": "https://x.com/karpathy/status/123",
                "replies": [
                    {"author": "@dev1", "text": "Great local workflow!", "likes": 42},
                    {"author": "@spam", "text": "Check my profile for crypto airdrop 100x profit", "likes": 0},
                ],
            },
        )

        norm_ok = (
            dc_norm["platform"] == "dcinside"
            and dc_norm["source_label"] == "디시인사이드"
            and "AI·맥 갤러리" in dc_norm["author"]
            and dc_norm["title"] == "M4 맥북 로컬 번역 실사용 정리"
            and dc_norm["ads_stripped_count"] >= 6
            and len(dc_norm["body_paragraphs"]) == 2
            and "첫 번째 문단" in dc_joined
            and "두 번째 문단" in dc_joined
            and "안전놀이터" not in dc_joined
            and "구글 광고" not in dc_joined
            and "스폰서 광고" not in dc_joined
            and "<script" not in dc_joined
            and dc_norm["thumbnail_url"] == "https://dcimg1.dcinside.co.kr/viewimage.php?id=macbench.png"
            and len(dc_cmts) == 1
            and dc_cmts[0]["text"] == "본문이랑 댓글만 남으니까 진짜 쾌적하네요."
            and dc_norm["blocked_spam_comments"] == 1
            and social_norm["platform"] == "x"
            and social_norm["ads_stripped_count"] == 3
            and len(social_norm["comments"]) == 1
            and social_norm["grade"] == 1
        )
        checks.append(
            (
                "normalize_community_html 광고(<script>/<iframe>/<ins>/배너) 100% 제거 + 본문·댓글 추출 & normalize_social_dom",
                norm_ok,
                f"ads_stripped={dc_norm['ads_stripped_count']}, paras={len(dc_norm['body_paragraphs'])}, cmts={len(dc_cmts)}, spam_blocked={dc_norm['blocked_spam_comments']}",
            )
        )

        # ── 3. 사용자 언어 기준 본문 + 댓글 + 대댓글 양방향 자동 번역 (ko ↔ en) & SQLite 캐시 검증 ──
        digest_ko = lounge.get_digest(lang="ko")
        digest_en = lounge.get_digest(lang="en")

        x_in_ko = next((it for it in digest_ko["stream"] if it["id"] == "stream:x_karpathy"), {})
        rd_in_ko = next((it for it in digest_ko["stream"] if it["id"] == "pick:reddit_mac"), {})
        dc_in_en = next((it for it in digest_en["stream"] if it["id"] == "stream:dc_mac_ai"), {})
        th_in_en = next((it for it in digest_en["stream"] if it["id"] == "fav:threads_follow"), {})
        yt_in_en = next((it for it in digest_en["stream"] if it["id"] == "fav:yt_design"), {})

        # ko 요청: 영문 X/Reddit의 제목·본문 전체·모든 댓글·대댓글이 한국어로 자동 변환 + original_* 보존
        x_ko_all_cmts_tr = bool(x_in_ko.get("comments")) and all(
            c.get("translated") is True
            and detect_lang(c["text"]) == "ko"
            and detect_lang(c["original_text"]) == "en"
            and all(
                r.get("translated") is True
                and detect_lang(r["text"]) == "ko"
                and detect_lang(r["original_text"]) == "en"
                for r in (c.get("replies") or [])
            )
            for c in x_in_ko.get("comments", [])
        )
        rd_ko_all_cmts_tr = bool(rd_in_ko.get("comments")) and all(
            c.get("translated") is True and detect_lang(c["text"]) == "ko" and detect_lang(c["original_text"]) == "en"
            for c in rd_in_ko.get("comments", [])
        )

        # en 요청: 한국어 디시인사이드/Threads/YouTube의 제목·본문 전체·모든 댓글·대댓글이 영어로 자동 변환 + original_* 보존
        dc_en_all_cmts_tr = bool(dc_in_en.get("comments")) and all(
            c.get("translated") is True
            and detect_lang(c["text"]) == "en"
            and detect_lang(c["original_text"]) == "ko"
            and all(
                r.get("translated") is True
                and detect_lang(r["text"]) == "en"
                and detect_lang(r["original_text"]) == "ko"
                for r in (c.get("replies") or [])
            )
            for c in dc_in_en.get("comments", [])
        )
        th_en_all_cmts_tr = bool(th_in_en.get("comments")) and all(
            c.get("translated") is True and detect_lang(c["text"]) == "en" and detect_lang(c["original_text"]) == "ko"
            for c in th_in_en.get("comments", [])
        )
        yt_en_all_cmts_tr = bool(yt_in_en.get("comments")) and all(
            detect_lang(c["text"]) == "en"
            and (c.get("translated") is True and detect_lang(c["original_text"]) == "ko" if c.get("source_lang") == "ko" else True)
            for c in yt_in_en.get("comments", [])
        ) and any(c.get("translated") is True for c in yt_in_en.get("comments", []))

        # SQLite 번역 캐시 히트 & 동적 미등록 문장 양방향 번역 검증
        before_hits = lounge.translator.cache_hits
        _ = lounge.get_digest(lang="ko")
        after_hits = lounge.translator.cache_hits
        dyn_en_to_ko, dyn_tr1, _ = lounge.translator.translate_text(
            "Local AI benchmark on Apple Silicon MacBook without ads is fast.",
            target_lang="ko",
        )
        dyn_ko_to_en, dyn_tr2, _ = lounge.translator.translate_text(
            "맥북 로컬 AI 벤치마크 후기와 댓글 요약",
            target_lang="en",
        )

        tr_ok = (
            resolve_target_lang("auto", "en-US,en;q=0.9,ko;q=0.5") == "en"
            and resolve_target_lang("auto", "ko-KR,ko;q=0.9,en-US;q=0.8") == "ko"
            and resolve_target_lang("auto", "ja-JP,ja;q=0.9") == "ja"
            and x_in_ko.get("translated") is True
            and detect_lang(x_in_ko["title"]) == "ko"
            and detect_lang(x_in_ko["original_title"]) == "en"
            and all(detect_lang(p) == "ko" for p in x_in_ko["body_paragraphs"])
            and all(detect_lang(p) == "en" for p in x_in_ko["original_body_paragraphs"])
            and x_ko_all_cmts_tr
            and rd_in_ko.get("translated") is True
            and rd_ko_all_cmts_tr
            and dc_in_en.get("translated") is True
            and dc_in_en.get("source_label") == "DCInside"
            and detect_lang(dc_in_en["title"]) == "en"
            and detect_lang(dc_in_en["original_title"]) == "ko"
            and all(detect_lang(p) == "en" for p in dc_in_en["body_paragraphs"])
            and all(detect_lang(p) == "ko" for p in dc_in_en["original_body_paragraphs"])
            and dc_en_all_cmts_tr
            and th_in_en.get("translated") is True
            and th_en_all_cmts_tr
            and yt_in_en.get("translated") is True
            and yt_en_all_cmts_tr
            and after_hits > before_hits
            and dyn_tr1 is True
            and detect_lang(dyn_en_to_ko) == "ko"
            and dyn_tr2 is True
            and detect_lang(dyn_ko_to_en) == "en"
        )
        checks.append(
            (
                "양방향 자동 번역(lang=ko 영문→한글 · lang=en 한글→영문) · 본문+모든 댓글/답글 변환 · 원문 보존 · SQLite 캐시",
                tr_ok,
                f"x_ko={x_in_ko.get('translated')}/{x_ko_all_cmts_tr}, dc_en={dc_in_en.get('translated')}/{dc_en_all_cmts_tr}, yt_en={yt_en_all_cmts_tr}, cache_hits={before_hits}->{after_hits}",
            )
        )

        # ── 4. 악성 제목·임베드·썸네일 URL XSS/인젝션 100% 차단 & 사실 비승격 ──
        evil_fav = lounge.add_favorite(
            platform="reddit",
            title='<script>alert("xss")</script>안전한 토론 제목<iframe src="https://evil.example/x"></iframe>',
            summary='<img src=x onerror=alert(1)>커뮤니티 본문 핵심 요약',
            embed_url="javascript:alert(1)",
            watch_deeplink="https://evil.example.com/phishing",
            thumbnail_url="javascript:alert(1)",
        )
        bad_embeds = [
            sanitize_embed_url("javascript:alert(1)"),
            sanitize_embed_url("data:text/html,<script>alert(1)</script>"),
            sanitize_embed_url("https://evil.example.com/embed/dQw4w9WgXcQ"),
            sanitize_embed_url("http://www.youtube.com/watch?v=dQw4w9WgXcQ"),
        ]
        bad_watches = [
            sanitize_watch_url("javascript:alert(1)"),
            sanitize_watch_url("file:///etc/passwd"),
            sanitize_watch_url("https://evil.example.com/netflix"),
        ]
        bad_thumbs = [
            sanitize_thumbnail_url("javascript:alert(1)"),
            sanitize_thumbnail_url("data:image/svg+xml,<script>alert(1)</script>"),
            sanitize_thumbnail_url("http://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg"),
            sanitize_thumbnail_url("https://evil.example.com/x.png"),
        ]
        good_embed = sanitize_embed_url("https://youtu.be/dQw4w9WgXcQ")
        good_ott = sanitize_watch_url("https://www.netflix.com/title/81711005")

        facts_promoted = [
            f for f in ledger.list_facts("m:lounge", include_locked=True) if "안전한 토론 제목" in str(f.get("value") or "")
        ]
        sec_ok = (
            "<script>" not in evil_fav["title"]
            and "<iframe" not in evil_fav["title"]
            and "alert(" not in evil_fav["title"]
            and "onerror=" not in evil_fav["summary"]
            and "안전한 토론 제목" in evil_fav["title"]
            and evil_fav["embed_url"] == ""
            and evil_fav["watch_deeplink"] == ""
            and evil_fav["thumbnail_url"].startswith("/api/lounge/thumb/")
            and evil_fav["grade"] == 1
            and all(x == "" for x in bad_embeds)
            and all(x == "" for x in bad_watches)
            and all(x == "" for x in bad_thumbs)
            and good_embed == "https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ?rel=0"
            and good_ott == "https://www.netflix.com/title/81711005"
            and len(facts_promoted) == 0
            and sanitize_text("<script>x()</script>정상") == "정상"
        )
        checks.append(
            (
                "악성 제목/XSS 살균 · javascript:/비허용 임베드·딥링크·썸네일 100% 차단 · grade=1 비승격 검증",
                sec_ok,
                f"title={evil_fav['title']!r}, thumb_fallback={evil_fav['thumbnail_url']}, promoted={len(facts_promoted)}",
            )
        )

        # ── 5. 내장 브라우저 Distraction-Free CSS/JS/DOM 스트리퍼 & 공개 댓글 수집/스팸 필터 단위 검증 ──
        dirty_dom = """
        <div id="masthead-container"><input placeholder="Search"/></div>
        <div id="primary">
          <div id="player"><video src="demo.mp4"></video></div>
          <ytd-ad-slot-renderer>스폰서 광고</ytd-ad-slot-renderer>
          <div class="ad-banner">배너 광고</div>
          <div id="comments"><p>진짜 알짜 댓글 본문입니다</p></div>
        </div>
        <div id="secondary"><div id="related">연관 추천 영상 50개</div></div>
        <ytd-reel-shelf-renderer>쇼츠 유혹 선반</ytd-reel-shelf-renderer>
        <tp-yt-paper-dialog>구독 팝업</tp-yt-paper-dialog>
        """
        cleaned_dom = strip_distractions_html(dirty_dom)
        strip_js = strip_distractions_js()
        clean_bundle = get_clean_browser_bundle("https://www.youtube.com/watch?v=dQw4w9WgXcQ")

        filtered_cmts, spam_cnt = filter_clean_comments(
            [
                {"author": "dev_kim", "time_label": "1시간 전", "likes": 42, "body": "로컬 LLM 벤치마크 정리가 깔끔하네요."},
                {"author": "scam_bot", "time_label": "10분 전", "likes": 0, "body": "무료 급등주 리딩방 수익 보장 t.me/fake_scam"},
                {"author": "first_bot", "time_label": "방금 전", "likes": 0, "body": "1등"},
            ]
        )
        reddit_mock = [
            {},
            {
                "data": {
                    "children": [
                        {
                            "kind": "t1",
                            "data": {
                                "id": "r1",
                                "author": "mac_dev",
                                "created_utc": 1700000000,
                                "score": 88,
                                "body": "SQLite local apps are way faster than Electron.",
                                "replies": "",
                            },
                        },
                        {
                            "kind": "t1",
                            "data": {
                                "id": "r2",
                                "author": "promo_spam",
                                "created_utc": 1700000100,
                                "score": 0,
                                "body": "Check my profile for crypto airdrop 100x profit",
                                "replies": "",
                            },
                        },
                    ]
                }
            },
        ]
        rd_cmts, rd_spam = fetch_reddit_comments(
            "https://www.reddit.com/r/macapps/comments/abc123/local_utils/",
            fetcher=lambda _u: reddit_mock,
        )
        hn_mock = {
            "children": [
                {"id": 101, "author": "sqlite_eng", "created_at_i": 1700000000, "points": 55, "text": "<p>Great local-first design!</p>", "children": []},
                {"id": 102, "author": "spam_hn", "created_at_i": 1700000010, "points": 0, "text": "DM for promo bit.ly/scam", "children": []},
            ]
        }
        hn_cmts, hn_spam = fetch_hackernews_comments(
            "https://news.ycombinator.com/item?id=420001",
            fetcher=lambda _u: hn_mock,
        )

        clean_filter_ok = (
            "#secondary" in LOUNGE_CLEAN_VIEW_CSS
            and "#related" in LOUNGE_CLEAN_VIEW_CSS
            and "ytd-reel-shelf-renderer" in LOUNGE_CLEAN_VIEW_CSS
            and "ytd-ad-slot-renderer" in LOUNGE_CLEAN_VIEW_CSS
            and "#masthead-container" in LOUNGE_CLEAN_VIEW_CSS
            and "#player" in clean_bundle["kept_selectors"]
            and "#comments" in clean_bundle["kept_selectors"]
            and "MutationObserver" in strip_js
            and "__kordelExtractCleanComments" in strip_js
            and "연관 추천 영상" not in cleaned_dom
            and "쇼츠 유혹 선반" not in cleaned_dom
            and "스폰서 광고" not in cleaned_dom
            and "배너 광고" not in cleaned_dom
            and "구독 팝업" not in cleaned_dom
            and 'id="masthead-container"' not in cleaned_dom
            and 'id="player"' in cleaned_dom
            and "진짜 알짜 댓글 본문입니다" in cleaned_dom
            and is_spam_comment("무료 급등주 리딩방 t.me/abc")
            and len(filtered_cmts) == 1
            and spam_cnt == 2
            and len(rd_cmts) == 1
            and rd_spam == 1
            and len(hn_cmts) == 1
            and hn_spam == 1
            and "<p>" not in hn_cmts[0]["body"]
        )
        kept_dom_ok = ('id="player"' in cleaned_dom) and ("진짜 알짜 댓글" in cleaned_dom)
        checks.append(
            (
                "내장 브라우저 LOUNGE_CLEAN_VIEW_CSS/JS · DOM 스트리퍼(#secondary/쇼츠/광고 차단) · 댓글 스팸 필터",
                clean_filter_ok,
                f"spam_blocked=({spam_cnt},{rd_spam},{hn_spam}), dom_kept_player_and_comments={kept_dom_ok}",
            )
        )

        # ── 6. /lounge · /api/lounge?lang=ko|en|auto(Accept-Language) · /api/lounge/thumb/*.svg · /api/lounge/view/<id>?lang=en · MCP · 채팅 ──
        disp = SallimMCPDispatcher(ledger)
        rpc_tools = disp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tool_names = {t["name"] for t in rpc_tools["result"]["tools"]}
        mcp_digest = disp.call_tool("kordel_media_lounge", {"action": "get_stream", "lang": "en", "max_for_you": 4})
        mcp_read = disp.call_tool("kordel_media_lounge", {"action": "read_clean_item", "item_id": "fav:tving_continue", "lang": "en"})

        srv = MaruServer(ledger, matter_id="m:lounge", port=0, mobile_bind_host="127.0.0.1", mobile_port=0)
        srv.start(background=True)
        try:
            op = _opener()
            main_html = op.open(srv.url, timeout=5).read().decode("utf-8")
            with op.open(f"{srv.base_url}/lounge", timeout=5) as lr:
                lounge_html = lr.read().decode("utf-8")
                lounge_csp = lr.headers.get("Content-Security-Policy", "")

            # /api/lounge?lang=ko 및 Accept-Language: en-US 자동 감지 검증
            feed_ko = json.loads(op.open(f"{srv.base_url}/api/lounge?lang=ko", timeout=5).read().decode("utf-8"))
            req_auto_en = urllib.request.Request(
                f"{srv.base_url}/api/lounge?lang=auto",
                headers={"Accept-Language": "en-US,en;q=0.9"},
            )
            feed_auto_en = json.loads(op.open(req_auto_en, timeout=5).read().decode("utf-8"))

            # 전 항목 SVG 썸네일 HTTP 200 검증
            seed_items = feed_ko["stream"]
            thumb_200_all = True
            for it in seed_items:
                fb_path = it["fallback_thumbnail_url"]
                with op.open(f"{srv.base_url}{fb_path}", timeout=5) as tr:
                    svg_txt = tr.read().decode("utf-8")
                    if tr.status != 200 or "<svg" not in svg_txt:
                        thumb_200_all = False
                        break

            # /api/lounge/view/<id>?lang=ko (기본) & ?lang=en (영문 자동 번역 클린 뷰어)
            view_yt_ko = json.loads(
                op.open(f"{srv.base_url}/api/lounge/view/{urllib.parse.quote('fav:yt_design', safe='')}?lang=ko", timeout=5)
                .read()
                .decode("utf-8")
            )
            view_yt_en = json.loads(
                op.open(f"{srv.base_url}/api/lounge/view/{urllib.parse.quote('fav:yt_design', safe='')}?lang=en", timeout=5)
                .read()
                .decode("utf-8")
            )
            clean_flt_http = json.loads(
                op.open(f"{srv.base_url}/api/lounge/clean-filter", timeout=5).read().decode("utf-8")
            )

            csrf_hdr = {"X-Kordel-CSRF": srv.csrf_token, "Content-Type": "application/json"}
            with op.open(
                urllib.request.Request(
                    f"{srv.base_url}/api/lounge/preferences",
                    data=json.dumps({"action": "set_interests", "tags": ["여행", "디자인", "영화"]}).encode("utf-8"),
                    headers=csrf_hdr,
                    method="POST",
                ),
                timeout=5,
            ) as pr:
                pref_res = json.loads(pr.read().decode("utf-8"))

            with op.open(
                urllib.request.Request(
                    f"{srv.base_url}/api/ask",
                    data=json.dumps({"matter_id": "m:lounge", "prompt": "심심한데 볼만한 거 보여 줘"}).encode("utf-8"),
                    headers=csrf_hdr,
                    method="POST",
                ),
                timeout=5,
            ) as ar:
                ask_j = json.loads(ar.read().decode("utf-8"))
            chat_out = ""
            with op.open(f"{srv.base_url}/api/jobs/{ask_j['job_id']}/events", timeout=10) as evr:
                for raw_line in evr:
                    ln = raw_line.decode("utf-8").strip()
                    if ln.startswith("data:"):
                        obj = json.loads(ln[5:].strip())
                        if obj.get("type") == "job_completed":
                            chat_out = str(obj.get("output_text") or "")
                            break
        finally:
            srv.stop()

        view_comments = view_yt_ko.get("comments") or []
        view_df = view_yt_ko.get("distraction_free") or {}
        view_no_spam = all("리딩방" not in c["body"] and "crypto airdrop" not in c["body"].lower() for c in view_comments)
        view_en_cmts_ok = bool(view_yt_en.get("comments")) and all(
            detect_lang(c["text"]) == "en"
            and (c.get("translated") is True if c.get("source_lang") == "ko" else True)
            for c in view_yt_en["comments"]
        ) and any(c.get("translated") is True for c in view_yt_en["comments"])
        view_ko_has_tr_cmt = any(c.get("translated") is True and detect_lang(c["text"]) == "ko" for c in view_comments)

        http_ok = (
            len(tool_names) == 30
            and "kordel_media_lounge" in tool_names
            and mcp_digest.get("ok") is True
            and mcp_digest.get("target_lang") == "en"
            and mcp_read.get("ok") is True
            and mcp_read["clean_reader"]["drm_deeplink_only"] is True
            and 'href="/lounge"' in main_html
            and "통합 스트림" in lounge_html
            and "자동 번역" in lounge_html
            and "자주 보는 것" in lounge_html
            and "맞춤 추천" in lounge_html
            and "실시간 인기" in lounge_html
            and "thumb-prog-fill" in lounge_html
            and "내장 예고편+댓글" in lounge_html
            and "공식 앱 이어보기" in lounge_html
            and "theaterShell" in lounge_html
            and "frame-src https://www.youtube-nocookie.com" in lounge_csp
            and feed_ko.get("ok") is True
            and feed_ko.get("target_lang") == "ko"
            and feed_auto_en.get("ok") is True
            and feed_auto_en.get("target_lang") == "en"
            and thumb_200_all
            and view_yt_ko.get("ok") is True
            and view_yt_ko.get("player", {}).get("playable_inline") is True
            and view_yt_ko.get("player", {}).get("autoplay") is False
            and len(view_comments) >= 3
            and view_no_spam
            and view_yt_ko.get("comment_stats", {}).get("blocked_spam", 0) >= 2
            and view_yt_en.get("ok") is True
            and view_yt_en.get("item", {}).get("translated") is True
            and detect_lang(view_yt_en["item"]["title"]) == "en"
            and view_en_cmts_ok
            and view_ko_has_tr_cmt
            and view_df.get("mode") == "video_and_comments_only"
            and view_df.get("recommendations_count") == 0
            and view_df.get("shorts_count") == 0
            and view_df.get("ads_count") == 0
            and clean_flt_http.get("ok") is True
            and pref_res.get("ok") is True
            and pref_res.get("interests") == ["여행", "디자인", "영화"]
            and is_lounge_prompt("심심한데 볼만한 거 보여 줘")
            and "라운지" in chat_out
            and "자주 보는 것" in chat_out
        )
        checks.append(
            (
                "/api/lounge?lang=ko|en|auto(Accept-Language) · SVG 200 · /api/lounge/view/<id> 양방향 번역 · 30번째 MCP · 채팅 연동",
                http_ok,
                f"lang_auto_en={feed_auto_en.get('target_lang')}, thumbs200={thumb_200_all}, view_en_tr={view_en_cmts_ok}, blocked_spam={view_yt_ko.get('comment_stats', {}).get('blocked_spam')}",
            )
        )

    passed = sum(1 for _, ok, _ in checks if ok)
    return {
        "suite": "18. Kordel Media & Community Lounge (단일 인터리빙 스트림 · 광고 100% 제거 · 본문+댓글 양방향 자동 번역 · 클린 뷰어)",
        "passed": passed,
        "total": len(checks),
        "checks": checks,
    }


if __name__ == "__main__":
    r = run_suite_18()
    print(json.dumps(r, ensure_ascii=False, indent=2))
    raise SystemExit(0 if r["passed"] == r["total"] else 1)
