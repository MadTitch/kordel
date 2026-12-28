"""졸업 시험 18: Kordel Media & Community Lounge (유튜브·OTT·SNS·커뮤니티 3단 통합 큐레이션 · XSS/인젝션 100% 차단 · grade=1 격리 · /lounge HTTP/MCP)."""

from __future__ import annotations

import http.cookiejar
import json
import tempfile
import urllib.request
from pathlib import Path

from sallim_os.ledger import Ledger
from sallim_os.lounge import (
    KordelMediaLounge,
    is_clickbait,
    is_lounge_prompt,
    parse_rss_or_atom_feed,
    parse_youtube_atom_feed,
    sanitize_embed_url,
    sanitize_text,
    sanitize_watch_url,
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

        # ── 1. 유튜브 Atom RSS · 커뮤니티 RSS · OTT · SNS(Aside) 다중 소스 통합 3단 피드 & 낚시·중복·5선 상한 ──
        aside_mock = lambda plat: (
            [{"id": "aside:ig1", "title": "팔로우한 디자인 스튜디오 릴스", "creator": "@studio_kr", "summary": "미니멀 타이포 노트", "watch_deeplink": "https://www.instagram.com/p/abc"}]
            if plat == "instagram"
            else []
        )
        lounge = KordelMediaLounge(ledger, aside_fetcher=aside_mock)
        lounge.set_interests(["AI", "디자인", "여행", "macOS"])

        yt_atom = """<?xml version="1.0" encoding="UTF-8"?>
        <feed xmlns="http://www.w3.org/2005/Atom" xmlns:yt="http://www.youtube.com/xml/schemas/2015">
          <title>Kordel Design Lab</title>
          <entry>
            <yt:videoId>jNQXAC9IVRw</yt:videoId>
            <title>맥북 로컬 AI 아키텍처 정리 (10분)</title>
            <link rel="alternate" href="https://www.youtube.com/watch?v=jNQXAC9IVRw"/>
          </entry>
        </feed>"""
        parsed_yt = parse_youtube_atom_feed(yt_atom)

        comm_rss = """<?xml version="1.0" encoding="UTF-8"?>
        <rss version="2.0"><channel><title>Dev Digest</title>
          <item><title>로컬 SQLite로 개인 OS 만들기</title><description>핵심 설계 요약</description><link>https://news.ycombinator.com/item?id=1</link></item>
          <item><title>충격 실화!!! 지금 당장 클릭 안 보면 후회 100% 보장!!!</title><description>스팸 낚시</description><link>https://news.ycombinator.com/item?id=2</link></item>
          <item><title>로컬 SQLite로 개인 OS 만들기</title><description>중복 제목 테스트</description><link>https://news.ycombinator.com/item?id=3</link></item>
        </channel></rss>"""
        parsed_rss = parse_rss_or_atom_feed(comm_rss, platform="hackernews", source_name="Hacker News")

        # 추가 후보 6개를 넣어 for_you가 최대 5선 상한을 엄격히 지키는지 검증
        extra_picks = [
            {"id": f"p:extra{i}", "section": "for_you", "platform": "youtube", "title": f"관심사 맞춤 AI 디자인 영상 {i}", "tags": ["AI", "디자인"], "score": 90 - i}
            for i in range(1, 7)
        ]
        lounge.ingest_items([*parsed_yt, *parsed_rss, *extra_picks], section="for_you")
        digest = lounge.get_digest(max_for_you=5)

        all_items = [*digest["favorites"], *digest["for_you"], *digest["trending"]]
        titles_all = [x["title"] for x in all_items]
        platforms_seen = {x["platform"] for x in all_items}
        no_clickbait = all("충격 실화" not in t and "무조건 클릭" not in t for t in titles_all)
        no_dup_sqlite = sum(1 for t in titles_all if "로컬 SQLite로 개인 OS 만들기" in t) <= 1
        all_grade_1 = all(x["grade"] == 1 and x["trust"] == "reference_only" for x in all_items)

        feed_ok = (
            len(parsed_yt) == 1
            and parsed_yt[0]["embed_url"] == "https://www.youtube-nocookie.com/embed/jNQXAC9IVRw?rel=0"
            and len(digest["favorites"]) >= 4  # seed 3 + Aside instagram 1
            and 1 <= len(digest["for_you"]) <= 5
            and len(digest["trending"]) >= 2
            and {"youtube", "tving", "netflix", "instagram", "threads", "hackernews"}.issubset(platforms_seen)
            and is_clickbait("충격 실화!!! 지금 당장 클릭")
            and no_clickbait
            and no_dup_sqlite
            and all_grade_1
            and all(bool(x.get("reason")) for x in digest["for_you"])
        )
        checks.append(
            (
                "유튜브·OTT·SNS(Aside)·커뮤니티 3단 통합 피드 · 낚시/중복 필터 · for_you 최대 5선 · grade=1 격리",
                feed_ok,
                f"counts={digest['counts']}, platforms={sorted(platforms_seen)}, all_grade1={all_grade_1}",
            )
        )

        # ── 2. 악성 커뮤니티 제목·임베드 URL(javascript:, 비허용 도메인) XSS·인젝션 100% 차단 & 사실 비승격 ──
        evil_fav = lounge.add_favorite(
            platform="reddit",
            title='<script>alert("xss")</script>안전한 토론 제목<iframe src="https://evil.example/x"></iframe>',
            summary='<img src=x onerror=alert(1)>커뮤니티 본문 핵심 요약',
            embed_url="javascript:alert(1)",
            watch_deeplink="https://evil.example.com/phishing",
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
        good_embed = sanitize_embed_url("https://youtu.be/dQw4w9WgXcQ")
        good_ott = sanitize_watch_url("https://www.netflix.com/title/81711005")

        # 외부 라운지 항목이 장부의 검증 사실(grade>=2)로 단 1건도 승격되지 않았는지 확인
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
            and evil_fav["grade"] == 1
            and all(x == "" for x in bad_embeds)
            and all(x == "" for x in bad_watches)
            and good_embed == "https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ?rel=0"
            and good_ott == "https://www.netflix.com/title/81711005"
            and len(facts_promoted) == 0
            and sanitize_text("<script>x()</script>정상") == "정상"
        )
        checks.append(
            (
                "악성 제목/XSS 살균 · javascript:/비허용 임베드·딥링크 100% 차단 · grade=1 비승격 검증",
                sec_ok,
                f"title={evil_fav['title']!r}, bad_embeds_blocked={all(x=='' for x in bad_embeds)}, promoted={len(facts_promoted)}",
            )
        )

        # ── 3. /lounge · /api/lounge/feed · /api/lounge/preferences · 30번째 MCP kordel_media_lounge · 채팅 연동 ──
        disp = SallimMCPDispatcher(ledger)
        rpc_tools = disp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tool_names = {t["name"] for t in rpc_tools["result"]["tools"]}
        mcp_digest = disp.call_tool("kordel_media_lounge", {"action": "get_digest", "max_for_you": 4})
        mcp_read = disp.call_tool("kordel_media_lounge", {"action": "read_clean_item", "item_id": "fav:tving_continue"})

        srv = MaruServer(ledger, matter_id="m:lounge", port=0, mobile_bind_host="127.0.0.1", mobile_port=0)
        srv.start(background=True)
        try:
            op = _opener()
            main_html = op.open(srv.url, timeout=5).read().decode("utf-8")
            with op.open(f"{srv.base_url}/lounge", timeout=5) as lr:
                lounge_html = lr.read().decode("utf-8")
                lounge_csp = lr.headers.get("Content-Security-Policy", "")
            feed_json = json.loads(op.open(f"{srv.base_url}/api/lounge/feed", timeout=5).read().decode("utf-8"))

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

            # 채팅창("심심한데 볼만한 거 보여 줘") 요청 시 라운지 3단 요약 자동 응답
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
            # SSE 완료 이벤트 대기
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

        http_ok = (
            len(tool_names) == 30
            and "kordel_media_lounge" in tool_names
            and mcp_digest.get("ok") is True
            and mcp_read.get("ok") is True
            and mcp_read["clean_reader"]["drm_deeplink_only"] is True
            and 'href="/lounge"' in main_html
            and "자주 보는 것" in lounge_html
            and "맞춤 추천" in lounge_html
            and "실시간 인기" in lounge_html
            and "frame-src https://www.youtube-nocookie.com" in lounge_csp
            and feed_json.get("ok") is True
            and pref_res.get("ok") is True
            and pref_res.get("interests") == ["여행", "디자인", "영화"]
            and is_lounge_prompt("심심한데 볼만한 거 보여 줘")
            and "라운지" in chat_out
            and "자주 보는 것" in chat_out
        )
        checks.append(
            (
                "30번째 MCP kordel_media_lounge · /lounge CSP · /api/lounge/feed · 채팅 '심심해' 자동 요약",
                http_ok,
                f"tools={len(tool_names)}, drm_deeplink={mcp_read.get('clean_reader', {}).get('drm_deeplink_only')}, chat_ok={'라운지' in chat_out}",
            )
        )

    passed = sum(1 for _, ok, _ in checks if ok)
    return {
        "suite": "18. Kordel Media & Community Lounge (유튜브·OTT·SNS·커뮤니티 3단 통합 · XSS 차단 · grade=1)",
        "passed": passed,
        "total": len(checks),
        "checks": checks,
    }


if __name__ == "__main__":
    r = run_suite_18()
    print(json.dumps(r, ensure_ascii=False, indent=2))
    raise SystemExit(0 if r["passed"] == r["total"] else 1)
