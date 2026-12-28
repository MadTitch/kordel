"""M2 빈손 공개 웹 심부름꾼 (sallim_scout_web).

설계 불변식 (report_gpt63.md §3):
  1. 쪽지 검열기 (validate_scout_note):
     - 동결된 권한 봉투(envelope, allowed_verbs에 'web.search' 포함) 필수
     - 공개 키워드 쪽지: 1~6개 키워드, 키워드당 1~20자, 결합 UTF-8 <= 128B
     - 전화번호·주민번호/긴 숫자열·이메일·경로/URL·내부 ID(m:, fact:, blob: 등)·
       고엔트로피 토큰(>=3.5 bits/char)·제어/제로폭/방향반전 문자 전면 차단
     - 장부 내 비공개 연락처(이름·별명·주소·끝자리) 및 비공개 사실 값과의 대조 차단
     - 위반 시 네트워크 요청 0회로 SCOUT_NOTE_DENIED 반환 (거절 원문은 로그·오류에 노출 금지)
  2. 격리 공개 조회 실행기 (_run_isolated_fetch):
     - 빈 환경(env={}), 임시 빈 cwd, close_fds=True 서브프로세스(-I)로 장부 경로·FD·환경변수 완전 차단
     - SSRF 방어: https:// 443 + 정적 허용 공개 도메인 + 공인 IP(is_global) 검증 + 리다이렉트·쿠키·인증헤더 금지
     - 오프라인 결정론 시험용 'public-edu-fixture' 및 안전 공개 HTTPS 어댑터('public-wikipedia-ko', 'public-holiday-kr')
  3. 등급 1 격리 반입 (web_fact) & 비승격 불변식:
     - 결과는 무조건 web_fact(id GLOB 'web:*', grade=1, source='web', WEB_IMMUTABLE)에만 저장
     - contact / envelope / effect / 도장 / 레시피 준비 완료 근거로 절대 승격 불가
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
import subprocess
import sys
import tempfile
import unicodedata
from pathlib import Path
from typing import Any

from .errors import DomainRefusal
from .gate import ODD_RE, EffectSpec, PermitSpec, Val, evaluate_gate
from .ledger import Ledger, now_ts, ts_to_utc_iso

# ── 쪽지 민감 정보 차단 정규식 ────────────────────────────────────────────
PHONE_RE = re.compile(r"(?:\+?82(?:0)?|0)1[016789]\d{7,8}|0(?:2|[3-6]\d)\d{7,8}")
PERSON_DIGITS_RE = re.compile(r"\d{6}[1-8]\d{6}|\d{9,}")
PATH_URL_RE = re.compile(r"[@/\\%~?#&=]|(?:https?|file|data|mailto):|[a-z]:|\.\.", re.IGNORECASE)
INTERNAL_REF_RE = re.compile(
    r"(?:^|\b)(?:m|home|fact|blob|block|art|view|ask|eff|env|app|dek|slot|run|seal|token|web|exp|cert):",
    re.IGNORECASE,
)
TOKEN_PATTERN_RE = re.compile(r"[a-f0-9]{24,}|[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}", re.IGNORECASE)
ASCII_CAND_RE = re.compile(r"[A-Za-z0-9_+=\-]{16,}")

ALLOWED_PROVIDERS: dict[str, dict[str, Any]] = {
    "public-edu-fixture": {
        "mode": "local_fixture",
        "hosts": [],
        "description": "결정론적 공개 교육청 학사일정/공휴일 픽스처 제공자",
    },
    "public-wikipedia-ko": {
        "mode": "https_json",
        "hosts": ["ko.wikipedia.org"],
        "description": "한국어 위키백과 공개 요약 API (HTTPS 443 전용)",
    },
    "public-holiday-kr": {
        "mode": "https_json",
        "hosts": ["date.nager.at"],
        "description": "대한민국 공개 공휴일 일정 API (HTTPS 443 전용)",
    },
}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _has_forbidden_unicode(text: str) -> bool:
    if ODD_RE.search(text):
        return True
    for ch in text:
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs"):
            return True
    return False


def _collect_private_tokens(ledger: Ledger, matter_id: str) -> set[str]:
    """장부 내 비공개 연락처·사실 값·파일명 토큰을 모아 쪽지 유출 대조 집합을 만든다(안쪽 전용)."""
    private: set[str] = set()
    with ledger.connect() as conn:
        contacts = conn.execute("SELECT name, alias, address FROM contact").fetchall()
        for c in contacts:
            for field in (c["name"], c["alias"], c["address"]):
                val = unicodedata.normalize("NFKC", str(field or "")).casefold().strip()
                if len(val) >= 2:
                    private.add(val)
                    compact = re.sub(r"[\s\-().]+", "", val)
                    if len(compact) >= 4:
                        private.add(compact)
                    digits = re.sub(r"\D", "", val)
                    if len(digits) >= 4:
                        private.add(digits)
                        if len(digits) >= 8:
                            private.add(digits[-4:])

        facts = conn.execute(
            "SELECT key, value FROM fact WHERE superseded_by IS NULL AND value IS NOT NULL"
        ).fetchall()
        for f in facts:
            val = unicodedata.normalize("NFKC", str(f["value"] or "")).casefold().strip()
            if len(val) >= 2 and not re.fullmatch(r"\d{1,4}", val):
                private.add(val)
                compact = re.sub(r"[\s\-().]+", "", val)
                if len(compact) >= 2 and not re.fullmatch(r"\d{1,4}", compact):
                    private.add(compact)

        blobs = conn.execute("SELECT path FROM blob").fetchall()
        for b in blobs:
            stem = unicodedata.normalize("NFKC", Path(b["path"]).stem).casefold().strip()
            if len(stem) >= 4:
                private.add(stem)

    return private


def validate_scout_note(
    ledger: Ledger,
    *,
    matter_id: str,
    envelope_id: str,
    provider: str,
    keywords: list[str],
) -> list[str]:
    """공개 웹 심부름 쪽지를 검열하고 통과 시 정규화된 키워드 목록을 반환한다.

    위반 시 네트워크 호출 0회로 SCOUT_NOTE_DENIED를 던진다(민감 원문 미노출).
    """
    if provider not in ALLOWED_PROVIDERS:
        raise DomainRefusal(
            "SCOUT_NOTE_DENIED",
            "등록되지 않은 공개 웹 제공자입니다.",
            context={"allowed_providers": sorted(ALLOWED_PROVIDERS.keys())},
        )

    matter = ledger.get_matter(matter_id, include_locked=False)
    if matter is None:
        raise DomainRefusal("NOT_VISIBLE", "건을 찾을 수 없거나 잠긴 서랍입니다.")

    with ledger.connect() as conn:
        env_row = conn.execute("SELECT * FROM envelope WHERE id = ?", (envelope_id,)).fetchone()
    if env_row is None:
        raise DomainRefusal("ENVELOPE_INVALID", "권한 봉투를 찾을 수 없습니다.")
    if env_row["matter_id"] != matter_id:
        raise DomainRefusal("CROSS_MATTER_FORBIDDEN", "권한 봉투가 현재 건 소속이 아닙니다.")

    now = now_ts()
    if now >= int(env_row["expires_at"]):
        raise DomainRefusal("ENVELOPE_INVALID", "권한 봉투의 유효 기한이 만료되었습니다.")

    allowed_verbs = json.loads(env_row["allowed_verbs_json"])
    allowed_contacts = json.loads(env_row["allowed_contacts_json"])
    allowed_fields = json.loads(env_row["allowed_fields_json"])
    if "web.search" not in allowed_verbs:
        raise DomainRefusal("ENVELOPE_INVALID", "권한 봉투에 'web.search' 행위가 허용되어 있지 않습니다.")

    if not isinstance(keywords, list) or not (1 <= len(keywords) <= 6):
        raise DomainRefusal("SCOUT_NOTE_DENIED", "공개 쪽지 키워드는 1~6개여야 합니다.")

    norm_keywords: list[str] = []
    for raw_kw in keywords:
        if not isinstance(raw_kw, str):
            raise DomainRefusal("SCOUT_NOTE_DENIED", "키워드는 문자열이어야 합니다.")
        if _has_forbidden_unicode(raw_kw) or "\n" in raw_kw or "\r" in raw_kw:
            raise DomainRefusal("SCOUT_NOTE_DENIED", "제어문자·제로폭·방향반전 문자는 공개 쪽지에 넣을 수 없습니다.")
        kw = unicodedata.normalize("NFKC", raw_kw).strip()
        if not (1 <= len(kw) <= 20):
            raise DomainRefusal("SCOUT_NOTE_DENIED", "각 키워드는 1~20자 이내여야 합니다.")
        norm_keywords.append(kw)

    joined_space = " ".join(norm_keywords)
    if len(joined_space.encode("utf-8")) > 128:
        raise DomainRefusal("SCOUT_NOTE_DENIED", "공개 쪽지 전체 크기가 128바이트를 초과했습니다.")

    # 원문·정규형·구분자 제거 결합형 3중 민감 패턴 검사
    compact_all = re.sub(r"[\s\-()._]+", "", joined_space)
    candidates_to_check = [joined_space, compact_all, *norm_keywords]
    for cand in candidates_to_check:
        if PHONE_RE.search(cand):
            raise DomainRefusal("SCOUT_NOTE_DENIED", "전화번호 패턴이 감지되어 공개 쪽지가 차단되었습니다.")
        if PERSON_DIGITS_RE.search(cand):
            raise DomainRefusal("SCOUT_NOTE_DENIED", "식별번호 또는 긴 숫자열이 감지되어 공개 쪽지가 차단되었습니다.")
        if PATH_URL_RE.search(cand):
            raise DomainRefusal("SCOUT_NOTE_DENIED", "이메일·경로·URL 기호가 감지되어 공개 쪽지가 차단되었습니다.")
        if INTERNAL_REF_RE.search(cand):
            raise DomainRefusal("SCOUT_NOTE_DENIED", "내부 장부 ID 패턴이 감지되어 공개 쪽지가 차단되었습니다.")
        if TOKEN_PATTERN_RE.search(cand):
            raise DomainRefusal("SCOUT_NOTE_DENIED", "인증 토큰·해시 패턴이 감지되어 공개 쪽지가 차단되었습니다.")

    # 고엔트로피 ASCII 토큰 차단 (>= 3.5 bits/char)
    for m in ASCII_CAND_RE.finditer(compact_all):
        tok = m.group(0)
        if shannon_entropy(tok) >= 3.5:
            raise DomainRefusal("SCOUT_NOTE_DENIED", "고엔트로피 토큰이 감지되어 공개 쪽지가 차단되었습니다.")
    for kw in norm_keywords:
        if len(kw) >= 12 and kw.isascii() and shannon_entropy(kw) >= 3.5:
            raise DomainRefusal("SCOUT_NOTE_DENIED", "고엔트로피 문자열이 감지되어 공개 쪽지가 차단되었습니다.")

    # 장부 내 비공개 연락처·사실 값·문서명 대조 차단 (어떤 값과 일치했는지는 오류에 절대 미노출!)
    private_tokens = _collect_private_tokens(ledger, matter_id)
    kw_lows = [k.casefold() for k in norm_keywords]
    joined_low = joined_space.casefold()
    compact_low = compact_all.casefold()
    for ptok in private_tokens:
        if len(ptok) >= 2 and (ptok in kw_lows or ptok in joined_low or ptok in compact_low):
            raise DomainRefusal(
                "SCOUT_NOTE_DENIED",
                "장부 내 비공개 정보와 겹치는 표현이 감지되어 외부 조회가 차단되었습니다.",
            )

    # R0 결정론적 대문 최종 판정
    provider_target = f"provider:{provider}"
    eff = EffectSpec(
        id=f"scout:{secrets.token_hex(4)}",
        verb="web.search",
        cls="R0",
        matter=matter_id,
        to=frozenset({provider_target}),
        carried=(Val(ref="scout:keywords", kind="종류", integ=4, tags=frozenset({"public_query"}), value="public"),),
    )
    permits = [
        PermitSpec(
            verb=v,
            matter=matter_id,
            who=frozenset(allowed_contacts),
            may_tell=frozenset(set(allowed_fields) | {"scout:keywords", "public_query"}),
            times=5,
            until=float(env_row["expires_at"]),
        )
        for v in allowed_verbs
    ]
    verdict, reasons = evaluate_gate(eff, permits, now=now, hush=bool(matter["hush"]))
    if verdict != "통과":
        raise DomainRefusal(
            "SCOUT_NOTE_DENIED",
            "R0 대문 거절: " + "; ".join(reasons),
        )

    return norm_keywords


# ── 격리 서브프로세스 실행 스크립트 (빈 env, 빈 cwd, close_fds=True) ────────
_ISOLATED_WORKER_CODE = r"""
import hashlib, html.parser, ipaddress, json, re, socket, ssl, sys, urllib.parse, urllib.request

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("redirects forbidden")

def assert_public_https(url, allowed_hosts):
    u = urllib.parse.urlparse(url)
    if u.scheme != "https":
        raise ValueError("only https allowed")
    if u.username or u.password:
        raise ValueError("userinfo forbidden")
    port = u.port or 443
    if port != 443:
        raise ValueError("only port 443 allowed")
    host = (u.hostname or "").encode("idna").decode("ascii").lower()
    if host not in allowed_hosts:
        raise ValueError("host not in allowlist")
    infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("dns resolution failed")
    for fam, socktype, proto, cname, sockaddr in infos:
        ip = ipaddress.ip_address(sockaddr[0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified or not ip.is_global:
            raise ValueError("non-global IP blocked (SSRF defense)")
    return host

def fetch_public_bytes(url, allowed_hosts, max_bytes=524288, timeout=8):
    assert_public_https(url, allowed_hosts)
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        NoRedirect(),
        urllib.request.HTTPSHandler(context=ctx),
    )
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "SallimPublicScout/1.0", "Accept": "application/json, text/plain"},
        method="GET",
    )
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError("response exceeds 512KiB limit")
        return raw, resp.geturl()

FIXTURE_CALENDAR = [
    {"tags": ["충남", "교육청", "학사일정", "2027"], "kind": "calendar_date", "value": "2027-01-05 충남교육청 겨울방학 학사일정 기준일", "url": "https://public-edu.go.kr/calendar/2027/chungnam", "anchor": "table:1/row:1"},
    {"tags": ["충남", "교육청", "중간고사", "일정", "2027"], "kind": "exam_date", "value": "2027-04-27 1학기 중간고사 권장 주간", "url": "https://public-edu.go.kr/calendar/2027/chungnam", "anchor": "table:1/row:2"},
    {"tags": ["교육청", "학사일정", "모의고사", "2027"], "kind": "exam_date", "value": "2027-03-25 전국연합학력평가 시행일", "url": "https://public-edu.go.kr/calendar/2027/national", "anchor": "table:2/row:1"},
    {"tags": ["설날", "공휴일", "휴관", "2027"], "kind": "calendar_date", "value": "2027-02-06~2027-02-08 설날 연휴 공휴일", "url": "https://public-edu.go.kr/holidays/2027", "anchor": "table:1/row:3"},
    {"tags": ["수능", "일정", "2027"], "kind": "exam_date", "value": "2027-11-18 대학수학능력시험 시행 예정일", "url": "https://public-edu.go.kr/calendar/2027/csat", "anchor": "table:1/row:1"},
]

def main():
    note = json.loads(sys.stdin.read())
    provider = note["provider"]
    kws = [k.lower() for k in note["keywords"]]

    if provider == "public-edu-fixture":
        items = []
        for entry in FIXTURE_CALENDAR:
            if any(any(kw in t.lower() or t.lower() in kw for t in entry["tags"]) for kw in kws):
                payload_bytes = json.dumps(entry, ensure_ascii=False, sort_keys=True).encode("utf-8")
                items.append({
                    "kind": entry["kind"],
                    "value": entry["value"][:180],
                    "url": entry["url"],
                    "anchor": entry["anchor"],
                    "page_sha256": hashlib.sha256(payload_bytes).hexdigest(),
                })
        print(json.dumps({"ok": True, "items": items[:5]}, ensure_ascii=False))
        return

    if provider == "public-wikipedia-ko":
        title = urllib.parse.quote("_".join(note["keywords"]))
        url = f"https://ko.wikipedia.org/api/rest_v1/page/summary/{title}"
        raw, final_url = fetch_public_bytes(url, {"ko.wikipedia.org"})
        data = json.loads(raw.decode("utf-8"))
        extract = re.sub(r"\s+", " ", str(data.get("extract") or "")).strip()[:180]
        if not extract:
            print(json.dumps({"ok": True, "items": []}))
            return
        print(json.dumps({
            "ok": True,
            "items": [{
                "kind": "public_summary",
                "value": extract,
                "url": final_url,
                "anchor": "summary:1",
                "page_sha256": hashlib.sha256(raw).hexdigest(),
            }]
        }, ensure_ascii=False))
        return

    if provider == "public-holiday-kr":
        year = next((k for k in note["keywords"] if re.fullmatch(r"20\d{2}", k)), "2027")
        url = f"https://date.nager.at/api/v3/PublicHolidays/{year}/KR"
        raw, final_url = fetch_public_bytes(url, {"date.nager.at"})
        arr = json.loads(raw.decode("utf-8"))
        sha = hashlib.sha256(raw).hexdigest()
        items = []
        for idx, h in enumerate(arr[:5], 1):
            val = f"{h.get('date', '')} {h.get('localName', h.get('name', ''))}".strip()[:180]
            if val:
                items.append({
                    "kind": "calendar_date",
                    "value": val,
                    "url": final_url,
                    "anchor": f"holiday:{idx}",
                    "page_sha256": sha,
                })
        print(json.dumps({"ok": True, "items": items}, ensure_ascii=False))
        return

    raise ValueError(f"unknown provider: {provider}")

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        sys.exit(1)
"""


def _run_isolated_fetch(provider: str, keywords: list[str], *, timeout: int = 12) -> list[dict[str, Any]]:
    """환경변수·FD·장부 경로 없이 격리된 빈손 서브프로세스로 공개 자료만 조회한다."""
    note_payload = json.dumps(
        {"v": 1, "provider": provider, "keywords": keywords, "locale": "ko-KR"},
        ensure_ascii=False,
    )
    with tempfile.TemporaryDirectory(prefix="sallim-scout-empty-") as empty_dir:
        proc = subprocess.run(
            [sys.executable, "-I", "-c", _ISOLATED_WORKER_CODE],
            input=note_payload,
            cwd=empty_dir,
            env={},  # 빈 환경변수 — 장부·홈·API 키 전면 차단!
            close_fds=True,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    stdout = proc.stdout.strip()
    if not stdout:
        raise DomainRefusal("SCOUT_FETCH_FAILED", "공개 조회 실행기가 빈 응답을 반환했습니다.")
    try:
        data = json.loads(stdout.splitlines()[-1])
    except json.JSONDecodeError as exc:
        raise DomainRefusal("SCOUT_FETCH_FAILED", "공개 조회 결과를 해석할 수 없습니다.") from exc
    if not data.get("ok"):
        raise DomainRefusal("SCOUT_FETCH_FAILED", f"공개 조회 실패: {str(data.get('error', ''))[:120]}")
    return list(data.get("items", []))


def create_scout_plan(
    ledger: Ledger,
    *,
    matter_id: str,
    envelope_id: str,
    provider: str,
    keywords: list[str],
    ttl_seconds: int = 86400,
    max_uses: int = 3,
) -> dict[str, Any]:
    """공개 쪽지를 검열·동결하여 scout_plan으로 등록한다."""
    norm_keywords = validate_scout_note(
        ledger,
        matter_id=matter_id,
        envelope_id=envelope_id,
        provider=provider,
        keywords=keywords,
    )
    now = now_ts()
    pid = f"plan:{secrets.token_hex(5)}"
    note_json = json.dumps({"v": 1, "provider": provider, "keywords": norm_keywords, "locale": "ko-KR"}, ensure_ascii=False)
    with ledger.immediate() as conn:
        epoch = ledger.get_epoch(conn)
        seq = ledger._append_event(
            conn,
            "owner",
            "input",
            "scout_plan_freeze",
            matter_id,
            {"plan_id": pid, "provider": provider, "kw_count": len(norm_keywords)},
        )
        conn.execute(
            """
            INSERT INTO scout_plan(id, matter_id, envelope_id, provider, public_note_json, policy_version, epoch, expires_at, max_uses, frozen_seq)
            VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
            """,
            (pid, matter_id, envelope_id, provider, note_json, epoch, now + ttl_seconds, max_uses, seq),
        )
        row = conn.execute("SELECT * FROM scout_plan WHERE id = ?", (pid,)).fetchone()
    return dict(row)


def run_scout_web(
    ledger: Ledger,
    *,
    matter_id: str,
    envelope_id: str,
    provider: str = "public-edu-fixture",
    keywords: list[str] | None = None,
    plan_id: str | None = None,
    ttl_seconds: int = 86400,
) -> dict[str, Any]:
    """M2 빈손 공개 웹 심부름꾼 전체 실행: 검열 → 예약 → 격리 조회 → 등급 1(web_fact) 반입."""
    # 1. 계획(plan_id) 로드 또는 즉시 동결 계획 검증
    if plan_id:
        with ledger.connect() as conn:
            plan = conn.execute(
                "SELECT * FROM scout_plan WHERE id = ? AND matter_id = ?", (plan_id, matter_id)
            ).fetchone()
        if plan is None:
            raise DomainRefusal("INVALID_REFERENCE", f"공개 조회 계획을 찾을 수 없습니다: {plan_id}")
        if plan["envelope_id"] != envelope_id:
            raise DomainRefusal("ENVELOPE_INVALID", "계획과 권한 봉투가 일치하지 않습니다.")
        if now_ts() >= int(plan["expires_at"]):
            raise DomainRefusal("ENVELOPE_INVALID", "공개 조회 계획이 만료되었습니다.")
        note_obj = json.loads(plan["public_note_json"])
        provider = note_obj["provider"]
        kw_list = list(note_obj["keywords"])
        # 실행 시점 재검열(장부가 변경되었을 수 있으므로)
        norm_keywords = validate_scout_note(
            ledger,
            matter_id=matter_id,
            envelope_id=envelope_id,
            provider=provider,
            keywords=kw_list,
        )
        active_plan_id = plan_id
    else:
        if not keywords:
            raise DomainRefusal("SCOUT_NOTE_DENIED", "keywords 또는 plan_id가 필요합니다.")
        norm_keywords = validate_scout_note(
            ledger,
            matter_id=matter_id,
            envelope_id=envelope_id,
            provider=provider,
            keywords=keywords,
        )
        plan_rec = create_scout_plan(
            ledger,
            matter_id=matter_id,
            envelope_id=envelope_id,
            provider=provider,
            keywords=norm_keywords,
            ttl_seconds=ttl_seconds,
        )
        active_plan_id = plan_rec["id"]

    # 2. 작업 예약 (scout_job)
    job_id = f"sjob:{secrets.token_hex(5)}"
    req_key = f"req:{secrets.token_hex(6)}"
    with ledger.immediate() as conn:
        used_cnt = int(
            conn.execute("SELECT COUNT(*) FROM scout_job WHERE plan_id = ? AND state <> 'denied'", (active_plan_id,)).fetchone()[0]
        )
        max_uses = int(
            conn.execute("SELECT max_uses FROM scout_plan WHERE id = ?", (active_plan_id,)).fetchone()[0]
        )
        if used_cnt >= max_uses:
            raise DomainRefusal("ENVELOPE_INVALID", "이 공개 조회 계획의 허용 횟수를 모두 사용했습니다.")
        start_seq = ledger._append_event(
            conn,
            "steward",
            "none",
            "scout_job_start",
            matter_id,
            {"job_id": job_id, "plan_id": active_plan_id, "provider": provider},
        )
        conn.execute(
            """
            INSERT INTO scout_job(id, matter_id, plan_id, request_key, state, started_seq)
            VALUES (?, ?, ?, ?, 'running', ?)
            """,
            (job_id, matter_id, active_plan_id, req_key, start_seq),
        )

    # 3. 격리 서브프로세스 실행 (장부 경로/FD/환경 0)
    try:
        items = _run_isolated_fetch(provider, norm_keywords)
    except Exception:
        with ledger.immediate() as conn:
            fin_seq = ledger._append_event(
                conn, "steward", "none", "scout_job_failed", matter_id, {"job_id": job_id}
            )
            conn.execute(
                "UPDATE scout_job SET state = 'failed', finished_seq = ? WHERE id = ?", (fin_seq, job_id)
            )
        raise

    # 4. 등급 1(web_fact) 격리 반입 (잠금 재확인 + 스키마 재검증 + 상수 grade=1, source='web')
    checked_at = now_ts()
    expires_at = checked_at + max(1800, ttl_seconds)
    imported: list[dict[str, Any]] = []
    valid_kinds = {"exam_date", "calendar_date", "temperature", "public_place", "public_summary"}

    with ledger.immediate() as conn:
        mrow = conn.execute("SELECT locked FROM matter WHERE id = ?", (matter_id,)).fetchone()
        if mrow is None or mrow["locked"]:
            raise DomainRefusal("NOT_VISIBLE", "반입 시점에 건이 잠겨 작업을 중단했습니다.")

        fin_seq = ledger._append_event(
            conn,
            "world",
            "channel",
            "scout_import",
            matter_id,
            {"job_id": job_id, "provider": provider, "count": len(items)},
        )
        for item in items[:5]:
            kind = str(item.get("kind", "public_summary"))
            if kind not in valid_kinds:
                kind = "public_summary"
            val = unicodedata.normalize("NFC", str(item.get("value", ""))).strip()[:190]
            url = str(item.get("url", ""))
            sha = str(item.get("page_sha256", ""))
            anchor = str(item.get("anchor", "item:1"))[:64]
            if not val or not url.startswith("https://") or len(sha) != 64 or _has_forbidden_unicode(val):
                continue

            wf_id = f"web:{secrets.token_hex(6)}"
            conn.execute(
                """
                INSERT OR IGNORE INTO web_fact(
                    id, matter_id, job_id, source, grade, kind, value, url,
                    checked_at, expires_at, page_sha256, anchor, imported_seq
                )
                VALUES (?, ?, ?, 'web', 1, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (wf_id, matter_id, job_id, kind, val, url, checked_at, expires_at, sha, anchor, fin_seq),
            )
            imported.append(
                {
                    "id": wf_id,
                    "source": "web",
                    "grade": 1,
                    "kind": kind,
                    "value": val,
                    "url": url,
                    "checked_at": ts_to_utc_iso(checked_at),
                    "expires_at": ts_to_utc_iso(expires_at),
                    "anchor": anchor,
                    "usage": "reference_only",
                }
            )
        conn.execute(
            "UPDATE scout_job SET state = 'imported', finished_seq = ? WHERE id = ?", (fin_seq, job_id)
        )

    return {
        "ok": True,
        "job_id": job_id,
        "plan_id": active_plan_id,
        "provider": provider,
        "public_note": norm_keywords,
        "grade": 1,
        "usage": "reference_only",
        "imported_count": len(imported),
        "public_evidence": imported,
        "notice": "웹에서 가져온 참고 자료(등급 1)입니다. 연락처·발송·확정 근거로 승격되지 않습니다.",
    }
