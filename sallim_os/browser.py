"""Stage 2C 자율 인터랙티브 웹 브라우저 조작 엔진 (sallim_browse).

절대 안전 헌법:
  1. 캡차·안티봇 우회 절대 금지 (Hard Stop & Human Handoff):
     - DOM·제목·URL에 CAPTCHA / Cloudflare Turnstile / reCAPTCHA / hCaptcha / Altcha /
       "Verify you are human" / "사람인지 확인" 등이 감지되면 클릭·우회·대기 돌파 0회로
       즉시 중단(status="paused_human_verification")하고 장부에 sallim_ask 질문 카드를 올린다.
  2. 조회·초안 준비는 전자동, 되돌릴 수 없는 최종 제출은 반드시 네이티브 도장(Seal) 결재:
     - goto / fill / click(조회·탭·메뉴) / press / scroll / wait / extract / screenshot은 자율 수행.
     - op == "propose_submit" 또는 위험 제출 버튼 감지 시 절대 자동 클릭하지 않고
       직전 화면 PNG 스크린샷과 함께 effect(state='draft') 결재 대기 카드를 생성한다.
  3. 개인정보 유출 및 SSRF 원천 차단:
     - public 모드에서는 URL 쿼리/경로와 모든 fill 입력값에 scout_policy 검열을 적용해
       전화번호·주민번호·이메일·로컬 경로·내부 ID·고엔트로피 토큰·장부 비공개 값 입력을
       브라우저 기동 전에 SCOUT_NOTE_DENIED로 100% 차단한다.
     - 운영 경로에서는 공인 https:// (443) 호스트만 허용하고 사설 IP/루프백/file:// SSRF를 차단한다.
       단위 테스트 전용 _allow_local_test_origin="http://127.0.0.1:<port>"가 Python 내부 호출로
       명시된 경우에만 해당 로컬 픽스처 오리진을 허용한다(MCP 입력 스키마에는 노출 금지).
  4. Aside 로그인 세션 안전 어댑터 (mode="aside_prepare"):
     - 주인이 동결한 권한 봉투(allowed_verbs에 "web.aside_prepare" 및 허용 도메인 명시)가 있을 때만 동작하며,
       읽기·탐색·초안 채우기 전용 가드레일(최종 전송/결제/삭제 금지, 캡차·재로그인 즉시 중단)을 강제한다.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import secrets
import shutil
import socket
import subprocess
import unicodedata
import urllib.parse
from pathlib import Path
from typing import Any, Callable

from .errors import DomainRefusal
from .ledger import Ledger, now_ts, ts_to_utc_iso
from .native import native_browse_run
from .scout import (
    ASCII_CAND_RE,
    INTERNAL_REF_RE,
    PERSON_DIGITS_RE,
    PHONE_RE,
    TOKEN_PATTERN_RE,
    _collect_private_tokens,
    _has_forbidden_unicode,
    shannon_entropy,
)

ASIDE_CLI = Path(shutil.which("aside") or Path.home() / ".local/bin/aside")

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
LOCAL_PATH_RE = re.compile(
    r"(?:^|[\s\"'])(?:/(?:Users|etc|var|tmp|home|System|Library|Applications|private|root|proc)/|file://|[A-Za-z]:\\|\.\./)",
    re.IGNORECASE,
)
LOCAL_TEST_ORIGIN_RE = re.compile(r"^http://127\.0\.0\.1:(\d{2,5})$")

DANGEROUS_SUBMIT_RE = re.compile(
    r"(최종\s*제출|최종\s*등록|글\s*등록|신청\s*제출|결제하기|결제|송금|이체|주문\s*확정|구매\s*확정|"
    r"계정\s*삭제|회원\s*탈퇴|영구\s*삭제|삭제하기|전송하기|발송하기|"
    r"^\s*(?:제출|삭제|전송|등록|발송|submit|delete|send|pay)\s*$|"
    r"place\s*order|pay\s*now|confirm\s*payment|delete\s*account|final\s*submit|submit_final)",
    re.IGNORECASE,
)
SAFE_QUERY_RE = re.compile(
    r"(조회|검색|찾기|필터|탭|상세|보기|열기|닫기|취소|search|filter|query|tab|view)",
    re.IGNORECASE,
)

ALLOWED_OPS = frozenset(
    {"goto", "fill", "click", "press", "scroll", "wait", "extract", "screenshot", "propose_submit"}
)

CAPTCHA_ASK_ABOUT = "웹 브라우저 사람 확인"
CAPTCHA_ASK_QUESTION = (
    "웹사이트에서 사람 확인 체크가 필요합니다. 화면에서 직접 확인을 마친 뒤 이어하기를 눌러 주세요."
)
CAPTCHA_ASK_OPTIONS = ["직접 확인 완료 (이어하기)", "브라우저 작업 중단"]


def _parse_local_test_origin(origin: str | None) -> tuple[str, str, int] | None:
    if not origin:
        return None
    m = LOCAL_TEST_ORIGIN_RE.fullmatch(origin.strip())
    if not m:
        raise DomainRefusal(
            "INVALID_ARGUMENT",
            "_allow_local_test_origin은 http://127.0.0.1:<port> 형식만 허용됩니다.",
        )
    port = int(m.group(1))
    if not (1 <= port <= 65535):
        raise DomainRefusal("INVALID_ARGUMENT", "유효하지 않은 테스트 포트입니다.")
    return ("http", "127.0.0.1", port)


def validate_browse_url(
    url: str,
    *,
    allow_local_test_origin: str | None = None,
) -> urllib.parse.ParseResult:
    """SSRF 방지 URL 검증기. 운영 경로는 공인 HTTPS(443)만 허용."""
    if not isinstance(url, str) or not url.strip():
        raise DomainRefusal("INVALID_ARGUMENT", "접속할 URL이 비어 있습니다.")
    raw = url.strip()
    if _has_forbidden_unicode(raw) or "\n" in raw or "\r" in raw:
        raise DomainRefusal("SCOUT_NOTE_DENIED", "URL에 허용되지 않는 제어 문자가 포함되어 있습니다.")

    u = urllib.parse.urlparse(raw)
    scheme = (u.scheme or "").lower()
    host = (u.hostname or "").lower()
    if not host:
        raise DomainRefusal("SCOUT_NOTE_DENIED", "유효한 호스트명이 없는 URL은 차단됩니다.")
    if u.username or u.password:
        raise DomainRefusal("SCOUT_NOTE_DENIED", "URL에 사용자 인증 정보를 포함할 수 없습니다.")

    local_allowed = _parse_local_test_origin(allow_local_test_origin)
    if local_allowed is not None:
        l_scheme, l_host, l_port = local_allowed
        u_port = u.port or (443 if scheme == "https" else 80)
        if scheme == l_scheme and host == l_host and u_port == l_port:
            return u

    if scheme != "https":
        raise DomainRefusal(
            "SCOUT_NOTE_DENIED",
            "공개 웹 브라우저는 공인 https:// 주소만 허용합니다(http/file/data 차단).",
        )
    port = u.port or 443
    if port != 443:
        raise DomainRefusal("SCOUT_NOTE_DENIED", "공개 웹 브라우저는 표준 HTTPS(443) 포트만 허용합니다.")
    if host in ("localhost", "ip6-localhost") or host.endswith(".local") or host.endswith(".internal"):
        raise DomainRefusal("SCOUT_NOTE_DENIED", "로컬 호스트 및 내부 도메인 접속(SSRF)이 차단되었습니다.")

    # IP 리터럴 우선 검사
    try:
        ip_lit = ipaddress.ip_address(host.strip("[]"))
        if (
            ip_lit.is_private
            or ip_lit.is_loopback
            or ip_lit.is_link_local
            or ip_lit.is_multicast
            or ip_lit.is_reserved
            or ip_lit.is_unspecified
            or not ip_lit.is_global
        ):
            raise DomainRefusal("SCOUT_NOTE_DENIED", "사설 IP 또는 루프백 주소 접속(SSRF)이 차단되었습니다.")
        return u
    except ValueError:
        pass

    # DNS 조회 후 모든 응답 IP가 공인 IP인지 검증
    try:
        ascii_host = host.encode("idna").decode("ascii")
        infos = socket.getaddrinfo(ascii_host, 443, type=socket.SOCK_STREAM)
    except Exception as exc:
        raise DomainRefusal("SCOUT_FETCH_FAILED", f"호스트 DNS 조회에 실패했습니다: {host[:60]}") from exc
    if not infos:
        raise DomainRefusal("SCOUT_FETCH_FAILED", f"호스트 IP를 찾을 수 없습니다: {host[:60]}")
    for _fam, _st, _proto, _cname, sockaddr in infos:
        ip = ipaddress.ip_address(sockaddr[0])
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
            or not ip.is_global
        ):
            raise DomainRefusal("SCOUT_NOTE_DENIED", "사설 IP 또는 로컬 네트워크 주소(SSRF) 접속이 차단되었습니다.")
    return u


def _screen_public_value(
    raw_text: str,
    private_tokens: set[str],
    *,
    is_url_part: bool = False,
) -> None:
    """공개 웹 입력값(fill 값 / URL 쿼리·경로)에서 민감 정보·장부 비공개 값을 100% 차단한다."""
    if not raw_text:
        return
    if _has_forbidden_unicode(raw_text):
        raise DomainRefusal("SCOUT_NOTE_DENIED", "제어문자·제로폭·방향반전 문자는 외부 브라우저에 입력할 수 없습니다.")

    norm = unicodedata.normalize("NFKC", raw_text).strip()
    if not norm:
        return
    compact = re.sub(r"[\s\-()._]+", "", norm)

    for cand in (norm, compact):
        if PHONE_RE.search(cand):
            raise DomainRefusal("SCOUT_NOTE_DENIED", "전화번호 패턴이 감지되어 외부 브라우저 입력이 차단되었습니다.")
        if PERSON_DIGITS_RE.search(cand):
            raise DomainRefusal("SCOUT_NOTE_DENIED", "식별번호 또는 긴 숫자열이 감지되어 외부 브라우저 입력이 차단되었습니다.")
        if EMAIL_RE.search(cand):
            raise DomainRefusal("SCOUT_NOTE_DENIED", "이메일 주소가 감지되어 외부 브라우저 입력이 차단되었습니다.")
        if INTERNAL_REF_RE.search(cand):
            raise DomainRefusal("SCOUT_NOTE_DENIED", "내부 장부 ID 패턴이 감지되어 외부 브라우저 입력이 차단되었습니다.")
        if TOKEN_PATTERN_RE.search(cand):
            raise DomainRefusal("SCOUT_NOTE_DENIED", "인증 토큰·해시 패턴이 감지되어 외부 브라우저 입력이 차단되었습니다.")
        if not is_url_part and LOCAL_PATH_RE.search(cand):
            raise DomainRefusal("SCOUT_NOTE_DENIED", "로컬 파일 경로 패턴이 감지되어 외부 브라우저 입력이 차단되었습니다.")

    if not is_url_part:
        for m in ASCII_CAND_RE.finditer(compact):
            tok = m.group(0)
            if shannon_entropy(tok) >= 3.5:
                raise DomainRefusal("SCOUT_NOTE_DENIED", "고엔트로피 토큰이 감지되어 외부 브라우저 입력이 차단되었습니다.")
        for word in re.split(r"\s+", norm):
            if len(word) >= 12 and word.isascii() and shannon_entropy(word) >= 3.5:
                raise DomainRefusal("SCOUT_NOTE_DENIED", "고엔트로피 문자열이 감지되어 외부 브라우저 입력이 차단되었습니다.")

    norm_low = norm.casefold()
    compact_low = compact.casefold()
    for ptok in private_tokens:
        if len(ptok) >= 2 and (ptok in norm_low or ptok in compact_low):
            raise DomainRefusal(
                "SCOUT_NOTE_DENIED",
                "장부 내 비공개 정보와 겹치는 값이 감지되어 외부 브라우저 입력이 차단되었습니다.",
            )


def _screen_public_url(u: urllib.parse.ParseResult, private_tokens: set[str]) -> None:
    """공개 모드 URL의 쿼리·프래그먼트·경로 조각에 비공개 값이 섞였는지 검열한다."""
    if u.query:
        for k, v in urllib.parse.parse_qsl(u.query, keep_blank_values=True):
            _screen_public_value(k, private_tokens, is_url_part=True)
            _screen_public_value(v, private_tokens, is_url_part=False)
        _screen_public_value(urllib.parse.unquote(u.query), private_tokens, is_url_part=True)
    if u.fragment:
        _screen_public_value(urllib.parse.unquote(u.fragment), private_tokens, is_url_part=False)
    if u.path:
        dec_path = urllib.parse.unquote(u.path)
        if LOCAL_PATH_RE.search(dec_path):
            raise DomainRefusal("SCOUT_NOTE_DENIED", "URL 경로에 로컬 파일 경로 패턴이 감지되어 차단되었습니다.")
        for seg in dec_path.split("/"):
            if seg:
                _screen_public_value(seg, private_tokens, is_url_part=True)


def _domain_matches(host: str, pattern: str) -> bool:
    h = host.lower().strip()
    p = pattern.lower().strip()
    if p.startswith("domain:"):
        p = p[len("domain:") :].strip()
    if p.startswith("https://") or p.startswith("http://"):
        p = (urllib.parse.urlparse(p).hostname or "").lower()
    if not p or p == "*":
        return False
    if p.startswith("*."):
        base = p[2:]
        return h == base or h.endswith("." + base)
    return h == p


def _resolve_envelope(
    ledger: Ledger,
    *,
    matter_id: str,
    envelope_id: str | None,
    mode: str,
    target_host: str,
) -> dict[str, Any]:
    now = now_ts()
    if mode == "aside_prepare":
        if not envelope_id:
            raise DomainRefusal(
                "ENVELOPE_INVALID",
                "aside_prepare 모드는 주인이 'web.aside_prepare'와 허용 도메인을 명시해 동결한 권한 봉투(envelope_id)가 필수입니다.",
            )
        with ledger.connect() as conn:
            env_row = conn.execute("SELECT * FROM envelope WHERE id = ?", (envelope_id,)).fetchone()
        if env_row is None:
            raise DomainRefusal("ENVELOPE_INVALID", "권한 봉투를 찾을 수 없습니다.")
        if env_row["matter_id"] != matter_id:
            raise DomainRefusal("CROSS_MATTER_FORBIDDEN", "권한 봉투가 현재 건 소속이 아닙니다.")
        if now >= int(env_row["expires_at"]):
            raise DomainRefusal("ENVELOPE_INVALID", "권한 봉투의 유효 기한이 만료되었습니다.")
        verbs = json.loads(env_row["allowed_verbs_json"])
        contacts = json.loads(env_row["allowed_contacts_json"])
        fields = json.loads(env_row["allowed_fields_json"])
        if "web.aside_prepare" not in verbs:
            raise DomainRefusal(
                "ENVELOPE_INVALID",
                "권한 봉투에 'web.aside_prepare' 행위가 허용되어 있지 않습니다.",
            )
        allowed_domains = [x for x in [*contacts, *fields] if isinstance(x, str)]
        if not any(_domain_matches(target_host, pat) for pat in allowed_domains):
            raise DomainRefusal(
                "ENVELOPE_INVALID",
                f"대상 도메인({target_host})이 권한 봉투의 허용 도메인 목록에 없습니다.",
            )
        return dict(env_row)

    # mode == "public"
    if envelope_id:
        with ledger.connect() as conn:
            env_row = conn.execute("SELECT * FROM envelope WHERE id = ?", (envelope_id,)).fetchone()
        if env_row is None:
            raise DomainRefusal("ENVELOPE_INVALID", "권한 봉투를 찾을 수 없습니다.")
        if env_row["matter_id"] != matter_id:
            raise DomainRefusal("CROSS_MATTER_FORBIDDEN", "권한 봉투가 현재 건 소속이 아닙니다.")
        if now >= int(env_row["expires_at"]):
            raise DomainRefusal("ENVELOPE_INVALID", "권한 봉투의 유효 기한이 만료되었습니다.")
        verbs = json.loads(env_row["allowed_verbs_json"])
        if "web.browse" not in verbs and "web.search" not in verbs:
            raise DomainRefusal(
                "ENVELOPE_INVALID",
                "권한 봉투에 'web.browse' 또는 'web.search' 행위가 허용되어 있지 않습니다.",
            )
        return dict(env_row)

    # envelope_id 미지정 시 공개 조사 기본 정책 봉투 재사용 또는 동결
    with ledger.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM envelope WHERE matter_id = ? AND expires_at > ? ORDER BY frozen_at DESC",
            (matter_id, now),
        ).fetchall()
    for r in rows:
        verbs = json.loads(r["allowed_verbs_json"])
        if "web.browse" in verbs or "web.search" in verbs:
            return dict(r)

    new_eid = ledger.create_envelope(
        matter_id,
        ["web.browse", "web.search"],
        ["*"],
        ["public_query"],
        ttl_seconds=86400,
    )
    with ledger.connect() as conn:
        return dict(conn.execute("SELECT * FROM envelope WHERE id = ?", (new_eid,)).fetchone())


def _is_dangerous_click_step(step: dict[str, Any]) -> bool:
    sel = str(step.get("selector") or "")
    lbl = str(step.get("label") or "")
    combined = f"{sel} {lbl}".strip()
    if not combined:
        return False
    return bool(DANGEROUS_SUBMIT_RE.search(combined) and not SAFE_QUERY_RE.search(combined))


def _extract_web_facts_from_snapshot(
    snap: dict[str, Any],
    *,
    final_url: str,
    goal: str,
) -> list[dict[str, str]]:
    """브라우저 스냅샷에서 등급 1 참고용(web_fact) 핵심 항목(최대 5건)을 추출한다."""
    visible_text = str(snap.get("visible_text") or "").strip()
    title = str(snap.get("title") or "").strip()
    tables = snap.get("tables") or []
    page_sha = hashlib.sha256(
        json.dumps({"url": final_url, "title": title, "text": visible_text, "tables": tables}, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()

    items: list[dict[str, str]] = []
    seen_vals: set[str] = set()

    for t_idx, tbl in enumerate(tables, 1):
        if not isinstance(tbl, list) or not tbl:
            continue
        headers = tbl[0] if len(tbl) >= 2 else []
        data_rows = tbl[1:] if len(tbl) >= 2 else tbl
        for r_idx, row in enumerate(data_rows, 1):
            if not isinstance(row, list):
                continue
            if headers and len(headers) == len(row):
                joined = " · ".join(f"{h}: {v}" for h, v in zip(headers, row) if str(v).strip())
            else:
                joined = " · ".join(str(v).strip() for v in row if str(v).strip())
            joined = unicodedata.normalize("NFC", re.sub(r"\s+", " ", joined)).strip()[:190]
            if not joined or joined in seen_vals or _has_forbidden_unicode(joined):
                continue
            seen_vals.add(joined)
            kind = "calendar_date" if re.search(r"20\d{2}[-./]\d{1,2}[-./]\d{1,2}|일정|방학|공휴일", joined) else "public_summary"
            if re.search(r"시험|고사|수능|모의고사", joined):
                kind = "exam_date"
            items.append(
                {
                    "kind": kind,
                    "value": joined,
                    "url": final_url,
                    "anchor": f"table:{t_idx}/row:{r_idx}",
                    "page_sha256": page_sha,
                }
            )
            if len(items) >= 4:
                break
        if len(items) >= 4:
            break

    # 표가 없거나 여유가 있으면 페이지 제목·요약 1건 추가
    summary_seed = f"[{title}] {visible_text}" if title else visible_text
    summary_clean = unicodedata.normalize("NFC", re.sub(r"\s+", " ", summary_seed)).strip()[:185]
    if summary_clean and summary_clean not in seen_vals and not _has_forbidden_unicode(summary_clean) and len(items) < 5:
        items.append(
            {
                "kind": "public_summary",
                "value": summary_clean,
                "url": final_url,
                "anchor": "page:summary",
                "page_sha256": page_sha,
            }
        )

    return items[:5]


def _import_web_facts_and_report(
    ledger: Ledger,
    *,
    matter_id: str,
    job_id: str,
    mode: str,
    goal: str,
    status: str,
    start_url: str,
    final_url: str,
    title: str,
    summary_text: str,
    tables: list[Any],
    shot_name: str,
    shot_sha256: str,
    items: list[dict[str, str]],
    pending_ask_id: str | None = None,
    draft_effect_id: str | None = None,
    ttl_seconds: int = 86400,
) -> tuple[str, list[dict[str, Any]]]:
    checked_at = now_ts()
    expires_at = checked_at + max(1800, ttl_seconds)
    imported: list[dict[str, Any]] = []
    valid_kinds = {"exam_date", "calendar_date", "temperature", "public_place", "public_summary"}
    report_id = f"brep:{secrets.token_hex(5)}"

    with ledger.immediate() as conn:
        mrow = conn.execute("SELECT locked FROM matter WHERE id = ?", (matter_id,)).fetchone()
        if mrow is None or mrow["locked"]:
            raise DomainRefusal("NOT_VISIBLE", "반입 시점에 건이 잠겨 작업을 중단했습니다.")

        fin_seq = ledger._append_event(
            conn,
            "world",
            "channel",
            "browse_report_saved",
            matter_id,
            {
                "report_id": report_id,
                "job_id": job_id,
                "mode": mode,
                "status": status,
                "final_url": final_url[:200],
                "shot": shot_name,
                "web_facts": len(items),
            },
        )

        wf_ids: list[str] = []
        for item in items[:5]:
            kind = str(item.get("kind", "public_summary"))
            if kind not in valid_kinds:
                kind = "public_summary"
            val = unicodedata.normalize("NFC", str(item.get("value", ""))).strip()[:190]
            u_str = str(item.get("url", final_url))
            sha = str(item.get("page_sha256", ""))
            anchor = str(item.get("anchor", "page:summary"))[:64]
            if (
                not val
                or not (u_str.startswith("https://") or u_str.startswith("http://127.0.0.1:"))
                or len(sha) != 64
                or _has_forbidden_unicode(val)
            ):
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
                (wf_id, matter_id, job_id, kind, val, u_str, checked_at, expires_at, sha, anchor, fin_seq),
            )
            wf_ids.append(wf_id)
            imported.append(
                {
                    "id": wf_id,
                    "source": "web",
                    "grade": 1,
                    "kind": kind,
                    "value": val,
                    "url": u_str,
                    "checked_at": ts_to_utc_iso(checked_at),
                    "expires_at": ts_to_utc_iso(expires_at),
                    "anchor": anchor,
                    "usage": "reference_only",
                }
            )

        job_state = "imported" if status in ("completed", "draft_requires_seal") else ("unknown" if status == "paused_human_verification" else "failed")
        conn.execute(
            "UPDATE scout_job SET state = ?, finished_seq = ? WHERE id = ?",
            (job_state, fin_seq, job_id),
        )
        conn.execute(
            """
            INSERT INTO browse_report(
                id, matter_id, job_id, mode, goal, status, start_url, final_url,
                title, summary_text, tables_json, screenshot_name, screenshot_sha256,
                web_fact_ids_json, pending_ask_id, draft_effect_id, event_seq, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report_id,
                matter_id,
                job_id,
                mode,
                goal[:200],
                status,
                start_url[:500],
                final_url[:500],
                title[:200],
                summary_text[:4000],
                json.dumps(tables[:6], ensure_ascii=False),
                shot_name,
                shot_sha256,
                json.dumps(wf_ids, ensure_ascii=False),
                pending_ask_id,
                draft_effect_id,
                fin_seq,
                checked_at,
            ),
        )
    return report_id, imported


def _create_submit_draft_effect(
    ledger: Ledger,
    *,
    matter_id: str,
    envelope_row: dict[str, Any],
    job_id: str,
    final_url: str,
    goal: str,
    submit_selector: str,
    submit_summary: str,
    form_values: list[dict[str, Any]],
    shot_name: str,
    shot_sha256: str,
    mode: str = "public",
) -> dict[str, Any]:
    """최종 제출 단계를 자동 클릭하지 않고 네이티브 도장(Seal) 결재 대기 effect(state='draft')로 생성한다.

    임의 URL을 사용자 주소록(contact)에 verified로 자가 등록하지 않고 web_target 도장 전용 슬롯을 사용한다.
    """
    allowed_verbs = json.loads(envelope_row["allowed_verbs_json"])
    if mode == "aside_prepare":
        if "web.aside_prepare" not in allowed_verbs:
            raise DomainRefusal(
                "ENVELOPE_INVALID",
                "권한 봉투에 'web.aside_prepare' 제출 초안 권한이 없어 제출 초안을 생성할 수 없습니다.",
            )
        verb = "web.aside_prepare"
    else:
        if "web.submit" not in allowed_verbs:
            raise DomainRefusal(
                "ENVELOPE_INVALID",
                "권한 봉투에 'web.submit' 권한이 없어 제출 초안을 생성할 수 없습니다(자동 제출은 차단되었습니다).",
            )
        verb = "web.submit"

    form_lines = [
        f"  - {fv.get('name', '입력')}: {fv.get('value', '')}"
        for fv in (form_values or [])[:12]
        if isinstance(fv, dict)
    ]
    body_parts = [
        f"[웹 최종 제출 결재 대기 — 자동 클릭 차단됨]",
        f"대상 주소: {final_url}",
        f"제출 대상: {submit_summary or submit_selector or '최종 제출 버튼'}",
    ]
    if form_lines:
        body_parts.append("입력된 초안 값:")
        body_parts.extend(form_lines)
    if shot_name:
        body_parts.append(f"제출 직전 스크린샷: {shot_name}")
    body_parts.append("※ 되돌릴 수 없는 최종 제출입니다. 스크린샷 확인 후 macOS 네이티브 도장(Seal)으로 승인해 주세요.")

    files_arg = [[shot_name, shot_sha256]] if (shot_name and shot_sha256) else []
    purpose = (goal or submit_summary or "웹 최종 제출 승인").strip()[:80]
    return ledger.propose_effect(
        matter_id=matter_id,
        contact_id=None,
        web_target=final_url,
        envelope_id=envelope_row["id"],
        verb=verb,
        cls="R2",
        occ=f"browse:{job_id}",
        purpose=purpose,
        body="\n".join(body_parts),
        files=files_arg,
        actor="steward",
    )


def build_aside_guardrail_prompt(
    *,
    url: str,
    goal: str,
    steps: list[dict[str, Any]],
) -> str:
    """Aside 로그인 세션 어댑터용 읽기·탐색·초안 채우기 전용 가드레일 프롬프트를 조립한다."""
    steps_summary = json.dumps(steps, ensure_ascii=False)
    return (
        "[Kordel ASIDE_PREPARE 안전 헌법 — 반드시 준수]\n"
        "1. 허용 범위: 지정된 페이지 접속, 읽기, 탭/조회 탐색, 폼 초안 입력까지만 수행한다.\n"
        "2. 절대 금지: 최종 제출·글 등록·전송·발송·결제·송금·주문 확정·삭제·탈퇴 버튼은 절대로 클릭하지 마라.\n"
        "3. 캡차·사람 확인(CAPTCHA/Turnstile/reCAPTCHA/hCaptcha/Altcha) 또는 재로그인·2단계 인증 화면이 나타나면 "
        "즉시 모든 조작을 중단하고 captcha_or_login_detected=true로 보고하라(우회·클릭·대기 시도 절대 금지).\n"
        "4. 최종 제출이 필요한 상태에 도달하면 클릭하지 말고 needs_submit_seal=true와 입력된 초안 요약만 반환하라.\n"
        f"대상 URL: {url}\n"
        f"목적: {goal or '페이지 조회 및 초안 준비'}\n"
        f"요청 단계: {steps_summary}\n"
        "응답은 JSON 객체({status, title, final_url, summary, tables, form_values, "
        "captcha_or_login_detected, needs_submit_seal, submit_summary})로만 반환하라."
    )


def _run_aside_prepare(
    ledger: Ledger,
    *,
    matter_id: str,
    envelope_row: dict[str, Any],
    job_id: str,
    url: str,
    steps: list[dict[str, Any]],
    goal: str,
    timeout_sec: int,
    ttl_seconds: int,
    aside_runner: Callable[[list[str], int], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    guarded_prompt = build_aside_guardrail_prompt(url=url, goal=goal, steps=steps)
    has_propose_submit = any(
        str(s.get("op", "")).lower() == "propose_submit" or (str(s.get("op", "")).lower() == "click" and _is_dangerous_click_step(s))
        for s in steps
    )

    cmd = [
        str(ASIDE_CLI),
        "--json",
        "--permission",
        "guard",
        "--timeout",
        f"{max(15, min(timeout_sec, 120))}s",
        "--title",
        f"Kordel 초안준비: {(goal or url)[:40]}",
        guarded_prompt,
    ]

    if aside_runner is not None:
        raw_res = aside_runner(cmd, timeout_sec)
    else:
        if not ASIDE_CLI.exists():
            raise DomainRefusal(
                "SCOUT_ISOLATION_UNAVAILABLE",
                f"Aside CLI를 찾을 수 없습니다({ASIDE_CLI}). 공개 웹은 mode='public'을 사용하세요.",
            )
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(20, timeout_sec + 15))
        out = proc.stdout.strip()
        if proc.returncode != 0 or not out:
            raise DomainRefusal(
                "SCOUT_FETCH_FAILED",
                f"Aside 실행 실패: {(proc.stderr or out)[:180]}",
            )
        try:
            raw_res = json.loads(out.splitlines()[-1])
        except json.JSONDecodeError:
            raw_res = {"ok": True, "summary": out[:2000], "final_url": url, "title": goal or url}

    # Aside 응답 파싱 (answer 문자열 안에 JSON이 들어있을 수 있음)
    parsed = raw_res
    if isinstance(raw_res.get("answer"), str):
        try:
            inner = json.loads(raw_res["answer"])
            if isinstance(inner, dict):
                parsed = {**raw_res, **inner}
        except json.JSONDecodeError:
            parsed = {**raw_res, "summary": raw_res["answer"]}

    final_url = str(parsed.get("final_url") or url)
    title = str(parsed.get("title") or goal or url)
    summary = str(parsed.get("summary") or parsed.get("visible_text") or "").strip()
    tables = parsed.get("tables") if isinstance(parsed.get("tables"), list) else []
    form_values = parsed.get("form_values") if isinstance(parsed.get("form_values"), list) else []

    if parsed.get("captcha_or_login_detected") or parsed.get("paused") == "CAPTCHA_HUMAN_REQUIRED":
        ask_row = ledger.create_ask(
            matter_id,
            CAPTCHA_ASK_ABOUT,
            CAPTCHA_ASK_QUESTION,
            CAPTCHA_ASK_OPTIONS,
            actor="steward",
        )
        rep_id, imported = _import_web_facts_and_report(
            ledger,
            matter_id=matter_id,
            job_id=job_id,
            mode="aside_prepare",
            goal=goal,
            status="paused_human_verification",
            start_url=url,
            final_url=final_url,
            title=title,
            summary_text=summary or "사람 확인 또는 재로그인 화면이 감지되어 중단했습니다.",
            tables=[],
            shot_name="",
            shot_sha256="",
            items=[],
            pending_ask_id=ask_row["id"],
            ttl_seconds=ttl_seconds,
        )
        return {
            "ok": False,
            "status": "paused_human_verification",
            "paused": "CAPTCHA_HUMAN_REQUIRED",
            "mode": "aside_prepare",
            "job_id": job_id,
            "report_id": rep_id,
            "title": title,
            "final_url": final_url,
            "summary_text": summary,
            "tables": [],
            "interactive_elements": [],
            "screenshot_url": "",
            "imported_web_facts": imported,
            "pending_ask_id": ask_row["id"],
            "guardrail_enforced": True,
        }

    if has_propose_submit or parsed.get("needs_submit_seal"):
        eff = _create_submit_draft_effect(
            ledger,
            matter_id=matter_id,
            envelope_row=envelope_row,
            job_id=job_id,
            final_url=final_url,
            goal=goal,
            submit_selector="aside_prepare:submit",
            submit_summary=str(parsed.get("submit_summary") or goal or "Aside 초안 최종 제출"),
            form_values=form_values,
            shot_name="",
            shot_sha256="",
            mode="aside_prepare",
        )
        items = _extract_web_facts_from_snapshot(
            {"title": title, "visible_text": summary, "tables": tables},
            final_url=final_url,
            goal=goal,
        )
        rep_id, imported = _import_web_facts_and_report(
            ledger,
            matter_id=matter_id,
            job_id=job_id,
            mode="aside_prepare",
            goal=goal,
            status="draft_requires_seal",
            start_url=url,
            final_url=final_url,
            title=title,
            summary_text=summary,
            tables=tables,
            shot_name="",
            shot_sha256="",
            items=items,
            draft_effect_id=eff["id"],
            ttl_seconds=ttl_seconds,
        )
        return {
            "ok": True,
            "status": "draft_requires_seal",
            "submitted": False,
            "requires_seal": True,
            "mode": "aside_prepare",
            "job_id": job_id,
            "report_id": rep_id,
            "title": title,
            "final_url": final_url,
            "summary_text": summary,
            "tables": tables,
            "interactive_elements": [],
            "screenshot_url": "",
            "imported_web_facts": imported,
            "draft_effect_id": eff["id"],
            "effect_state": eff["state"],
            "guardrail_enforced": True,
        }

    items = _extract_web_facts_from_snapshot(
        {"title": title, "visible_text": summary, "tables": tables},
        final_url=final_url,
        goal=goal,
    )
    rep_id, imported = _import_web_facts_and_report(
        ledger,
        matter_id=matter_id,
        job_id=job_id,
        mode="aside_prepare",
        goal=goal,
        status="completed",
        start_url=url,
        final_url=final_url,
        title=title,
        summary_text=summary,
        tables=tables,
        shot_name="",
        shot_sha256="",
        items=items,
        ttl_seconds=ttl_seconds,
    )
    return {
        "ok": True,
        "status": "completed",
        "mode": "aside_prepare",
        "job_id": job_id,
        "report_id": rep_id,
        "title": title,
        "final_url": final_url,
        "summary_text": summary,
        "tables": tables,
        "interactive_elements": [],
        "screenshot_url": "",
        "imported_web_facts": imported,
        "grade": 1,
        "usage": "reference_only",
        "guardrail_enforced": True,
    }


def run_browse_web(
    ledger: Ledger,
    *,
    matter_id: str,
    url: str,
    steps: list[dict[str, Any]] | None = None,
    goal: str = "",
    envelope_id: str | None = None,
    mode: str = "public",
    timeout_sec: int = 35,
    ttl_seconds: int = 86400,
    _allow_local_test_origin: str | None = None,
    _aside_runner: Callable[[list[str], int], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """자율 인터랙티브 웹 브라우저 조작 및 증거 보고 엔진 (sallim_browse)."""
    if mode not in ("public", "aside_prepare"):
        raise DomainRefusal("INVALID_ARGUMENT", f"지원하지 않는 브라우저 모드입니다: {mode}")

    matter = ledger.get_matter(matter_id, include_locked=False)
    if matter is None:
        raise DomainRefusal("NOT_VISIBLE", "건을 찾을 수 없거나 잠긴 서랍입니다.")

    # 1. 초기 URL SSRF 검증
    parsed_start = validate_browse_url(url, allow_local_test_origin=_allow_local_test_origin)
    target_host = (parsed_start.hostname or "").lower()

    # 2. 권한 봉투 검증/해석
    env_row = _resolve_envelope(
        ledger,
        matter_id=matter_id,
        envelope_id=envelope_id,
        mode=mode,
        target_host=target_host,
    )

    # 3. 단계 정규화 및 사전 안전 검증 (개인정보 유출 / SSRF / 위험 제출 가로채기)
    raw_steps = list(steps) if steps else []
    if not raw_steps or str(raw_steps[0].get("op", "")).lower() != "goto":
        raw_steps = [{"op": "goto", "url": url}, *raw_steps]
    if len(raw_steps) > 40:
        raise DomainRefusal("INVALID_ARGUMENT", "브라우저 조작 단계는 최대 40개까지 허용됩니다.")

    private_tokens = _collect_private_tokens(ledger, matter_id) if mode == "public" else set()
    if mode == "public":
        _screen_public_url(parsed_start, private_tokens)

    sanitized_steps: list[dict[str, Any]] = []
    for idx, st in enumerate(raw_steps):
        if not isinstance(st, dict):
            raise DomainRefusal("INVALID_ARGUMENT", f"steps[{idx}]는 객체여야 합니다.")
        op = str(st.get("op") or "").lower().strip()
        if op not in ALLOWED_OPS:
            raise DomainRefusal("INVALID_ARGUMENT", f"허용되지 않는 브라우저 연산입니다: {op}")

        if op == "goto":
            step_url = str(st.get("url") or url).strip()
            u_step = validate_browse_url(step_url, allow_local_test_origin=_allow_local_test_origin)
            if mode == "public":
                _screen_public_url(u_step, private_tokens)
            elif mode == "aside_prepare":
                # aside_prepare에서도 허용 도메인 이탈 차단
                env_domains = json.loads(env_row["allowed_contacts_json"]) + json.loads(env_row["allowed_fields_json"])
                if not any(_domain_matches(u_step.hostname or "", d) for d in env_domains if isinstance(d, str)):
                    raise DomainRefusal("ENVELOPE_INVALID", f"허용 도메인 밖 이동이 차단되었습니다: {u_step.hostname}")
            sanitized_steps.append({"op": "goto", "url": step_url})
        elif op == "fill":
            sel = str(st.get("selector") or "").strip()
            val = str(st.get("value") if st.get("value") is not None else "")
            if not sel:
                raise DomainRefusal("INVALID_ARGUMENT", f"steps[{idx}] fill에는 selector가 필요합니다.")
            if mode == "public":
                _screen_public_value(val, private_tokens, is_url_part=False)
            elif _has_forbidden_unicode(val):
                raise DomainRefusal("UNSAFE_TEXT", "입력값에 제어문자·혼동 문자가 포함되어 있습니다.")
            sanitized_steps.append({"op": "fill", "selector": sel, "value": val})
        elif op == "click":
            sel = str(st.get("selector") or "").strip()
            if not sel:
                raise DomainRefusal("INVALID_ARGUMENT", f"steps[{idx}] click에는 selector가 필요합니다.")
            if _is_dangerous_click_step(st):
                # 위험 최종 제출 버튼 클릭 시도는 자동으로 propose_submit(도장 게이트)로 전환!
                sanitized_steps.append(
                    {
                        "op": "propose_submit",
                        "selector": sel,
                        "summary": str(st.get("label") or sel),
                    }
                )
                break
            sanitized_steps.append({"op": "click", "selector": sel})
        elif op == "press":
            sanitized_steps.append(
                {
                    "op": "press",
                    "selector": str(st.get("selector") or "").strip(),
                    "key": str(st.get("key") or "Enter").strip()[:24],
                }
            )
        elif op == "scroll":
            sanitized_steps.append(
                {
                    "op": "scroll",
                    "x": int(st.get("x", 0)),
                    "y": int(st.get("y", 500)),
                }
            )
        elif op == "wait":
            sanitized_steps.append({"op": "wait", "ms": min(max(int(st.get("ms", 400)), 0), 10000)})
        elif op == "extract":
            sanitized_steps.append({"op": "extract"})
        elif op == "screenshot":
            # 임의 경로 쓰기 차단: 항상 .sallim/browser_shots/<job_id>.png로 매핑됨
            sanitized_steps.append({"op": "screenshot"})
        elif op == "propose_submit":
            sanitized_steps.append(
                {
                    "op": "propose_submit",
                    "selector": str(st.get("selector") or "").strip(),
                    "summary": str(st.get("summary") or st.get("label") or goal or "최종 제출").strip()[:200],
                }
            )
            # propose_submit 이후 추가 자동 조작은 중단
            break

    # 4. 작업 예약 (scout_plan + scout_job)
    now = now_ts()
    plan_id = f"bplan:{secrets.token_hex(5)}"
    job_id = f"bjob:{secrets.token_hex(5)}"
    req_key = f"breq:{secrets.token_hex(6)}"
    provider_name = "sallim-browse-aside" if mode == "aside_prepare" else "sallim-browse-public"
    note_json = json.dumps(
        {"v": 1, "provider": provider_name, "mode": mode, "url": url[:200], "steps_count": len(sanitized_steps)},
        ensure_ascii=False,
    )
    with ledger.immediate() as conn:
        epoch = ledger.get_epoch(conn)
        p_seq = ledger._append_event(
            conn,
            "steward",
            "none",
            "browse_job_start",
            matter_id,
            {"job_id": job_id, "mode": mode, "host": target_host, "steps": len(sanitized_steps)},
        )
        conn.execute(
            """
            INSERT INTO scout_plan(id, matter_id, envelope_id, provider, public_note_json, policy_version, epoch, expires_at, max_uses, frozen_seq)
            VALUES (?, ?, ?, ?, ?, 1, ?, ?, 3, ?)
            """,
            (plan_id, matter_id, env_row["id"], provider_name, note_json, epoch, now + max(1800, ttl_seconds), p_seq),
        )
        conn.execute(
            """
            INSERT INTO scout_job(id, matter_id, plan_id, request_key, state, started_seq)
            VALUES (?, ?, ?, ?, 'running', ?)
            """,
            (job_id, matter_id, plan_id, req_key, p_seq),
        )

    # 5. aside_prepare 모드 분기
    if mode == "aside_prepare":
        return _run_aside_prepare(
            ledger,
            matter_id=matter_id,
            envelope_row=env_row,
            job_id=job_id,
            url=url,
            steps=sanitized_steps,
            goal=goal,
            timeout_sec=timeout_sec,
            ttl_seconds=ttl_seconds,
            aside_runner=_aside_runner,
        )

    # 6. public 모드: 비영구 WKWebView(sallim_native browse-run) 실행
    shots_dir = ledger.db_path.parent / "browser_shots"
    shots_dir.mkdir(parents=True, exist_ok=True)
    shot_name = f"{job_id.replace(':', '_')}.png"
    shot_path = shots_dir / shot_name

    # screenshot 단계 경로를 안전한 shots_dir 내부 파일로 고정
    runner_steps: list[dict[str, Any]] = []
    for st in sanitized_steps:
        if st["op"] == "screenshot":
            runner_steps.append({"op": "screenshot", "path": str(shot_path.resolve())})
        elif st["op"] == "propose_submit":
            runner_steps.append({**st, "path": str(shot_path.resolve())})
        else:
            runner_steps.append(st)

    spec: dict[str, Any] = {
        "timeout_ms": min(max(int(timeout_sec) * 1000, 5000), 110000),
        "viewport_width": 1280,
        "viewport_height": 900,
        "default_screenshot_path": str(shot_path.resolve()),
        "steps": runner_steps,
    }
    if _allow_local_test_origin:
        spec["allowed_local_origin"] = _allow_local_test_origin

    raw = native_browse_run(spec, timeout=max(20, int(timeout_sec) + 15))

    screenshots = raw.get("screenshots") if isinstance(raw.get("screenshots"), list) else []
    saved_shot_name = ""
    saved_shot_sha = ""
    saved_shot_path = ""
    if shot_path.exists() and shot_path.stat().st_size > 0:
        saved_shot_name = shot_name
        saved_shot_path = str(shot_path.resolve())
        saved_shot_sha = (
            str(screenshots[-1].get("sha256") or "")
            if screenshots and isinstance(screenshots[-1], dict)
            else hashlib.sha256(shot_path.read_bytes()).hexdigest()
        )

    final_url = str(raw.get("final_url") or raw.get("url") or url)
    title = str(raw.get("title") or "")
    visible_text = str(raw.get("visible_text") or "")
    tables = raw.get("tables") if isinstance(raw.get("tables"), list) else []
    elements = raw.get("elements") if isinstance(raw.get("elements"), list) else []
    paused = str(raw.get("paused") or "")
    shot_url = f"/api/browser-shot/{saved_shot_name}" if saved_shot_name else ""

    # 7A. CAPTCHA / 사람 확인 감지 -> 즉시 중단 & sallim_ask 질문 카드 생성
    if paused == "CAPTCHA_HUMAN_REQUIRED":
        ask_row = ledger.create_ask(
            matter_id,
            CAPTCHA_ASK_ABOUT,
            CAPTCHA_ASK_QUESTION,
            CAPTCHA_ASK_OPTIONS,
            actor="steward",
        )
        rep_id, imported = _import_web_facts_and_report(
            ledger,
            matter_id=matter_id,
            job_id=job_id,
            mode="public",
            goal=goal,
            status="paused_human_verification",
            start_url=url,
            final_url=final_url,
            title=title,
            summary_text=f"사람 확인 챌린지({raw.get('signal', 'captcha')})가 감지되어 자동 조작을 즉시 중단했습니다.",
            tables=[],
            shot_name=saved_shot_name,
            shot_sha256=saved_shot_sha,
            items=[],
            pending_ask_id=ask_row["id"],
            ttl_seconds=ttl_seconds,
        )
        return {
            "ok": False,
            "status": "paused_human_verification",
            "paused": "CAPTCHA_HUMAN_REQUIRED",
            "signal": raw.get("signal", "captcha"),
            "job_id": job_id,
            "report_id": rep_id,
            "title": title,
            "final_url": final_url,
            "summary_text": CAPTCHA_ASK_QUESTION,
            "tables": [],
            "interactive_elements": [],
            "screenshot_url": shot_url,
            "screenshot_path": saved_shot_path,
            "screenshot_sha256": saved_shot_sha,
            "imported_web_facts": imported,
            "pending_ask_id": ask_row["id"],
            "steps_executed": int(raw.get("steps_executed", 0)),
        }

    # 7B. 되돌릴 수 없는 최종 제출 감지 또는 네트워크/JS POST 가로채기 -> 자동 클릭 0회, effect(state='draft') 도장 결재 대기!
    if paused == "SUBMIT_REQUIRES_SEAL" or raw.get("intercepted_submit"):
        form_values = raw.get("form_values") if isinstance(raw.get("form_values"), list) else []
        eff = _create_submit_draft_effect(
            ledger,
            matter_id=matter_id,
            envelope_row=env_row,
            job_id=job_id,
            final_url=final_url,
            goal=goal,
            submit_selector=str(raw.get("submit_selector") or ""),
            submit_summary=str(raw.get("submit_summary") or ""),
            form_values=form_values,
            shot_name=saved_shot_name,
            shot_sha256=saved_shot_sha,
            mode="public",
        )
        items = _extract_web_facts_from_snapshot(raw, final_url=final_url, goal=goal)
        summary_text = (
            f"초안 입력 완료 후 최종 제출 직전에 멈추고 결재 대기 카드({eff['id']})를 올렸습니다. "
            f"네이티브 도장 승인 전에는 제출되지 않습니다."
        )
        rep_id, imported = _import_web_facts_and_report(
            ledger,
            matter_id=matter_id,
            job_id=job_id,
            mode="public",
            goal=goal,
            status="draft_requires_seal",
            start_url=url,
            final_url=final_url,
            title=title,
            summary_text=summary_text,
            tables=tables,
            shot_name=saved_shot_name,
            shot_sha256=saved_shot_sha,
            items=items,
            draft_effect_id=eff["id"],
            ttl_seconds=ttl_seconds,
        )
        return {
            "ok": True,
            "status": "draft_requires_seal",
            "paused": "SUBMIT_REQUIRES_SEAL",
            "submitted": False,
            "requires_seal": True,
            "job_id": job_id,
            "report_id": rep_id,
            "title": title,
            "final_url": final_url,
            "summary_text": summary_text,
            "tables": tables,
            "interactive_elements": elements,
            "form_values": form_values,
            "screenshot_url": shot_url,
            "screenshot_path": saved_shot_path,
            "screenshot_sha256": saved_shot_sha,
            "imported_web_facts": imported,
            "draft_effect_id": eff["id"],
            "effect_state": eff["state"],
            "steps_executed": int(raw.get("steps_executed", 0)),
        }

    # 7C. 실패 처리
    if not raw.get("ok"):
        err_msg = str(raw.get("error") or "browse_failed")
        _import_web_facts_and_report(
            ledger,
            matter_id=matter_id,
            job_id=job_id,
            mode="public",
            goal=goal,
            status="failed",
            start_url=url,
            final_url=final_url,
            title=title,
            summary_text=f"브라우저 조작 실패: {err_msg[:200]}",
            tables=tables,
            shot_name=saved_shot_name,
            shot_sha256=saved_shot_sha,
            items=[],
            ttl_seconds=ttl_seconds,
        )
        raise DomainRefusal("SCOUT_FETCH_FAILED", f"자율 브라우저 실행 실패: {err_msg[:180]}")

    # 7D. 정상 완료 -> web_fact(grade=1) 반입 + browse_report 저장
    items = _extract_web_facts_from_snapshot(raw, final_url=final_url, goal=goal)
    summary_text = visible_text[:1500]
    rep_id, imported = _import_web_facts_and_report(
        ledger,
        matter_id=matter_id,
        job_id=job_id,
        mode="public",
        goal=goal,
        status="completed",
        start_url=url,
        final_url=final_url,
        title=title,
        summary_text=summary_text,
        tables=tables,
        shot_name=saved_shot_name,
        shot_sha256=saved_shot_sha,
        items=items,
        ttl_seconds=ttl_seconds,
    )
    return {
        "ok": True,
        "status": "completed",
        "mode": "public",
        "job_id": job_id,
        "report_id": rep_id,
        "title": title,
        "final_url": final_url,
        "summary_text": summary_text,
        "tables": tables,
        "interactive_elements": elements,
        "screenshot_url": shot_url,
        "screenshot_path": saved_shot_path,
        "screenshot_sha256": saved_shot_sha,
        "imported_web_facts": imported,
        "grade": 1,
        "usage": "reference_only",
        "steps_executed": int(raw.get("steps_executed", 0)),
        "engine": raw.get("engine", "macOS WKWebView (nonPersistent)"),
        "notice": "자율 브라우저가 수집한 참고 자료(등급 1)입니다. 연락처·발송·확정 근거로 자동 승격되지 않습니다.",
    }
