"""마루 (Maru) v2 — 살림 × 이음 살아 움직이는 3배율 로컬 앱 HTTP 서버 & UI.

보안 경계 (CVE-2026-25253 원천 차단):
  - 127.0.0.1 전용 바인딩 (외부 네트워크 노출 없음; 아이폰 연결은 별도 화이트리스트 MobileCompanionServer로 격리)
  - 기동마다 256비트 난수 세션 토큰 + 별도 CSRF 토큰 발급
  - 최초 GET /?token=... 진입 시 HttpOnly; SameSite=Strict 세션 쿠키 발급 후 303 / 리다이렉트(주소창 토큰 숨김)
  - POST 요청은 쿼리 토큰 거부: (쿠키 + X-Sallim-CSRF) 또는 X-Sallim-Token 헤더 + Origin 검증 필수
  - CORS 헤더 0개, 엄격한 CSP 헤더, 12-연산 렌즈 iframe 샌드박스(default-src 'none', URL 마스터 토큰 미노출)
  - 웹 브라우저 요청 단독으로는 절대 R2/R3 approval 생성 불가:
    반드시 로컬 호스트가 브라우저 밖 macOS 네이티브 `sallim_native seal` (NSAlert)을 띄워
    물리적 도장을 받아야만 승인됨.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import hmac
import html
import importlib
import io
import json
import os
import queue
import re
import secrets
import signal
import sys
import tempfile
import threading
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from kordel_brains.center import BrainCenter

from .errors import DomainRefusal
from .exporter import SUPPORTED_FORMATS as M4_EXPORT_FORMATS, export_document
from .ingest import ingest_path
from .jobs import BrainJobManager, parse_natural_voice_edit
from .ledger import Ledger, normalize_text_hash, now_iso, now_ts
from .lens.builder import check_no_literal_digits, make_student_spec, render_lens_html
from .lounge import KordelMediaLounge
from .messenger_hub import KordelMessengerHub
from .mobile import MobileCompanionServer, answer_ask_compat, ensure_paired_device_table
from .multi_brain import SubscriptionQuotaPacer
from .native import native_html_to_pdf, native_seal, native_stt, native_tts
from .recipe import (
    PINNABLE_RECIPE_PATHS,
    build_interactive_board_spec,
    run_schedule_tuition_recipe,
)
from .search import build_index_tokens, search_blocks
from .voice_messenger import KordelVoiceMessengerRelay, VoiceMessengerRefusal
from .workshop import KordelCodingWorkshop

MARU_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "media-src 'self' blob:; "
    "frame-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)


def _safe_filename(name: str, fallback: str = "sallim_export") -> str:
    cleaned = re.sub(r"[^0-9A-Za-z가-힣._ -]+", "_", (name or "").strip()).strip(" .")
    return cleaned[:80] or fallback


def _build_dynamic_lens_spec(ledger: Ledger, matter_id: str, artifact_id: str | None = None) -> dict[str, Any]:
    """현재 건의 lens_spec 아티팩트나 사실/지문 블록에 맞춰 동적으로 인터랙티브 보드 스펙을 생성한다."""
    with ledger.connect() as conn:
        if artifact_id:
            row = conn.execute(
                "SELECT * FROM artifact WHERE id = ? AND matter_id = ?", (artifact_id, matter_id)
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM artifact WHERE matter_id = ? AND kind = 'lens_spec' ORDER BY updated_at DESC LIMIT 1",
                (matter_id,),
            ).fetchone()
        if row and row["content"]:
            try:
                spec = json.loads(row["content"])
                if isinstance(spec, dict) and "inputs" in spec and "board" in spec:
                    check_no_literal_digits(spec)
                    return spec
            except Exception:
                pass

    matter = ledger.get_matter(matter_id, include_locked=True)
    title = f"{matter['title']} 진행 순서 보드" if matter else "진행 순서 & 시간 배분 보드"

    facts = ledger.list_facts(matter_id, include_locked=False)
    budget_won = 2480000
    for f in facts:
        k = (f.get("key") or "") + " " + (f.get("anchor") or "")
        if any(tok in k for tok in ("예산", "경비", "정산", "금액")):
            digits = re.sub(r"[^0-9]", "", str(f.get("value") or ""))
            if digits:
                budget_won = int(digits)
                break

    spec = build_interactive_board_spec(title=title, budget_won=budget_won)

    # 현재 건에 색인된 문단 블록이 4개 이상이면 동적 문장으로 보드 구성 (표/셀 행보다 문단 블록 우선)
    with ledger.connect() as conn:
        blocks = conn.execute(
            """
            SELECT b.text, bl.path FROM block b JOIN blob bl ON bl.id = b.blob_id
            WHERE b.matter_id = ? AND bl.path NOT LIKE 'demo://%' AND length(b.text) >= 24
            ORDER BY CASE WHEN b.kind NOT IN ('head', 'row', 'table', 'xlsx_cell', 'cell') THEN 0 ELSE 1 END,
                     b.id ASC
            LIMIT 16
            """,
            (matter_id,),
        ).fetchall()
    sentences: list[str] = []
    for b in blocks:
        for seg in re.split(r"(?<=[.!?다요])\s+", str(b["text"]).strip()):
            seg = seg.strip()
            if len(seg) >= 18:
                sentences.append(seg[:180])
            if len(sentences) >= 4:
                break
        if len(sentences) >= 4:
            break

    if len(sentences) >= 4:
        cues = ["", "앞 문장 연결", "예를 들어", "이 결과"]
        spec["inputs"]["문장"] = [
            {
                "id": f"s{i+1}",
                "글": sentences[i],
                "말": cues[i],
                "초": 45 + i * 10,
                "가리킴": None if i == 0 else f"s{i}",
            }
            for i in range(4)
        ]
        spec["inputs"]["순서"] = ["s3", "s1", "s4", "s2"]
        spec["teacher_only"] = {"정답": ["s1", "s2", "s3", "s4"]}
    return spec


def _strip_hwpx_unsafe_glyphs(text: str) -> str:
    return re.sub(r"[\U0001F000-\U0001FAFF\u200d\ufe0f]", "", text)


def _line_to_provenance_runs(line: str, verified_facts: list[dict[str, Any]]) -> list[Any]:
    """문장 한 줄에서 검증 사실 값에는 fact:<id> 출처를, 나머지 숫자 포함 안내문에는 label을 부착한다."""
    clean = _strip_hwpx_unsafe_glyphs(line)
    if not clean:
        return []
    runs: list[Any] = []
    pos = 0
    n = len(clean)
    buf_start = 0

    def _flush_plain(seg: str) -> None:
        if not seg:
            return
        if re.search(r"[0-9\uFF10-\uFF19]", seg):
            runs.append({"v": seg, "from": "label"})
        else:
            runs.append(seg)

    while pos < n:
        matched: dict[str, Any] | None = None
        for f in verified_facts:
            val = str(f["value"])
            if val and clean.startswith(val, pos):
                matched = f
                break
        if matched is not None:
            _flush_plain(clean[buf_start:pos])
            runs.append({"v": str(matched["value"]), "from": str(matched["id"])})
            pos += len(str(matched["value"]))
            buf_start = pos
        else:
            pos += 1
    _flush_plain(clean[buf_start:])
    return runs


def build_m4_blocks_from_matter(
    ledger: Ledger,
    matter_id: str,
    *,
    target_type: str = "view",
    target_id: str | None = None,
    title: str = "살림 문서",
) -> list[dict[str, Any]]:
    """건(matter)의 발행 화면·구조화 표·검증 사실을 M4 숫자 출처 헌법 준수 blocks 명세로 조립한다."""
    clean_title = _strip_hwpx_unsafe_glyphs(title or f"살림_{matter_id}")
    blocks: list[dict[str, Any]] = [
        {"t": "heading", "level": 1, "runs": [{"v": clean_title, "from": "label"}]},
    ]

    all_facts = ledger.list_facts(matter_id, include_locked=False)
    verified_facts = sorted(
        [
            f
            for f in all_facts
            if int(f.get("grade", 0)) >= 2
            and not f.get("encrypted")
            and str(f.get("id") or "").startswith("fact:")
            and str(f.get("value") or "").strip()
        ],
        key=lambda x: len(str(x["value"])),
        reverse=True,
    )

    body_text = ""
    table_spec: dict[str, Any] | None = None
    with ledger.connect() as conn:
        if target_id:
            art = conn.execute("SELECT * FROM artifact WHERE id = ? AND matter_id = ?", (target_id, matter_id)).fetchone()
            if art:
                body_text = art["content"] or ""
                if art["kind"] == "table":
                    try:
                        table_spec = json.loads(body_text)
                    except Exception:
                        table_spec = None
        if not body_text and target_type != "table":
            v = conn.execute(
                "SELECT rendered FROM view_artifact WHERE matter_id = ? ORDER BY created_at DESC, input_gen DESC LIMIT 1",
                (matter_id,),
            ).fetchone()
            if v:
                body_text = str(v["rendered"] or "")

    if table_spec and table_spec.get("columns"):
        cols = [
            {"title": _strip_hwpx_unsafe_glyphs(str(c)), "type": "text", "width": 16, "role": "label"}
            for c in table_spec["columns"]
        ]
        cols.append({"title": "출처", "type": "text", "width": 16, "role": "label"})
        trows = []
        for r in table_spec.get("rows", []):
            cells = [_strip_hwpx_unsafe_glyphs(str(c)) for c in r.get("cells", [])]
            while len(cells) < len(table_spec["columns"]):
                cells.append("")
            cells.append(_strip_hwpx_unsafe_glyphs(str(r.get("anchor") or "-")))
            trows.append(cells)
        if trows:
            blocks.append({"t": "table", "id": "표", "sheet": "표", "columns": cols, "rows": trows})
    elif body_text:
        for ln in body_text.splitlines():
            ln_s = ln.strip()
            if not ln_s:
                continue
            runs = _line_to_provenance_runs(ln_s, verified_facts)
            if runs:
                blocks.append({"t": "para", "runs": runs})

    if verified_facts:
        blocks.append({"t": "heading", "level": 2, "runs": ["검증 사실 및 출처"]})
        fact_rows = [
            [
                _strip_hwpx_unsafe_glyphs(str(f["key"])),
                {"v": _strip_hwpx_unsafe_glyphs(str(f["value"])), "from": str(f["id"])},
                _strip_hwpx_unsafe_glyphs(str(f["anchor"])),
                _strip_hwpx_unsafe_glyphs(str(f.get("checked_at") or "-")),
            ]
            for f in sorted(verified_facts, key=lambda x: str(x["anchor"]))
        ]
        blocks.append(
            {
                "t": "table",
                "id": "사실목록",
                "sheet": "사실목록",
                "columns": [
                    {"title": "항목", "type": "text", "width": 14, "role": "label"},
                    {"title": "내용", "type": "text", "width": 26},
                    {"title": "출처", "type": "text", "width": 18, "role": "label"},
                    {"title": "확인시각", "type": "text", "width": 20, "role": "label"},
                ],
                "rows": fact_rows,
            }
        )
    elif len(blocks) == 1:
        blocks.append({"t": "para", "runs": ["(등록된 내용이 없습니다)"]})

    return blocks


def _export_fallback(
    ledger: Ledger,
    *,
    matter_id: str,
    target_type: str,
    target_id: str | None,
    title: str,
    blocks: list[dict[str, Any]] | None,
    formats: list[str],
    out_dir: Path,
    occ: str,
) -> dict[str, Any]:
    """stage2-core M4 exporter 미설치 또는 lens/단일 출고용 안전 출고 헬퍼."""
    out_dir.mkdir(parents=True, exist_ok=True)
    base_name = _safe_filename(title or f"sallim_{matter_id}")
    files_out: list[dict[str, Any]] = []
    warnings: list[str] = []

    if target_type in ("lens_teacher", "lens_student", "lens_author", "lens_reader"):
        spec = _build_dynamic_lens_spec(ledger, matter_id, target_id)
        is_shared = target_type in ("lens_student", "lens_reader")
        if is_shared:
            spec = make_student_spec(spec)
        html_doc = render_lens_html(spec)
        suffix = "공유용" if is_shared else "작성자용"
        out_path = out_dir / f"{base_name}_{suffix}_보드.html"
        out_path.write_text(html_doc, encoding="utf-8")
        raw = out_path.read_bytes()
        files_out.append(
            {
                "format": "html",
                "path": str(out_path.resolve()),
                "size": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "verdict": "pass",
            }
        )
        return {"ok": True, "export_id": f"exp:{secrets.token_hex(5)}", "files": files_out, "warnings": warnings}

    # 본문/표 내용 수집
    body_text = ""
    table_spec: dict[str, Any] | None = None
    with ledger.connect() as conn:
        if target_id:
            art = conn.execute("SELECT * FROM artifact WHERE id = ?", (target_id,)).fetchone()
            if art:
                title = title or art["title"]
                body_text = art["content"] or ""
                if art["kind"] == "table":
                    try:
                        table_spec = json.loads(body_text)
                    except Exception:
                        table_spec = None
        if not body_text:
            v = conn.execute(
                "SELECT * FROM view_artifact WHERE matter_id = ? ORDER BY created_at DESC, input_gen DESC LIMIT 1",
                (matter_id,),
            ).fetchone()
            if v:
                body_text = v["rendered"]
    if blocks and not body_text:
        body_text = "\n\n".join(str(b.get("text") or b.get("content") or "") for b in blocks)
    if not body_text:
        facts = ledger.list_facts(matter_id, include_locked=False)
        body_text = "\n".join(f"- {f['key']}: {f['value']} ({f['anchor']})" for f in facts) or "(내용 없음)"

    html_content = _build_printable_html(title or "살림 문서", body_text, table_spec)
    html_path_cache: Path | None = None

    for fmt in formats:
        fmt_l = fmt.lower().strip()
        if fmt_l == "html":
            p = out_dir / f"{base_name}.html"
            p.write_text(html_content, encoding="utf-8")
            html_path_cache = p
            raw = p.read_bytes()
            files_out.append(
                {"format": "html", "path": str(p.resolve()), "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "verdict": "pass"}
            )
        elif fmt_l == "md":
            p = out_dir / f"{base_name}.md"
            md_lines = [f"# {title or '살림 문서'}", ""]
            if table_spec and table_spec.get("columns"):
                cols = table_spec["columns"]
                md_lines.append("| " + " | ".join(str(c) for c in cols) + " |")
                md_lines.append("| " + " | ".join("---" for _ in cols) + " |")
                for r in table_spec.get("rows", []):
                    md_lines.append("| " + " | ".join(str(c) for c in r.get("cells", [])) + " |")
            else:
                md_lines.append(body_text)
            p.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
            raw = p.read_bytes()
            files_out.append(
                {"format": "md", "path": str(p.resolve()), "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "verdict": "pass"}
            )
        elif fmt_l == "csv":
            p = out_dir / f"{base_name}.csv"
            buf = io.StringIO()
            writer = csv.writer(buf)
            if table_spec and table_spec.get("columns"):
                writer.writerow(list(table_spec["columns"]) + ["출처"])
                for r in table_spec.get("rows", []):
                    writer.writerow(list(r.get("cells", [])) + [r.get("anchor", "")])
            else:
                writer.writerow(["항목", "값", "출처", "확인시각"])
                for f in ledger.list_facts(matter_id, include_locked=False):
                    writer.writerow([f["key"], f["value"], f["anchor"], f.get("checked_at") or ""])
            p.write_text("\ufeff" + buf.getvalue(), encoding="utf-8")
            raw = p.read_bytes()
            files_out.append(
                {"format": "csv", "path": str(p.resolve()), "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "verdict": "pass"}
            )
        elif fmt_l == "pdf":
            p = out_dir / f"{base_name}.pdf"
            tmp_html: Path | None = None
            try:
                if html_path_cache is None:
                    with tempfile.NamedTemporaryFile("w", suffix=".html", encoding="utf-8", delete=False) as tf:
                        tf.write(html_content)
                        tmp_html = Path(tf.name)
                    src_html = tmp_html
                else:
                    src_html = html_path_cache
                res = native_html_to_pdf(src_html, p)
                if res.get("ok") and p.exists():
                    raw = p.read_bytes()
                    files_out.append(
                        {
                            "format": "pdf",
                            "path": str(p.resolve()),
                            "size": len(raw),
                            "pages": res.get("pages", 1),
                            "sha256": hashlib.sha256(raw).hexdigest(),
                            "verdict": "pass",
                        }
                    )
                else:
                    warnings.append(f"pdf_failed:{res.get('error')}")
            finally:
                if tmp_html is not None:
                    try:
                        tmp_html.unlink()
                    except OSError:
                        pass
        else:
            warnings.append(f"unsupported_fallback_format:{fmt_l}")

    return {
        "ok": len(files_out) > 0,
        "export_id": f"exp:{secrets.token_hex(5)}",
        "files": files_out,
        "warnings": warnings,
    }


def _build_printable_html(title: str, body_text: str, table_spec: dict[str, Any] | None = None) -> str:
    safe_title = html.escape(title)
    if table_spec and table_spec.get("columns"):
        cols = "".join(f"<th>{html.escape(str(c))}</th>" for c in table_spec["columns"])
        rows_html = []
        for r in table_spec.get("rows", []):
            tds = "".join(f"<td>{html.escape(str(c))}</td>" for c in r.get("cells", []))
            anchor = html.escape(str(r.get("anchor") or ""))
            rows_html.append(f"<tr>{tds}<td>{anchor}</td></tr>")
        body_block = f"<table><thead><tr>{cols}<th>출처</th></tr></thead><tbody>{''.join(rows_html)}</tbody></table>"
    else:
        body_block = f"<pre>{html.escape(body_text)}</pre>"
    return f"""<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<title>{safe_title}</title>
<style>
@page{{size:A4;margin:18mm}}
body{{font-family:Arial,'Apple SD Gothic Neo','Noto Sans KR',sans-serif;color:#09090B;background:#FFFFFF;line-height:1.65;margin:0;padding:16px}}
h1{{font-size:20px;border-bottom:2px solid #09090B;padding-bottom:8px;margin:0 0 14px}}
pre{{white-space:pre-wrap;font-family:inherit;background:#FAFAFA;padding:14px;border-radius:10px;border:1px solid #E4E4E7}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{border:1px solid #E4E4E7;padding:8px 10px;text-align:left}}
th{{background:#F4F4F5}}
.foot{{margin-top:18px;font-size:11px;color:#71717A}}
</style>
</head>
<body>
<h1>{safe_title}</h1>
{body_block}
<div class="foot">Kordel 출고 문서 · 생성 시각 {html.escape(now_iso())}</div>
</body>
</html>"""


def _render_maru_html(csrf_token: str, default_matter: str) -> str:
    safe_csrf = json.dumps(csrf_token)
    safe_matter = json.dumps(default_matter)
    tpl = Path(__file__).with_name("maru_ui.html").read_text(encoding="utf-8")
    return tpl.replace("__CSRF__", safe_csrf).replace("__DEFAULT_MATTER__", safe_matter)


def seed_maru_demo(ledger: Ledger, matter_id: str = "m:default", *, force: bool = False) -> dict[str, Any]:
    """빈 장부(또는 force=True)일 때 범용 일상·업무 샘플(리스본 출장 및 분기 정산)을 시드한다."""
    existing_matter = ledger.get_matter(matter_id, include_locked=True)
    if existing_matter is not None and not force:
        with ledger.connect() as conn:
            has_facts = conn.execute("SELECT 1 FROM fact WHERE matter_id = ? LIMIT 1", (matter_id,)).fetchone()
            has_views = conn.execute("SELECT 1 FROM view_artifact WHERE matter_id = ? LIMIT 1", (matter_id,)).fetchone()
            has_blocks = conn.execute("SELECT 1 FROM block WHERE matter_id = ? LIMIT 1", (matter_id,)).fetchone()
            has_arts = conn.execute("SELECT 1 FROM artifact WHERE matter_id = ? LIMIT 1", (matter_id,)).fetchone()
        if has_facts or has_views or has_blocks or has_arts:
            return {"seeded": False, "matter_id": matter_id, "reason": "already_populated"}

    if existing_matter is None or existing_matter.get("title") in ("", "내 살림", matter_id):
        ledger.create_matter(matter_id, "리스본 출장 및 분기 정산")

    chk = now_iso()
    now = now_ts()

    demo_docs = [
        (
            "demo://리스본_출장_경비정산.xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            [
                ("cell", "일정!A2", "출장 제목: 리스본 출장 및 분기 정산"),
                ("cell", "일정!B2", "출발 일시: 2027년 1월 9일 오전 10시 30분 (KE921)"),
                ("cell", "일정!C2", "숙소 위치: 바이샤 부티크 호텔 리스본"),
                ("cell", "정산!C2", "예산 합계: 2,480,000원 (항공·숙박·식비 포함)"),
            ],
        ),
        (
            "demo://리스본_출장_안내_및_여행자보험.md",
            "text/markdown",
            [
                ("paragraph", "안내문 1문단", "리스본 출장 항공편은 인천공항 제2터미널에서 오전 10시 30분에 출발하며, 체크인은 바이샤 부티크 호텔에서 진행됩니다."),
                ("paragraph", "안내문 2문단", "해외 출장 여행자 보험 가입이 완료되었으며, 보험 증권 PDF는 경비 정산 폴더에서 바로 확인할 수 있습니다."),
            ],
        ),
    ]

    blob_ids: dict[str, str] = {}
    for doc_path, mime, blocks in demo_docs:
        joined = "\n".join(text for _, _, text in blocks)
        sha = hashlib.sha256(joined.encode("utf-8")).hexdigest()
        nhash = normalize_text_hash(joined)
        blob_id = ledger.register_blob(
            matter_id=matter_id,
            path=doc_path,
            sha256_hex=sha,
            size=len(joined.encode("utf-8")),
            mtime=now,
            mime=mime,
            norm_hash=nhash,
            store="ref",
        )
        blob_ids[doc_path] = blob_id
        with ledger.connect() as conn:
            old_ids = [r[0] for r in conn.execute("SELECT id FROM block WHERE blob_id = ?", (blob_id,)).fetchall()]
            for oid in old_ids:
                conn.execute("DELETE FROM block_fts WHERE rowid = ?", (oid,))
            conn.execute("DELETE FROM block WHERE blob_id = ?", (blob_id,))
            for ord_idx, (kind, anchor, text) in enumerate(blocks):
                cur = conn.execute(
                    "INSERT INTO block(matter_id, blob_id, ord, kind, anchor, text, dek_id) VALUES (?, ?, ?, ?, ?, ?, NULL)",
                    (matter_id, blob_id, ord_idx, kind, anchor, text),
                )
                conn.execute(
                    "INSERT INTO block_fts(rowid, tokens) VALUES (?, ?)",
                    (int(cur.lastrowid), build_index_tokens(text)),
                )
            conn.commit()

    xlsx_blob = blob_ids["demo://리스본_출장_경비정산.xlsx"]
    md_blob = blob_ids["demo://리스본_출장_안내_및_여행자보험.md"]
    f_title = ledger.add_fact(
        matter_id, "일정제목", "리스본 출장 및 분기 정산", grade=3, source_blob_id=xlsx_blob, anchor="일정!A2", checked_at=chk, actor="maker", fact_id=f"fact:demo:{matter_id}:title"
    )
    f_time = ledger.add_fact(
        matter_id, "일정시각", "1월 9일 오전 10:30 (KE921)", grade=3, source_blob_id=xlsx_blob, anchor="일정!B2", checked_at=chk, actor="maker", fact_id=f"fact:demo:{matter_id}:time"
    )
    f_place = ledger.add_fact(
        matter_id, "장소", "바이샤 부티크 호텔 리스본", grade=3, source_blob_id=xlsx_blob, anchor="일정!C2", checked_at=chk, actor="maker", fact_id=f"fact:demo:{matter_id}:place"
    )
    f_budget = ledger.add_fact(
        matter_id, "예산", "2,480,000원", grade=3, source_blob_id=xlsx_blob, anchor="정산!C2", checked_at=chk, actor="maker", fact_id=f"fact:demo:{matter_id}:budget"
    )
    ledger.add_fact(
        matter_id, "보험안내", "해외 출장 여행자 보험 가입 완료", grade=3, source_blob_id=md_blob, anchor="안내문 2문단", checked_at=chk, actor="maker", fact_id=f"fact:demo:{matter_id}:ins"
    )

    ledger.upsert_artifact(
        f"art:owner:{matter_id}",
        matter_id,
        "출장 체크리스트",
        kind="card",
        placed_by="owner",
        slot_pos=0,
        pinned=True,
        content="리스본 항공권(KE921) · 바이샤 부티크 호텔 · 법인카드 영수증 정리\n직접 고정해 둔 메모는 AI가 임의로 수정하거나 옮길 수 없습니다.",
        checked_at=chk,
        actor="owner",
    )

    recipe_res = run_schedule_tuition_recipe(ledger, matter_id=matter_id, occ="2027-01-09")

    with ledger.connect() as conn:
        has_eff = conn.execute("SELECT 1 FROM effect WHERE matter_id = ? LIMIT 1", (matter_id,)).fetchone()
    if has_eff is None:
        ledger.add_contact("p:demo_colleague", "박지훈", "메신저", "010-0000-1234", status="verified", integ=3, alias="프로덕트 팀")
        env_id = ledger.create_envelope(matter_id, ["sms.send"], ["p:demo_colleague"], ["일정시각", "장소", "예산"])
        ledger.propose_effect(
            matter_id=matter_id,
            contact_id="p:demo_colleague",
            envelope_id=env_id,
            verb="sms.send",
            cls="R2",
            occ="2027-01-09",
            purpose="리스본 출장 일정 및 정산 공유",
            body=recipe_res["rendered"],
            fact_refs=[f_title, f_time, f_place, f_budget],
            carried=[
                {"ref": "일정시각", "kind": "시각", "integ": 3, "value": "1월 9일 오전 10:30 (KE921)"},
                {"ref": "장소", "kind": "장소", "integ": 3, "value": "바이샤 부티크 호텔 리스본"},
                {"ref": "예산", "kind": "금액", "integ": 3, "value": "2,480,000원"},
            ],
            actor="steward",
        )

    return {"seeded": True, "matter_id": matter_id, "view_id": recipe_res["view_id"]}


class MaruServer:
    """127.0.0.1 전용 마루 v2 로컬 서버 (비동기 두뇌 SSE · 음성 · 색인 · 출고 · M3 모바일 제어)."""

    def __init__(
        self,
        ledger: Ledger,
        *,
        matter_id: str = "m:default",
        port: int = 0,
        mobile_bind_host: str = "0.0.0.0",
        mobile_port: int = 0,
        center: BrainCenter | None = None,
        voice_channel: Any = None,
        workshop: KordelCodingWorkshop | None = None,
        voice_messenger: KordelVoiceMessengerRelay | None = None,
    ) -> None:
        self.ledger = ledger
        self.matter_id = matter_id
        self.center = center or BrainCenter()
        self.pacer = SubscriptionQuotaPacer(ledger)
        self.lounge = KordelMediaLounge(ledger)
        self.voice_channel = voice_channel
        self._workshop = workshop
        self.voice_messenger = voice_messenger or KordelVoiceMessengerRelay(
            self.ledger.db_path.parent / "phase5_voice_messenger",
            ledger=self.ledger,
        )
        self.messenger = KordelMessengerHub(
            self.ledger,
            voice_messenger=self.voice_messenger,
        )
        self.session_token = secrets.token_urlsafe(32)
        self.csrf_token = secrets.token_urlsafe(24)
        self.port = port
        self.jobs = BrainJobManager(ledger, router=lambda: self.center.router(ledger))
        ensure_paired_device_table(ledger)
        self._ensure_room_meta_table()

        self.mobile = MobileCompanionServer(
            ledger,
            self.jobs,
            matter_id=matter_id,
            bind_host=mobile_bind_host,
            port=mobile_port,
            voice_channel=voice_channel,
            voice_messenger=self.voice_messenger,
        )
        self._recent_exports: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def get_workshop(self) -> KordelCodingWorkshop:
        if self._workshop is None:
            root = self.ledger.db_path.parent / "phase3_state" / "workshop"
            self._workshop = KordelCodingWorkshop(
                root,
                worktrees_root=root / "worktrees",
            )
        return self._workshop

    def _ensure_room_meta_table(self) -> None:
        with self.ledger.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS room_meta (
                    matter_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL DEFAULT 'group',
                    participants_json TEXT NOT NULL DEFAULT '["claude","gpt","gemini","grok"]',
                    subtitle TEXT NOT NULL DEFAULT '',
                    updated_at INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            cols = {r[1] for r in conn.execute("PRAGMA table_info(room_meta)").fetchall()}
            if "subtitle" not in cols:
                conn.execute("ALTER TABLE room_meta ADD COLUMN subtitle TEXT NOT NULL DEFAULT ''")
            conn.commit()

    def upsert_room_meta(
        self,
        matter_id: str,
        *,
        kind: str = "group",
        participants: list[str] | None = None,
        subtitle: str = "",
    ) -> dict[str, Any]:
        clean_kind = "direct" if kind == "direct" else "group"
        valid = ("claude", "gpt", "gemini", "grok")
        parts = [p for p in (participants or ["claude", "gpt", "gemini", "grok"]) if p in valid]
        if not parts:
            parts = ["claude"]
        clean_sub = (subtitle or "").strip()
        now = now_ts()
        with self.ledger.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO room_meta(matter_id, kind, participants_json, subtitle, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (matter_id, clean_kind, json.dumps(parts), clean_sub, now),
            )
            conn.commit()
        return {"matter_id": matter_id, "kind": clean_kind, "participants": parts, "subtitle": clean_sub}

    def list_rooms(self, matters: list[dict[str, Any]]) -> list[dict[str, Any]]:
        with self.ledger.connect() as conn:
            rows = {r["matter_id"]: dict(r) for r in conn.execute("SELECT * FROM room_meta").fetchall()}
        label_map = {"claude": "Claude", "gpt": "ChatGPT", "gemini": "Gemini", "grok": "Grok"}
        out: list[dict[str, Any]] = []
        for idx, m in enumerate(matters):
            if m.get("locked"):
                continue
            mid = m["id"]
            rm = rows.get(mid)
            if rm is not None:
                kind = rm["kind"]
                parts = json.loads(rm["participants_json"] or '["claude","gpt","gemini","grok"]')
                subtitle = (rm.get("subtitle") or "").strip()
            else:
                kind = "direct" if mid in ("m:assistant", "m:today") else "group"
                parts = ["claude"] if kind == "direct" else (["claude", "gpt", "gemini"] if idx == 0 else ["claude", "gpt"])
                subtitle = ""
            if not subtitle:
                if m.get("hush"):
                    subtitle = "맥 내장 AI 전용 · 비밀 서랍"
                elif kind == "direct" or len(parts) <= 1:
                    subtitle = "코델 단독"
                else:
                    subtitle = " · ".join(label_map.get(p, p) for p in parts) + " 합동"
            out.append(
                {
                    "id": mid,
                    "title": m.get("title") or mid,
                    "kind": kind,
                    "hush": bool(m.get("hush")),
                    "participants": parts,
                    "member_count": len(parts),
                    "subtitle": subtitle,
                }
            )
        return out

    def multi_brain_status(self) -> dict[str, Any]:
        bview = self.center.view(budget=0.15)
        subs_by_key = {str(s.get("pacing_key") or s.get("id")): s for s in (bview.get("subscriptions") or [])}
        pacer_states = self.pacer.list_states()
        all_cards = {c["id"]: c for g in (bview.get("groups") or []) for c in (g.get("cards") or [])}
        apple_ready = bool((all_cards.get("apple") or {}).get("ready"))
        local_ready = bool((all_cards.get("local") or {}).get("ready"))

        specs = (
            ("claude", "Claude", "구독", "Anthropic", "opus", False),
            ("gpt", "ChatGPT", "ChatGPT", "OpenAI", "gpt", True),
            ("gemini", "Gemini", "Google AI", "Google AI", "pro", True),
            ("grok", "Grok", "SuperGrok", "xAI", "grok-4", True),
        )
        agents: list[dict[str, Any]] = []
        for key, name, short_badge, vendor, model_tag, has_5h in specs:
            sub = subs_by_key.get(key) or {}
            pst = pacer_states.get(key) or {}
            agents.append(
                {
                    "id": key,
                    "name": name,
                    "badge": short_badge,
                    "vendor": vendor,
                    "model_tag": model_tag,
                    "connected": bool(sub.get("connected")),
                    "has_5h": has_5h,
                    "used_5h_pct": round(float(pst.get("used_5h_pct", 0.0)), 1),
                    "used_week_pct": round(float(pst.get("used_week_pct", 100.0 - float(pst.get("remaining_pct", 85.0)))), 1),
                    "remaining_pct": round(float(pst.get("remaining_pct", 85.0)), 1),
                    "reset_in_days": round(float(pst.get("reset_in_days", 3.0)), 1),
                    "pacing_score": round(float(pst.get("pacing_score", 25.0)), 2),
                    "in_cooldown": bool(pst.get("in_cooldown")),
                }
            )
        return {
            "ok": True,
            "agents": agents,
            "local_brain": {
                "id": "local",
                "name": "로컬 두뇌",
                "badge": "이 맥 내장",
                "connected": apple_ready or local_ready,
                "mode": "온디바이스",
            },
            "pacing": pacer_states,
        }

    @property
    def actual_port(self) -> int:
        assert self._httpd is not None
        return int(self._httpd.server_address[1])

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.actual_port}/?token={self.session_token}"

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.actual_port}"

    def _build_handler(self):
        server_ref = self

        class MaruHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_headers(
                self,
                code: int,
                content_type: str,
                *,
                extra: dict[str, str] | None = None,
                content_length: int | None = None,
            ) -> None:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Security-Policy", MARU_CSP)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Cache-Control", "no-store")
                if content_length is not None:
                    self.send_header("Content-Length", str(content_length))
                # CORS 헤더 절대 미노출
                if extra:
                    for k, v in extra.items():
                        self.send_header(k, v)
                self.end_headers()

            def _send_json(self, code: int, payload: dict[str, Any], *, extra: dict[str, str] | None = None) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self._send_headers(code, "application/json; charset=utf-8", extra=extra, content_length=len(body))
                self.wfile.write(body)

            def _extract_cookie_token(self) -> str:
                raw = self.headers.get("Cookie", "")
                for part in raw.split(";"):
                    k, _, v = part.strip().partition("=")
                    if k == "sallim_session":
                        return v
                return ""

            def _auth_method(self, query_params: dict[str, list[str]], *, allow_query: bool) -> str | None:
                expected = server_ref.session_token
                hdr_tok = self.headers.get("X-Kordel-Token") or self.headers.get("X-Sallim-Token", "")
                if hdr_tok and hmac.compare_digest(hdr_tok, expected):
                    return "header"
                cookie_tok = self._extract_cookie_token()
                if cookie_tok and hmac.compare_digest(cookie_tok, expected):
                    return "cookie"
                if allow_query:
                    q_tok = (query_params.get("token") or [""])[0]
                    if q_tok and hmac.compare_digest(q_tok, expected):
                        return "query"
                return None

            def _check_origin(self) -> bool:
                origin = self.headers.get("Origin")
                if not origin:
                    return True
                return origin == server_ref.base_url

            def _read_body_bytes(self, max_bytes: int = 16_000_000) -> bytes:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0:
                    return b""
                return self.rfile.read(min(length, max_bytes))

            def _read_json_body(self) -> dict[str, Any]:
                raw = self._read_body_bytes(4_000_000)
                if not raw:
                    return {}
                return json.loads(raw.decode("utf-8"))

            def do_OPTIONS(self) -> None:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "cors_forbidden"})

            def do_GET(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                path = parsed.path

                auth = self._auth_method(qs, allow_query=True)
                if auth is None:
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "세션 토큰이 없거나 유효하지 않습니다"})
                    return

                cookie_hdr = {"Set-Cookie": f"sallim_session={server_ref.session_token}; HttpOnly; SameSite=Strict; Path=/"}

                # 최초 GET /?token=... 진입 시 HttpOnly 쿠키 세팅 후 303 / 리다이렉트로 주소창에서 토큰 제거!
                if path == "/" and "token" in qs and auth == "query":
                    tab_q = (qs.get("tab") or [""])[0]
                    loc = f"/#{tab_q}" if tab_q in ("sheet", "board", "oneline") else "/"
                    self._send_headers(
                        HTTPStatus.SEE_OTHER,
                        "text/plain; charset=utf-8",
                        extra={**cookie_hdr, "Location": loc},
                        content_length=0,
                    )
                    return

                if path == "/":
                    html_doc = _render_maru_html(server_ref.csrf_token, server_ref.matter_id).encode("utf-8")
                    self._send_headers(HTTPStatus.OK, "text/html; charset=utf-8", extra=cookie_hdr, content_length=len(html_doc))
                    self.wfile.write(html_doc)
                    return

                if path == "/brains":
                    page = server_ref.center.page(server_ref.csrf_token)
                    self._send_headers(HTTPStatus.OK, "text/html; charset=utf-8", extra=cookie_hdr, content_length=len(page))
                    self.wfile.write(page)
                    return

                if path == "/api/brains":
                    self._send_json(HTTPStatus.OK, server_ref.center.view())
                    return

                if path == "/lounge":
                    page = (
                        Path(__file__)
                        .with_name("lounge_ui.html")
                        .read_text(encoding="utf-8")
                        .replace("__CSRF__", json.dumps(server_ref.csrf_token))
                        .encode("utf-8")
                    )
                    lounge_csp = (
                        "default-src 'self'; "
                        "script-src 'self' 'unsafe-inline'; "
                        "style-src 'self' 'unsafe-inline'; "
                        "img-src 'self' data: https:; "
                        "frame-src https://www.youtube-nocookie.com; "
                        "frame-ancestors 'none'; base-uri 'none'"
                    )
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Security-Policy", lounge_csp)
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("X-Frame-Options", "DENY")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Set-Cookie", cookie_hdr["Set-Cookie"])
                    self.send_header("Content-Length", str(len(page)))
                    self.end_headers()
                    self.wfile.write(page)
                    return

                if path in ("/api/lounge", "/api/lounge/feed"):
                    cat = (qs.get("category") or ["all"])[0]
                    max_fy = int((qs.get("max_for_you") or ["5"])[0] or "5")
                    lang_q = (qs.get("lang") or ["auto"])[0]
                    accept_lang = str(self.headers.get("Accept-Language") or "")
                    self._send_json(
                        HTTPStatus.OK,
                        server_ref.lounge.get_digest(
                            category=cat,
                            max_for_you=max_fy,
                            lang=lang_q,
                            accept_language=accept_lang,
                        ),
                    )
                    return

                if path.startswith("/api/lounge/thumb/"):
                    raw_tid = path[len("/api/lounge/thumb/") :]
                    svg = server_ref.lounge.render_thumbnail_svg_by_id(raw_tid).encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "image/svg+xml; charset=utf-8")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(svg)))
                    self.end_headers()
                    self.wfile.write(svg)
                    return

                if path.startswith("/api/lounge/view/"):
                    raw_vid = urllib.parse.unquote(path[len("/api/lounge/view/") :])
                    live_flag = (qs.get("live") or ["0"])[0] == "1"
                    lang_q = (qs.get("lang") or ["auto"])[0]
                    accept_lang = str(self.headers.get("Accept-Language") or "")
                    res_v = server_ref.lounge.get_clean_viewer(
                        raw_vid,
                        live_fetch=live_flag,
                        lang=lang_q,
                        accept_language=accept_lang,
                    )
                    status_v = HTTPStatus.OK if res_v.get("ok") else HTTPStatus.NOT_FOUND
                    self._send_json(status_v, res_v)
                    return

                if path == "/api/lounge/clean-filter":
                    from .lounge import get_clean_browser_bundle

                    target_u = (qs.get("url") or [""])[0]
                    self._send_json(HTTPStatus.OK, get_clean_browser_bundle(target_u))
                    return

                if path == "/messages":
                    page = (
                        Path(__file__)
                        .with_name("messenger_ui.html")
                        .read_text(encoding="utf-8")
                        .replace("__CSRF__", json.dumps(server_ref.csrf_token))
                        .encode("utf-8")
                    )
                    msg_csp = (
                        "default-src 'self'; "
                        "script-src 'self' 'unsafe-inline'; "
                        "style-src 'self' 'unsafe-inline'; "
                        "img-src 'self' data:; "
                        "frame-ancestors 'none'; base-uri 'none'"
                    )
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Security-Policy", msg_csp)
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("X-Frame-Options", "DENY")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Set-Cookie", cookie_hdr["Set-Cookie"])
                    self.send_header("Content-Length", str(len(page)))
                    self.end_headers()
                    self.wfile.write(page)
                    return

                if path == "/api/messages":
                    flt = (qs.get("filter") or ["all"])[0]
                    lang_q = (qs.get("lang") or ["auto"])[0]
                    tid_q = (qs.get("thread_id") or [""])[0]
                    accept_lang = str(self.headers.get("Accept-Language") or "")
                    self._send_json(
                        HTTPStatus.OK,
                        server_ref.messenger.list_inbox(
                            filter_key=flt,
                            lang=lang_q,
                            accept_language=accept_lang,
                            active_thread_id=tid_q,
                        ),
                    )
                    return

                if path == "/api/messages/status":
                    self._send_json(HTTPStatus.OK, server_ref.messenger.status())
                    return

                if path == "/api/messages/auto-reply":
                    tid_q = (qs.get("thread_id") or [""])[0]
                    res_ar = server_ref.messenger.get_auto_reply(thread_id=tid_q)
                    self._send_json(HTTPStatus.OK if res_ar.get("ok") else HTTPStatus.NOT_FOUND, res_ar)
                    return

                if path.startswith("/api/messages/thread/"):
                    tid = urllib.parse.unquote(path[len("/api/messages/thread/") :])
                    lang_q = (qs.get("lang") or ["auto"])[0]
                    mark_read = (qs.get("mark_read") or ["0"])[0] == "1"
                    accept_lang = str(self.headers.get("Accept-Language") or "")
                    res_th = server_ref.messenger.get_thread(
                        tid,
                        lang=lang_q,
                        accept_language=accept_lang,
                        mark_read=mark_read,
                    )
                    self._send_json(HTTPStatus.OK if res_th.get("ok") else HTTPStatus.NOT_FOUND, res_th)
                    return

                if path == "/api/multi-brain/status":
                    self._send_json(HTTPStatus.OK, server_ref.multi_brain_status())
                    return

                if path == "/api/voice-call/events":
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Connection", "close")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    once = (qs.get("once") or ["0"])[0] == "1"
                    vc = server_ref.voice_channel
                    if vc is None:
                        self.wfile.write(b"event: voice_call_idle\ndata: {\"ok\":true,\"active\":false}\n\n")
                        self.wfile.flush()
                    else:
                        q_sub = vc.subscribe_sse()
                        try:
                            self.wfile.write(b"event: voice_call_ready\ndata: {\"ok\":true}\n\n")
                            self.wfile.flush()
                            while not once:
                                try:
                                    chunk = q_sub.get(timeout=5.0)
                                    self.wfile.write(chunk.encode("utf-8"))
                                    self.wfile.flush()
                                except queue.Empty:
                                    self.wfile.write(b": heartbeat\n\n")
                                    self.wfile.flush()
                                    break
                        except (BrokenPipeError, ConnectionResetError):
                            pass
                        finally:
                            vc.unsubscribe_sse(q_sub)
                    self.close_connection = True
                    return

                if path == "/api/workshop/workers":
                    ws = server_ref.get_workshop()
                    with ws._lock:
                        dids = list(ws._workers.keys())
                    workers = [ws.worker_status(d) for d in dids]
                    self._send_json(HTTPStatus.OK, {"ok": True, "workers": workers, "repos": ws.list_repos()})
                    return

                if path == "/api/workshop/events":
                    ws = server_ref.get_workshop()
                    did = (qs.get("dispatch_id") or [None])[0]
                    since_seq = int((qs.get("since_seq") or ["0"])[0] or "0")
                    once = (qs.get("once") or ["0"])[0] == "1"
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Connection", "close")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    sub = ws.subscribe_sse(dispatch_id=did, since_seq=since_seq)
                    try:
                        self.wfile.write(b"event: workshop_ready\ndata: {\"ok\":true}\n\n")
                        self.wfile.flush()
                        while True:
                            ev = sub.get(timeout=0.3 if once else 5.0)
                            if ev is None:
                                if once:
                                    break
                                self.wfile.write(b": heartbeat\n\n")
                                self.wfile.flush()
                                break
                            self.wfile.write(ev.format_sse().encode("utf-8"))
                            self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                    finally:
                        sub.close()
                    self.close_connection = True
                    return

                if path == "/api/health":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "pid": os.getpid(),
                            "port": server_ref.actual_port,
                            "matter_id": server_ref.matter_id,
                            "mobile_running": server_ref.mobile.is_running,
                        },
                    )
                    return

                if path == "/lens":
                    mid = (qs.get("matter_id") or [server_ref.matter_id])[0]
                    art_id = (qs.get("artifact_id") or [None])[0]
                    mode = (qs.get("mode") or ["author"])[0]
                    spec = _build_dynamic_lens_spec(server_ref.ledger, mid, art_id)
                    if mode in ("student", "reader"):
                        spec = make_student_spec(spec)
                    lens_doc = render_lens_html(spec).encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header(
                        "Content-Security-Policy",
                        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'",
                    )
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(lens_doc)))
                    self.end_headers()
                    self.wfile.write(lens_doc)
                    return

                if path == "/api/matters":
                    matters = server_ref.ledger.list_matters(include_locked=True)
                    self._send_json(HTTPStatus.OK, {"ok": True, "matters": matters})
                    return

                if path == "/api/state":
                    mid = (qs.get("matter_id") or [server_ref.matter_id])[0]
                    ledger = server_ref.ledger
                    chain = ledger.verify_chain()
                    facts = ledger.list_facts(mid, include_locked=False)
                    wake = ledger.load_wake(mid, include_locked=False)
                    open_turns = ledger.list_open_turns(mid)
                    matters = ledger.list_matters(include_locked=True)
                    with ledger.connect() as conn:
                        latest_view_row = conn.execute(
                            "SELECT * FROM view_artifact WHERE matter_id = ? ORDER BY created_at DESC, input_gen DESC LIMIT 1",
                            (mid,),
                        ).fetchone()
                        artifacts = [
                            dict(r)
                            for r in conn.execute(
                                "SELECT * FROM artifact WHERE matter_id = ? ORDER BY slot_pos ASC, updated_at DESC",
                                (mid,),
                            ).fetchall()
                        ]
                        effect_rows = conn.execute(
                            "SELECT * FROM effect WHERE matter_id = ? ORDER BY created_seq DESC LIMIT 10",
                            (mid,),
                        ).fetchall()
                        effects: list[dict[str, Any]] = []
                        for er in effect_rows:
                            ed = dict(er)
                            app_row = conn.execute(
                                "SELECT id, used FROM approval WHERE effect_id = ? ORDER BY created_at DESC LIMIT 1",
                                (ed["id"],),
                            ).fetchone()
                            att_row = conn.execute(
                                "SELECT id, witness_seq, state FROM attempt WHERE effect_id = ? ORDER BY started_at DESC LIMIT 1",
                                (ed["id"],),
                            ).fetchone()
                            ed["latest_approval_id"] = app_row["id"] if app_row else None
                            ed["witness_seq"] = att_row["witness_seq"] if att_row else None
                            ed["attempt_state"] = att_row["state"] if att_row else None
                            effects.append(ed)

                        moved = [
                            dict(r)
                            for r in conn.execute(
                                """
                                SELECT m.* FROM moved m
                                JOIN effect e ON e.id = m.effect_id
                                WHERE e.matter_id = ?
                                """,
                                (mid,),
                            ).fetchall()
                        ]
                        unseen_ops = [
                            dict(r)
                            for r in conn.execute("SELECT * FROM op WHERE matter_id = ? AND unseen = 1", (mid,)).fetchall()
                        ]
                        ask_rows = conn.execute(
                            "SELECT * FROM ask WHERE matter_id = ? AND state = 'queued' ORDER BY created_at ASC",
                            (mid,),
                        ).fetchall()
                        blob_paths = [
                            r["path"] for r in conn.execute("SELECT path FROM blob WHERE matter_id = ?", (mid,)).fetchall()
                        ]
                    asks = [{**dict(r), "options": json.loads(r["options_json"])} for r in ask_rows]
                    is_demo = bool(blob_paths) and all(str(p).startswith("demo://") for p in blob_paths)
                    with server_ref._lock:
                        exports_copy = list(server_ref._recent_exports)

                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "matter_id": mid,
                            "csrf_token": server_ref.csrf_token,
                            "is_demo": is_demo,
                            "matters": matters,
                            "rooms": server_ref.list_rooms(matters),
                            "multi_brain": server_ref.multi_brain_status(),
                            "epoch": ledger.get_epoch(),
                            "chain": chain,
                            "latest_view": dict(latest_view_row) if latest_view_row else None,
                            "artifacts": artifacts,
                            "facts": facts,
                            "asks": asks,
                            "effects": effects,
                            "moved": moved,
                            "unseen_ops": unseen_ops,
                            "open_turns": open_turns,
                            "wake": wake,
                            "jobs": server_ref.jobs.list_jobs(mid, limit=15),
                            "exports": exports_copy,
                            "browse_reports": ledger.list_browse_reports(mid, limit=10, shot_url_prefix="/api/browser-shot"),
                            "web_facts": ledger.list_web_facts(mid),
                            "pacing": server_ref.pacer.list_states(),
                            "voice_messenger": server_ref.voice_messenger.status(),
                            "messenger_unread_count": server_ref.messenger.unread_human_count(),
                            "mobile": {
                                "running": server_ref.mobile.is_running,
                                "devices": server_ref.mobile.list_devices(),
                                "seal_requests": server_ref.mobile.list_seal_requests(),
                            },
                        },
                    )
                    return

                if path == "/api/voice-messenger/status":
                    self._send_json(HTTPStatus.OK, server_ref.voice_messenger.status())
                    return

                if path == "/api/jobs":
                    mid = (qs.get("matter_id") or [None])[0]
                    self._send_json(HTTPStatus.OK, {"ok": True, "jobs": server_ref.jobs.list_jobs(mid, limit=25)})
                    return

                if path.startswith("/api/jobs/") and path.endswith("/events"):
                    job_id = urllib.parse.unquote(path[len("/api/jobs/") : -len("/events")])
                    last_seq = int((qs.get("last_seq") or [self.headers.get("Last-Event-ID", "0")])[0] or "0")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Connection", "close")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    try:
                        for chunk in server_ref.jobs.iter_sse(job_id, last_seq=last_seq):
                            self.wfile.write(chunk)
                            self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                    self.close_connection = True
                    return

                if path == "/api/find":
                    q = (qs.get("q") or [""])[0]
                    mid = (qs.get("matter_id") or [None])[0]
                    res = search_blocks(server_ref.ledger, q, matter_id=mid, limit=12, include_locked=False)
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/open":
                    bid = (qs.get("block_id") or [None])[0]
                    blob_id = (qs.get("blob_id") or [None])[0]
                    with server_ref.ledger.connect() as conn:
                        if bid is not None:
                            row = conn.execute(
                                """
                                SELECT b.*, bl.path, bl.sha256, m.locked
                                FROM block b JOIN blob bl ON bl.id = b.blob_id JOIN matter m ON m.id = b.matter_id
                                WHERE b.id = ?
                                """,
                                (int(bid),),
                            ).fetchone()
                            if row is None or row["locked"]:
                                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "block_not_found"})
                                return
                            ctx = conn.execute(
                                """
                                SELECT id, ord, kind, anchor, text FROM block
                                WHERE blob_id = ? AND ord BETWEEN ? AND ?
                                ORDER BY ord ASC
                                """,
                                (row["blob_id"], max(0, int(row["ord"]) - 2), int(row["ord"]) + 2),
                            ).fetchall()
                            self._send_json(
                                HTTPStatus.OK,
                                {"ok": True, "block": dict(row), "context": [dict(c) for c in ctx]},
                            )
                            return
                        if blob_id:
                            rows = conn.execute(
                                """
                                SELECT b.*, bl.path, bl.sha256, m.locked
                                FROM block b JOIN blob bl ON bl.id = b.blob_id JOIN matter m ON m.id = b.matter_id
                                WHERE b.blob_id = ? ORDER BY b.ord ASC LIMIT 40
                                """,
                                (blob_id,),
                            ).fetchall()
                            if not rows or rows[0]["locked"]:
                                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "blob_not_found"})
                                return
                            blocks_list = [dict(r) for r in rows]
                            self._send_json(
                                HTTPStatus.OK,
                                {"ok": True, "blob_id": blob_id, "block": blocks_list[0], "blocks": blocks_list, "context": blocks_list[:5]},
                            )
                            return
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "block_id_or_blob_id_required"})
                    return

                if path.startswith("/api/browser-shot/"):
                    raw_name = urllib.parse.unquote(path[len("/api/browser-shot/") :]).strip()
                    if not re.fullmatch(r"[A-Za-z0-9_.-]+\.png", raw_name) or ".." in raw_name or "/" in raw_name:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_shot_name"})
                        return
                    shots_root = (server_ref.ledger.db_path.parent / "browser_shots").resolve()
                    target = (shots_root / raw_name).resolve()
                    if target.parent != shots_root or not target.exists() or not target.is_file():
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "shot_not_found"})
                        return
                    png_bytes = target.read_bytes()
                    self._send_headers(HTTPStatus.OK, "image/png", content_length=len(png_bytes))
                    self.wfile.write(png_bytes)
                    return

                if path == "/api/voice/status":
                    self._send_json(HTTPStatus.OK, native_stt(None))
                    return

                if path == "/api/mobile/status":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "running": server_ref.mobile.is_running,
                            "port": server_ref.mobile.actual_port if server_ref.mobile.is_running else None,
                            "base_url": server_ref.mobile.base_url if server_ref.mobile.is_running else None,
                            "devices": server_ref.mobile.list_devices(),
                            "seal_requests": server_ref.mobile.list_seal_requests(),
                        },
                    )
                    return

                if path == "/api/voice-messenger/mode":
                    try:
                        res = server_ref.voice_messenger.set_mode(
                            read_mode=body.get("read_mode"),
                            dnd=body.get("dnd"),
                            allowed_rooms=body.get("allowed_rooms"),
                            muted_rooms=body.get("muted_rooms"),
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except VoiceMessengerRefusal as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, exc.to_dict())
                    return

                if path == "/api/voice-messenger/incoming":
                    try:
                        res = server_ref.voice_messenger.ingest_incoming(
                            channel=str(body.get("channel") or "kakao_companion"),
                            room_id=str(body.get("room_id") or ""),
                            sender=str(body.get("sender") or ""),
                            text=str(body.get("text") or ""),
                            reply_to=body.get("reply_to"),
                            member_count=int(body.get("member_count", 2)),
                            is_broadcast=bool(body.get("is_broadcast", False)),
                            verified_room=bool(body.get("verified_room", True)),
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except VoiceMessengerRefusal as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, exc.to_dict())
                    return

                if path == "/api/voice-messenger/dictate":
                    try:
                        res = server_ref.voice_messenger.prepare_reply(
                            spoken_text=str(body.get("spoken_text") or body.get("text") or ""),
                            matter_id=mid,
                            mode=str(body.get("mode") or "verbatim"),
                            channel=body.get("channel"),
                            room_id=body.get("room_id"),
                            recipient=body.get("recipient"),
                            reply_to=body.get("reply_to"),
                            member_count=body.get("member_count"),
                            is_broadcast=body.get("is_broadcast"),
                            verified_room=body.get("verified_room"),
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except VoiceMessengerRefusal as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, exc.to_dict())
                    return

                if path == "/api/voice-messenger/confirm":
                    try:
                        res = server_ref.voice_messenger.confirm_reply(
                            challenge_id=str(body.get("challenge_id") or ""),
                            spoken_answer=body.get("spoken_answer"),
                            audio_path=body.get("audio_path"),
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except VoiceMessengerRefusal as exc:
                        status_code = HTTPStatus.CONFLICT if exc.code == "VOICE_CONFIRM_REPLAYED" else HTTPStatus.BAD_REQUEST
                        self._send_json(status_code, exc.to_dict())
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})

            def do_POST(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                path = parsed.path

                # POST는 URL 쿼리 토큰 거부! 쿠키(+CSRF) 또는 X-Sallim-Token 헤더만 허용
                auth = self._auth_method(qs, allow_query=False)
                if auth is None:
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "세션 인증이 필요합니다 (POST 쿼리 토큰 불가)"})
                    return
                if not self._check_origin():
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "허용되지 않은 Origin입니다"})
                    return
                if auth == "cookie":
                    csrf = self.headers.get("X-Kordel-CSRF") or self.headers.get("X-Sallim-CSRF", "")
                    if not csrf or not hmac.compare_digest(csrf, server_ref.csrf_token):
                        self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "csrf_required"})
                        return

                # 웹 API 단독 결재 우회 시도는 무조건 403 차단
                if path in ("/api/approve", "/api/approval", "/api/effect/approve"):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {
                            "ok": False,
                            "error": "웹 브라우저 요청만으로는 R2/R3 결재를 생성할 수 없습니다. 브라우저 밖 macOS 네이티브 도장(/api/seal)만 허용됩니다.",
                        },
                    )
                    return

                # 온디바이스 한국어 STT
                if path == "/api/voice/stt":
                    ct = (self.headers.get("Content-Type") or "").lower()
                    raw = self._read_body_bytes(16_000_000)
                    ext = ".caf"
                    if "application/json" in ct:
                        payload = json.loads(raw.decode("utf-8") or "{}")
                        if payload.get("audio_path"):
                            self._send_json(HTTPStatus.OK, native_stt(payload["audio_path"]))
                            return
                        raw = base64.b64decode(payload.get("audio_base64", ""))
                        ext = payload.get("ext", ".caf")
                    elif "wav" in ct:
                        ext = ".wav"
                    elif "mp4" in ct or "m4a" in ct:
                        ext = ".m4a"
                    elif "webm" in ct:
                        ext = ".webm"
                    if not raw:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "empty_audio"})
                        return
                    with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tf:
                        tf.write(raw)
                        tmp_path = tf.name
                    try:
                        res = native_stt(tmp_path)
                    finally:
                        try:
                            os.unlink(tmp_path)
                        except OSError:
                            pass
                    self._send_json(HTTPStatus.OK, res)
                    return

                # 온디바이스 한국어 TTS (audio/x-caf 스트림 반환)
                if path == "/api/voice/tts":
                    body = self._read_json_body()
                    text = (body.get("text") or "").strip()
                    if not text:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "empty_text"})
                        return
                    with tempfile.NamedTemporaryFile(suffix=".caf", delete=False) as tf:
                        tmp_out = tf.name
                    try:
                        res = native_tts(text, out_path=tmp_out, play=False)
                        if not res.get("ok") or not Path(tmp_out).exists():
                            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": res.get("error", "tts_failed")})
                            return
                        audio_bytes = Path(tmp_out).read_bytes()
                    finally:
                        try:
                            os.unlink(tmp_out)
                        except OSError:
                            pass
                    self._send_headers(HTTPStatus.OK, "audio/x-caf", content_length=len(audio_bytes))
                    self.wfile.write(audio_bytes)
                    return

                body = self._read_json_body()
                mid = body.get("matter_id") or server_ref.matter_id
                ledger = server_ref.ledger

                if path == "/api/matters":
                    title = (body.get("title") or "").strip()
                    if not title:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "empty_title"})
                        return
                    new_id = (body.get("matter_id") or f"m:{secrets.token_hex(4)}").strip()
                    m = ledger.create_matter(new_id, title, hush=bool(body.get("hush", False)))
                    if body.get("kind") or body.get("participants"):
                        server_ref.upsert_room_meta(
                            new_id,
                            kind=str(body.get("kind") or "group"),
                            participants=list(body.get("participants") or ["claude", "gpt", "gemini", "grok"]),
                        )
                    self._send_json(HTTPStatus.OK, {"ok": True, "matter": m})
                    return

                if path == "/api/rooms":
                    title = (body.get("title") or "").strip()
                    if not title:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "empty_title"})
                        return
                    new_id = (body.get("matter_id") or f"m:{secrets.token_hex(4)}").strip()
                    m = ledger.create_matter(new_id, title, hush=bool(body.get("hush", False)))
                    rm = server_ref.upsert_room_meta(
                        new_id,
                        kind=str(body.get("kind") or "group"),
                        participants=list(body.get("participants") or ["claude", "gpt", "gemini", "grok"]),
                        subtitle=str(body.get("subtitle") or ""),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "matter": m, "room": {**rm, "title": title}})
                    return

                if path.startswith("/api/rooms/") and path.endswith("/members"):
                    target_mid = urllib.parse.unquote(path[len("/api/rooms/") : -len("/members")])
                    rm = server_ref.upsert_room_meta(
                        target_mid,
                        kind=str(body.get("kind") or "group"),
                        participants=list(body.get("participants") or ["claude"]),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "room": rm})
                    return

                if path.startswith("/api/brains/"):
                    act_name = path[len("/api/brains/") :]
                    act_res = server_ref.center.act(act_name, body)
                    if act_name == "pacing" and act_res.get("ok"):
                        try:
                            server_ref.pacer.update(
                                str(body.get("provider") or body.get("id") or ""),
                                remaining_pct=body.get("remaining_pct"),
                                reset_in_days=body.get("reset_in_days"),
                                clear_cooldown=True,
                            )
                        except ValueError:
                            pass
                    self._send_json(HTTPStatus.OK, act_res)
                    return

                if path == "/api/pacing":
                    prov = str(body.get("provider") or body.get("id") or "").strip()
                    if not prov:
                        self._send_json(HTTPStatus.OK, {"ok": True, "pacing": server_ref.pacer.list_states()})
                        return
                    try:
                        updated = server_ref.pacer.update(
                            prov,
                            remaining_pct=body.get("remaining_pct"),
                            reset_in_days=body.get("reset_in_days"),
                            clear_cooldown=bool(body.get("clear_cooldown", True)),
                        )
                        server_ref.center.act("pacing", {"provider": prov, "remaining_pct": updated["remaining_pct"], "reset_in_days": updated["reset_in_days"]})
                        self._send_json(HTTPStatus.OK, {"ok": True, "pacing": updated, "all": server_ref.pacer.list_states()})
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                    return

                if path == "/api/roundtable":
                    prompt_rt = (body.get("prompt") or "").strip()
                    if not prompt_rt:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "empty_prompt"})
                        return
                    from .brain import QuotaRelayOrchestrator

                    orch_rt = QuotaRelayOrchestrator(ledger)
                    if body.get("sync"):
                        rt_res = orch_rt.roundtable.run(
                            mid,
                            prompt_rt,
                            participants=body.get("participants"),
                            chair=body.get("chair"),
                            timeout=int(body.get("timeout", 60)),
                        )
                        self._send_json(HTTPStatus.OK, rt_res)
                        return
                    job = server_ref.jobs.submit(mid, prompt_rt, mode="roundtable", timeout=int(body.get("timeout", 90)))
                    self._send_json(HTTPStatus.ACCEPTED, {"ok": True, "job_id": job.id, "mode": "roundtable", "status": job.status})
                    return

                if path == "/api/lounge/preferences":
                    action = str(body.get("action") or "").strip()
                    if action == "set_interests":
                        tags = server_ref.lounge.set_interests(list(body.get("tags") or []))
                        self._send_json(HTTPStatus.OK, {"ok": True, "interests": tags})
                        return
                    if action == "set_lang":
                        resolved_lang = server_ref.lounge.set_preferred_lang(str(body.get("lang") or "ko"))
                        self._send_json(HTTPStatus.OK, {"ok": True, "target_lang": resolved_lang})
                        return
                    if action == "add_favorite":
                        try:
                            fav = server_ref.lounge.add_favorite(
                                platform=str(body.get("platform") or "youtube"),
                                title=str(body.get("title") or ""),
                                creator=str(body.get("creator") or ""),
                                summary=str(body.get("summary") or ""),
                                body_paragraphs=body.get("body_paragraphs") if isinstance(body.get("body_paragraphs"), list) else None,
                                embed_url=str(body.get("embed_url") or ""),
                                watch_deeplink=str(body.get("watch_deeplink") or ""),
                                thumbnail_url=str(body.get("thumbnail_url") or ""),
                                duration_label=str(body.get("duration_label") or ""),
                                progress_pct=int(body.get("progress_pct") or 0),
                                tags=list(body.get("tags") or []),
                            )
                            self._send_json(HTTPStatus.OK, {"ok": True, "favorite": fav})
                        except ValueError as exc:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                        return
                    if action == "remove_favorite":
                        removed = server_ref.lounge.remove_favorite(str(body.get("id") or ""))
                        self._send_json(HTTPStatus.OK, {"ok": True, "removed": removed})
                        return
                    if action == "read_clean_item":
                        lang_q = str(body.get("lang") or "auto")
                        accept_lang = str(self.headers.get("Accept-Language") or "")
                        self._send_json(
                            HTTPStatus.OK,
                            server_ref.lounge.read_clean_item(
                                str(body.get("item_id") or ""),
                                lang=lang_q,
                                accept_language=accept_lang,
                            ),
                        )
                        return
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "unsupported_lounge_action"})
                    return

                if path == "/api/messages/translate-draft":
                    self._send_json(
                        HTTPStatus.OK,
                        server_ref.messenger.translate_draft(
                            text=str(body.get("text") or ""),
                            thread_id=str(body.get("thread_id") or ""),
                            target_lang=str(body.get("target_lang") or ""),
                            source_lang=str(body.get("source_lang") or ""),
                        ),
                    )
                    return

                if path == "/api/messages/send":
                    res_s = server_ref.messenger.send_reply(
                        thread_id=str(body.get("thread_id") or ""),
                        text=str(body.get("text") or ""),
                        translate_outbound=bool(body.get("translate_outbound", False)),
                        target_lang=str(body.get("target_lang") or ""),
                        attachments=list(body.get("attachments") or []),
                        client_msg_id=str(body.get("client_msg_id") or ""),
                    )
                    self._send_json(HTTPStatus.OK if res_s.get("ok") else HTTPStatus.CONFLICT if res_s.get("duplicate_blocked") else HTTPStatus.BAD_REQUEST, res_s)
                    return

                if path == "/api/messages/seal/approve":
                    res_a = server_ref.messenger.approve_seal(
                        seal_id=str(body.get("seal_id") or ""),
                        digest=str(body.get("digest") or ""),
                    )
                    self._send_json(HTTPStatus.OK if res_a.get("ok") else HTTPStatus.CONFLICT if res_a.get("duplicate_blocked") else HTTPStatus.BAD_REQUEST, res_a)
                    return

                if path == "/api/messages/seal/cancel":
                    res_c = server_ref.messenger.cancel_seal(seal_id=str(body.get("seal_id") or ""))
                    self._send_json(HTTPStatus.OK if res_c.get("ok") else HTTPStatus.BAD_REQUEST, res_c)
                    return

                if path == "/api/messages/ingest":
                    try:
                        if body.get("dom_html"):
                            res_i = server_ref.messenger.ingest_web_dm_dom(
                                str(body.get("platform") or "instagram_dm"),
                                str(body.get("dom_html") or ""),
                                thread_id=str(body.get("thread_id") or ""),
                                peer_name=str(body.get("peer_name") or ""),
                                peer_handle=str(body.get("peer_handle") or ""),
                                verified_contact=bool(body.get("verified_contact", True)),
                            )
                        else:
                            res_i = server_ref.messenger.ingest_message(
                                platform=str(body.get("platform") or "kakaotalk"),
                                sender=str(body.get("sender") or body.get("peer_name") or ""),
                                text=str(body.get("text") or ""),
                                thread_id=str(body.get("thread_id") or ""),
                                peer_name=str(body.get("peer_name") or ""),
                                peer_handle=str(body.get("peer_handle") or ""),
                                direction=str(body.get("direction") or "in"),
                                is_group=bool(body.get("is_group", False)),
                                is_public_channel=bool(body.get("is_public_channel", False)),
                                member_count=int(body.get("member_count") or 2),
                                verified_contact=bool(body.get("verified_contact", True)),
                            )
                        self._send_json(HTTPStatus.OK, res_i)
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                    return

                if path == "/api/messages/voice/briefing":
                    accept_lang = str(self.headers.get("Accept-Language") or "")
                    self._send_json(
                        HTTPStatus.OK,
                        server_ref.messenger.voice_briefing(
                            thread_id=str(body.get("thread_id") or ""),
                            lang=str(body.get("lang") or "auto"),
                            accept_language=accept_lang,
                        ),
                    )
                    return

                if path == "/api/messages/voice/prepare":
                    try:
                        res_vp = server_ref.voice_messenger.prepare_reply(
                            spoken_text=str(body.get("spoken_text") or body.get("text") or ""),
                            matter_id=str(body.get("matter_id") or server_ref.matter_id),
                            mode=str(body.get("mode") or "verbatim"),
                            channel=body.get("channel"),
                            room_id=body.get("room_id") or body.get("thread_id"),
                            recipient=body.get("recipient"),
                            reply_to=body.get("reply_to"),
                            member_count=body.get("member_count"),
                            is_broadcast=body.get("is_broadcast"),
                            verified_room=body.get("verified_room"),
                        )
                        self._send_json(HTTPStatus.OK, res_vp)
                    except VoiceMessengerRefusal as exc:
                        self._send_json(HTTPStatus.CONFLICT, exc.to_dict())
                    return

                if path == "/api/messages/voice/confirm":
                    try:
                        res_vc = server_ref.voice_messenger.confirm_reply(
                            challenge_id=str(body.get("challenge_id") or ""),
                            spoken_answer=body.get("spoken_answer"),
                        )
                        self._send_json(HTTPStatus.OK, res_vc)
                    except VoiceMessengerRefusal as exc:
                        self._send_json(HTTPStatus.CONFLICT, exc.to_dict())
                    return

                if path == "/api/messages/preferences":
                    action = str(body.get("action") or "").strip()
                    if action == "set_lang":
                        resolved_lang = server_ref.messenger.set_preferred_lang(str(body.get("lang") or "ko"))
                        self._send_json(HTTPStatus.OK, {"ok": True, "target_lang": resolved_lang})
                        return
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "unsupported_messenger_action"})
                    return

                if path == "/api/messages/auto-reply":
                    action = str(body.get("action") or "set").strip().lower()
                    tid = str(body.get("thread_id") or "").strip()
                    if action == "trigger":
                        res_tr = server_ref.messenger.trigger_auto_reply(
                            thread_id=tid,
                            incoming_msg_id=str(body.get("incoming_msg_id") or ""),
                            incoming_text=str(body.get("text") or ""),
                        )
                        status_code = HTTPStatus.OK if res_tr.get("ok") else HTTPStatus.CONFLICT if res_tr.get("duplicate_blocked") else HTTPStatus.BAD_REQUEST
                        self._send_json(status_code, res_tr)
                        return
                    if action == "test_incoming":
                        res_test = server_ref.messenger.simulate_incoming_test(
                            thread_id=tid,
                            scenario=str(body.get("scenario") or "normal"),
                            text=str(body.get("text") or ""),
                        )
                        self._send_json(HTTPStatus.OK if res_test.get("ok") else HTTPStatus.BAD_REQUEST, res_test)
                        return
                    res_set = server_ref.messenger.set_auto_reply(
                        thread_id=tid,
                        mode=body.get("mode"),
                        tone=body.get("tone"),
                        instruction=body.get("instruction"),
                        auto_translate_reply=body.get("auto_translate_reply"),
                        cooldown_sec=body.get("cooldown_sec"),
                        max_per_hour=body.get("max_per_hour"),
                    )
                    self._send_json(HTTPStatus.OK if res_set.get("ok") else HTTPStatus.BAD_REQUEST, res_set)
                    return

                if path == "/api/messages/auto-reply/trigger":
                    res_tr = server_ref.messenger.trigger_auto_reply(
                        thread_id=str(body.get("thread_id") or ""),
                        incoming_msg_id=str(body.get("incoming_msg_id") or ""),
                        incoming_text=str(body.get("text") or ""),
                    )
                    status_code = HTTPStatus.OK if res_tr.get("ok") else HTTPStatus.CONFLICT if res_tr.get("duplicate_blocked") else HTTPStatus.BAD_REQUEST
                    self._send_json(status_code, res_tr)
                    return

                if path == "/api/messages/auto-reply/test":
                    res_test = server_ref.messenger.simulate_incoming_test(
                        thread_id=str(body.get("thread_id") or ""),
                        scenario=str(body.get("scenario") or "normal"),
                        text=str(body.get("text") or ""),
                    )
                    self._send_json(HTTPStatus.OK if res_test.get("ok") else HTTPStatus.BAD_REQUEST, res_test)
                    return

                if path.startswith("/api/matters/") and path.endswith("/hush"):
                    target_mid = urllib.parse.unquote(path[len("/api/matters/") : -len("/hush")])
                    m = ledger.set_matter_hush(target_mid, bool(body.get("hush", True)))
                    self._send_json(HTTPStatus.OK, {"ok": True, "matter": m})
                    return

                if path.startswith("/api/voice-call/") and path.endswith("/abort"):
                    call_id = urllib.parse.unquote(path[len("/api/voice-call/") : -len("/abort")])
                    vc = server_ref.voice_channel
                    if vc is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "voice_call_not_active", "call_id": call_id})
                        return
                    try:
                        res = vc.abort_call(call_id, reason=str(body.get("reason") or "owner_emergency_stop"))
                        self._send_json(HTTPStatus.OK, res)
                    except Exception as exc:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc), "code": getattr(exc, "code", "VOICE_CALL_NOT_FOUND")})
                    return

                if path.startswith("/api/voice-call/") and path.endswith("/transfer"):
                    call_id = urllib.parse.unquote(path[len("/api/voice-call/") : -len("/transfer")])
                    owner_phone = str(body.get("owner_phone") or "").strip()
                    vc = server_ref.voice_channel
                    if vc is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "voice_call_not_active", "call_id": call_id})
                        return
                    try:
                        res = vc.transfer_to_owner(call_id, owner_phone)
                        self._send_json(HTTPStatus.OK, res)
                    except Exception as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc), "code": getattr(exc, "code", "VOICE_CALL_ERROR")})
                    return

                if path.startswith("/api/workshop/") and path.endswith("/answer"):
                    dispatch_id = urllib.parse.unquote(path[len("/api/workshop/") : -len("/answer")])
                    ws = server_ref.get_workshop()
                    try:
                        res = ws.send_to_worker(dispatch_id, str(body.get("answer") or ""))
                        self._send_json(HTTPStatus.OK, {"ok": True, **res})
                    except Exception as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc), "code": getattr(exc, "code", "WORKSHOP_ERROR")})
                    return

                if path.startswith("/api/matters/") and path.endswith("/lock"):
                    target_mid = urllib.parse.unquote(path[len("/api/matters/") : -len("/lock")])
                    locked = bool(body.get("locked", True))
                    m = ledger.set_matter_locked(target_mid, locked)
                    self._send_json(HTTPStatus.OK, {"ok": True, "matter": m})
                    return

                if path == "/api/recipe":
                    res = run_schedule_tuition_recipe(ledger, matter_id=mid, occ=body.get("occ", "2027-01-09"))
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/turn":
                    text = (body.get("text") or "").strip()
                    art_id = body.get("artifact_id") or f"art:notice:{mid}"
                    default_path = body.get("draft_path") or "안내문구"
                    # 자연어 모드: 지시문 그대로 덮어쓰지 않고 대상 필드·정제 문구 추출
                    mode = body.get("mode", "natural" if body.get("draft_val") is None else "direct")
                    if mode == "natural":
                        parsed_path, parsed_val = parse_natural_voice_edit(text, default_path)
                    else:
                        parsed_path = default_path
                        parsed_val = body.get("draft_val") if body.get("draft_val") is not None else text
                    with ledger.connect() as conn:
                        exists = conn.execute("SELECT 1 FROM artifact WHERE id = ?", (art_id,)).fetchone()
                    if exists is None:
                        ledger.upsert_artifact(art_id, mid, "안내문", kind="notice", placed_by="ai", actor="maker")
                    tid = ledger.add_turn(
                        mid,
                        "owner",
                        text,
                        draft_artifact_id=art_id,
                        draft_path=parsed_path,
                        draft_val=parsed_val,
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {"ok": True, "turn_id": tid, "parsed_path": parsed_path, "parsed_val": parsed_val},
                    )
                    return

                if path == "/api/knot":
                    occ = body.get("occ", "2027-01-09")
                    res = ledger.commit_knot(mid, seen_on_screen=bool(body.get("seen_on_screen", False)))
                    # 매듭 커밋 직후 pin 대상 필드 동기화 & 오늘 카드 즉시 재렌더링
                    if res.get("net_op_ids"):
                        with ledger.connect() as conn:
                            qmarks = ",".join("?" for _ in res["net_op_ids"])
                            ops = conn.execute(
                                f"SELECT path, new_val FROM op WHERE id IN ({qmarks})", tuple(res["net_op_ids"])
                            ).fetchall()
                        for o in ops:
                            if o["path"] in PINNABLE_RECIPE_PATHS:
                                ledger.add_pin(mid, occ, o["path"], o["new_val"])
                    recipe_res = None
                    try:
                        recipe_res = run_schedule_tuition_recipe(ledger, matter_id=mid, occ=occ)
                    except Exception:
                        pass
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            **res,
                            "view_updated": recipe_res is not None,
                            "latest_rendered": recipe_res["rendered"] if recipe_res else None,
                        },
                    )
                    return

                if path == "/api/seen":
                    cnt = ledger.mark_ops_seen(mid)
                    self._send_json(HTTPStatus.OK, {"ok": True, "marked_seen": cnt})
                    return

                if path == "/api/ask":
                    prompt = (body.get("prompt") or "").strip()
                    if not prompt:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "empty_prompt"})
                        return
                    mode = body.get("mode", "auto")
                    job = server_ref.jobs.submit(
                        mid,
                        prompt,
                        mode=mode,
                        timeout=int(body.get("timeout", 90)),
                        reply_to_ask_id=body.get("reply_to_ask_id"),
                    )
                    self._send_json(HTTPStatus.ACCEPTED, {"ok": True, "job_id": job.id, "status": job.status})
                    return

                if path.startswith("/api/jobs/") and path.endswith("/cancel"):
                    job_id = urllib.parse.unquote(path[len("/api/jobs/") : -len("/cancel")])
                    self._send_json(HTTPStatus.OK, server_ref.jobs.cancel(job_id))
                    return

                if path.startswith("/api/asks/") and path.endswith("/answer"):
                    ask_id = urllib.parse.unquote(path[len("/api/asks/") : -len("/answer")])
                    ans = (body.get("answer") or "").strip()
                    try:
                        updated = answer_ask_compat(ledger, ask_id, ans)
                    except KeyError:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "ask_not_found"})
                        return
                    except (ValueError, DomainRefusal) as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                        return
                    resume_job_id = None
                    if body.get("auto_resume", True):
                        resume_prompt = (
                            f"이전 질문({updated['question']})에 대한 주인의 답변은 '{ans}'입니다. "
                            f"이 답변을 반영해 후속 작업을 이어서 마무리하세요."
                        )
                        j = server_ref.jobs.submit(
                            updated["matter_id"],
                            resume_prompt,
                            mode=body.get("mode", "offline"),
                            reply_to_ask_id=ask_id,
                        )
                        resume_job_id = j.id
                    self._send_json(HTTPStatus.OK, {"ok": True, "ask": updated, "resume_job_id": resume_job_id})
                    return

                if path == "/api/ingest":
                    paths = body.get("paths") or ([] if not body.get("path") else [body["path"]])
                    if body.get("filename") and body.get("content_base64"):
                        upload_dir = ledger.db_path.parent / "uploads"
                        upload_dir.mkdir(parents=True, exist_ok=True)
                        fname = _safe_filename(body["filename"], "dropped.txt")
                        dest = upload_dir / fname
                        dest.write_bytes(base64.b64decode(body["content_base64"]))
                        paths = [*paths, str(dest)]
                    if not paths:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "paths_required"})
                        return
                    if ledger.get_matter(mid, include_locked=True) is None:
                        ledger.create_matter(mid, body.get("matter_title") or mid)
                    results: list[dict[str, Any]] = []
                    total_files = 0
                    total_blocks = 0
                    total_facts = 0
                    for p in paths:
                        r = ingest_path(ledger, p, matter_id=mid, matter_title=body.get("matter_title"))
                        results.append(r)
                        total_files += int(r.get("files_indexed", r.get("files_ingested", 0)))
                        total_blocks += int(r.get("total_blocks", 0))
                        total_facts += int(
                            r.get("total_facts", sum(int(f.get("facts", 0)) for f in r.get("files", [])))
                        )
                    try:
                        run_schedule_tuition_recipe(ledger, matter_id=mid)
                    except Exception:
                        pass
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "matter_id": mid,
                            "total_files": total_files,
                            "total_blocks": total_blocks,
                            "total_facts": total_facts,
                            "results": results,
                        },
                    )
                    return

                if path == "/api/export":
                    target_type = body.get("target_type", "view")
                    target_id = body.get("target_id")
                    title = body.get("title") or f"살림_{mid}"
                    occ = body.get("occ", "2027-01-09")
                    raw_formats = body.get("formats") or ([body["format"]] if body.get("format") else ["html", "pdf"])
                    norm_formats = [str(f).lower().strip() for f in raw_formats if str(f).strip()]
                    out_dir = Path(body["out_dir"]).expanduser() if body.get("out_dir") else (Path.home() / "Documents" / "살림_출고")
                    blocks = body.get("blocks")

                    if target_type in ("lens_teacher", "lens_student", "lens_author", "lens_reader"):
                        exp_res = _export_fallback(
                            ledger,
                            matter_id=mid,
                            target_type=target_type,
                            target_id=target_id,
                            title=title,
                            blocks=blocks,
                            formats=norm_formats,
                            out_dir=out_dir,
                            occ=occ,
                        )
                    else:
                        allowed_all = set(M4_EXPORT_FORMATS) | {"csv", "md"}
                        unknown_fmts = [f for f in norm_formats if f not in allowed_all]
                        if not norm_formats or unknown_fmts:
                            self._send_json(
                                HTTPStatus.BAD_REQUEST,
                                {"ok": False, "code": "INVALID_ARGUMENT", "error": f"지원하지 않는 출고 형식: {unknown_fmts}"},
                            )
                            return

                        m4_fmts = [f for f in norm_formats if f in M4_EXPORT_FORMATS]
                        extra_fmts = [f for f in norm_formats if f not in M4_EXPORT_FORMATS]

                        files_combined: list[dict[str, Any]] = []
                        warnings_combined: list[str] = []
                        failures_combined: list[dict[str, Any]] = []
                        export_id = ""
                        version = 0
                        m4_ok = True
                        m4_code: str | None = None

                        if m4_fmts:
                            doc_blocks = blocks if blocks else build_m4_blocks_from_matter(
                                ledger,
                                mid,
                                target_type=target_type,
                                target_id=target_id,
                                title=title,
                            )
                            try:
                                m4_res = export_document(
                                    ledger,
                                    mid,
                                    occ,
                                    title,
                                    doc_blocks,
                                    formats=m4_fmts,
                                    out_dir=out_dir,
                                    dry_run=bool(body.get("dry_run", False)),
                                    base_version=body.get("base_version"),
                                )
                            except DomainRefusal as exc:
                                self._send_json(HTTPStatus.BAD_REQUEST, exc.to_dict())
                                return
                            m4_ok = bool(m4_res.get("ok"))
                            m4_code = m4_res.get("code")
                            export_id = str(m4_res.get("export_id") or "")
                            version = int(m4_res.get("version") or 0)
                            files_combined.extend(m4_res.get("files") or [])
                            warnings_combined.extend(m4_res.get("warnings") or [])
                            failures_combined.extend(m4_res.get("failures") or [])

                        if extra_fmts:
                            fb_res = _export_fallback(
                                ledger,
                                matter_id=mid,
                                target_type=target_type,
                                target_id=target_id,
                                title=title,
                                blocks=blocks,
                                formats=extra_fmts,
                                out_dir=out_dir,
                                occ=occ,
                            )
                            export_id = export_id or str(fb_res.get("export_id") or "")
                            files_combined.extend(fb_res.get("files") or [])
                            warnings_combined.extend(fb_res.get("warnings") or [])

                        exp_res = {
                            "ok": m4_ok and len(files_combined) > 0,
                            "export_id": export_id,
                            "version": version,
                            "files": files_combined,
                            "failures": failures_combined,
                            "warnings": warnings_combined,
                        }
                        if m4_code:
                            exp_res["code"] = m4_code

                    if exp_res.get("files"):
                        with server_ref._lock:
                            server_ref._recent_exports = list(exp_res["files"]) + server_ref._recent_exports
                            server_ref._recent_exports = server_ref._recent_exports[:30]
                        ledger.append_event(
                            "owner",
                            "input",
                            "document_export",
                            mid,
                            {"export_id": exp_res.get("export_id", ""), "count": len(exp_res["files"])},
                        )
                    first = (exp_res.get("files") or [{}])[0]
                    status_code = HTTPStatus.OK if exp_res.get("ok") else HTTPStatus.BAD_REQUEST
                    self._send_json(
                        status_code,
                        {**exp_res, "path": first.get("path"), "size": first.get("size")},
                    )
                    return

                if path == "/api/seal":
                    eff_id = body.get("effect_id", "")
                    eff = ledger.get_effect(eff_id)
                    if eff is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "effect_not_found"})
                        return
                    # 운영 경로: 절대 headless 테스트 플래그를 넘기지 않고 실제 macOS NSAlert만 호출
                    card = {
                        "effect_id": eff["id"],
                        "digest": eff["digest"],
                        "title": eff["purpose"],
                        "face": json.loads(eff["face_json"]),
                        "warnings": json.loads(eff["warnings_json"]),
                    }
                    seal_res = native_seal(card, headless_test=None, allow_test_env=False)
                    if seal_res.get("approved") and seal_res.get("seal_token"):
                        app = ledger.approve_effect(eff["id"], seal_token=seal_res["seal_token"], voice="seal")
                        self._send_json(HTTPStatus.OK, {"ok": True, "approved": True, "approval": app})
                    else:
                        self._send_json(HTTPStatus.OK, {"ok": True, "approved": False, "native": seal_res})
                    return

                if path == "/api/effect/execute":
                    eff_id = body.get("effect_id", "")
                    app_id = body.get("approval_id", "")
                    if not eff_id or not app_id:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "effect_id_and_approval_id_required"})
                        return
                    try:
                        res = ledger.execute_approved_effect(
                            eff_id,
                            app_id,
                            lambda eff_d, wseq: {"delivered": True, "channel": eff_d["via"], "witness_seq": wseq},
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except (PermissionError, KeyError) as exc:
                        self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc)})
                    return

                if path == "/api/effect/cancel":
                    eff_id = (body.get("effect_id") or "").strip()
                    eff = ledger.get_effect(eff_id)
                    if eff is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "effect_not_found"})
                        return
                    if eff["state"] not in ("draft", "approved"):
                        self._send_json(HTTPStatus.CONFLICT, {"ok": False, "error": f"cannot_cancel_state:{eff['state']}"})
                        return
                    with ledger.connect() as conn:
                        conn.execute("UPDATE effect SET state = 'cancelled' WHERE id = ?", (eff_id,))
                        conn.commit()
                    ledger.append_event(
                        "owner",
                        "device",
                        "effect_cancelled",
                        eff["matter_id"],
                        {"effect_id": eff_id},
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "effect_id": eff_id, "state": "cancelled"})
                    return

                if path == "/api/mobile/pair-qr":
                    label = (body.get("label") or "iPhone").strip()
                    qr = server_ref.mobile.issue_pair_qr(label=label, ttl_seconds=int(body.get("ttl_seconds", 180)))
                    self._send_json(HTTPStatus.OK, qr)
                    return

                if path == "/api/mobile/revoke":
                    dev_id = (body.get("device_id") or "").strip()
                    if not dev_id:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "device_id_required"})
                        return
                    self._send_json(HTTPStatus.OK, server_ref.mobile.revoke_device(dev_id))
                    return

                if path == "/api/mobile/revoke-all":
                    stop_l = bool(body.get("stop_listener", False))
                    self._send_json(HTTPStatus.OK, server_ref.mobile.revoke_all(stop_listener=stop_l))
                    return

                if path == "/api/voice-messenger/mode":
                    try:
                        res = server_ref.voice_messenger.set_mode(
                            read_mode=body.get("read_mode"),
                            dnd=body.get("dnd"),
                            allowed_rooms=body.get("allowed_rooms"),
                            muted_rooms=body.get("muted_rooms"),
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except VoiceMessengerRefusal as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, exc.to_dict())
                    return

                if path == "/api/voice-messenger/incoming":
                    try:
                        res = server_ref.voice_messenger.ingest_incoming(
                            channel=str(body.get("channel") or "kakao_companion"),
                            room_id=str(body.get("room_id") or ""),
                            sender=str(body.get("sender") or ""),
                            text=str(body.get("text") or ""),
                            reply_to=body.get("reply_to"),
                            member_count=int(body.get("member_count", 2)),
                            is_broadcast=bool(body.get("is_broadcast", False)),
                            verified_room=bool(body.get("verified_room", True)),
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except VoiceMessengerRefusal as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, exc.to_dict())
                    return

                if path == "/api/voice-messenger/dictate":
                    try:
                        res = server_ref.voice_messenger.prepare_reply(
                            spoken_text=str(body.get("spoken_text") or body.get("text") or ""),
                            matter_id=mid,
                            mode=str(body.get("mode") or "verbatim"),
                            channel=body.get("channel"),
                            room_id=body.get("room_id"),
                            recipient=body.get("recipient"),
                            reply_to=body.get("reply_to"),
                            member_count=body.get("member_count"),
                            is_broadcast=body.get("is_broadcast"),
                            verified_room=body.get("verified_room"),
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except VoiceMessengerRefusal as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, exc.to_dict())
                    return

                if path == "/api/voice-messenger/confirm":
                    try:
                        res = server_ref.voice_messenger.confirm_reply(
                            challenge_id=str(body.get("challenge_id") or ""),
                            spoken_answer=body.get("spoken_answer"),
                            audio_path=body.get("audio_path"),
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except VoiceMessengerRefusal as exc:
                        status_code = HTTPStatus.CONFLICT if exc.code == "VOICE_CONFIRM_REPLAYED" else HTTPStatus.BAD_REQUEST
                        self._send_json(status_code, exc.to_dict())
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})

        return MaruHandler

    def start(self, *, background: bool = True) -> str:
        self._httpd = ThreadingHTTPServer(("127.0.0.1", self.port), self._build_handler())
        if background:
            self._thread = threading.Thread(target=self._httpd.serve_forever, name="sallim-maru-server", daemon=True)
            self._thread.start()
        return self.url

    def serve_forever(self) -> None:
        if self._httpd is None:
            self.start(background=False)
        assert self._httpd is not None
        try:
            self._httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def stop(self) -> None:
        try:
            self.mobile.stop()
        except Exception:
            pass
        try:
            self.jobs.shutdown()
            self.center.close()
        except Exception:
            pass
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None


def run_daemon_cli(argv: list[str] | None = None) -> int:
    """살림.app 네이티브 셸이 파이프 핸드셰이크로 기동하는 백그라운드 마루 데몬 진입점."""
    parser = argparse.ArgumentParser(prog="sallim-maru-daemon")
    parser.add_argument("--db", default=str(Path.home() / ".sallim" / "ledger.db"))
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--matter", default="m:default")
    parser.add_argument("--no-seed", action="store_true")
    parser.add_argument("--daemon", action="store_true")
    parser.add_argument("--runtime-file", default=str(Path.home() / ".sallim" / "maru_runtime.json"))
    args = parser.parse_args(argv)

    ledger = Ledger(Path(args.db).expanduser())
    if not args.no_seed:
        seed_maru_demo(ledger, matter_id=args.matter, force=False)
    if ledger.get_matter(args.matter, include_locked=True) is None:
        ledger.create_matter(args.matter, "내 살림")

    srv = MaruServer(ledger, matter_id=args.matter, port=args.port)
    srv.start(background=False)

    runtime_path = Path(args.runtime_file).expanduser()
    runtime_path.parent.mkdir(parents=True, exist_ok=True)
    runtime_info = {
        "pid": os.getpid(),
        "port": srv.actual_port,
        "base_url": srv.base_url,
        "matter_id": args.matter,
        "db": str(ledger.db_path.resolve()),
    }
    runtime_path.write_text(json.dumps(runtime_info, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(runtime_path, 0o600)
    except OSError:
        pass

    # 보안 핵심: 토큰은 CLI 인자/환경변수가 아닌 stdout READY 파이프 1회 출력으로만 부모(살림.app)에 전달
    ready_payload = {
        "pid": os.getpid(),
        "port": srv.actual_port,
        "base_url": srv.base_url,
        "token": srv.session_token,
        "csrf_token": srv.csrf_token,
        "matter_id": args.matter,
    }
    print("READY " + json.dumps(ready_payload, ensure_ascii=False, separators=(",", ":")), flush=True)

    def _handle_term(_signum: int, _frame: Any) -> None:
        threading.Thread(target=srv.stop, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_term)
    signal.signal(signal.SIGINT, _handle_term)
    try:
        srv.serve_forever()
    finally:
        try:
            if runtime_path.exists():
                cur = json.loads(runtime_path.read_text(encoding="utf-8"))
                if cur.get("pid") == os.getpid():
                    runtime_path.unlink()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(run_daemon_cli())
