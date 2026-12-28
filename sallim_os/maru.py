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
from .mobile import MobileCompanionServer, answer_ask_compat, ensure_paired_device_table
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
body{{font-family:Arial,'Apple SD Gothic Neo','Noto Sans KR',sans-serif;color:#1f1d19;line-height:1.65;margin:0;padding:16px}}
h1{{font-size:20px;border-bottom:2px solid #1b684b;padding-bottom:8px;margin:0 0 14px}}
pre{{white-space:pre-wrap;font-family:inherit;background:#f7f5ef;padding:14px;border-radius:10px;border:1px solid #ddd6c8}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{border:1px solid #ccc6b8;padding:8px 10px;text-align:left}}
th{{background:#ece7dc}}
.foot{{margin-top:18px;font-size:11px;color:#686359}}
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
    return f"""<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#F5F5F3">
<title>Kordel</title>
<style>
:root{{
  --bg-canvas:#F5F5F3;
  --bg-sheet:#FFFFFF;
  --bg-subtle:#EFEEEA;
  --bg-hover:#EAE9E4;
  --ink-primary:#18181B;
  --ink-secondary:#57534E;
  --ink-muted:#78716C;
  --border-hairline:#E5E4DF;
  --accent-action:#1D4ED8;
  --accent-action-hover:#1E40AF;
  --accent-safe:#15803D;
  --accent-safe-bg:#F0FDF4;
  --accent-warn:#B91C1C;
  --accent-warn-bg:#FEF2F2;
  --accent-amber:#92400E;
  --accent-amber-bg:#FFFBEB;
  --font-sans:-apple-system,BlinkMacSystemFont,"SF Pro Text","Apple SD Gothic Neo","Pretendard","Noto Sans KR",sans-serif;
  --font-mono:ui-monospace,"SF Mono",Menlo,Monaco,monospace;
  --radius-md:10px;
  --radius-sm:7px;
  --sidebar-w:248px;
}}
*{{box-sizing:border-box}}
html,body{{
  margin:0;
  padding:0;
  overflow-x:clip;
  background:var(--bg-canvas);
  color:var(--ink-primary);
  font:14px/1.6 var(--font-sans);
  font-variant-numeric:tabular-nums;
  word-break:keep-all;
  -webkit-font-smoothing:antialiased;
}}
.demo-banner{{
  background:var(--accent-amber-bg);
  border-bottom:1px solid #FDE68A;
  padding:8px 20px;
  font-size:13px;
  color:var(--ink-primary);
  display:none;
  align-items:center;
  justify-content:center;
  gap:12px;
}}
.app-shell{{
  display:grid;
  grid-template-columns:var(--sidebar-w) minmax(0,1fr);
  min-height:100vh;
}}
.sidebar{{
  background:var(--bg-canvas);
  border-right:1px solid var(--border-hairline);
  padding:18px 14px 16px;
  display:flex;
  flex-direction:column;
  gap:18px;
  position:sticky;
  top:0;
  height:100vh;
  overflow-y:auto;
}}
.brand-row{{
  display:flex;
  align-items:center;
  justify-content:space-between;
  padding:2px 6px;
}}
.brand{{
  display:inline-flex;
  align-items:center;
  gap:8px;
  font-weight:700;
  font-size:16px;
  letter-spacing:-0.02em;
  color:var(--ink-primary);
}}
.nav-group{{display:flex;flex-direction:column;gap:2px}}
.nav-label{{
  font-size:12px;
  font-weight:500;
  color:var(--ink-muted);
  padding:0 8px 6px;
  display:flex;
  align-items:center;
  justify-content:space-between;
}}
.nav-item{{
  display:flex;
  align-items:center;
  gap:8px;
  width:100%;
  text-align:left;
  padding:7px 9px;
  border:0;
  border-radius:var(--radius-sm);
  background:transparent;
  color:var(--ink-secondary);
  font:inherit;
  font-size:13.5px;
  font-weight:500;
  text-decoration:none;
  cursor:pointer;
  transition:background-color .12s ease,color .12s ease;
}}
.nav-item:hover{{background:var(--bg-hover);color:var(--ink-primary)}}
.nav-item.active{{background:var(--bg-sheet);color:var(--ink-primary);font-weight:600;box-shadow:0 1px 2px rgba(24,24,27,.06)}}
.nav-item svg{{flex:none;color:var(--ink-muted)}}
.nav-item.active svg{{color:var(--ink-primary)}}
.matter-list{{display:flex;flex-direction:column;gap:2px}}
.matter-btn{{
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:6px;
  width:100%;
  text-align:left;
  padding:6px 9px;
  border:0;
  border-radius:var(--radius-sm);
  background:transparent;
  color:var(--ink-secondary);
  font:inherit;
  font-size:13px;
  cursor:pointer;
  transition:background-color .12s ease,color .12s ease;
}}
.matter-btn:hover{{background:var(--bg-hover);color:var(--ink-primary)}}
.matter-btn.active{{background:var(--bg-sheet);color:var(--ink-primary);font-weight:600;box-shadow:0 1px 2px rgba(24,24,27,.06)}}
.matter-title-txt{{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}}
.sidebar-foot{{
  margin-top:auto;
  padding-top:12px;
  border-top:1px solid var(--border-hairline);
  display:flex;
  flex-direction:column;
  gap:6px;
  font-size:12px;
  color:var(--ink-secondary);
}}
.status-row{{
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:8px;
  padding:3px 6px;
  border-radius:var(--radius-sm);
  text-decoration:none;
  color:var(--ink-secondary);
}}
.status-row.clickable{{cursor:pointer;background:transparent;border:0;font:inherit;width:100%;text-align:left}}
.status-row.clickable:hover{{background:var(--bg-hover);color:var(--ink-primary)}}
.status-val{{font-weight:500;color:var(--ink-primary);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:140px}}
.status-val.ok{{color:var(--accent-safe)}}
.status-val.warn{{color:var(--accent-warn)}}

.workspace{{
  background:var(--bg-sheet);
  min-width:0;
  display:flex;
  flex-direction:column;
}}
.ws-header{{
  padding:16px 32px 14px;
  border-bottom:1px solid var(--border-hairline);
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:16px;
  flex-wrap:wrap;
  background:var(--bg-sheet);
  position:sticky;
  top:0;
  z-index:15;
}}
.ws-title-group{{display:flex;align-items:center;gap:10px;min-width:0}}
.ws-title{{
  margin:0;
  font-size:18px;
  font-weight:700;
  letter-spacing:-0.02em;
  text-wrap:balance;
  overflow-wrap:break-word;
  min-width:0;
}}
.ws-controls{{display:flex;align-items:center;gap:6px;flex-wrap:wrap}}

.ws-body{{
  width:100%;
  max-width:1120px;
  margin:0 auto;
  padding:18px 32px 52px;
}}
.composer{{
  display:flex;
  align-items:center;
  gap:8px;
  padding:7px 10px 7px 14px;
  border:1px solid var(--border-hairline);
  border-radius:var(--radius-md);
  background:var(--bg-canvas);
  margin-bottom:18px;
  transition:border-color .14s ease,background-color .14s ease;
}}
.composer:focus-within{{
  background:var(--bg-sheet);
  border-color:var(--ink-primary);
}}
.composer input{{
  flex:1;
  min-width:0;
  border:0;
  background:transparent;
  color:var(--ink-primary);
  font:inherit;
  font-size:14.5px;
  padding:5px 2px;
  outline:none;
}}
.composer input::placeholder{{color:var(--ink-muted)}}

button,select,input[type="text"],textarea{{
  font:inherit;
  color:var(--ink-primary);
}}
button,select{{
  display:inline-flex;
  align-items:center;
  justify-content:center;
  gap:5px;
  padding:6px 11px;
  border:1px solid var(--border-hairline);
  border-radius:var(--radius-sm);
  background:var(--bg-sheet);
  font-size:13px;
  font-weight:500;
  cursor:pointer;
  transition:background-color .12s ease,border-color .12s ease,color .12s ease;
}}
button:hover:not(:disabled),select:hover{{background:var(--bg-subtle)}}
button:disabled{{opacity:.45;cursor:not-allowed}}
button.primary{{
  background:var(--accent-action);
  color:var(--bg-sheet);
  border-color:var(--accent-action);
  font-weight:600;
}}
button.primary:hover:not(:disabled){{
  background:var(--accent-action-hover);
  border-color:var(--accent-action-hover);
}}
button.ink{{
  background:var(--ink-primary);
  color:var(--bg-sheet);
  border-color:var(--ink-primary);
  font-weight:600;
}}
button.warn{{
  background:var(--accent-warn-bg);
  color:var(--accent-warn);
  border-color:#FECACA;
  font-weight:600;
}}
button.quiet{{
  border-color:transparent;
  background:transparent;
  color:var(--ink-secondary);
}}
button.quiet:hover:not(:disabled){{background:var(--bg-subtle);color:var(--ink-primary)}}
button.icon-btn{{padding:6px 8px}}
button.active-toggle{{background:var(--ink-primary);color:var(--bg-sheet);border-color:var(--ink-primary)}}
:focus-visible{{outline:2px solid var(--accent-action);outline-offset:2px}}

.zoom-view{{display:none}}
.zoom-view.active{{display:block}}

.sheet-layout{{
  display:grid;
  grid-template-columns:minmax(0,1.45fr) minmax(0,0.85fr);
  gap:32px;
  align-items:start;
}}
.board-layout{{
  display:grid;
  grid-template-columns:minmax(0,0.92fr) minmax(0,1.25fr) minmax(0,0.83fr);
  gap:24px;
  align-items:start;
}}
@media(max-width:1060px){{
  .app-shell{{grid-template-columns:1fr}}
  .sidebar{{position:static;height:auto;border-right:0;border-bottom:1px solid var(--border-hairline)}}
  .sheet-layout,.board-layout{{grid-template-columns:1fr}}
  .ws-header,.ws-body{{padding-left:18px;padding-right:18px}}
}}

.section-block{{
  padding:18px 0;
  border-top:1px solid var(--border-hairline);
}}
.section-block:first-child{{padding-top:0;border-top:0}}
.section-head{{
  margin:0 0 10px;
  font-size:15px;
  font-weight:600;
  letter-spacing:-0.015em;
  display:flex;
  justify-content:space-between;
  align-items:center;
  gap:10px;
  flex-wrap:wrap;
  text-wrap:balance;
}}
.sub-head{{
  margin:16px 0 8px;
  font-size:13px;
  font-weight:600;
  color:var(--ink-secondary);
}}
.meta{{font-size:12.5px;color:var(--ink-secondary)}}
.mono{{font-family:var(--font-mono);font-size:12px}}
.surface-box{{
  white-space:pre-wrap;
  background:var(--bg-canvas);
  padding:12px 14px;
  border-radius:var(--radius-sm);
  font-size:13.5px;
  line-height:1.62;
  color:var(--ink-primary);
}}
.tag{{
  display:inline-flex;
  align-items:center;
  padding:2px 8px;
  border-radius:999px;
  background:var(--bg-subtle);
  color:var(--ink-secondary);
  font-size:12px;
  font-weight:500;
}}
.tag.ok{{background:var(--accent-safe-bg);color:var(--accent-safe)}}
.tag.warn{{background:var(--accent-warn-bg);color:var(--accent-warn)}}
.tag.info{{background:#EFF6FF;color:var(--accent-action)}}

.callout-ask{{
  border:1px solid var(--accent-action);
  border-radius:var(--radius-md);
  padding:14px 16px;
  margin-bottom:16px;
  background:#F8FAFF;
}}
.callout-seal{{
  border:1px solid #FECACA;
  border-radius:var(--radius-md);
  padding:14px 16px;
  margin-bottom:16px;
  background:var(--accent-warn-bg);
}}
.unseen-banner{{
  border:1px solid #FDE68A;
  padding:11px 14px;
  background:var(--accent-amber-bg);
  border-radius:var(--radius-sm);
  margin-top:10px;
  font-size:13px;
}}
.item-row{{
  padding:12px 0;
  border-bottom:1px solid var(--border-hairline);
}}
.item-row:last-child{{border-bottom:0}}
.hit{{
  padding:10px 12px;
  border-radius:var(--radius-sm);
  cursor:pointer;
  transition:background-color .12s ease;
}}
.hit+.hit{{border-top:1px solid var(--border-hairline);border-radius:0}}
.hit:hover{{background:var(--bg-canvas)}}
.chip{{
  display:inline-block;
  padding:2px 8px;
  border-radius:999px;
  background:var(--accent-safe-bg);
  color:var(--accent-safe);
  font-size:12px;
  cursor:pointer;
}}
.row{{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;align-items:center}}
.seg-group{{
  display:inline-flex;
  background:var(--bg-canvas);
  border:1px solid var(--border-hairline);
  border-radius:var(--radius-sm);
  padding:2px;
  gap:2px;
}}
.seg-btn{{
  border:0;
  background:transparent;
  padding:4px 9px;
  font-size:12px;
  border-radius:5px;
  color:var(--ink-secondary);
}}
.seg-btn.active{{background:var(--ink-primary);color:var(--bg-sheet);font-weight:600}}
input[type="text"],textarea{{
  width:100%;
  padding:9px 11px;
  border:1px solid var(--border-hairline);
  border-radius:var(--radius-sm);
  background:var(--bg-canvas);
  font-size:13.5px;
}}
textarea{{min-height:76px;resize:vertical}}
iframe.lens{{
  width:100%;
  height:520px;
  border:1px solid var(--border-hairline);
  border-radius:var(--radius-md);
  background:var(--bg-sheet);
}}
ul.clean{{list-style:none;padding:0;margin:0}}
ul.clean li{{padding:8px 0;border-bottom:1px solid var(--border-hairline);font-size:13px}}
ul.clean li:last-child{{border-bottom:0}}
table.data{{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}}
table.data th,table.data td{{border-bottom:1px solid var(--border-hairline);padding:7px 8px;text-align:left}}
table.data th{{color:var(--ink-secondary);font-weight:600}}
.dropzone{{
  border:1.5px dashed var(--border-hairline);
  border-radius:var(--radius-md);
  padding:14px;
  text-align:center;
  font-size:13px;
  color:var(--ink-secondary);
  background:var(--bg-canvas);
  margin-top:8px;
}}
.dropzone.over{{border-color:var(--accent-action);background:#EFF6FF;color:var(--ink-primary)}}
.modal-bg{{
  position:fixed;
  inset:0;
  background:rgba(24,24,27,.45);
  z-index:50;
  display:none;
  align-items:center;
  justify-content:center;
  padding:16px;
}}
.modal-bg.open{{display:flex}}
.modal{{
  width:100%;
  max-width:460px;
  background:var(--bg-sheet);
  border-radius:14px;
  padding:20px;
  box-shadow:0 18px 42px rgba(24,24,27,.18);
  max-height:88vh;
  overflow:auto;
  overscroll-behavior:contain;
}}
.qr-box{{
  display:flex;
  justify-content:center;
  padding:14px;
  background:var(--bg-sheet);
  border:1px solid var(--border-hairline);
  border-radius:var(--radius-md);
  margin:10px 0;
}}
.stream-box{{
  background:var(--accent-safe-bg);
  border:1px solid #BBF7D0;
  border-radius:var(--radius-sm);
  padding:10px 12px;
  margin-bottom:12px;
  font-size:13px;
}}
.bshot-thumb{{
  width:100%;
  max-height:200px;
  object-fit:cover;
  object-position:top;
  border-radius:var(--radius-sm);
  border:1px solid var(--border-hairline);
  margin-top:8px;
  cursor:pointer;
  background:var(--bg-sheet);
}}
.sr-only{{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}}
@media(prefers-reduced-motion:reduce){{
  *{{transition:none!important;animation:none!important}}
}}
</style>
</head>
<body>
<div id="demoBanner" class="demo-banner">
  <span>체험용 기본 작업 공간입니다. 내 문서 폴더를 연결하면 바로 실사용 공간으로 전환됩니다.</span>
  <button class="primary" id="btnConnectFolder">내 문서 폴더 연결하기</button>
</div>

<div class="app-shell">
  <!-- 좌측 사이드바 -->
  <aside class="sidebar" aria-label="작업 및 탐색">
    <div class="brand-row">
      <div class="brand" translate="no">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/><circle cx="12" cy="12" r="1.5" fill="currentColor"/></svg>
        <span>Kordel</span>
      </div>
      <button class="quiet icon-btn" id="btnNewMatter" title="새 작업 만들기" aria-label="새 작업 만들기">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" aria-hidden="true"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
      </button>
    </div>

    <div class="nav-group">
      <div class="nav-label">
        <span>작업 목록</span>
      </div>
      <select id="matterSelect" class="sr-only" aria-label="작업 선택"></select>
      <div id="matterList" class="matter-list"></div>
    </div>

    <nav class="nav-group zoom-tabs" aria-label="화면 전환">
      <div class="nav-label"><span>보기</span></div>
      <button class="nav-item active" data-tab="sheet">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><line x1="3" y1="10" x2="21" y2="10"/></svg>
        <span>오늘 · 한 장</span>
      </button>
      <button class="nav-item" data-tab="board">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
        <span>문서와 출처 · 한 판</span>
      </button>
      <button class="nav-item" data-tab="oneline">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
        <span>빠른 검색 · 한 줄</span>
      </button>
      <a class="nav-item" href="/brains">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.08a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.08a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
        <span>두뇌 설정</span>
      </a>
    </nav>

    <div class="sidebar-foot" id="statusStrip">
      <div class="status-row">
        <span>장부 무결성</span>
        <span class="status-val ok" id="chainBadge">검증 중…</span>
      </div>
      <div class="status-row">
        <span>음성 메신저</span>
        <span class="status-val" id="voiceMessengerBadge">발신자 안내</span>
      </div>
      <a class="status-row clickable" id="brainBadge" href="/brains" title="두뇌 연결 센터 열기">
        <span>연결 두뇌</span>
        <span class="status-val" id="brainBadgeVal">확인 중…</span>
      </a>
      <button class="status-row clickable" id="btnMobileQr">
        <span>아이폰 연결</span>
        <span class="status-val" id="mobileBadge">꺼짐</span>
      </button>
      <div class="status-row">
        <span>자료 확인</span>
        <span class="status-val" id="checkedBadge">대기 중</span>
      </div>
      <span id="voiceStatus" class="sr-only" aria-live="polite">음성: 온디바이스 대기</span>
    </div>
  </aside>

  <!-- 우측 메인 종이 시트 -->
  <div class="workspace">
    <header class="ws-header">
      <div class="ws-title-group">
        <h1 class="ws-title" id="activeMatterTitle">작업 불러오는 중…</h1>
      </div>
      <div class="ws-controls">
        <select id="brainMode" aria-label="두뇌 고르기">
          <option value="auto">두뇌: 알아서</option>
          <option value="apple">이 맥의 내장 모델</option>
          <option value="local">로컬 모델</option>
          <option value="claude">Claude 구독</option>
          <option value="codex">Codex 구독</option>
          <option value="offline">모델 없이 ($0)</option>
        </select>
        <button id="btnLockMatter" title="잠긴 서랍 토글">잠금 해제됨</button>
        <button id="btnHushMatter" aria-pressed="false" title="비밀 서랍으로 지정하면 문서를 이 맥 밖으로 보내지 않습니다">비밀 서랍</button>
      </div>
    </header>

    <main class="ws-body">
      <!-- 단일 명령 입력창 -->
      <div class="composer" data-zoom="oneline">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="color:var(--ink-muted);flex:none"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
        <input id="qInput" type="search" autocomplete="off" aria-label="시킬 일이나 찾을 문서 입력" placeholder="시킬 일이나 찾을 문서를 적어 주세요… (⌘K)">
        <button class="quiet icon-btn" id="btnVoice" aria-label="음성 입력" title="음성 입력">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" y1="19" x2="12" y2="22"/></svg>
        </button>
        <button class="quiet icon-btn" id="btnTts" aria-label="요약 읽기" title="요약 읽기">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/></svg>
        </button>
        <button class="quiet" id="btnFind">찾기</button>
        <button class="primary" id="btnAsk">실행</button>
      </div>

      <!-- 확인 질문 & 모바일 도장 요청 -->
      <div id="asksBanner"></div>
      <div id="sealReqBanner"></div>

      <!-- 1배율: 빠른 검색 · 한 줄 -->
      <section id="tab-oneline" class="zoom-view">
        <div class="section-block">
          <h2 class="section-head">한 줄 요약 및 빠른 검색</h2>
          <div id="oneLineSummary" class="surface-box">불러오는 중…</div>
          <div id="oneLineHits" style="margin-top:14px"></div>
        </div>
      </section>

      <!-- 2배율: 오늘 · 한 장 -->
      <section id="tab-sheet" class="zoom-view active">
        <div class="sheet-layout">
          <div>
            <!-- 결재 대기 항목 -->
            <div class="section-block">
              <h2 class="section-head">도장 확인 대기 <span class="meta">본체 승인 후 1회 실행</span></h2>
              <div id="pendingEffects"><p class="meta">대기 중인 외부 발송이 없습니다.</p></div>
            </div>

            <!-- 실시간 대화 기록 -->
            <div class="section-block">
              <h2 class="section-head">대화 및 작업 기록 <span class="meta" id="jobCountMeta"></span></h2>
              <div id="liveStreamBox" class="stream-box" style="display:none" aria-live="polite"></div>
              <div id="chatThread"><p class="meta">위 입력창에 일을 적고 Enter를 누르면 연결된 두뇌가 문서를 확인해 정리합니다.</p></div>
            </div>

            <!-- 오늘 요약 & 문서 출고 -->
            <div class="section-block">
              <h2 class="section-head">오늘 요약
                <span class="row" style="margin-top:0">
                  <button id="btnRecipe">요약 갱신</button>
                  <button id="btnExportPdf">PDF</button>
                  <button id="btnExportHtml">HTML</button>
                  <button id="btnExportXlsx">XLSX</button>
                  <button id="btnExportHwpx">HWPX</button>
                </span>
              </h2>
              <div id="todayCards">불러오는 중…</div>
              <div id="todayUnseen"></div>
            </div>

            <!-- 웹 조회 보고 -->
            <div class="section-block" id="browseReportsCard" style="display:none">
              <h2 class="section-head">웹 조회 보고 <span class="tag">웹 조회 참고</span></h2>
              <div id="browseReportsBox"></div>
            </div>

            <!-- 구조화 표 산출물 -->
            <div class="section-block" id="tableArtifactsCard" style="display:none">
              <h2 class="section-head">정리 표 · 산출물</h2>
              <div id="tableArtifactsBox"></div>
            </div>
          </div>

          <div>
            <!-- 백그라운드 핸즈프리 음성 메신저 -->
            <div class="section-block">
              <h2 class="section-head">백그라운드 음성 메신저
                <div class="seg-group" role="group" aria-label="음성 메신저 읽기 모드">
                  <button class="seg-btn" data-vmmode="off">꺼짐</button>
                  <button class="seg-btn active" data-vmmode="announce_sender">발신자 안내</button>
                  <button class="seg-btn" data-vmmode="read_aloud">바로 읽기</button>
                </div>
              </h2>
              <p class="meta" style="margin:0 0 10px">카톡·슬랙·텔레그램 창을 띄우지 않고 온디바이스 음성으로 듣고, 말한 그대로 복창 확인 후 전송합니다.</p>
              <div id="vmInboxList"></div>
              <div class="row" style="margin-top:10px">
                <input id="vmDictateInput" type="text" autocomplete="off" aria-label="음성 답장 발화" placeholder="예: 박지훈 님 카톡에 공항 도착했어 30분 뒤에 보자라고 그대로 보내줘" style="flex:1">
                <button id="btnVmDictate">복창 준비</button>
              </div>
              <div id="vmPendingBox" style="margin-top:8px"></div>
            </div>

            <!-- 고정 메모 -->
            <div class="section-block">
              <h2 class="section-head">고정 메모 <span class="meta">AI 변경 불가</span></h2>
              <div id="ownerGrid">불러오는 중…</div>
            </div>

            <!-- 말로 고치기 -->
            <div class="section-block">
              <h2 class="section-head">말로 고치기 <span class="meta">버퍼 정리 후 반영</span></h2>
              <p class="meta" style="margin:0 0 8px">구어체로 적고 <b>반영하기</b>를 누르면 요약 문구에 바로 반영됩니다. 확인 전에는 외부 발송이 잠깁니다.</p>
              <input id="draftPath" value="안내문구" aria-label="수정 대상 항목" style="margin-bottom:8px">
              <textarea id="voiceDraftInput" aria-label="말로 고칠 내용" placeholder="예: 출발 전 탑승권과 법인카드를 꼭 챙기라고 고쳐 줘"></textarea>
              <div class="row">
                <button id="btnAddTurn">버퍼에 담기</button>
                <button class="ink" id="btnKnot">반영하기</button>
                <button class="warn" id="btnMarkSeen">확인 완료</button>
              </div>
              <h3 class="sub-head">열린 말 버퍼</h3>
              <ul id="turnList" class="clean"></ul>
            </div>
          </div>
        </div>
      </section>

      <!-- 3배율: 문서와 출처 · 한 판 -->
      <section id="tab-board" class="zoom-view">
        <div class="board-layout">
          <!-- 왼쪽: 원문 근거 및 폴더 색인 -->
          <div class="section-block" style="padding-top:0;border-top:0">
            <h2 class="section-head">원문 근거 및 색인
              <button class="primary" id="btnPickIngest">폴더·파일 추가</button>
            </h2>
            <div class="row" style="margin-top:0;margin-bottom:8px">
              <input id="ingestPathInput" type="text" autocomplete="off" aria-label="문서 경로 입력" placeholder="폴더 또는 파일 경로 입력…" style="flex:1">
              <button id="btnRunIngest">색인</button>
            </div>
            <div id="dropzone" class="dropzone">여기에 문서 파일(.hwpx, .xlsx, .pdf, .md 등)을 놓으면 원본을 건드리지 않고 색인합니다</div>
            <div id="ingestStatus" class="meta" style="margin-top:6px" aria-live="polite"></div>

            <h3 class="sub-head">선택한 근거 원문</h3>
            <div id="evidenceDetail" class="surface-box">항목이나 검색 결과를 누르면 원본 파일명, 해시 지문, 전후 문맥이 표시됩니다.</div>
            <div class="row" id="evidenceActions" style="display:none">
              <button id="btnRevealEvidence">Finder에서 보기</button>
            </div>

            <h3 class="sub-head">확인된 문서 사실</h3>
            <div id="factList"></div>
          </div>

          <!-- 가운데: 원문 연결 문서 & 인터랙티브 보드 -->
          <div>
            <div class="section-block" style="padding-top:0;border-top:0">
              <h2 class="section-head">원문 연결 문서 <span class="tag ok">원문 연결됨</span></h2>
              <div id="viewArtifactBox" class="surface-box">불러오는 중…</div>
            </div>
            <div class="section-block">
              <h2 class="section-head">인터랙티브 보드
                <span class="row" style="margin-top:0">
                  <button class="primary" id="btnLensTeacher">작성자 보기</button>
                  <button id="btnLensStudent">공유용 보기</button>
                  <button id="btnExportTeacherLens">작성자 HTML</button>
                  <button id="btnExportStudentLens">공유용 HTML</button>
                </span>
              </h2>
              <iframe id="lensFrame" class="lens" sandbox="allow-scripts" src="/lens?mode=author" title="인터랙티브 보드"></iframe>
            </div>
          </div>

          <!-- 오른쪽: 감사 · 인수인계 · 출고 목록 -->
          <div class="section-block" style="padding-top:0;border-top:0">
            <h2 class="section-head">무결성 감사</h2>
            <div id="gateAuditBox" class="surface-box">불러오는 중…</div>
            <h3 class="sub-head">두뇌 인수인계 기록</h3>
            <div id="wakeBox" class="surface-box">인수인계 기록 없음</div>
            <h3 class="sub-head">출고된 문서</h3>
            <div id="exportList"><span class="meta">아직 출고된 문서가 없습니다.</span></div>
            <h3 class="sub-head">웹 조회 참고</h3>
            <div id="boardBrowseList"><span class="meta">수집된 웹 조회 보고가 없습니다.</span></div>
          </div>
        </div>
      </section>
    </main>
  </div>
</div>

<!-- 아이폰 QR 모달 -->
<div class="modal-bg" id="qrModal">
  <div class="modal">
    <h2 class="section-head">
      <span>아이폰 동반 연결</span>
      <button id="btnCloseQr">닫기</button>
    </h2>
    <p class="meta">아이폰 카메라로 스캔하면 1회용 코드로 연결됩니다. 외부 발송 최종 도장은 이 맥 본체에서만 승인할 수 있습니다.</p>
    <div id="qrSvgWrap" class="qr-box">QR 코드 생성 중…</div>
    <div id="qrMeta" class="surface-box mono"></div>
    <h3 class="sub-head">연결된 기기</h3>
    <div id="pairedDevicesBox" class="meta">없음</div>
    <div class="row" style="margin-top:14px">
      <button class="primary" id="btnRegenQr">새 QR 발급</button>
      <button class="warn" id="btnRevokeAll">모든 연결 끊기</button>
    </div>
  </div>
</div>

<!-- 브라우저 스크린샷 라이트박스 모달 -->
<div class="modal-bg" id="shotLightboxModal">
  <div class="modal" style="max-width:960px;width:92vw">
    <h2 class="section-head">
      <span id="shotLightboxTitle">웹 조회 증거 스크린샷</span>
      <button id="btnCloseShotLightbox">닫기</button>
    </h2>
    <div style="text-align:center;max-height:78vh;overflow:auto">
      <img id="shotLightboxImg" src="" alt="웹 조회 증거 스크린샷 확대" style="max-width:100%;height:auto;border-radius:8px;border:1px solid var(--border-hairline)">
    </div>
  </div>
</div>

<script>
"use strict";
const CSRF = {safe_csrf};
let CURRENT_MATTER = {safe_matter};
let STATE = null;
let LENS_MODE = "author";
let ACTIVE_SSE = null;
let LAST_EVIDENCE_PATH = "";
let MEDIA_REC = null;
let REC_CHUNKS = [];
let TTS_AUDIO = null;

function escapeHtml(s) {{
  return String(s ?? "").replace(/[&<>"']/g, c => ({{ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }}[c]));
}}

function openShotLightbox(src, title) {{
  const modal = document.getElementById("shotLightboxModal");
  const img = document.getElementById("shotLightboxImg");
  const ttl = document.getElementById("shotLightboxTitle");
  if (!modal || !img) return;
  img.src = src || "";
  if (ttl) ttl.textContent = title || "웹 조회 증거 스크린샷";
  modal.classList.add("open");
}}
function closeShotLightbox() {{
  const modal = document.getElementById("shotLightboxModal");
  if (modal) modal.classList.remove("open");
}}
const _btnCloseShot = document.getElementById("btnCloseShotLightbox");
if (_btnCloseShot) _btnCloseShot.onclick = closeShotLightbox;
const _shotModalBg = document.getElementById("shotLightboxModal");
if (_shotModalBg) _shotModalBg.onclick = e => {{ if (e.target === _shotModalBg) closeShotLightbox(); }};

async function api(path, opts = {{}}) {{
  const headers = Object.assign({{ "X-Kordel-CSRF": CSRF, "X-Sallim-CSRF": CSRF }}, opts.headers || {{}});
  if (opts.body && typeof opts.body !== "string" && !(opts.body instanceof Blob) && !(opts.body instanceof ArrayBuffer)) {{
    headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.body);
  }}
  const res = await fetch(path, Object.assign({{ credentials: "same-origin" }}, opts, {{ headers }}));
  const ct = res.headers.get("Content-Type") || "";
  if (ct.includes("application/json")) {{
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
    return data;
  }}
  if (!res.ok) throw new Error("HTTP " + res.status);
  return res;
}}

function _nativeBridgeHandler() {{
  const mh = window.webkit && window.webkit.messageHandlers;
  return mh ? (mh.kordelBridge || mh.sallimBridge || null) : null;
}}
function hasNativeBridge() {{
  return !!_nativeBridgeHandler();
}}
function postBridge(action, payload = {{}}) {{
  const h = _nativeBridgeHandler();
  if (h) {{
    h.postMessage(Object.assign({{ action }}, payload));
    return true;
  }}
  return false;
}}

window.__onNativeFoldersPicked = async (paths) => {{
  if (!paths || !paths.length) return;
  await runIngestPaths(paths);
}};
window.__onMicPartial = (text) => {{
  document.getElementById("voiceStatus").textContent = "듣는 중: " + text;
  document.getElementById("qInput").value = text;
}};
window.__onMicFinal = (text) => {{
  document.getElementById("voiceStatus").textContent = "음성 인식 완료";
  if (text) document.getElementById("qInput").value = text;
}};
window.__onOpenMobileQR = () => openQrModal();
window.__onFocusVoice = () => document.getElementById("btnVoice").click();

function switchTab(name) {{
  document.querySelectorAll(".zoom-tabs button[data-tab]").forEach(b => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".zoom-view").forEach(v => v.classList.toggle("active", v.id === "tab-" + name));
  try {{ if (location.hash !== "#" + name) history.replaceState(null, "", "#" + name); }} catch (_) {{}}
}}
document.querySelectorAll(".zoom-tabs button[data-tab]").forEach(b => b.onclick = () => switchTab(b.dataset.tab));
(function initTabFromHash() {{
  const h = (location.hash || "").replace("#", "");
  if (h === "board" || h === "oneline" || h === "sheet") switchTab(h);
}})();

function updateLensIframe() {{
  const fr = document.getElementById("lensFrame");
  fr.src = `/lens?mode=${{encodeURIComponent(LENS_MODE)}}&matter_id=${{encodeURIComponent(CURRENT_MATTER)}}&ts=${{Date.now()}}`;
  const isAuthor = LENS_MODE === "author" || LENS_MODE === "teacher";
  document.getElementById("btnLensTeacher").classList.toggle("primary", isAuthor);
  document.getElementById("btnLensStudent").classList.toggle("primary", !isAuthor);
}}

async function openEvidence(params) {{
  try {{
    const qs = new URLSearchParams(params).toString();
    const res = await api("/api/open?" + qs);
    const blk = res.block || (res.blocks && res.blocks[0]);
    if (!blk) return;
    const ctxLines = (res.context || [blk]).map(b => (b.id === blk.id ? "▸ " : "  ") + `[${{b.anchor}}] ${{b.text}}`).join("\\n");
    document.getElementById("evidenceDetail").textContent =
      `원본 파일: ${{blk.path || "-"}}\\n해시 지문: ${{blk.sha256 || "-"}}\\n문서 위치: ${{blk.anchor || "-"}}\\n\\n[전후 문맥]\\n${{ctxLines}}`;
    LAST_EVIDENCE_PATH = blk.path || "";
    document.getElementById("evidenceActions").style.display = LAST_EVIDENCE_PATH && !LAST_EVIDENCE_PATH.startsWith("demo://") ? "flex" : "none";
    switchTab("board");
  }} catch (e) {{
    alert("근거 열기 오류: " + e.message);
  }}
}}

let BRAINS = null, HUSH = false;
async function loadBrains() {{
  BRAINS = await api("/api/brains");
  const sel = document.getElementById("brainMode"), keep = sel.value;
  const ready = (BRAINS.groups || []).flatMap(g => g.cards).filter(c => c.ready);
  if (ready.length) {{
    sel.replaceChildren(new Option("두뇌: 알아서", "auto"), ...ready.map(c => new Option(c.title, c.id)));
    sel.value = [...sel.options].some(o => o.value === keep) ? keep : "auto";
  }}
  if (!ACTIVE_SSE) showBrain();
}}
function showBrain() {{
  if (!BRAINS) return;
  const who = (BRAINS.now && BRAINS.now[HUSH ? "hush" : "open"]) || "모델 없이";
  const bb = document.getElementById("brainBadgeVal");
  if (bb) {{
    bb.className = "status-val ok";
    bb.textContent = who + (HUSH ? " · 로컬" : "");
  }}
}}

function renderVoiceMessenger(vm) {{
  const modeMap = {{ off: "꺼짐", announce_sender: "발신자 안내", read_aloud: "바로 읽기" }};
  const policy = (vm && vm.policy) || {{ read_mode: "announce_sender" }};
  const badge = document.getElementById("voiceMessengerBadge");
  if (badge) {{
    badge.textContent = modeMap[policy.read_mode] || policy.read_mode;
    badge.className = "status-val " + (policy.read_mode === "off" ? "" : "ok");
  }}
  document.querySelectorAll("[data-vmmode]").forEach(btn => {{
    btn.classList.toggle("active", btn.dataset.vmmode === policy.read_mode);
  }});
  const msgs = (vm && vm.recent_messages) || [];
  document.getElementById("vmInboxList").innerHTML = msgs.length
    ? msgs.slice(-3).reverse().map(m => `
      <div class="item-row" style="padding:8px 0">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px">
          <b>${{escapeHtml(m.sender)}}</b>
          <span class="tag">${{escapeHtml(m.channel === "kakao_companion" ? "카톡" : m.channel)}}</span>
        </div>
        <div class="meta" style="margin-top:2px;color:var(--ink-primary)">${{escapeHtml(m.text)}}</div>
      </div>`).join("")
    : `<div class="meta">수신된 백그라운드 메시지가 없습니다.</div>`;

  const pendings = (vm && vm.pending_challenges) || [];
  document.getElementById("vmPendingBox").innerHTML = pendings.length
    ? pendings.slice(-2).map(ch => `
      <div class="unseen-banner" style="margin-top:6px">
        <div><b>복창 확인 대기</b></div>
        <div style="margin-top:4px">${{escapeHtml(ch.readback_prompt)}}</div>
        <div class="row">
          <button class="primary vm-confirm-btn" data-cid="${{escapeHtml(ch.challenge_id)}}" data-ans="응 보내">응 보내</button>
          <button class="warn vm-confirm-btn" data-cid="${{escapeHtml(ch.challenge_id)}}" data-ans="취소">취소</button>
        </div>
      </div>`).join("")
    : "";
  document.querySelectorAll(".vm-confirm-btn").forEach(b => {{
    b.onclick = async () => {{
      try {{
        await api("/api/voice-messenger/confirm", {{
          method: "POST",
          body: {{ challenge_id: b.dataset.cid, spoken_answer: b.dataset.ans }}
        }});
      }} catch (e) {{
        alert(e.message);
      }}
      await refresh();
    }};
  }});
}}

async function refresh() {{
  STATE = await api("/api/state?matter_id=" + encodeURIComponent(CURRENT_MATTER));
  CURRENT_MATTER = STATE.matter_id;

  document.getElementById("demoBanner").style.display = STATE.is_demo ? "flex" : "none";

  const ms = document.getElementById("matterSelect");
  const matters = STATE.matters || [];
  ms.innerHTML = matters.map(m => `<option value="${{escapeHtml(m.id)}}" ${{m.id === CURRENT_MATTER ? "selected" : ""}}>${{escapeHtml(m.title)}}</option>`).join("");
  document.getElementById("matterList").innerHTML = matters.map(m => `
    <button class="matter-btn ${{m.id === CURRENT_MATTER ? "active" : ""}}" data-mid="${{escapeHtml(m.id)}}">
      <span class="matter-title-txt">${{escapeHtml(m.title)}}</span>
      ${{m.hush ? `<span class="tag">비밀</span>` : (m.locked ? `<span class="tag">잠김</span>` : "")}}
    </button>`).join("");
  document.querySelectorAll("#matterList .matter-btn").forEach(btn => {{
    btn.onclick = async () => {{
      CURRENT_MATTER = btn.dataset.mid;
      await refresh();
      updateLensIframe();
    }};
  }});

  const curMatterObj = matters.find(m => m.id === CURRENT_MATTER);
  document.getElementById("activeMatterTitle").textContent = curMatterObj ? curMatterObj.title : CURRENT_MATTER;
  const lockBtn = document.getElementById("btnLockMatter");
  lockBtn.textContent = (curMatterObj && curMatterObj.locked) ? "잠김" : "잠금 해제됨";
  lockBtn.classList.toggle("active-toggle", !!(curMatterObj && curMatterObj.locked));

  HUSH = !!(curMatterObj && curMatterObj.hush);
  const hb = document.getElementById("btnHushMatter");
  if (hb) {{
    hb.setAttribute("aria-pressed", String(HUSH));
    hb.textContent = HUSH ? "비밀 서랍 켜짐" : "비밀 서랍";
    hb.classList.toggle("active-toggle", HUSH);
  }}
  if (!ACTIVE_SSE) showBrain();

  const chain = STATE.chain;
  const cb = document.getElementById("chainBadge");
  cb.textContent = chain.ok ? `정상 (${{chain.count}}건)` : "이상 감지";
  cb.className = "status-val " + (chain.ok ? "ok" : "warn");

  const view = STATE.latest_view;
  const chkb = document.getElementById("checkedBadge");
  chkb.textContent = view && view.checked_at ? view.checked_at.slice(5, 16).replace("T", " ") : "대기 중";
  chkb.className = "status-val " + (view && view.checked_at ? "ok" : "");

  const mob = STATE.mobile || {{}};
  const mb = document.getElementById("mobileBadge");
  const activeDevs = (mob.devices || []).filter(d => !d.revoked_at).length;
  mb.textContent = mob.running ? `연결됨 (${{activeDevs}}대)` : "꺼짐";
  mb.className = "status-val " + (mob.running ? "ok" : "");

  renderVoiceMessenger(STATE.voice_messenger);

  // 확인 질문 카드
  const asks = STATE.asks || [];
  document.getElementById("asksBanner").innerHTML = asks.map(a => `
    <div class="callout-ask">
      <div class="section-head" style="margin-bottom:6px">
        <span>확인이 필요합니다</span>
        <span class="meta">${{escapeHtml(a.about)}}</span>
      </div>
      <div style="font-size:14px">${{escapeHtml(a.question)}}</div>
      <div class="row">
        ${{(a.options || []).map(opt => `<button class="primary ask-ans-btn" data-aid="${{escapeHtml(a.id)}}" data-val="${{escapeHtml(opt)}}">${{escapeHtml(opt)}}</button>`).join("")}}
        <input type="text" class="ask-custom-in" data-aid="${{escapeHtml(a.id)}}" placeholder="직접 답변 입력…" style="flex:1;min-width:160px;background:var(--bg-sheet)">
        <button class="ask-custom-btn" data-aid="${{escapeHtml(a.id)}}">답변 보내기</button>
      </div>
    </div>`).join("");
  document.querySelectorAll(".ask-ans-btn").forEach(b => {{
    b.onclick = () => submitAskAnswer(b.dataset.aid, b.dataset.val);
  }});
  document.querySelectorAll(".ask-custom-btn").forEach(b => {{
    b.onclick = () => {{
      const inp = document.querySelector(`.ask-custom-in[data-aid="${{b.dataset.aid}}"]`);
      if (inp && inp.value.trim()) submitAskAnswer(b.dataset.aid, inp.value.trim());
    }};
  }});

  // 모바일 도장 요청 배너
  const sreqs = (mob.seal_requests || []).slice(-3);
  document.getElementById("sealReqBanner").innerHTML = sreqs.length
    ? `<div class="callout-seal"><b>아이폰에서 도장 확인 요청이 도착했습니다 (${{sreqs.length}}건)</b><div class="row">${{sreqs.map(r => `<button class="primary inline-seal-btn" data-eid="${{escapeHtml(r.effect_id)}}">도장 확인하기: ${{escapeHtml(r.purpose)}}</button>`).join("")}}</div></div>`
    : "";

  // 대화 스레드
  const jobs = STATE.jobs || [];
  document.getElementById("jobCountMeta").textContent = jobs.length ? `최근 ${{jobs.length}}건` : "";
  document.getElementById("chatThread").innerHTML = jobs.length
    ? jobs.slice(0, 8).map(j => `
      <div class="item-row">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <span style="font-weight:600">${{escapeHtml(j.prompt)}}</span>
          <span>
            ${{j.model_label ? `<span class="tag info">${{escapeHtml(j.model_label)}}</span>` : ""}}
            <span class="tag ${{j.status === "completed" ? "ok" : ""}}">${{escapeHtml(j.status === "completed" ? "완료" : j.status)}}</span>
          </span>
        </div>
        <div class="surface-box" style="margin-top:8px">${{escapeHtml(j.output_text || j.error || "진행 중…")}}</div>
      </div>`).join("")
    : `<p class="meta">위 입력창에 일을 적고 Enter를 누르면 연결된 두뇌가 문서를 확인해 정리합니다.</p>`;

  // 한 줄 요약
  document.getElementById("oneLineSummary").textContent = view
    ? view.rendered
    : "아직 생성된 요약이 없습니다. 요약 갱신 버튼을 눌러 시작해 보세요.";

  // 오늘 요약 & 미확인 음성 수정
  document.getElementById("todayCards").innerHTML = view
    ? `<div class="surface-box">${{escapeHtml(view.rendered)}}</div><p class="meta" style="margin:6px 0 0">원본 확인 시각: ${{escapeHtml(view.checked_at || "없음")}} · 판 #${{view.input_gen}}</p>`
    : `<p class="meta">요약 생성 전입니다.</p>`;

  const unseen = STATE.unseen_ops || [];
  document.getElementById("todayUnseen").innerHTML = unseen.length
    ? `<div class="unseen-banner"><b>말로 수정한 항목 확인 필요 (${{unseen.length}}건)</b>: ${{unseen.map(u => `${{escapeHtml(u.path)}}="${{escapeHtml(u.new_val)}}"`).join(", ")}}<div class="row"><button class="primary" id="btnInlineSeen">확인 완료 (발송 잠금 해제)</button></div></div>`
    : "";
  const inlineSeen = document.getElementById("btnInlineSeen");
  if (inlineSeen) inlineSeen.onclick = async () => {{
    await api("/api/seen", {{ method: "POST", body: {{ matter_id: CURRENT_MATTER }} }});
    await refresh();
  }};

  // 웹 조회 보고
  const bReps = STATE.browse_reports || [];
  const bCard = document.getElementById("browseReportsCard");
  if (bReps.length) {{
    bCard.style.display = "block";
    const statusLabel = st => st === "completed" ? "완료" : (st === "paused_human_verification" ? "사람 확인 대기" : (st === "draft_requires_seal" ? "도장 확인 대기" : "실패"));
    const statusClass = st => st === "completed" ? "ok" : "warn";
    document.getElementById("browseReportsBox").innerHTML = bReps.slice(0, 6).map(r => `
      <div class="item-row">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <b>${{escapeHtml(r.title || r.goal || "웹 조회 결과")}}</b>
          <span>
            <span class="tag ${{statusClass(r.status)}}">${{escapeHtml(statusLabel(r.status))}}</span>
            <span class="tag">웹 조회 참고</span>
          </span>
        </div>
        <div class="meta" style="word-break:break-all;margin-top:2px">${{escapeHtml(r.final_url || r.start_url)}}</div>
        ${{r.summary_text ? `<div class="surface-box" style="margin-top:6px">${{escapeHtml(r.summary_text.slice(0, 320))}}</div>` : ""}}
        ${{r.screenshot_url ? `<img class="bshot-thumb" src="${{escapeHtml(r.screenshot_url)}}" data-shot-src="${{escapeHtml(r.screenshot_url)}}" data-shot-title="${{escapeHtml(r.title || r.final_url || '웹 조회 증거 스크린샷')}}" alt="웹 조회 증거 스크린샷">` : ""}}
      </div>`).join("");
    document.getElementById("boardBrowseList").innerHTML = bReps.slice(0, 6).map(r => `
      <div class="item-row">
        <b>${{escapeHtml(r.title || r.final_url)}}</b> <span class="tag">웹 조회 참고</span>
        <div class="meta" style="word-break:break-all">${{escapeHtml(r.final_url || r.start_url)}}</div>
        ${{r.screenshot_url ? `<img class="bshot-thumb" style="max-height:130px" src="${{escapeHtml(r.screenshot_url)}}" data-shot-src="${{escapeHtml(r.screenshot_url)}}" data-shot-title="${{escapeHtml(r.title || r.final_url || '스크린샷')}}" alt="스크린샷">` : ""}}
      </div>`).join("");
    document.querySelectorAll(".bshot-thumb").forEach(img => {{
      img.onclick = () => openShotLightbox(img.dataset.shotSrc || img.src, img.dataset.shotTitle || "웹 조회 증거 스크린샷");
    }});
  }} else {{
    bCard.style.display = "none";
    document.getElementById("boardBrowseList").innerHTML = `<span class="meta">수집된 웹 조회 보고가 없습니다.</span>`;
  }}

  // 구조화 표 아티팩트
  const tables = (STATE.artifacts || []).filter(a => a.kind === "table");
  const tCard = document.getElementById("tableArtifactsCard");
  if (tables.length) {{
    tCard.style.display = "block";
    document.getElementById("tableArtifactsBox").innerHTML = tables.map(t => {{
      try {{
        const spec = JSON.parse(t.content || "{{}}");
        const cols = spec.columns || [];
        const rows = spec.rows || [];
        return `<div class="item-row"><div style="display:flex;justify-content:space-between;align-items:center"><b>${{escapeHtml(t.title)}}</b> <button class="export-table-btn" data-aid="${{escapeHtml(t.id)}}" data-title="${{escapeHtml(t.title)}}">CSV · PDF 출고</button></div><table class="data"><thead><tr>${{cols.map(c => `<th>${{escapeHtml(c)}}</th>`).join("")}}<th>출처</th></tr></thead><tbody>${{rows.map(r => `<tr>${{(r.cells || []).map(c => `<td>${{escapeHtml(c)}}</td>`).join("")}}<td>${{r.source_blob_id ? `<span class="chip table-src-chip" data-blob="${{escapeHtml(r.source_blob_id)}}">${{escapeHtml(r.anchor || "원문")}}</span>` : escapeHtml(r.anchor || "-")}}</td></tr>`).join("")}}</tbody></table></div>`;
      }} catch (_) {{
        return `<div class="item-row"><b>${{escapeHtml(t.title)}}</b><div class="surface-box">${{escapeHtml(t.content)}}</div></div>`;
      }}
    }}).join("");
    document.querySelectorAll(".table-src-chip").forEach(el => el.onclick = () => openEvidence({{ blob_id: el.dataset.blob }}));
    document.querySelectorAll(".export-table-btn").forEach(b => b.onclick = () => exportDoc("table", b.dataset.aid, b.dataset.title, ["csv", "pdf"]));
  }} else {{
    tCard.style.display = "none";
  }}

  // 고정 메모
  const ownerCards = (STATE.artifacts || []).filter(a => a.placed_by === "owner");
  document.getElementById("ownerGrid").innerHTML = ownerCards.length
    ? ownerCards.map(a => `<div class="item-row"><div style="display:flex;justify-content:space-between;align-items:center"><strong>${{escapeHtml(a.title)}}</strong><span class="tag ok">고정됨</span></div><div class="surface-box" style="margin-top:8px">${{escapeHtml(a.content || "(내용 없음)")}}</div></div>`).join("")
    : `<p class="meta">고정해 둔 메모가 아직 없습니다.</p>`;

  // 열린 말 버퍼
  const turns = STATE.open_turns || [];
  document.getElementById("turnList").innerHTML = turns.length
    ? turns.map(t => `<li><b>${{escapeHtml(t.speaker === "owner" ? "나" : t.speaker)}}</b>: ${{escapeHtml(t.text)}} ${{t.draft_path ? `<span class="tag">${{escapeHtml(t.draft_path)}} → ${{escapeHtml(t.draft_val)}}</span>` : ""}}</li>`).join("")
    : `<li class="meta">열린 버퍼가 비어 있습니다.</li>`;

  // 원문 연결 문서
  const viewBox = document.getElementById("viewArtifactBox");
  viewBox.textContent = (view ? view.rendered : "(없음)") + (unseen.length ? `\\n\\n확인 필요 (${{unseen.length}}건): ` + unseen.map(u => `${{u.path}}="${{u.new_val}}"`).join(", ") : "");

  // 확인된 문서 사실
  document.getElementById("factList").innerHTML = (STATE.facts || []).slice(0, 16).map(f =>
    `<div class="hit" data-fid="${{escapeHtml(f.id)}}"><div style="display:flex;justify-content:space-between;align-items:center;gap:6px"><b>${{escapeHtml(f.key)}}</b><span class="tag ok">검증됨</span></div><div style="margin-top:2px">${{escapeHtml(f.value || "[암호화]")}}</div><div class="meta" style="margin-top:2px">${{escapeHtml(f.anchor)}}</div></div>`
  ).join("") || `<p class="meta">등록된 문서 사실이 없습니다.</p>`;
  document.querySelectorAll("#factList .hit").forEach(el => {{
    el.onclick = () => {{
      const f = STATE.facts.find(x => x.id === el.dataset.fid);
      if (!f) return;
      if (f.source_blob_id) {{
        openEvidence({{ blob_id: f.source_blob_id }});
      }} else {{
        document.getElementById("evidenceDetail").textContent =
          `항목: ${{f.key}}\\n값: ${{f.value}}\\n문서 위치: ${{f.anchor}}\\n확인 시각: ${{f.checked_at || "-"}}`;
      }}
    }};
  }});

  // 도장 확인 대기
  const effects = STATE.effects || [];
  const stateMap = {{ draft: "도장 확인 대기", approved: "승인됨", executed: "전송 완료", cancelled: "취소됨" }};
  document.getElementById("pendingEffects").innerHTML = effects.length
    ? effects.map(e => `
      <div class="item-row">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <b>${{escapeHtml(e.purpose)}}</b>
          <span class="tag ${{e.state === "draft" ? "warn" : "ok"}}">${{escapeHtml(stateMap[e.state] || e.state)}}</span>
        </div>
        <div class="surface-box" style="margin-top:8px">${{escapeHtml(e.body)}}</div>
        <div class="meta mono" style="margin-top:6px">검증 지문 ${{escapeHtml(e.digest.slice(0, 16))}}… ${{e.witness_seq ? `· 증인 영수증 #${{e.witness_seq}}` : ""}}</div>
        <div class="row">
          ${{e.state === "draft" ? `<button class="primary inline-seal-btn" data-eid="${{escapeHtml(e.id)}}">본체 도장 확인</button>` : ""}}
          ${{e.state === "approved" && e.latest_approval_id ? `<button class="primary exec-eff-btn" data-eid="${{escapeHtml(e.id)}}" data-aid="${{escapeHtml(e.latest_approval_id)}}">승인 건 실행</button>` : ""}}
        </div>
      </div>`).join("")
    : `<p class="meta">대기 중인 외부 발송이 없습니다.</p>`;

  document.querySelectorAll(".inline-seal-btn").forEach(b => {{
    b.onclick = async () => {{
      try {{
        const res = await api("/api/seal", {{ method: "POST", body: {{ effect_id: b.dataset.eid }} }});
        alert(res.approved ? "본체 도장 승인이 완료되었습니다." : "도장 창에서 취소되었습니다.");
        await refresh();
      }} catch (e) {{
        alert("도장 오류: " + e.message);
      }}
    }};
  }});
  document.querySelectorAll(".exec-eff-btn").forEach(b => {{
    b.onclick = async () => {{
      try {{
        const res = await api("/api/effect/execute", {{ method: "POST", body: {{ effect_id: b.dataset.eid, approval_id: b.dataset.aid }} }});
        alert("실행 완료 · 독립 증인 영수증 #" + res.witness_seq);
        await refresh();
      }} catch (e) {{
        alert("실행 차단: " + e.message);
      }}
    }};
  }});

  // 무결성 감사
  const moved = STATE.moved || [];
  document.getElementById("gateAuditBox").textContent =
    `해시 사슬: ${{chain.ok ? "정상" : "이상 감지"}} (${{chain.count}}건)\\n` +
    `장부 세대: ${{STATE.epoch}}\\n` +
    `승인 후 원문 변동: ${{moved.length}}건` + (moved.length ? "\\n  - " + moved.map(m => m.detail).join("\\n  - ") : "") + "\\n" +
    `미확인 음성 수정: ${{unseen.length}}건\\n` +
    `실행 경계: 로컬 전용 · 쿠키+CSRF · 본체 네이티브 도장 강제`;

  const w = STATE.wake;
  document.getElementById("wakeBox").textContent = w
    ? `직전 두뇌: ${{w.last_model}}\\n전환 사유: ${{w.handoff_reason || "-"}}\\n진행 요약: ${{w.hypothesis}}\\n확인 근거: ${{(w.verified_fact_ids || []).length}}건`
    : "아직 두뇌 인수인계 기록이 없습니다.";

  // 출고 목록
  const exps = STATE.exports || [];
  document.getElementById("exportList").innerHTML = exps.length
    ? exps.slice(0, 8).map(x => `<div class="item-row" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap"><span><b>${{escapeHtml(x.format.toUpperCase())}}</b> ${{escapeHtml(x.path.split("/").pop())}} <span class="meta">(${{x.size}}B)</span> ${{x.cert_id ? `<span class="tag ok">출고 검증 완료</span>` : ""}}</span><button class="reveal-exp-btn" data-path="${{escapeHtml(x.path)}}" style="padding:3px 9px;font-size:12px">열기</button></div>`).join("")
    : `<span class="meta">아직 출고된 문서가 없습니다.</span>`;
  document.querySelectorAll(".reveal-exp-btn").forEach(b => {{
    b.onclick = () => {{
      if (!postBridge("revealInFinder", {{ path: b.dataset.path }})) {{
        alert("출고 파일 경로: " + b.dataset.path);
      }}
    }};
  }});
}}

function watchJobSSE(jobId) {{
  if (ACTIVE_SSE) {{ ACTIVE_SSE.close(); ACTIVE_SSE = null; }}
  const box = document.getElementById("liveStreamBox");
  box.style.display = "block";
  box.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center"><b>실시간 작업 진행 중…</b><button class="warn" id="btnCancelJob" style="padding:3px 9px;font-size:12px">취소</button></div><div id="liveStreamLog" class="meta" style="margin-top:6px">연결 중…</div><div id="liveStreamDelta" class="surface-box" style="margin-top:6px;display:none"></div>`;
  document.getElementById("btnCancelJob").onclick = async () => {{
    await api("/api/jobs/" + encodeURIComponent(jobId) + "/cancel", {{ method: "POST", body: {{}} }});
  }};
  const es = new EventSource("/api/jobs/" + encodeURIComponent(jobId) + "/events");
  ACTIVE_SSE = es;
  const logEl = document.getElementById("liveStreamLog");
  const deltaEl = document.getElementById("liveStreamDelta");
  const addLog = msg => {{ const d = document.createElement("div"); d.textContent = msg; logEl.appendChild(d); }};
  ["job_started","tool_call","tool_result","assistant_delta","brain_selected","relay_handoff","ask_created","artifact_created","job_completed","job_error","job_cancelled"].forEach(ev => {{
    es.addEventListener(ev, e => {{
      const p = JSON.parse(e.data);
      if (ev === "job_started") addLog(`시작 (${{p.mode}}): ${{p.prompt}}`);
      else if (ev === "tool_call") addLog(`도구 호출: ${{p.tool || ""}} ${{p.summary || ""}}`);
      else if (ev === "tool_result") {{
        addLog(`도구 완료: ${{p.tool || ""}} ${{p.summary || ""}}`);
        if (p.tool === "sallim_browse") refresh();
      }}
      else if (ev === "brain_selected") {{
        addLog(p.title + (p.where === "device" ? " · 문서는 이 맥을 떠나지 않습니다" : ""));
        const bb = document.getElementById("brainBadgeVal");
        if (bb) bb.textContent = p.title;
      }}
      else if (ev === "relay_handoff") {{
        addLog(`두뇌 이어달리기: ${{p.from_model}} → ${{p.to_model}}`);
      }} else if (ev === "assistant_delta") {{
        deltaEl.style.display = "block";
        deltaEl.textContent += (p.text || "");
      }} else if (ev === "ask_created") {{
        addLog(`확인 질문 도착: ${{p.question}}`);
        refresh();
      }} else if (ev === "job_completed") {{
        addLog(`완료 (${{p.model_label || ""}}, ${{p.elapsed_ms || 0}}ms)`);
        es.close(); ACTIVE_SSE = null;
        refresh();
      }} else if (ev === "job_error" || ev === "job_cancelled") {{
        addLog(`중단: ${{p.error || p.reason || ev}}`);
        es.close(); ACTIVE_SSE = null;
        refresh();
      }}
    }});
  }});
}}

async function submitAsk() {{
  const q = document.getElementById("qInput").value.trim();
  const mode = document.getElementById("brainMode").value;
  if (!q) return;
  const btn = document.getElementById("btnAsk");
  btn.disabled = true;
  try {{
    const res = await api("/api/ask", {{ method: "POST", body: {{ matter_id: CURRENT_MATTER, prompt: q, mode }} }});
    document.getElementById("qInput").value = "";
    switchTab("sheet");
    watchJobSSE(res.job_id);
  }} catch (e) {{
    alert("요청 오류: " + e.message);
  }} finally {{
    btn.disabled = false;
  }}
}}

async function submitAskAnswer(askId, answer) {{
  try {{
    const res = await api("/api/asks/" + encodeURIComponent(askId) + "/answer", {{
      method: "POST",
      body: {{ answer, auto_resume: true, mode: document.getElementById("brainMode").value }}
    }});
    if (res.resume_job_id) watchJobSSE(res.resume_job_id);
    await refresh();
  }} catch (e) {{
    alert("답변 처리 오류: " + e.message);
  }}
}}

async function runFind() {{
  const q = document.getElementById("qInput").value.trim();
  if (!q) return;
  const res = await api("/api/find?q=" + encodeURIComponent(q));
  switchTab("oneline");
  document.getElementById("oneLineHits").innerHTML =
    `<p class="meta">검색어 “${{escapeHtml(q)}}” · ${{res.hits.length}}건 (${{res.elapsed_ms}}ms)</p>` +
    res.hits.map(h => `<div class="hit search-hit" data-bid="${{h.block_id}}"><b>${{escapeHtml(h.anchor)}}</b> <span class="meta">${{escapeHtml(h.file_path)}}</span><div>${{escapeHtml(h.snippet)}}</div></div>`).join("");
  document.querySelectorAll(".search-hit").forEach(el => {{
    el.onclick = () => openEvidence({{ block_id: el.dataset.bid }});
  }});
}}

async function runIngestPaths(paths) {{
  document.getElementById("ingestStatus").textContent = "문서 색인 진행 중…";
  try {{
    const res = await api("/api/ingest", {{ method: "POST", body: {{ matter_id: CURRENT_MATTER, paths }} }});
    document.getElementById("ingestStatus").textContent = `색인 완료: 파일 ${{res.total_files}}건 · 단락 ${{res.total_blocks}}개 · 사실 ${{res.total_facts}}개`;
    await refresh();
    updateLensIframe();
  }} catch (e) {{
    document.getElementById("ingestStatus").textContent = "색인 오류: " + e.message;
  }}
}}

async function exportDoc(targetType, targetId, title, formats) {{
  try {{
    const res = await api("/api/export", {{
      method: "POST",
      body: {{ matter_id: CURRENT_MATTER, target_type: targetType, target_id: targetId, title, formats }}
    }});
    const first = (res.files || [])[0];
    if (first) {{
      if (!postBridge("revealInFinder", {{ path: first.path }})) {{
        alert("출고 완료: " + first.path);
      }}
    }}
    await refresh();
  }} catch (e) {{
    alert("출고 오류: " + e.message);
  }}
}}

async function openQrModal() {{
  document.getElementById("qrModal").classList.add("open");
  document.getElementById("qrSvgWrap").textContent = "QR 코드 생성 중…";
  try {{
    const qr = await api("/api/mobile/pair-qr", {{ method: "POST", body: {{ label: "iPhone" }} }});
    document.getElementById("qrSvgWrap").innerHTML = qr.svg || "(SVG 생성 실패)";
    document.getElementById("qrMeta").textContent = `주소: ${{qr.pair_url}}\\nLAN: ${{qr.lan_ip}}:${{qr.port}}\\n유효시간: ${{qr.expires_in}}초 (1회용)`;
    const st = await api("/api/mobile/status");
    const devs = st.devices || [];
    document.getElementById("pairedDevicesBox").innerHTML = devs.length
      ? devs.map(d => `<div>${{escapeHtml(d.label)}} (${{escapeHtml(d.id)}}) — ${{d.revoked_at ? "해지됨" : "활성"}}</div>`).join("")
      : "연결된 기기 없음";
    await refresh();
  }} catch (e) {{
    document.getElementById("qrSvgWrap").textContent = "QR 오류: " + e.message;
  }}
}}

// 음성 메신저 컨트롤 바인딩
document.querySelectorAll("[data-vmmode]").forEach(btn => {{
  btn.onclick = async () => {{
    await api("/api/voice-messenger/mode", {{ method: "POST", body: {{ read_mode: btn.dataset.vmmode }} }});
    await refresh();
  }};
}});
document.getElementById("btnVmDictate").onclick = async () => {{
  const inp = document.getElementById("vmDictateInput");
  const text = inp.value.trim();
  if (!text) return;
  try {{
    await api("/api/voice-messenger/dictate", {{ method: "POST", body: {{ matter_id: CURRENT_MATTER, spoken_text: text, mode: "verbatim" }} }});
    inp.value = "";
  }} catch (e) {{
    alert(e.message);
  }}
  await refresh();
}};

// 이벤트 바인딩
document.getElementById("btnAsk").onclick = submitAsk;
document.getElementById("btnFind").onclick = runFind;
document.getElementById("qInput").addEventListener("keydown", e => {{
  if (e.key === "Enter" && !e.isComposing) {{
    e.preventDefault();
    submitAsk();
  }}
}});
document.addEventListener("keydown", e => {{
  if ((e.metaKey && e.key.toLowerCase() === "k") || (e.key === "/" && !["INPUT","TEXTAREA"].includes(document.activeElement.tagName))) {{
    e.preventDefault();
    document.getElementById("qInput").focus();
  }}
}});

document.getElementById("matterSelect").onchange = async e => {{
  CURRENT_MATTER = e.target.value;
  await refresh();
  updateLensIframe();
}};
document.getElementById("btnNewMatter").onclick = async () => {{
  const title = prompt("새 작업 제목을 입력하세요 (예: 2분기 경비 정산)");
  if (!title || !title.trim()) return;
  const res = await api("/api/matters", {{ method: "POST", body: {{ title: title.trim() }} }});
  CURRENT_MATTER = res.matter.id;
  await refresh();
  updateLensIframe();
}};
document.getElementById("btnLockMatter").onclick = async () => {{
  const cur = (STATE.matters || []).find(m => m.id === CURRENT_MATTER);
  const nextLocked = !(cur && cur.locked);
  await api("/api/matters/" + encodeURIComponent(CURRENT_MATTER) + "/lock", {{ method: "POST", body: {{ locked: nextLocked }} }});
  await refresh();
}};
document.getElementById("btnHushMatter").onclick = async () => {{
  if (HUSH && !confirm("비밀 서랍을 풀면 연결한 클라우드 두뇌가 이 작업의 문서를 읽을 수 있습니다. 풀까요?")) return;
  await api("/api/matters/" + encodeURIComponent(CURRENT_MATTER) + "/hush", {{ method: "POST", body: {{ hush: !HUSH }} }});
  await refresh();
}};
addEventListener("focus", () => loadBrains().catch(() => {{}}));
loadBrains().catch(() => {{}});

document.getElementById("btnRecipe").onclick = async () => {{
  await api("/api/recipe", {{ method: "POST", body: {{ matter_id: CURRENT_MATTER }} }});
  await refresh();
}};
document.getElementById("btnExportPdf").onclick = () => exportDoc("view", null, CURRENT_MATTER + "_요약", ["pdf"]);
document.getElementById("btnExportHtml").onclick = () => exportDoc("view", null, CURRENT_MATTER + "_요약", ["html"]);
document.getElementById("btnExportXlsx").onclick = () => exportDoc("view", null, CURRENT_MATTER + "_요약", ["xlsx"]);
document.getElementById("btnExportHwpx").onclick = () => exportDoc("view", null, CURRENT_MATTER + "_요약", ["hwpx"]);
document.getElementById("btnLensTeacher").onclick = () => {{ LENS_MODE = "author"; updateLensIframe(); }};
document.getElementById("btnLensStudent").onclick = () => {{ LENS_MODE = "reader"; updateLensIframe(); }};
document.getElementById("btnExportTeacherLens").onclick = () => exportDoc("lens_author", null, CURRENT_MATTER + "_보드", ["html"]);
document.getElementById("btnExportStudentLens").onclick = () => exportDoc("lens_reader", null, CURRENT_MATTER + "_보드", ["html"]);

document.getElementById("btnAddTurn").onclick = async () => {{
  const text = document.getElementById("voiceDraftInput").value.trim();
  const path = document.getElementById("draftPath").value.trim() || "안내문구";
  if (!text) return;
  await api("/api/turn", {{ method: "POST", body: {{ matter_id: CURRENT_MATTER, text, draft_path: path, mode: "natural" }} }});
  document.getElementById("voiceDraftInput").value = "";
  await refresh();
}};
document.getElementById("btnKnot").onclick = async () => {{
  await api("/api/knot", {{ method: "POST", body: {{ matter_id: CURRENT_MATTER, seen_on_screen: false }} }});
  await refresh();
}};
document.getElementById("btnMarkSeen").onclick = async () => {{
  await api("/api/seen", {{ method: "POST", body: {{ matter_id: CURRENT_MATTER }} }});
  await refresh();
}};

document.getElementById("btnConnectFolder").onclick = () => {{
  if (!postBridge("pickFolder")) {{
    switchTab("board");
    document.getElementById("ingestPathInput").focus();
  }}
}};
document.getElementById("btnPickIngest").onclick = () => {{
  if (!postBridge("pickFolder")) {{
    document.getElementById("ingestPathInput").focus();
  }}
}};
document.getElementById("btnRunIngest").onclick = async () => {{
  const p = document.getElementById("ingestPathInput").value.trim();
  if (!p) return;
  await runIngestPaths([p]);
  document.getElementById("ingestPathInput").value = "";
}};
document.getElementById("btnRevealEvidence").onclick = () => {{
  if (LAST_EVIDENCE_PATH && !postBridge("revealInFinder", {{ path: LAST_EVIDENCE_PATH }})) {{
    alert("원본 경로: " + LAST_EVIDENCE_PATH);
  }}
}};

const dz = document.getElementById("dropzone");
dz.ondragover = e => {{ e.preventDefault(); dz.classList.add("over"); }};
dz.ondragleave = () => dz.classList.remove("over");
dz.ondrop = async e => {{
  e.preventDefault(); dz.classList.remove("over");
  const files = Array.from(e.dataTransfer.files || []);
  for (const f of files) {{
    const buf = await f.arrayBuffer();
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    const b64 = btoa(bin);
    document.getElementById("ingestStatus").textContent = f.name + " 색인 중…";
    await api("/api/ingest", {{ method: "POST", body: {{ matter_id: CURRENT_MATTER, filename: f.name, content_base64: b64 }} }});
  }}
  document.getElementById("ingestStatus").textContent = files.length + "개 파일 색인 완료";
  await refresh();
}};

let MIC_ACTIVE = false;
document.getElementById("btnVoice").onclick = async () => {{
  if (hasNativeBridge()) {{
    MIC_ACTIVE = !MIC_ACTIVE;
    postBridge(MIC_ACTIVE ? "micStart" : "micStop");
    document.getElementById("btnVoice").classList.toggle("active-toggle", MIC_ACTIVE);
    document.getElementById("voiceStatus").textContent = MIC_ACTIVE ? "온디바이스 음성 받아쓰기 중…" : "음성 대기";
    return;
  }}
  if (MEDIA_REC && MEDIA_REC.state === "recording") {{
    MEDIA_REC.stop();
    document.getElementById("btnVoice").classList.remove("active-toggle");
    return;
  }}
  if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia && window.MediaRecorder) {{
    try {{
      const stream = await navigator.mediaDevices.getUserMedia({{ audio: true }});
      REC_CHUNKS = [];
      MEDIA_REC = new MediaRecorder(stream);
      MEDIA_REC.ondataavailable = e => {{ if (e.data.size) REC_CHUNKS.push(e.data); }};
      MEDIA_REC.onstop = async () => {{
        stream.getTracks().forEach(t => t.stop());
        const blob = new Blob(REC_CHUNKS, {{ type: MEDIA_REC.mimeType || "audio/webm" }});
        document.getElementById("voiceStatus").textContent = "온디바이스 전사 중…";
        const res = await api("/api/voice/stt", {{ method: "POST", headers: {{ "Content-Type": blob.type || "audio/webm" }}, body: blob }});
        document.getElementById("voiceStatus").textContent = res.ok ? `전사 완료 (${{res.elapsed_ms || 0}}ms)` : "전사 실패";
        if (res.text) document.getElementById("qInput").value = res.text;
      }};
      MEDIA_REC.start();
      document.getElementById("btnVoice").classList.add("active-toggle");
      document.getElementById("voiceStatus").textContent = "녹음 중…";
      return;
    }} catch (_) {{}}
  }}
  const st = await api("/api/voice/status");
  document.getElementById("voiceStatus").textContent = "음성: " + (st.mic_auth === "authorized" ? "온디바이스 준비됨" : "마이크 권한 필요");
}};

document.getElementById("btnTts").onclick = async () => {{
  if (TTS_AUDIO) {{
    TTS_AUDIO.pause();
    TTS_AUDIO = null;
    document.getElementById("btnTts").classList.remove("active-toggle");
    return;
  }}
  if (hasNativeBridge()) {{
    const txt = (STATE && STATE.latest_view && STATE.latest_view.rendered) || "읽을 내용이 없습니다.";
    postBridge("ttsSpeak", {{ text: txt.slice(0, 400) }});
    return;
  }}
  const txt = (STATE && STATE.latest_view && STATE.latest_view.rendered) || "Kordel 작업 화면이 준비되었습니다.";
  document.getElementById("btnTts").classList.add("active-toggle");
  try {{
    const res = await api("/api/voice/tts", {{ method: "POST", body: {{ text: txt.slice(0, 400) }} }});
    const blob = await res.blob();
    TTS_AUDIO = new Audio(URL.createObjectURL(blob));
    TTS_AUDIO.onended = () => {{ TTS_AUDIO = null; document.getElementById("btnTts").classList.remove("active-toggle"); }};
    await TTS_AUDIO.play();
  }} catch (e) {{
    TTS_AUDIO = null;
    document.getElementById("btnTts").classList.remove("active-toggle");
  }}
}};

document.getElementById("btnMobileQr").onclick = openQrModal;
document.getElementById("btnCloseQr").onclick = () => document.getElementById("qrModal").classList.remove("open");
document.getElementById("btnRegenQr").onclick = openQrModal;
document.getElementById("btnRevokeAll").onclick = async () => {{
  await api("/api/mobile/revoke-all", {{ method: "POST", body: {{ stop_listener: true }} }});
  document.getElementById("qrSvgWrap").textContent = "모든 모바일 연결이 해지되었습니다.";
  await refresh();
}};

refresh().then(updateLensIframe);
</script>
</body>
</html>
"""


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
        self.voice_channel = voice_channel
        self._workshop = workshop
        self.voice_messenger = voice_messenger or KordelVoiceMessengerRelay(
            self.ledger.db_path.parent / "phase5_voice_messenger",
            ledger=self.ledger,
        )
        self.session_token = secrets.token_urlsafe(32)
        self.csrf_token = secrets.token_urlsafe(24)
        self.port = port
        self.jobs = BrainJobManager(ledger, router=lambda: self.center.router(ledger))
        ensure_paired_device_table(ledger)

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
                            "voice_messenger": server_ref.voice_messenger.status(),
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
                    self._send_json(HTTPStatus.OK, {"ok": True, "matter": m})
                    return

                if path.startswith("/api/brains/"):
                    self._send_json(HTTPStatus.OK, server_ref.center.act(path[len("/api/brains/") :], body))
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
