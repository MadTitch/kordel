"""무파괴 읽기 전용(store='ref') 다중 포맷 구조 추출·고속 색인기 (Stage 2).

지원 포맷 7대 계열:
  1. .hwp  — 순수 파이썬 HWP 5.0 OLE2 레코드 트리 구조 파서 (표·밑줄·자동번호·미주·그림·제자리 순서)
  2. .hwpx — OWPML 무손실 구조 파서 (<hp:tab/> tail 손실 0자 · 중첩 중복 0건 · 표·밑줄·자동번호)
  3. .xlsx — 고속 스마트 머리글 파서 (시트명 복원 · 세로 병합 · 미계산 수식 · 날짜/% 포맷 · 단일 트랜잭션)
  4. .docx — ZIP 내 word/document.xml 문단/표 구조 추출
  5. .pdf  — macOS PDFKit 문단 분할 + 스캔본(needs_ocr) 감지 + 온디바이스 Vision OCR
  6. .png/.jpg/.jpeg/.heic — macOS Vision OCR (ko-KR + en-US)
  7. .md/.txt/.csv — 줄/제목/표 자리표 추출

색인 견고성 5원칙:
  1. 폴더 내 깨진 파일 1개가 있어도 나머지는 정상 색인, 해당 파일만 failed 보고
  2. 변경 없는 파일 재색인 시 unchanged로 기존 블록/표 ID 100% 유지
  3. 원본 변경 후 열람 시 source_changed 경고 지원(is_source_changed)
  4. 동일 해시(sha256) 파일 same_as 연결
  5. .xls 등 미지원 포맷 unsupported 명시 보고
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import mimetypes
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .ledger import Ledger, normalize_text_hash, now_iso, now_ts
from .native import native_ocr
from .parsers.common import ParsedBlock, ParsedTable, ParseResult, normalize_nfc, number_questions
from .parsers.hangul import parse_hwp, parse_hwpx
from .parsers.pdf import parse_pdf
from .parsers.xlsx import parse_xlsx
from .search import build_index_tokens

SUPPORTED_EXTS = frozenset(
    {".hwp", ".hwpx", ".xlsx", ".docx", ".pdf", ".png", ".jpg", ".jpeg", ".heic", ".md", ".txt", ".csv"}
)
IGNORED_FILENAMES = frozenset({".ds_store", "thumbs.db", "desktop.ini"})

# 하위호환 별칭
ExtractedBlock = ParsedBlock


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def is_source_changed(path_str: str | Path, recorded_size: int, recorded_mtime: int) -> bool:
    """색인 시점 대비 원본 파일의 크기·수정시각 변동 또는 삭제 여부를 확인한다."""
    p = Path(path_str)
    if not p.exists():
        return True
    try:
        st = p.stat()
    except OSError:
        return True
    return st.st_size != int(recorded_size) or int(st.st_mtime) != int(recorded_mtime)


# ── 포맷별 파서 래퍼 (하위호환 extract_* + 구조화 parse_*) ─────────────────
def extract_hwp(path: Path) -> list[ParsedBlock]:
    return parse_hwp(path).blocks


def extract_hwpx(path: Path) -> list[ParsedBlock]:
    return parse_hwpx(path).blocks


def extract_xlsx(path: Path) -> list[ParsedBlock]:
    return parse_xlsx(path).blocks


def parse_docx(path: Path) -> ParseResult:
    res = ParseResult()
    ord_idx = 0
    with zipfile.ZipFile(path, "r") as zf:
        root = ET.fromstring(zf.read("word/document.xml"))
        body = next((c for c in root if c.tag.rsplit("}", 1)[-1] == "body"), root)
        p_idx = 0
        t_idx = 0
        for child in body:
            tag = child.tag.rsplit("}", 1)[-1]
            if tag == "p":
                parts = [t.text or "" for t in child.iter() if t.tag.rsplit("}", 1)[-1] == "t"]
                txt = normalize_nfc("".join(parts)).strip()
                if txt:
                    p_idx += 1
                    ord_idx += 1
                    res.blocks.append(ParsedBlock(ord=ord_idx, kind="docx_para", anchor=f"{p_idx}문단", text=txt))
            elif tag == "tbl":
                t_idx += 1
                grid: list[list[str]] = []
                for tr in child:
                    if tr.tag.rsplit("}", 1)[-1] != "tr":
                        continue
                    row_vals: list[str] = []
                    for tc in tr:
                        if tc.tag.rsplit("}", 1)[-1] != "tc":
                            continue
                        cell_parts = [t.text or "" for t in tc.iter() if t.tag.rsplit("}", 1)[-1] == "t"]
                        row_vals.append(normalize_nfc("".join(cell_parts)).strip())
                    if row_vals:
                        grid.append(row_vals)
                if grid:
                    cols = max(len(r) for r in grid)
                    norm_grid = [r + [""] * (cols - len(r)) for r in grid]
                    ti = len(res.tables)
                    res.tables.append(
                        ParsedTable(
                            name=f"표{t_idx}",
                            rows_count=len(norm_grid),
                            cols_count=cols,
                            header_row=0 if len(norm_grid) > 1 else None,
                            header_by="shape" if len(norm_grid) > 1 else None,
                            columns=norm_grid[0] if len(norm_grid) > 1 else [f"열{j+1}" for j in range(cols)],
                            grid=norm_grid,
                            rownos=list(range(1, len(norm_grid) + 1)),
                        )
                    )
                    for r_i, row in enumerate(norm_grid):
                        if any(row):
                            ord_idx += 1
                            res.blocks.append(
                                ParsedBlock(
                                    ord=ord_idx,
                                    kind="row",
                                    anchor=f"표{t_idx}!{r_i+1}행",
                                    text=" | ".join(c for c in row if c),
                                    table_idx=ti,
                                    row_idx=r_i,
                                )
                            )
    if not res.blocks:
        res.ingest_status = "empty"
    else:
        number_questions(res.blocks)
    return res


def extract_docx(path: Path) -> list[ParsedBlock]:
    return parse_docx(path).blocks


def extract_pdf(path: Path, *, ocr_scans: bool = False) -> list[ParsedBlock]:
    return parse_pdf(path, ocr_scans=ocr_scans).blocks


def parse_image(path: Path) -> ParseResult:
    res_raw = native_ocr(path)
    if not res_raw.get("ok"):
        raise RuntimeError(f"Vision OCR failed: {res_raw}")
    out = ParseResult()
    ord_idx = 0
    all_lines: list[str] = []
    for blk in res_raw.get("blocks", []):
        txt = normalize_nfc(blk.get("text", "")).strip()
        if not txt:
            continue
        all_lines.append(txt)
        ord_idx += 1
        out.blocks.append(
            ParsedBlock(
                ord=ord_idx,
                kind="image_ocr",
                anchor=blk.get("anchor", f"영역 {ord_idx}줄"),
                text=txt,
            )
        )
    if len(all_lines) > 1:
        ord_idx += 1
        out.blocks.append(
            ParsedBlock(ord=ord_idx, kind="image_ocr_full", anchor="이미지 전체", text="\n".join(all_lines))
        )
    if not out.blocks:
        out.ingest_status = "empty"
    return out


def extract_image(path: Path) -> list[ParsedBlock]:
    return parse_image(path).blocks


def parse_text_like(path: Path) -> ParseResult:
    raw = normalize_nfc(path.read_text(encoding="utf-8", errors="replace"))
    out = ParseResult()
    ord_idx = 0
    if path.suffix.lower() == ".csv":
        reader = csv.reader(io.StringIO(raw))
        rows = list(reader)
        if rows:
            headers = rows[0]
            cols = max(len(r) for r in rows)
            norm_grid = [r + [""] * (cols - len(r)) for r in rows]
            out.tables.append(
                ParsedTable(
                    name=path.stem,
                    rows_count=len(norm_grid),
                    cols_count=cols,
                    header_row=0 if len(norm_grid) > 1 else None,
                    header_by="shape" if len(norm_grid) > 1 else None,
                    columns=norm_grid[0],
                    grid=norm_grid,
                    rownos=list(range(1, len(norm_grid) + 1)),
                )
            )
            for r_i, row in enumerate(rows[1:], 2):
                line = " | ".join(
                    f"{headers[c] if c < len(headers) else f'열{c+1}'}: {val}"
                    for c, val in enumerate(row)
                    if val.strip()
                )
                if line:
                    ord_idx += 1
                    out.blocks.append(
                        ParsedBlock(
                            ord=ord_idx,
                            kind="csv_row",
                            anchor=f"{r_i}행",
                            text=line,
                            table_idx=0,
                            row_idx=r_i - 1,
                        )
                    )
        if not out.blocks:
            out.ingest_status = "empty"
        return out

    heading = ""
    for line_no, line in enumerate(raw.splitlines(), 1):
        s = line.strip()
        if not s:
            continue
        if s.startswith("#"):
            heading = s.lstrip("#").strip()
        anchor = f"{line_no}줄" + (f" ({heading})" if heading else "")
        ord_idx += 1
        out.blocks.append(ParsedBlock(ord=ord_idx, kind="text_line", anchor=anchor, text=s))
    if not out.blocks:
        out.ingest_status = "empty"
    return out


def extract_text_like(path: Path) -> list[ParsedBlock]:
    return parse_text_like(path).blocks


def parse_file(path: Path, *, ocr_scans: bool = False) -> ParseResult:
    ext = path.suffix.lower()
    if ext == ".hwp":
        return parse_hwp(path)
    if ext == ".hwpx":
        return parse_hwpx(path)
    if ext == ".xlsx":
        return parse_xlsx(path)
    if ext == ".docx":
        return parse_docx(path)
    if ext == ".pdf":
        return parse_pdf(path, ocr_scans=ocr_scans)
    if ext in (".png", ".jpg", ".jpeg", ".heic"):
        return parse_image(path)
    if ext in (".md", ".txt", ".csv"):
        return parse_text_like(path)
    raise ValueError(f"Unsupported file format: {ext}")


def extract_file(path: Path) -> list[ParsedBlock]:
    return parse_file(path).blocks


def ingest_path(
    ledger: Ledger,
    target: str | Path,
    *,
    matter_id: str = "m:default",
    matter_title: str | None = None,
    dek_id: str | None = None,
    force: bool = False,
    ocr_scans: bool = False,
) -> dict[str, Any]:
    """파일 또는 폴더를 무파괴(store='ref') 단일 트랜잭션으로 색인하고 FTS5·doc_table·fact를 갱신한다."""
    root = Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Path not found: {root}")

    if ledger.get_matter(matter_id, include_locked=True) is None:
        ledger.create_matter(matter_id, matter_title or root.name)

    if root.is_file():
        all_files = [root]
    else:
        all_files = sorted(
            p
            for p in root.rglob("*")
            if p.is_file()
            and not p.name.startswith("~$")
            and p.name.lower() not in IGNORED_FILENAMES
        )

    results: list[dict[str, Any]] = []
    skipped_excluded = 0
    total_blocks = 0

    for fp in all_files:
        ext = fp.suffix.lower()
        # 5원칙 ⑤: 미지원 포맷(.xls 등)은 말없이 무시하지 않고 unsupported로 명시 보고
        if ext not in SUPPORTED_EXTS:
            results.append(
                {
                    "path": str(fp),
                    "status": "unsupported",
                    "ingest_status": "unsupported",
                    "ext": ext,
                    "note": f"미지원 파일 형식({ext or '확장자 없음'})",
                }
            )
            continue

        try:
            st = fp.stat()
            sha = file_sha256(fp)
            mime = mimetypes.guess_type(str(fp))[0] or f"application/x-{ext.lstrip('.')}"
            blob_id = ledger.blob_id_for_path(matter_id, fp)

            # 5원칙 ②: 변경 없는 파일 재색인 시 unchanged로 기존 블록/표 ID 100% 보존
            existing = ledger.get_blob(blob_id)
            if (
                not force
                and existing is not None
                and existing["sha256"] == sha
                and int(existing["size"]) == st.st_size
                and int(existing["mtime"]) == int(st.st_mtime)
                and existing.get("ingest_status") != "failed"
                and not (ocr_scans and existing.get("ingest_status") == "needs_ocr")
            ):
                with ledger.connect() as conn:
                    blk_cnt = int(
                        conn.execute("SELECT COUNT(*) FROM block WHERE blob_id = ?", (blob_id,)).fetchone()[0]
                    )
                    tbl_cnt = int(
                        conn.execute("SELECT COUNT(*) FROM doc_table WHERE blob_id = ?", (blob_id,)).fetchone()[0]
                    )
                results.append(
                    {
                        "path": str(fp),
                        "status": "unchanged",
                        "ingest_status": existing.get("ingest_status", "indexed"),
                        "blob_id": blob_id,
                        "sha256": sha,
                        "blocks": blk_cnt,
                        "tables": tbl_cnt,
                        "same_as": existing.get("same_as_blob_id"),
                    }
                )
                continue

            parsed = parse_file(fp, ocr_scans=ocr_scans)
            blocks = parsed.blocks
            tables = parsed.tables
            joined = "\n".join(b.text for b in blocks)
            nhash = normalize_text_hash(joined) if joined else hashlib.sha256(sha.encode()).hexdigest()

            if ledger.is_excluded(matter_id, nhash):
                skipped_excluded += 1
                results.append({"path": str(fp), "status": "excluded", "norm_hash": nhash[:16]})
                continue

            # 5원칙 ④: 동일 SHA-256 중복 파일 same_as 연결
            same_as_id = ledger.find_same_hash_blob(matter_id, sha, exclude_blob_id=blob_id)
            chk = now_iso()
            now = now_ts()

            # 단일 트랜잭션 일괄 기록 (대용량 원고.xlsx < 1초 달성!)
            fact_count = 0
            with ledger.immediate() as conn:
                ledger.register_blob(
                    matter_id=matter_id,
                    path=fp,
                    sha256_hex=sha,
                    size=st.st_size,
                    mtime=int(st.st_mtime),
                    mime=mime,
                    norm_hash=nhash,
                    store="ref",
                    ingest_status=parsed.ingest_status,
                    same_as_blob_id=same_as_id,
                    ingest_note=parsed.ingest_note,
                    conn=conn,
                )

                # 기존 블록·FTS·표 삭제 후 최신 데이터 일괄 삽입
                old_ids = [r[0] for r in conn.execute("SELECT id FROM block WHERE blob_id = ?", (blob_id,)).fetchall()]
                if old_ids:
                    conn.executemany("DELETE FROM block_fts WHERE rowid = ?", [(oid,) for oid in old_ids])
                    conn.execute("DELETE FROM block WHERE blob_id = ?", (blob_id,))
                conn.execute("DELETE FROM doc_table WHERE blob_id = ?", (blob_id,))

                # 표(doc_table) 삽입 및 table_idx -> DB id 매핑
                table_id_map: dict[int, int] = {}
                for ti, tbl in enumerate(tables):
                    cur_t = conn.execute(
                        """
                        INSERT INTO doc_table(
                            matter_id, blob_id, name, rows_count, cols_count,
                            header_row, header_by, columns_json, grid_json, rownos_json
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            matter_id,
                            blob_id,
                            tbl.name,
                            tbl.rows_count,
                            tbl.cols_count,
                            tbl.header_row,
                            tbl.header_by,
                            json.dumps(tbl.columns, ensure_ascii=False),
                            json.dumps(tbl.grid, ensure_ascii=False),
                            json.dumps(tbl.rownos, ensure_ascii=False),
                        ),
                    )
                    table_id_map[ti] = int(cur_t.lastrowid)

                # 블록 및 FTS5 일괄 삽입
                new_fact_ids: set[str] = set()
                ev_seq = ledger.latest_event_seq(conn)
                for b in blocks:
                    db_tid = table_id_map.get(b.table_idx) if b.table_idx is not None else None
                    cur_b = conn.execute(
                        """
                        INSERT INTO block(
                            matter_id, blob_id, ord, kind, anchor, text, dek_id,
                            question_no, table_id, row_idx
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            matter_id,
                            blob_id,
                            b.ord,
                            b.kind,
                            b.anchor,
                            b.text,
                            dek_id,
                            b.question_no,
                            db_tid,
                            b.row_idx,
                        ),
                    )
                    row_id = int(cur_b.lastrowid)
                    conn.execute(
                        "INSERT INTO block_fts(rowid, tokens) VALUES (?, ?)",
                        (row_id, build_index_tokens(b.text)),
                    )

                    if b.fact_key is not None and b.fact_val is not None:
                        fid = f"fact:{blob_id}:{b.fact_key}"
                        new_fact_ids.add(fid)
                        conn.execute(
                            """
                            INSERT INTO fact(
                                id, matter_id, key, value, ciphertext, grade, source_blob_id,
                                anchor, dek_id, checked_at, created_seq, updated_seq, created_at
                            )
                            VALUES (?, ?, ?, ?, NULL, 3, ?, ?, NULL, ?, ?, ?, ?)
                            ON CONFLICT(id) DO UPDATE SET
                                value = excluded.value,
                                grade = excluded.grade,
                                source_blob_id = excluded.source_blob_id,
                                anchor = excluded.anchor,
                                checked_at = excluded.checked_at,
                                updated_seq = excluded.updated_seq
                            """,
                            (fid, matter_id, b.fact_key, b.fact_val, blob_id, b.anchor, chk, ev_seq, ev_seq, now),
                        )
                        fact_count += 1

                # 재색인 시 삭제된 셀의 잔여 자동 fact 정리(고아 사실 방지)
                old_auto_facts = [
                    r[0]
                    for r in conn.execute(
                        "SELECT id FROM fact WHERE source_blob_id = ? AND id GLOB 'fact:blob:*' AND superseded_by IS NULL",
                        (blob_id,),
                    ).fetchall()
                ]
                stale_facts = [fid for fid in old_auto_facts if fid not in new_fact_ids]
                if stale_facts:
                    conn.executemany("DELETE FROM fact WHERE id = ?", [(fid,) for fid in stale_facts])

            total_blocks += len(blocks)
            results.append(
                {
                    "path": str(fp),
                    "status": parsed.ingest_status,
                    "ingest_status": parsed.ingest_status,
                    "blob_id": blob_id,
                    "sha256": sha,
                    "norm_hash": nhash[:16],
                    "blocks": len(blocks),
                    "tables": len(tables),
                    "facts": fact_count,
                    "same_as": same_as_id,
                    "note": parsed.ingest_note,
                    "checked_at": chk,
                }
            )
        except Exception as exc:
            # 5원칙 ①: 깨진 파일 1개는 failed로만 기록하고 폴더 내 나머지 파일 색인 계속 진행
            err_msg = f"{type(exc).__name__}: {str(exc)[:180]}"
            try:
                st = fp.stat()
                sha_fail = file_sha256(fp)
                mime_fail = mimetypes.guess_type(str(fp))[0] or "application/octet-stream"
                ledger.register_blob(
                    matter_id=matter_id,
                    path=fp,
                    sha256_hex=sha_fail,
                    size=st.st_size,
                    mtime=int(st.st_mtime),
                    mime=mime_fail,
                    norm_hash=hashlib.sha256(sha_fail.encode()).hexdigest(),
                    store="ref",
                    ingest_status="failed",
                    ingest_note=err_msg,
                )
            except Exception:
                pass
            results.append(
                {
                    "path": str(fp),
                    "status": "failed",
                    "ingest_status": "failed",
                    "error": err_msg,
                }
            )

    return {
        "ok": True,
        "matter_id": matter_id,
        "files_indexed": sum(1 for r in results if r["status"] == "indexed"),
        "files_unchanged": sum(1 for r in results if r["status"] == "unchanged"),
        "files_needs_ocr": sum(1 for r in results if r["status"] == "needs_ocr"),
        "files_failed": sum(1 for r in results if r["status"] == "failed"),
        "files_unsupported": sum(1 for r in results if r["status"] == "unsupported"),
        "files_excluded": skipped_excluded,
        "total_blocks": total_blocks,
        "files": results,
    }
