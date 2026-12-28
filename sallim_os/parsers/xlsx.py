"""XLSX 고속 스마트 구조 파서.

해결한 실전 결함:
  - /xl/... 절대 타깃 및 상대 타깃을 posixpath.normpath로 정규화 → 시트 이름 100% 복원
  - 스마트 머리글 감지: autoFilter → pane ySplit → 짧고 고유한 텍스트 행 → 없으면 None
    (절대 첫 지문을 열 이름으로 오인하지 않음)
  - 세로 병합 셀 값 내림 채우기(가로 병합은 유지)
  - 미계산 수식 ⟦미계산 =...⟧ 명시
  - numFmt 기반 날짜(yyyy-mm-dd), 퍼센트(%), 콤마 정수(#,##0) 포매팅
  - 행 단위 색인 + 소규모 구조화 시트(<= 200셀)에 대해서만 핵심 셀 fact 생성(대용량 시트 fact 폭증 차단)
"""

from __future__ import annotations

import datetime as dt
import functools
import posixpath
import re
import string
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from .common import ParsedBlock, ParsedTable, ParseResult, normalize_nfc

_CELL_REF_RE = re.compile(r"([A-Z]+)(\d+)")
_RID_ATTR = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"
_EXCEL_EPOCH = dt.datetime(1899, 12, 30)
_AUTO_FACT_CELL_LIMIT = 200


def _local(elem: ET.Element) -> str:
    return elem.tag.rsplit("}", 1)[-1]


def _col_to_idx(col_letters: str) -> int:
    return functools.reduce(lambda acc, ch: acc * 26 + ord(ch) - 64, col_letters, 0) - 1


def _idx_to_col(idx: int) -> str:
    out = ""
    n = idx
    while True:
        out = chr(65 + (n % 26)) + out
        n = n // 26 - 1
        if n < 0:
            break
    return out


def _detect_header(
    grid: list[list[str]],
    rownos: list[int],
    pane_y: int,
    autofilter_row: int,
) -> tuple[int | None, str | None, list[str]]:
    """① autoFilter 첫 행 → ② pane ySplit → ③ 짧고 고유한 텍스트 행 → 없으면 None."""
    cand_idx: int | None = None
    by: str | None = None

    if autofilter_row and autofilter_row in rownos:
        cand_idx = rownos.index(autofilter_row)
        by = "autofilter"
    elif pane_y and pane_y in rownos:
        cand_idx = rownos.index(pane_y)
        by = "freeze"
    else:
        for i, row in enumerate(grid[:10]):
            vals = [c for c in row if c]
            if (
                len(vals) >= 2
                and len(set(vals)) == len(vals)
                and all(len(c) <= 20 and not re.fullmatch(r"[\d.,%:\-\s]+", c) for c in vals)
                and i + 1 < len(grid)
                and sum(1 for c in grid[i + 1] if c) >= max(2, int(len(vals) * 0.6))
            ):
                cand_idx = i
                by = "shape"
                break

    width = max((len(r) for r in grid), default=0)
    if cand_idx is None:
        return None, None, [_idx_to_col(j) for j in range(width)]

    hdr_row = grid[cand_idx]
    cols = [hdr_row[j] if j < len(hdr_row) and hdr_row[j] else _idx_to_col(j) for j in range(width)]
    return cand_idx, by, cols


def _format_numeric(raw_v: str, style_idx: int, cell_xfs: list[int], custom_fmts: dict[int, str]) -> str:
    fmt_id = cell_xfs[style_idx] if 0 <= style_idx < len(cell_xfs) else 0
    builtin = {9: "0%", 10: "0.00%", 3: "#,##0", 4: "#,##0.00"}.get(
        fmt_id, "yyyy-mm-dd" if (14 <= fmt_id <= 17 or fmt_id == 22) else ""
    )
    code = re.sub(r'"[^"]*"|\[[^\]]*\]', "", custom_fmts.get(fmt_id, builtin))
    try:
        num = float(raw_v)
    except ValueError:
        return raw_v
    if re.search(r"[yd]", code):
        try:
            return (_EXCEL_EPOCH + dt.timedelta(days=num)).strftime("%Y-%m-%d")
        except OverflowError:
            return raw_v
    if "%" in code:
        return f"{num * 100:g}%"
    if "#,##0" in code and num == int(num):
        return f"{int(num):,}"
    if num == int(num):
        return str(int(num))
    return raw_v


def parse_xlsx(path: Path) -> ParseResult:
    """XLSX 워크북을 시트별 구조화 표(ParsedTable) + 행 단위 블록 + 핵심 셀 사실로 파싱한다."""
    res = ParseResult()
    notes: list[str] = []
    ord_idx = 0

    with zipfile.ZipFile(path, "r") as zf:
        namelist = set(zf.namelist())

        # 1. Shared Strings
        sst: list[str] = []
        if "xl/sharedStrings.xml" in namelist:
            sroot = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in sroot:
                if _local(si) == "si":
                    text = "".join(t.text or "" for t in si.iter() if _local(t) == "t")
                    sst.append(normalize_nfc(text))

        # 2. Styles (numFmt + cellXfs)
        custom_fmts: dict[int, str] = {}
        cell_xfs: list[int] = []
        if "xl/styles.xml" in namelist:
            st_root = ET.fromstring(zf.read("xl/styles.xml"))
            for e in st_root.iter():
                if _local(e) == "numFmt" and e.get("numFmtId") is not None:
                    custom_fmts[int(e.get("numFmtId", "0"))] = e.get("formatCode", "")
            for e in st_root:
                if _local(e) == "cellXfs":
                    cell_xfs = [int(x.get("numFmtId", "0")) for x in e]

        # 3. Relationships (posixpath.normpath로 /xl/... 절대 타깃 완벽 복원!)
        rels_map: dict[str, str] = {}
        if "xl/_rels/workbook.xml.rels" in namelist:
            rroot = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
            for rel in rroot:
                rid = rel.get("Id", "")
                target = rel.get("Target", "")
                if rid and target:
                    if target.startswith("/"):
                        norm_target = posixpath.normpath(target.lstrip("/"))
                    else:
                        norm_target = posixpath.normpath(posixpath.join("xl", target))
                    rels_map[rid] = norm_target

        # 4. Workbook sheets
        sheets: list[tuple[str, str, str]] = []
        if "xl/workbook.xml" in namelist:
            wroot = ET.fromstring(zf.read("xl/workbook.xml"))
            for sh in wroot.iter():
                if _local(sh) == "sheet":
                    sname = normalize_nfc(sh.get("name", "Sheet1"))
                    rid = sh.get(_RID_ATTR) or next(
                        (v for k, v in sh.attrib.items() if k.endswith("}id") or k == "id"), ""
                    )
                    target = rels_map.get(rid, "")
                    if target and target in namelist:
                        sheets.append((sname, target, sh.get("state", "visible")))
        if not sheets:
            for n in sorted(namelist):
                if n.startswith("xl/worksheets/sheet") and n.endswith(".xml"):
                    sheets.append((Path(n).stem, n, "visible"))

        # 전체 셀 개수 선집계 (소규모 시트만 셀 단위 fact 자동 바인딩, 대용량 원고 시트는 행·표 색인만!)
        sheet_parsed_raw: list[tuple[str, str, dict[tuple[int, int], str], dict[tuple[int, int], str], ET.Element]] = []
        total_nonempty_cells = 0

        for sname, spath, state in sheets:
            root = ET.fromstring(zf.read(spath))
            grid_map: dict[tuple[int, int], str] = {}
            formulas: dict[tuple[int, int], str] = {}

            for c in root.iter():
                if _local(c) != "c":
                    continue
                ref = c.get("r", "")
                m = _CELL_REF_RE.fullmatch(ref)
                if not m:
                    continue
                col_idx = _col_to_idx(m.group(1))
                row_num = int(m.group(2))
                ctype = c.get("t", "n")

                v_el = next((x for x in c if _local(x) == "v"), None)
                f_el = next((x for x in c if _local(x) == "f"), None)
                raw_v = v_el.text if v_el is not None else None

                val_str: str | None
                if ctype == "inlineStr":
                    val_str = "".join(t.text or "" for t in c.iter() if _local(t) == "t")
                elif ctype == "s" and raw_v is not None:
                    idx = int(raw_v)
                    val_str = sst[idx] if 0 <= idx < len(sst) else raw_v
                elif ctype == "b" and raw_v is not None:
                    val_str = "TRUE" if raw_v == "1" else "FALSE"
                elif ctype == "n" and raw_v is not None:
                    style_idx = int(c.get("s", "0"))
                    val_str = _format_numeric(raw_v.strip(), style_idx, cell_xfs, custom_fmts)
                else:
                    val_str = raw_v

                if f_el is not None:
                    f_txt = (f_el.text or "").strip()
                    formulas[(row_num, col_idx)] = f_txt
                    if val_str is None or val_str == "":
                        val_str = f"⟦미계산 ={f_txt}⟧"

                if val_str not in (None, ""):
                    cleaned = normalize_nfc(str(val_str)).strip()
                    if cleaned:
                        grid_map[(row_num, col_idx)] = cleaned

            if not grid_map:
                continue

            # 세로 병합 셀 값 내려 채우기 (가로 병합은 채우지 않음)
            for mc in root.iter():
                if _local(mc) != "mergeCell":
                    continue
                mref = mc.get("ref", "")
                if ":" not in mref:
                    continue
                a_s, b_s = mref.split(":", 1)
                ma, mb = _CELL_REF_RE.fullmatch(a_s), _CELL_REF_RE.fullmatch(b_s)
                if not ma or not mb:
                    continue
                c1, r1 = _col_to_idx(ma.group(1)), int(ma.group(2))
                c2, r2 = _col_to_idx(mb.group(1)), int(mb.group(2))
                if c1 == c2 and r2 > r1:
                    top_val = grid_map.get((r1, c1))
                    if top_val:
                        for y in range(r1 + 1, r2 + 1):
                            grid_map.setdefault((y, c1), top_val)

            total_nonempty_cells += len(grid_map)
            sheet_parsed_raw.append((sname, state, grid_map, formulas, root))

        emit_cell_facts = total_nonempty_cells <= _AUTO_FACT_CELL_LIMIT

        for sname, state, grid_map, formulas, root in sheet_parsed_raw:
            rownos = sorted({r for r, _ in grid_map})
            width = max(c for _, c in grid_map) + 1
            grid = [[grid_map.get((r, c), "") for c in range(width)] for r in rownos]

            pane_y = 0
            af_row = 0
            for e in root.iter():
                lt = _local(e)
                if lt == "pane" and e.get("ySplit"):
                    try:
                        pane_y = int(float(e.get("ySplit", "0")))
                    except ValueError:
                        pass
                elif lt == "autoFilter" and e.get("ref"):
                    m_af = re.search(r"\d+", e.get("ref", ""))
                    if m_af:
                        af_row = int(m_af.group(0))

            header_row, header_by, columns = _detect_header(grid, rownos, pane_y, af_row)

            # 머리글 없는 시트에서 A열이 묶음 이름처럼 드문드문 비어 있으면 앞 묶음 표시 보강
            if header_row is None and len(grid) > 2:
                empty_a = sum(1 for r in grid if not r[0])
                if empty_a > len(grid) * 0.3 and empty_a < len(grid):
                    last_a = ""
                    for r in grid:
                        if r[0]:
                            last_a = r[0]
                        elif last_a:
                            r[0] = f"({last_a})"

            ti = len(res.tables)
            res.tables.append(
                ParsedTable(
                    name=sname,
                    rows_count=len(grid),
                    cols_count=width,
                    header_row=header_row,
                    header_by=header_by,
                    columns=columns,
                    grid=grid,
                    rownos=rownos,
                )
            )

            for i, row in enumerate(grid):
                rnum = rownos[i]
                if header_row is not None and i < header_row:
                    continue
                if header_row is not None and i == header_row:
                    ord_idx += 1
                    res.blocks.append(
                        ParsedBlock(
                            ord=ord_idx,
                            kind="head",
                            anchor=f"{sname}!{rnum}행",
                            text=f"[{sname} 머리글] " + " | ".join(c for c in row if c),
                            table_idx=ti,
                            row_idx=i,
                        )
                    )
                    continue
                if any(row):
                    if header_row is not None:
                        pairs = [f"{columns[j]}: {c}" for j, c in enumerate(row) if c]
                    else:
                        pairs = [c for c in row if c]
                    ord_idx += 1
                    res.blocks.append(
                        ParsedBlock(
                            ord=ord_idx,
                            kind="row",
                            anchor=f"{sname}!{rnum}행",
                            text=f"[{sname} {rnum}행] " + " | ".join(pairs),
                            table_idx=ti,
                            row_idx=i,
                        )
                    )

            # 소규모 시간표·정산표 워크북(<=200셀)은 셀 단위 바인딩 fact도 자동 생성(무모델 레시피·{f:시간표!B2} 호환!)
            if emit_cell_facts:
                for i, row in enumerate(grid):
                    rnum = rownos[i]
                    for j, val_s in enumerate(row):
                        if not val_s:
                            continue
                        col_l = _idx_to_col(j)
                        anchor = f"{sname}!{col_l}{rnum}"
                        ord_idx += 1
                        res.blocks.append(
                            ParsedBlock(
                                ord=ord_idx,
                                kind="xlsx_cell",
                                anchor=anchor,
                                text=f"[{anchor}] {val_s}",
                                table_idx=ti,
                                row_idx=i,
                                fact_key=anchor,
                                fact_val=val_s,
                            )
                        )

            if formulas:
                notes.append(f"{sname}: 수식 {len(formulas)}개")
            if state in ("hidden", "veryHidden"):
                notes.append(f"{sname}: 숨은 시트")

    res.ingest_note = "; ".join(notes)
    if not res.blocks:
        res.ingest_status = "empty"
        res.ingest_note = res.ingest_note or "비어 있는 엑셀 파일"
    return res
