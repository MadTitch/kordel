"""M4 무손상 4종 문서 출고 엔진 & 사슬형 출고 증명서 (sallim.export_cert/1).

핵심 원칙 (report_claude.md 3장 + stage2_contract.md):
  1. 숫자 출처 헌법:
     - 모든 숫자는 원문 자리(from: "unit:<block_id>" | "block:<block_id>" | "unit:<id>#q"),
       장부 사실(from: "fact:<id>", grade >= 2), 수식(f: "SUM(...)", [@열] / {표!열}),
       또는 명시적 이름표(from: "label", 열 role="label") 중 하나여야 함
     - 출처 없는 생숫자(E_RAW_NUMBER), 원문 불일치(E_MISMATCH), 원본 변경(E_SOURCE_CHANGED) 즉시 차단
     - rows_from으로 색인된 doc_table 행을 그대로 끌어오며 출처 자동 부착
  2. 4대 포맷 생성기: .xlsx, .hwpx, .html, .pdf
  3. 독립 교차 검증:
     - 생성기와 분리된 독립 수식 검증기 + LibreOffice 격리 프로필(-env:UserInstallation) 재계산 교차 검산
     - xlsx 재색인·수식·캐시·머리글·매크로/외부링크/숨은시트 0건 검증
     - hwpx 패키지·참조 ID·표 격자 빈틈/겹침 0건·날것 제어문자 0건·재색인 텍스트 일치 검증
     - pdf PDFKit 재추출 텍스트 순서 일치(합자 깨짐 차단)·빈 쪽 0건 검증
     - html 스크립트/외부 URL 0건·재추출 텍스트 일치 검증
  4. 통과하지 못한 형식은 절대 출고 폴더로 내보내지 않으며, 통과 파일 옆에는
     해시 사슬로 묶인 .cert.json 증명서와 장부 export_cert 레코드를 남긴다.
     동시 출고 경쟁은 base_version 낙관적 잠금(E_VERSION)으로 보호한다.
"""

from __future__ import annotations

import collections
import copy
import datetime
import fcntl
import hashlib
import html.parser
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import unicodedata
import xml.etree.ElementTree as ET
import zipfile
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from . import hwpx_writer
from . import native as native_mod
from .errors import DomainRefusal
from .ledger import GENESIS_HASH, Ledger, now_ts
from .match import resolve_table
from .parsers.hangul import parse_hwpx
from .parsers.xlsx import parse_xlsx

ZDATE = (2026, 1, 1, 0, 0, 0)
EXCEL_EPOCH = datetime.date(1899, 12, 30)
SOFFICE_BIN = shutil.which("soffice") or "/Applications/LibreOffice.app/Contents/MacOS/soffice"
SUPPORTED_FORMATS = ("xlsx", "hwpx", "pdf", "html")

# macOS WebKit A4 HTML→PDF 폴백 Swift 스크립트 (표 머리글 쪽마다 반복, 문서 내 JS·네트워크 차단)
_SWIFT_HTML_TO_PDF_SRC = r'''
import Foundation
import WebKit
import AppKit

let a = CommandLine.arguments
guard a.count >= 3 else {
    print("{\"ok\":false,\"error\":\"usage: htmlpdf <html_path> <out_pdf>\"}")
    exit(1)
}
let app = NSApplication.shared
app.setActivationPolicy(.prohibited)
let MT = 45.35, ML = 39.69, PW = 595.28, PH = 841.89, K = 0.8
let cssW = (PW - 2 * ML) / K, cssH = (PH - 2 * MT) / K
let js = """
(function(H){const B=document.body,R=e=>e.getBoundingClientRect();let prev=R(B).top,cur,y,pages=[];const mk=()=>{cur=document.createElement('section');B.appendChild(cur);pages.push(cur);y=0};
const m=[...B.children].map(e=>{const r=R(e),lead=Math.max(0,r.top-prev);prev=r.bottom;if(e.tagName!=='TABLE')return{e,lead,h:r.height,head:/^H/.test(e.tagName)};const b=e.tBodies[0],q=R(b);return{e,t:1,lead,h:q.top-r.top,tail:r.bottom-q.bottom,rows:[...b.rows].map(x=>[x,R(x).height])}});
mk();m.forEach((b,i)=>{const n=m[i+1];if(!b.t){const need=b.lead+b.h+(b.head&&n?n.lead+(n.t?n.h+n.rows.slice(0,2).reduce((s,r)=>s+r[1],0):Math.min(n.h,44)):0);if(y&&y+need>H)mk();cur.appendChild(b.e);y+=b.lead+b.h}
else{let k=0,lead=b.lead;while(k<b.rows.length){if(y&&y+lead+b.h+b.tail+b.rows[k][1]>H)mk();const t=b.e.cloneNode(false);[...b.e.children].forEach(c=>{if(c.tagName!=='TBODY')t.appendChild(c.cloneNode(true))});const tb=document.createElement('tbody');t.appendChild(tb);y+=lead+b.h+b.tail;lead=0;do{tb.appendChild(b.rows[k][0]);y+=b.rows[k][1];k++}while(k<b.rows.length&&y+b.rows[k][1]<=H);cur.appendChild(t);if(k<b.rows.length)mk()}b.e.remove()}});
pages.forEach(p=>{p.style.cssText='position:relative;height:'+(H+20)+'px;overflow:hidden'});
pages.forEach((p,i)=>{if(i<pages.length-1)p.style.breakAfter='page';const f=document.createElement('div');f.textContent=(i+1)+' / '+pages.length;f.style.cssText='position:absolute;bottom:0;left:0;right:0;text-align:center;font-size:10px;color:#666';p.appendChild(f)});return JSON.stringify({pages:pages.length})})(\(cssH - 26))
"""
final class D: NSObject, WKNavigationDelegate {
    var win: NSWindow!
    var n = "{}"
    func webView(_ w: WKWebView, didFinish _: WKNavigation!) {
        w.evaluateJavaScript(js) { r, e in
            self.n = (r as? String) ?? "{}"
            if e != nil { print("{\"ok\":false,\"error\":\"paginate\"}"); exit(3) }
            let i = NSPrintInfo()
            i.paperSize = NSSize(width: PW, height: PH)
            i.topMargin = MT; i.bottomMargin = MT; i.leftMargin = ML; i.rightMargin = ML
            i.horizontalPagination = .fit; i.verticalPagination = .automatic
            i.isHorizontallyCentered = false; i.isVerticallyCentered = false
            i.jobDisposition = .save
            i.dictionary()[NSPrintInfo.AttributeKey.jobSavingURL] = URL(fileURLWithPath: a[2])
            let o = w.printOperation(with: i)
            o.showsPrintPanel = false; o.showsProgressPanel = false
            o.view?.frame = w.bounds
            o.runModal(for: self.win, delegate: self, didRun: #selector(self.done(_:ok:ctx:)), contextInfo: nil)
        }
    }
    @objc func done(_ o: NSPrintOperation, ok: Bool, ctx: UnsafeMutableRawPointer?) {
        print("{\"ok\": \(ok), \"layout\": \(n)}")
        exit(ok ? 0 : 1)
    }
    func webView(_ w: WKWebView, didFail _: WKNavigation!, withError e: Error) {
        print("{\"ok\":false,\"error\":\"nav_fail\"}")
        exit(1)
    }
}
let c = WKWebViewConfiguration()
c.defaultWebpagePreferences.allowsContentJavaScript = false
c.websiteDataStore = .nonPersistent()
c.preferences.shouldPrintBackgrounds = true
let w = WKWebView(frame: NSRect(x: 0, y: 0, width: cssW, height: cssH), configuration: c)
let d = D()
w.navigationDelegate = d
d.win = NSWindow(contentRect: w.frame, styleMask: [.borderless], backing: .buffered, defer: true)
d.win.contentView = w
var h = (try? String(contentsOfFile: a[1], encoding: .utf8)) ?? ""
if let r = h.range(of: "<style>"), let e = h.range(of: "</style>") {
    var css = String(h[r.upperBound..<e.lowerBound])
    for (u, f) in [("pt", 1.0 / K), ("mm", 72.0 / 25.4 / K)] {
        if let re = try? NSRegularExpression(pattern: "([0-9]*\\.?[0-9]+)" + u + "\\b") {
            let ns = css as NSString
            for m in re.matches(in: css, range: NSRange(location: 0, length: ns.length)).reversed() {
                if let val = Double(ns.substring(with: m.range(at: 1))) {
                    css = (css as NSString).replacingCharacters(in: m.range, with: String(format: "%.3fpx", val * f))
                }
            }
        }
    }
    h.replaceSubrange(r.upperBound..<e.lowerBound, with: css)
}
w.loadHTMLString(h, baseURL: nil)
DispatchQueue.main.asyncAfter(deadline: .now() + 30) { print("{\"ok\":false,\"error\":\"timeout\"}"); exit(2) }
app.run()
'''


def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9가-힣._-]+", "_", str(s or "").strip()).strip("._") or "item"


def _match_criteria(rv: Any, target: Any) -> bool:
    """COUNTIFS / SUMIFS 조건 평가기 (>=, <=, <>, <, >, = 비교 연산자 및 숫자/문자열 완벽 지원)."""
    if isinstance(target, (int, float)) and not isinstance(target, bool):
        if rv in (None, "") or isinstance(rv, bool):
            return False
        try:
            return abs(float(rv) - float(target)) < 1e-9
        except (TypeError, ValueError):
            return False
    t_str = str(target)
    m_op = re.fullmatch(r"\s*(<>|<=|>=|<|>|=)\s*(.*)", t_str)
    if m_op:
        op_s, rhs_s = m_op.group(1), m_op.group(2).strip()
        try:
            rhs_num = float(rhs_s)
            if rv in (None, "") or isinstance(rv, bool):
                return op_s == "<>"
            try:
                lhs_num = float(rv)
            except (TypeError, ValueError):
                return op_s == "<>"
            return {
                "=": abs(lhs_num - rhs_num) < 1e-9,
                "<>": abs(lhs_num - rhs_num) >= 1e-9,
                "<": lhs_num < rhs_num,
                ">": lhs_num > rhs_num,
                "<=": lhs_num <= rhs_num + 1e-12,
                ">=": lhs_num >= rhs_num - 1e-12,
            }[op_s]
        except ValueError:
            lhs_low = str(rv or "").strip().lower()
            rhs_low = rhs_s.lower()
            return {
                "=": lhs_low == rhs_low,
                "<>": lhs_low != rhs_low,
                "<": lhs_low < rhs_low,
                ">": lhs_low > rhs_low,
                "<=": lhs_low <= rhs_low,
                ">=": lhs_low >= rhs_low,
            }[op_s]
    if rv not in (None, "") and not isinstance(rv, bool):
        try:
            return abs(float(rv) - float(t_str)) < 1e-9
        except (TypeError, ValueError):
            pass
    return str(rv or "").strip().lower() == t_str.strip().lower()


def _formula_has_cell_ref(raw_formula: str) -> bool:
    """수식에 셀/열 참조([@열], {표!열}, A1:B5 등)가 1개 이상 있는지 검사한다(상수 수식 차단)."""
    if not isinstance(raw_formula, str) or not raw_formula.strip():
        return False
    # 문자열 리터럴("...") 제거 후 참조 토큰 검사
    stripped = re.sub(r'"(?:[^"]|"")*"', '""', raw_formula)
    if re.search(r"\[@[^\]]+\]", stripped):
        return True
    if re.search(r"\{[^!}]+![^}]+\}", stripped):
        return True
    if re.search(r"(?:'(?:[^']|'')+'!)?\$?[A-Z]{1,3}\$?\d+(?::\$?[A-Z]{1,3}\$?\d+)?", stripped):
        return True
    return False


def _validate_blocks_schema(blocks: Any) -> None:
    """export_doc의 blocks 문법을 엄격 검증해 모르는 키·미지원 블록 타입을 E_SPEC으로 즉시 거절한다."""
    if not isinstance(blocks, list) or not blocks:
        raise ExportError("E_SPEC", "blocks는 비어 있지 않은 블록 객체 배열이어야 합니다.")

    allowed_run_keys = {"v", "from", "f", "u", "type"}
    allowed_cell_keys = {"v", "from", "f", "type"}
    allowed_col_keys = {"title", "type", "width", "role"}
    allowed_col_types = {"text", "int", "num1", "pct", "date"}

    for idx, b in enumerate(blocks):
        if not isinstance(b, dict):
            raise ExportError("E_SPEC", f"blocks[{idx}]: 각 블록은 객체여야 합니다.")
        bt = b.get("t")
        if bt not in ("heading", "para", "table"):
            raise ExportError(
                "E_SPEC",
                f"blocks[{idx}]: 지원하지 않는 블록 종류 t={bt!r}입니다. 허용 종류는 'heading', 'para', 'table'입니다 "
                "(목록은 para 여러 개 또는 table로 표현하세요).",
            )

        if bt == "heading":
            allowed = {"t", "level", "runs"}
            unknown = sorted(set(b.keys()) - allowed)
            if unknown:
                raise ExportError(
                    "E_SPEC",
                    f"blocks[{idx}] (heading): 알 수 없는 키 {unknown}. 허용 키: {sorted(allowed)}. "
                    '제목 글은 runs 배열로 적으세요 — 예: {"t":"heading","level":1,"runs":["제목"]}',
                )
            if "runs" not in b or not isinstance(b["runs"], list):
                raise ExportError(
                    "E_SPEC",
                    f'blocks[{idx}] (heading): runs 배열이 필수입니다 — 예: {{"t":"heading","level":1,"runs":["제목"]}}',
                )
        elif bt == "para":
            allowed = {"t", "runs"}
            unknown = sorted(set(b.keys()) - allowed)
            if unknown:
                raise ExportError(
                    "E_SPEC",
                    f"blocks[{idx}] (para): 알 수 없는 키 {unknown}. 허용 키: {sorted(allowed)}. "
                    '문단 내용은 text/content 대신 runs 배열로 적으세요 — 예: {"t":"para","runs":["본문 문장"]}',
                )
            if "runs" not in b or not isinstance(b["runs"], list):
                raise ExportError(
                    "E_SPEC",
                    f'blocks[{idx}] (para): runs 배열이 필수입니다 — 예: {{"t":"para","runs":["본문 문장"]}}',
                )
        elif bt == "table":
            allowed = {"t", "id", "sheet", "columns", "rows", "rows_from", "summary_rows", "sheet_only"}
            unknown = sorted(set(b.keys()) - allowed)
            if unknown:
                raise ExportError(
                    "E_SPEC",
                    f"blocks[{idx}] (table): 알 수 없는 키 {unknown}. 허용 키: {sorted(allowed)}.",
                )
            if not b.get("id") or not isinstance(b["id"], str):
                raise ExportError("E_SPEC", f"blocks[{idx}] (table): 문자열 id가 필수입니다.")
            cols = b.get("columns")
            if not isinstance(cols, list) or not cols:
                raise ExportError("E_SPEC", f"blocks[{idx}] (table): columns 배열이 필수입니다.")
            for cj, col in enumerate(cols):
                if not isinstance(col, dict) or not col.get("title"):
                    raise ExportError("E_SPEC", f"blocks[{idx}].columns[{cj}]: title이 있는 열 객체여야 합니다.")
                c_unk = sorted(set(col.keys()) - allowed_col_keys)
                if c_unk:
                    raise ExportError("E_SPEC", f"blocks[{idx}].columns[{cj}]: 알 수 없는 열 키 {c_unk}. 허용: {sorted(allowed_col_keys)}")
                if col.get("type") and col["type"] not in allowed_col_types:
                    raise ExportError("E_SPEC", f"blocks[{idx}].columns[{cj}]: 지원하지 않는 열 type={col['type']!r} (허용: {sorted(allowed_col_types)})")
            if "rows" in b and b["rows"] is not None:
                if not isinstance(b["rows"], list):
                    raise ExportError("E_SPEC", f"blocks[{idx}] (table): rows는 행 배열이어야 합니다.")
                for ri, row in enumerate(b["rows"]):
                    if not isinstance(row, list):
                        raise ExportError("E_SPEC", f"blocks[{idx}].rows[{ri}]: 각 행은 배열이어야 합니다.")
                    if len(row) != len(cols):
                        raise ExportError("E_SPEC", f"blocks[{idx}].rows[{ri}]: 칸 수({len(row)}) != 열 수({len(cols)})")
                    for ci, cell in enumerate(row):
                        if isinstance(cell, dict):
                            cell_unk = sorted(set(cell.keys()) - allowed_cell_keys)
                            if cell_unk:
                                raise ExportError("E_SPEC", f"blocks[{idx}].rows[{ri}][{ci}]: 알 수 없는 셀 키 {cell_unk}. 허용: {sorted(allowed_cell_keys)}")
                            if "v" not in cell and "f" not in cell:
                                raise ExportError("E_SPEC", f"blocks[{idx}].rows[{ri}][{ci}]: 셀 객체에는 'v' 또는 'f'가 필요합니다.")
            continue

        for rj, run in enumerate(b.get("runs", [])):
            if isinstance(run, dict):
                r_unk = sorted(set(run.keys()) - allowed_run_keys)
                if r_unk:
                    raise ExportError(
                        "E_SPEC",
                        f"blocks[{idx}].runs[{rj}]: 알 수 없는 run 키 {r_unk}. 허용: {sorted(allowed_run_keys)}",
                    )
                if "v" not in run and "f" not in run:
                    raise ExportError("E_SPEC", f"blocks[{idx}].runs[{rj}]: run 객체에는 'v' 또는 'f'가 필요합니다.")


class ExportError(Exception):
    def __init__(self, code: str, msg: str) -> None:
        super().__init__(f"{code}: {msg}")
        self.code = code
        self.msg = msg


def _esc(s: Any) -> str:
    return escape(str(s), {'"': "&quot;"})


def _col_letter(i: int) -> str:
    return (_col_letter(i // 26 - 1) if i >= 26 else "") + chr(65 + i % 26)


def _zput(zf: zipfile.ZipFile, name: str, data: str | bytes, *, stored: bool = False) -> None:
    info = zipfile.ZipInfo(name, ZDATE)
    info.compress_type = zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    zf.writestr(info, data.encode("utf-8") if isinstance(data, str) else data)


def _sq(s: Any) -> str:
    return re.sub(r"\s+", "", unicodedata.normalize("NFC", str(s)))


def _local(elem: ET.Element) -> str:
    return elem.tag.rsplit("}", 1)[-1]


def _cell_raw_val(c: Any) -> Any:
    return c["v"] if isinstance(c, dict) else c


def _date_serial(v: Any) -> int:
    if isinstance(v, str):
        return (datetime.date.fromisoformat(v) - EXCEL_EPOCH).days
    return int(v)


def _cell_excel_val(c: Any, col: dict[str, Any]) -> Any:
    v = _cell_raw_val(c)
    if col.get("type") == "date" and v not in (None, ""):
        return _date_serial(v)
    return v


def _half_up(v: float | int | Decimal, digits: int) -> Decimal:
    d = Decimal(repr(float(v))) if not isinstance(v, Decimal) else v
    return d.quantize(Decimal(1).scaleb(-digits), ROUND_HALF_UP) + 0


def _sheet_names(tables: list[dict[str, Any]]) -> dict[str, str]:
    seen: set[str] = set()
    out: dict[str, str] = {}
    for t in tables:
        base = re.sub(r"[\[\]:*?/\\]", " ", str(t.get("sheet", t["id"]))).strip(" '")[:31].strip(" '") or "표"
        name = base
        k = 2
        while name.lower() in seen:
            suffix = f" ({k})"
            name = base[: 31 - len(suffix)] + suffix
            k += 1
        seen.add(name.lower())
        out[t["id"]] = name
    return out


def _table_layout(spec: dict[str, Any]) -> dict[str, dict[str, Any]]:
    tables = [b for b in spec["blocks"] if b["t"] == "table"]
    snames = _sheet_names(tables)
    out: dict[str, dict[str, Any]] = {}
    for t in tables:
        n_rows = len(t.get("rows", []))
        sum_rows = int(t.get("summary_rows", 0))
        out[t["id"]] = {
            "sheet": snames[t["id"]],
            "head": 1,
            "first": 2,
            "last": 1 + n_rows,
            "dlast": max(2, 1 + n_rows - sum_rows),
            "cols": {c["title"]: _col_letter(i) for i, c in enumerate(t["columns"])},
        }
    return out


def _resolve_a1(formula: str, layout: dict[str, dict[str, Any]], tid: str | None, row_num: int) -> str:
    def _quote(s: str) -> str:
        return "'" + s.replace("'", "''") + "'"

    def _sub_row(m: re.Match[str]) -> str:
        if not tid or tid not in layout or m.group(1) not in layout[tid]["cols"]:
            raise ExportError("E_SPEC", f"알 수 없는 같은 줄 열 참조: [@{m.group(1)}]")
        return f"${layout[tid]['cols'][m.group(1)]}{row_num}"

    def _sub_tbl(m: re.Match[str]) -> str:
        t_ref, c_ref = m.group(1), m.group(2)
        if t_ref not in layout or c_ref not in layout[t_ref]["cols"]:
            raise ExportError("E_SPEC", f"알 수 없는 표 열 참조: {{{t_ref}!{c_ref}}}")
        info = layout[t_ref]
        col_l = info["cols"][c_ref]
        return f"{_quote(info['sheet'])}!${col_l}${info['first']}:${col_l}${info['dlast']}"

    res = re.sub(r"\[@([^\]]+)\]", _sub_row, formula)
    return re.sub(r"\{([^!}]+)!([^}]+)\}", _sub_tbl, res)


# ── 내장 결정론적 수식 계산기 (캐시값 생성용) ───────────────────────────────
class FormulaCalc:
    TOK = re.compile(
        r"\s*(?:(\d+(?:\.\d+)?)|\"((?:[^\"]|\"\")*)\"|"
        r"((?:'(?:[^']|'')+'!)?\$?[A-Z]{1,3}\$?\d+(?::\$?[A-Z]{1,3}\$?\d+)?)|"
        r"([A-Z]+)(?=\()|(<>|<=|>=|[-+*/^&=<>(),]))"
    )

    def __init__(self, cells: dict[tuple[str, str, int], Any]) -> None:
        self.cells = cells

    def get(self, sheet: str, col: str, row: int) -> Any:
        v = self.cells.get((sheet, col, row))
        return v() if callable(v) else v

    def eval_expr(self, formula: str, sheet: str) -> Any:
        tokens: list[re.Match[str]] = []
        pos = 0
        while pos < len(formula):
            m = self.TOK.match(formula, pos)
            if not m:
                raise ExportError("E_SPEC", f"수식을 해석할 수 없음: {formula[pos : pos + 20]!r}")
            tokens.append(m)
            pos = m.end()
        idx = 0

        def peek() -> re.Match[str] | None:
            return tokens[idx] if idx < len(tokens) else None

        def consume(*ops: str) -> str | None:
            nonlocal idx
            if peek() and peek().group(5) in ops:  # type: ignore[union-attr]
                val = tokens[idx].group(5)
                idx += 1
                return val
            return None

        def to_num(x: Any) -> float:
            return 0.0 if x in (None, "") else float(x)

        def to_txt(x: Any) -> str:
            if x is None:
                return ""
            if isinstance(x, str):
                return x
            if isinstance(x, bool):
                return "TRUE" if x else "FALSE"
            return f"{x:.15g}"

        def eval_range(ref_str: str) -> Any:
            m = re.fullmatch(
                r"(?:'((?:[^']|'')+)'!)?\$?([A-Z]+)\$?(\d+)(?::\$?([A-Z]+)\$?(\d+))?", ref_str
            )
            if not m:
                raise ExportError("E_SPEC", f"잘못된 셀 범위: {ref_str}")
            sh = m.group(1).replace("''", "'") if m.group(1) else sheet
            if m.group(5):
                return [self.get(sh, m.group(2), r) for r in range(int(m.group(3)), int(m.group(5)) + 1)]
            return self.get(sh, m.group(2), int(m.group(3)))

        def parse_cmp() -> Any:
            a = parse_add()
            op = consume("=", "<>", "<", ">", "<=", ">=")
            if not op:
                return a
            b = parse_add()
            if not (isinstance(a, str) or isinstance(b, str)):
                a, b = to_num(a), to_num(b)
            return {
                "=": a == b,
                "<>": a != b,
                "<": a < b,
                ">": a > b,
                "<=": a <= b,
                ">=": a >= b,
            }[op]

        def parse_add() -> Any:
            a = parse_mul()
            while True:
                op = consume("+", "-", "&")
                if not op:
                    return a
                b = parse_mul()
                if op == "+":
                    a = to_num(a) + to_num(b)
                elif op == "-":
                    a = to_num(a) - to_num(b)
                else:
                    a = to_txt(a) + to_txt(b)

        def parse_mul() -> Any:
            a = parse_unary()
            while True:
                op = consume("*", "/")
                if not op:
                    return a
                b = parse_unary()
                a = to_num(a) * to_num(b) if op == "*" else to_num(a) / to_num(b)

        def parse_unary() -> Any:
            if consume("-"):
                return -to_num(parse_unary())
            return parse_atom()

        def parse_atom() -> Any:
            nonlocal idx
            if idx >= len(tokens):
                raise ExportError("E_SPEC", "수식이 중간에 끊겼습니다")
            t = tokens[idx]
            idx += 1
            if t.group(1):
                return float(t.group(1))
            if t.group(2) is not None:
                return t.group(2).replace('""', '"')
            if t.group(3):
                return eval_range(t.group(3))
            if t.group(4):
                fn = t.group(4)
                if not consume("("):
                    raise ExportError("E_SPEC", f"함수 {fn} 괄호 누락")
                args: list[Any] = []
                while not consume(")"):
                    args.append(parse_cmp())
                    consume(",")
                flat = [x for a in args for x in (a if isinstance(a, list) else [a])]
                nums = [float(x) for x in flat if isinstance(x, (int, float)) and not isinstance(x, bool)]

                def crit_mask(pairs: list[tuple[list[Any], Any]]) -> list[bool]:
                    if not pairs or not isinstance(pairs[0][0], list) or not pairs[0][0]:
                        return []
                    length = len(pairs[0][0])
                    out_m: list[bool] = []
                    for k in range(length):
                        ok = True
                        for rng_vals, target in pairs:
                            if not isinstance(rng_vals, list):
                                raise ExportError("E_FORMULA", "COUNTIFS/SUMIFS 조건 범위가 배열이 아닙니다.")
                            rv = rng_vals[k] if k < len(rng_vals) else None
                            ok = ok and _match_criteria(rv, target)
                        out_m.append(ok)
                    return out_m

                if fn == "SUM":
                    return sum(nums)
                if fn == "AVERAGE":
                    return sum(nums) / len(nums) if nums else 0.0
                if fn == "MIN":
                    return min(nums) if nums else 0.0
                if fn == "MAX":
                    return max(nums) if nums else 0.0
                if fn == "COUNT":
                    return len(nums)
                if fn == "COUNTA":
                    return sum(1 for x in flat if x not in (None, ""))
                if fn == "ABS":
                    return abs(to_num(args[0]))
                if fn == "ROUND":
                    return float(_half_up(to_num(args[0]), int(args[1])))
                if fn == "IF":
                    return args[1] if args[0] else args[2]
                if fn == "COUNTIFS":
                    if len(args) < 2 or len(args) % 2 != 0:
                        raise ExportError("E_FORMULA", f"COUNTIFS 인자 개수 오류: {len(args)}")
                    return sum(1 for ok in crit_mask(list(zip(args[::2], args[1::2]))) if ok)
                if fn == "SUMIFS":
                    if len(args) < 3 or len(args) % 2 != 1:
                        raise ExportError("E_FORMULA", f"SUMIFS 인자 개수 오류: {len(args)}")
                    vals = args[0]
                    if not isinstance(vals, list):
                        raise ExportError("E_FORMULA", "SUMIFS 첫 인자는 범위여야 합니다.")
                    mask = crit_mask(list(zip(args[1::2], args[2::2])))
                    return sum(to_num(v) for v, ok in zip(vals, mask) if ok)
                raise ExportError("E_SPEC", f"허용되지 않는 함수: {fn}")
            if t.group(5) == "(":
                v = parse_cmp()
                if not consume(")"):
                    raise ExportError("E_SPEC", "닫는 괄호 누락")
                return v
            raise ExportError("E_SPEC", f"예상 밖 기호: {t.group(0)!r}")

        result = parse_cmp()
        if idx != len(tokens):
            raise ExportError("E_SPEC", "수식 뒤에 남은 문자가 있습니다")
        return round(result, 10) if isinstance(result, float) else result


def compute_spec(
    spec: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], dict[tuple[str, str, int], Any], dict[tuple[str, str, int], str], dict[tuple[str, str, int], Any]]:
    layout = _table_layout(spec)
    cells: dict[tuple[str, str, int], Any] = {}
    formulas: dict[tuple[str, str, int], str] = {}
    calc = FormulaCalc(cells)
    memo: dict[tuple[str, str, int], Any] = {}
    busy: set[tuple[str, str, int]] = set()

    for t in (b for b in spec["blocks"] if b["t"] == "table"):
        info = layout[t["id"]]
        for i, row in enumerate(t.get("rows", [])):
            for j, cell in enumerate(row):
                key = (info["sheet"], _col_letter(j), info["first"] + i)
                if isinstance(cell, dict) and "f" in cell:
                    a1_f = _resolve_a1(cell["f"], layout, t["id"], key[2])
                    formulas[key] = a1_f

                    def _eval_cell(k: tuple[str, str, int] = key, f_expr: str = a1_f) -> Any:
                        if k in busy:
                            raise ExportError("E_CIRCULAR", f"{k[0]}!{k[1]}{k[2]} 순환 참조: ={f_expr}")
                        if k not in memo:
                            busy.add(k)
                            memo[k] = calc.eval_expr(f_expr, k[0])
                            busy.discard(k)
                        return memo[k]

                    cells[key] = _eval_cell
                else:
                    cells[key] = _cell_excel_val(cell, t["columns"][j])

    computed_vals = {k: cells[k]() for k in formulas}
    return layout, cells, formulas, computed_vals


def _shown_value(cell: Any, col: dict[str, Any], computed: dict[tuple[str, str, int], Any] | None = None, key: tuple[str, str, int] | None = None) -> str:
    v = computed[key] if (computed and key and key in computed) else _cell_raw_val(cell)
    ty = col.get("type", "text")
    if v in (None, ""):
        return ""
    if ty == "date":
        return (EXCEL_EPOCH + datetime.timedelta(days=int(_date_serial(v)))).isoformat()
    if isinstance(v, bool):
        return "TRUE" if v else "FALSE"
    if isinstance(v, (int, float)):
        if ty == "int":
            return f"{_half_up(v, 0):,}"
        if ty == "num1":
            return str(_half_up(v, 1))
        if ty == "pct":
            return f"{_half_up(Decimal(repr(float(v))) * 100, 0)}%"
        return f"{v:.15g}"
    return str(v)


def _runs_of(block: dict[str, Any]) -> list[dict[str, Any]]:
    return [r if isinstance(r, dict) else {"v": str(r)} for r in block.get("runs", [])]


def _rtext(block: dict[str, Any]) -> str:
    return "".join(str(r.get("v", "")) for r in _runs_of(block))


def _table_grid(spec: dict[str, Any], tbl: dict[str, Any], layout: dict[str, dict[str, Any]] | None = None, computed: dict[tuple[str, str, int], Any] | None = None) -> list[list[str]]:
    if computed is None or layout is None:
        layout, _, _, computed = compute_spec(spec)
    info = layout[tbl["id"]]
    header = [c["title"] for c in tbl["columns"]]
    body = [
        [
            _shown_value(cell, tbl["columns"][j], computed, (info["sheet"], _col_letter(j), info["first"] + i))
            for j, cell in enumerate(row)
        ]
        for i, row in enumerate(tbl.get("rows", []))
    ]
    return [header, *body]


def _pull_rows_from(ledger: Ledger, matter_id: str, tbl_block: dict[str, Any]) -> list[list[Any]]:
    """rows_from 지정 시 색인된 doc_table에서 행을 그대로 끌어오고 출처(unit:<block_id>)를 자동 부착한다."""
    rf = tbl_block["rows_from"]
    tbl_meta = resolve_table(ledger, rf["table"], matter_id=matter_id)
    columns: list[str] = json.loads(tbl_meta["columns_json"])
    grid: list[list[str]] = json.loads(tbl_meta["grid_json"])
    rownos: list[int] = json.loads(tbl_meta["rownos_json"]) or list(range(1, len(grid) + 1))
    header_row: int | None = tbl_meta["header_row"]

    select_cols: list[str] = rf.get("select") or [c["title"] for c in tbl_block["columns"]]
    missing = [c for c in select_cols if c not in columns]
    if missing:
        raise ExportError("E_SPEC", f"{tbl_block['id']}: 없는 열 {missing} (가능: {columns})")
    col_indices = [columns.index(c) for c in select_cols]

    where: dict[str, Any] = rf.get("where") or {}
    for wk in where:
        if wk not in columns:
            raise ExportError("E_SPEC", f"{tbl_block['id']}: where 열 없음 {wk} (가능: {columns})")

    with ledger.connect() as conn:
        blk_rows = conn.execute(
            "SELECT id, row_idx FROM block WHERE table_id = ? AND row_idx IS NOT NULL",
            (tbl_meta["id"],),
        ).fetchall()
    row_idx_to_block = {int(r["row_idx"]): int(r["id"]) for r in blk_rows}

    pulled: list[list[Any]] = []
    for i, row in enumerate(grid):
        if header_row is not None and i <= header_row:
            continue
        ok = True
        for wk, cond in where.items():
            wi = columns.index(wk)
            cell_v = row[wi] if wi < len(row) else ""
            if isinstance(cond, dict) and "has" in cond:
                if str(cond["has"]).lower() not in cell_v.lower():
                    ok = False
                    break
            else:
                if cell_v.strip() != str(cond).strip():
                    ok = False
                    break
        if not ok:
            continue
        bid = row_idx_to_block.get(i)
        out_row: list[Any] = []
        for ci, col_def in zip(col_indices, tbl_block["columns"]):
            raw_val = row[ci] if ci < len(row) else ""
            ctype = col_def.get("type", "text")
            if ctype in ("int", "num1", "pct") and raw_val:
                try:
                    num_v: Any = float(raw_val.replace(",", "").rstrip("%"))
                    if ctype == "pct" and raw_val.endswith("%"):
                        num_v = num_v / 100.0
                    elif ctype == "int":
                        if abs(num_v - round(num_v)) > 1e-9:
                            raise ExportError(
                                "E_MISMATCH",
                                f"{tbl_block['id']}!{col_def['title']}: 소수 값({raw_val})을 정수 열(type='int')로 반올림할 수 없습니다(값 손실 방지).",
                            )
                        num_v = int(round(num_v))
                except ValueError:
                    num_v = raw_val
            else:
                num_v = raw_val
            if bid is not None and (isinstance(num_v, (int, float)) or re.search(r"\d", str(num_v))):
                out_row.append({"v": num_v, "from": f"unit:{bid}"})
            else:
                out_row.append(num_v)
        pulled.append(out_row)

    if not pulled:
        raise ExportError("E_EMPTY", f"{tbl_block['id']}: rows_from 조건에 맞는 행이 0개입니다")
    return pulled


def _resolve_spec(ledger: Ledger, matter_id: str, spec: dict[str, Any]) -> dict[str, Any]:
    _validate_blocks_schema(spec.get("blocks"))
    s = copy.deepcopy(spec)
    for b in s["blocks"]:
        if b["t"] == "table" and "rows_from" in b:
            pulled = _pull_rows_from(ledger, matter_id, b)
            extra = list(b.get("rows") or [])
            if extra and not b.get("summary_rows"):
                b["summary_rows"] = len(extra)
            b["rows"] = pulled + extra
        elif b["t"] == "table":
            b.setdefault("rows", [])

    # 제어문자 차단 & 줄바꿈/탭 정규화
    ctrl_re = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")

    def _norm_txt(x: Any) -> Any:
        if isinstance(x, str):
            if ctrl_re.search(x):
                raise ExportError("E_CONTROL_CHAR", f"문서에 넣을 수 없는 제어문자 포함: {x[:24]!r}")
            return x.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
        if isinstance(x, dict) and isinstance(x.get("v"), str):
            return {**x, "v": _norm_txt(x["v"])}
        return x

    for b in s["blocks"]:
        if b["t"] == "table":
            b["rows"] = [[_norm_txt(c) for c in row] for row in b["rows"]]
        else:
            b["runs"] = [_norm_txt(r) for r in b.get("runs", [])]

    layout, cells, _, _ = compute_spec(s)
    calc = FormulaCalc(cells)
    for b in s["blocks"]:
        if b["t"] != "table":
            new_runs = []
            for r in b["runs"]:
                if isinstance(r, dict) and "f" in r:
                    a1_f = _resolve_a1(r["f"], layout, None, 0)
                    val_calc = calc.eval_expr(a1_f, "")
                    new_runs.append(
                        {
                            **r,
                            "a1": a1_f,
                            "v": _shown_value(val_calc, {"type": r.get("type", "text")}),
                            "_calc": val_calc,
                        }
                    )
                else:
                    new_runs.append(r)
            b["runs"] = new_runs
    return s


# ── 숫자 출처 헌법 검사 ───────────────────────────────────────────────────
def _num_in_text(v: Any, text: str) -> bool:
    s_val = f"{v:g}" if isinstance(v, float) else str(v)
    pat = rf"(?<![0-9.]){re.escape(s_val)}(?:\.0+)?(?![0-9.])"
    if re.search(pat, text) is not None:
        return True
    # 천단위 콤마 표기(예: 320,000)도 앞뒤 숫자/소수점 경계를 엄격히 확인
    if isinstance(v, (int, float)) and not isinstance(v, bool) and float(v).is_integer():
        comma_s = f"{int(v):,}"
        if "," in comma_s:
            cpat = rf"(?<![0-9.,]){re.escape(comma_s)}(?:\.0+)?(?![0-9.])"
            if re.search(cpat, text) is not None:
                return True
    return False


def check_number_provenance(
    spec: dict[str, Any],
    ledger: Ledger,
    matter_id: str,
) -> tuple[list[dict[str, str]], dict[str, int], list[str], list[dict[str, Any]]]:
    """모든 숫자의 출처(unit/block/fact/formula/label)를 검증한다."""
    errors: list[dict[str, str]] = []
    counts: collections.Counter[str] = collections.Counter()
    labels: list[str] = []
    sources_used: dict[str, dict[str, Any]] = {}

    with ledger.connect() as conn:

        def _check_one(
            item: Any,
            where: str,
            role: str | None = None,
            prose: bool = False,
            col_type: str | None = None,
        ) -> None:
            if isinstance(item, dict) and "f" in item:
                if not _formula_has_cell_ref(str(item["f"])):
                    errors.append(
                        {
                            "code": "E_RAW_NUMBER",
                            "at": where,
                            "detail": f"셀/열 참조가 없는 상수 수식({item['f']!r})은 생숫자로 금지됩니다",
                            "fix": "원문 출처(from) 또는 실제 셀/열 참조([@열] / {표!열})가 포함된 수식을 사용하세요",
                        }
                    )
                    return
                counts["formula_in_text" if prose else "formula"] += 1
                return
            v = _cell_raw_val(item)
            if (
                col_type == "int"
                and isinstance(v, float)
                and not isinstance(v, bool)
                and abs(v - round(v)) > 1e-9
            ):
                errors.append(
                    {
                        "code": "E_MISMATCH",
                        "at": where,
                        "detail": f"소수 값({v})을 정수 열(type='int')에 넣어 반올림 변형할 수 없습니다",
                        "fix": "열 type을 'num1'로 바꾸거나 원문 정수 값을 사용하세요",
                    }
                )
                return
            src = item.get("from") if isinstance(item, dict) else None
            if src is None:
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    errors.append(
                        {
                            "code": "E_RAW_NUMBER",
                            "at": where,
                            "detail": f"숫자 {v} 에 출처(from) 또는 수식(f)이 없음",
                            "fix": "from: 'unit:<조각번호>' 또는 'fact:<사실ID>' 또는 수식 {f:...}를 지정하세요",
                        }
                    )
                elif isinstance(v, str) and re.search(r"[0-9\uFF10-\uFF19]", v):
                    if role == "label":
                        counts["label_column"] += 1
                    else:
                        tok = re.search(r"[^\s]*[0-9\uFF10-\uFF19][^\s]*", v)
                        errors.append(
                            {
                                "code": "E_RAW_NUMBER",
                                "at": where,
                                "detail": f"글 속 생숫자 {tok.group(0) if tok else v!r} 에 출처 없음",
                                "fix": "숫자에 from('unit:...' / 'label') 또는 수식 {f:...}을 붙이세요",
                            }
                        )
                return

            kind, _, ref = str(src).partition(":")
            counts[kind] += 1
            if kind == "label":
                labels.append(str(v))
                return

            if kind in ("unit", "block"):
                uid_str, _, field = ref.partition("#")
                if not uid_str.isdigit():
                    errors.append({"code": "E_ORIGIN", "at": where, "detail": f"잘못된 조각 번호: {src}", "fix": "정수 블록 ID를 쓰세요"})
                    return
                row = conn.execute(
                    """
                    SELECT b.id, b.text, b.question_no, bl.id AS blob_id, bl.path, bl.sha256, bl.size, bl.mtime
                    FROM block b JOIN blob bl ON bl.id = b.blob_id
                    WHERE b.id = ? AND b.matter_id = ?
                    """,
                    (int(uid_str), matter_id),
                ).fetchone()
                if row is None:
                    errors.append({"code": "E_ORIGIN", "at": where, "detail": f"근거 자리 {src} 없음", "fix": "sallim_read/sallim_find의 블록 번호를 쓰세요"})
                    return
                if field == "q":
                    ok_val = str(v).strip() == str(row["question_no"] or "").strip()
                else:
                    ok_val = _num_in_text(v, row["text"])
                if not ok_val:
                    errors.append({"code": "E_MISMATCH", "at": where, "detail": f"{v} 가 근거({src})에 없음", "fix": "근거 자리를 다시 열어 숫자를 확인하세요"})
                    return
                p = Path(row["path"])
                try:
                    st = p.stat()
                    changed = st.st_size != int(row["size"]) or int(st.st_mtime) != int(row["mtime"])
                except OSError:
                    changed = True
                if changed:
                    errors.append({"code": "E_SOURCE_CHANGED", "at": where, "detail": f"원본 파일 변경됨: {p.name}", "fix": "sallim_reindex 후 다시 확인하세요"})
                    return
                s_rec = sources_used.setdefault(
                    row["blob_id"],
                    {"blob_id": row["blob_id"], "name": p.name, "sha256": row["sha256"], "used": 0},
                )
                s_rec["used"] += 1
                return

            if kind == "fact":
                if ref.startswith("web:"):
                    errors.append({"code": "WEB_UNTRUSTED", "at": where, "detail": "웹 참고 사실(grade=1)은 출고 근거로 쓸 수 없음", "fix": "내부 검증 사실을 사용하세요"})
                    return
                frow = conn.execute(
                    "SELECT id, value, grade, superseded_by FROM fact WHERE id = ? AND matter_id = ?",
                    (src, matter_id),
                ).fetchone()
                if frow is None or frow["superseded_by"] is not None or int(frow["grade"]) < 2:
                    errors.append({"code": "E_ORIGIN", "at": where, "detail": f"유효한 검증 사실 아님: {src}", "fix": "등급 2 이상 활성 사실을 쓰세요"})
                    return
                if not _num_in_text(v, str(frow["value"] or "")):
                    errors.append({"code": "E_MISMATCH", "at": where, "detail": f"{v} 가 사실 {src} 값({frow['value']})과 불일치", "fix": "장부 사실 값을 다시 확인하세요"})
                return

            errors.append({"code": "E_ORIGIN", "at": where, "detail": f"확인할 수 없는 출처 형식: {src}", "fix": "unit:<번호>, fact:<ID>, label 중 하나를 쓰세요"})

        for b in spec["blocks"]:
            if b["t"] == "table":
                for i, row in enumerate(b.get("rows", [])):
                    for j, cell in enumerate(row):
                        if cell is not None:
                            _check_one(
                                cell,
                                f"{b['id']}!{b['columns'][j]['title']} {i + 1}행",
                                b["columns"][j].get("role"),
                                col_type=b["columns"][j].get("type"),
                            )
            else:
                label_prefix = f"문단 {_rtext(b)[:14]}"
                for r in _runs_of(b):
                    _check_one(r, label_prefix, prose=True)

    return errors, dict(counts), sorted(set(labels)), list(sources_used.values())


# ── 4대 포맷 생성기 ───────────────────────────────────────────────────────
def build_xlsx(spec: dict[str, Any], out_path: Path) -> tuple[dict[str, dict[str, Any]], dict[tuple[str, str, int], str], dict[tuple[str, str, int], Any]]:
    layout, _, formulas, computed = compute_spec(spec)
    tabs = [b for b in spec["blocks"] if b["t"] == "table"]
    if not tabs:
        # 표가 없으면 제목·문단 요약 시트 1개를 자동 구성
        tabs = [
            {
                "t": "table",
                "id": "요약",
                "sheet": "요약",
                "columns": [{"title": "내용", "width": 60}],
                "rows": [[_rtext(b)] for b in spec["blocks"] if b["t"] != "table"],
            }
        ]
        layout = _table_layout({"blocks": tabs})
        formulas, computed = {}, {}

    fmt_map = {"text": 0, "int": 1, "num1": 2, "pct": 3, "date": 4}
    ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
    xml_h = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'

    sst_map: dict[str, int] = {}
    sst_list: list[str] = []

    def add_sst(s: str) -> int:
        if s not in sst_map:
            sst_map[s] = len(sst_list)
            sst_list.append(s)
        return sst_map[s]

    sheets_xml: list[str] = []
    for t in tabs:
        info = layout[t["id"]]
        n_cols = len(t["columns"])
        rows_xml = [
            '<row r="1" ht="20" customHeight="1">'
            + "".join(f'<c r="{_col_letter(j)}1" s="5" t="s"><v>{add_sst(c["title"])}</v></c>' for j, c in enumerate(t["columns"]))
            + "</row>"
        ]
        for i, row in enumerate(t.get("rows", [])):
            rnum = info["first"] + i
            cells_str: list[str] = []
            for j, cell in enumerate(row):
                key = (info["sheet"], _col_letter(j), rnum)
                st_idx = fmt_map.get(t["columns"][j].get("type", "text"), 0) + 6
                col_l = _col_letter(j)
                if key in formulas:
                    v = computed[key]
                    if isinstance(v, str):
                        t_attr = ' t="str"'
                        v_str = _esc(v)
                    elif isinstance(v, bool):
                        t_attr = ' t="b"'
                        v_str = "1" if v else "0"
                    elif isinstance(v, float) and v != int(v):
                        t_attr = ""
                        v_str = repr(v)
                    elif isinstance(v, float):
                        t_attr = ""
                        v_str = str(int(v))
                    else:
                        t_attr = ""
                        v_str = str(v)
                    cells_str.append(f'<c r="{col_l}{rnum}" s="{st_idx}"{t_attr}><f>{_esc(formulas[key])}</f><v>{v_str}</v></c>')
                elif _cell_raw_val(cell) in (None, ""):
                    cells_str.append(f'<c r="{col_l}{rnum}" s="{st_idx}"/>')
                else:
                    ev = _cell_excel_val(cell, t["columns"][j])
                    if isinstance(ev, (int, float)) and not isinstance(ev, bool):
                        cells_str.append(f'<c r="{col_l}{rnum}" s="{st_idx}"><v>{ev}</v></c>')
                    else:
                        # '=' 로 시작하는 문자열도 무조건 sharedStrings(텍스트)로 안전 저장!
                        cells_str.append(f'<c r="{col_l}{rnum}" s="{st_idx}" t="s"><v>{add_sst(str(ev))}</v></c>')
            rows_xml.append(f'<row r="{rnum}">{"".join(cells_str)}</row>')

        last_col = _col_letter(n_cols - 1)
        tab_sel = ' tabSelected="1"' if not sheets_xml else ""
        cols_xml = "".join(
            f'<col min="{j + 1}" max="{j + 1}" width="{c.get("width", 14)}" customWidth="1"/>'
            for j, c in enumerate(t["columns"])
        )
        sheets_xml.append(
            f"{xml_h}<worksheet {ns}><sheetPr><pageSetUpPr fitToPage=\"1\"/></sheetPr>"
            f'<dimension ref="A1:{last_col}{info["last"]}"/>'
            f'<sheetViews><sheetView workbookViewId="0"{tab_sel}>'
            '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
            "</sheetView></sheetViews>"
            f'<sheetFormatPr defaultRowHeight="16"/><cols>{cols_xml}</cols>'
            f'<sheetData>{"".join(rows_xml)}</sheetData>'
            f'<autoFilter ref="A1:{last_col}{info["last"]}"/>'
            '<pageMargins left="0.5" right="0.5" top="0.6" bottom="0.6" header="0.3" footer="0.3"/>'
            '<pageSetup paperSize="9" orientation="portrait" fitToWidth="1" fitToHeight="0"/>'
            "</worksheet>"
        )

    def _q(s: str) -> str:
        return "'" + s.replace("'", "''") + "'"

    ct_base = "application/vnd.openxmlformats-officedocument.spreadsheetml"
    rt_base = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    thin_border = (
        '<border><left style="thin"><color rgb="FFBFBFBF"/></left>'
        '<right style="thin"><color rgb="FFBFBFBF"/></right>'
        '<top style="thin"><color rgb="FFBFBFBF"/></top>'
        '<bottom style="thin"><color rgb="FFBFBFBF"/></bottom><diagonal/></border>'
    )
    nf_ids = [0, 3, 164, 9, 165]
    xfs = (
        "".join(f'<xf numFmtId="{nid}" fontId="0" fillId="0" borderId="0" xfId="0"/>' for nid in nf_ids)
        + '<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1">'
        '<alignment horizontal="center" vertical="center" wrapText="1"/></xf>'
        + "".join(
            f'<xf numFmtId="{nid}" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyBorder="1" applyAlignment="1">'
            f'<alignment vertical="center" wrapText="{int(k == 0)}"/></xf>'
            for k, nid in enumerate(nf_ids)
        )
    )

    with zipfile.ZipFile(out_path, "w") as zf:
        _zput(
            zf,
            "[Content_Types].xml",
            f'{xml_h}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            f'<Override PartName="/xl/workbook.xml" ContentType="{ct_base}.sheet.main+xml"/>'
            f'<Override PartName="/xl/styles.xml" ContentType="{ct_base}.styles+xml"/>'
            f'<Override PartName="/xl/sharedStrings.xml" ContentType="{ct_base}.sharedStrings+xml"/>'
            + "".join(
                f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="{ct_base}.worksheet+xml"/>'
                for i in range(1, len(sheets_xml) + 1)
            )
            + '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>'
            "</Types>",
        )
        _zput(
            zf,
            "_rels/.rels",
            f'{xml_h}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            f'<Relationship Id="rId1" Type="{rt_base}/officeDocument" Target="xl/workbook.xml"/>'
            f'<Relationship Id="rId2" Type="{rt_base}/extended-properties" Target="docProps/app.xml"/>'
            "</Relationships>",
        )
        _zput(
            zf,
            "docProps/app.xml",
            f'{xml_h}<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>Sallim</Application></Properties>',
        )
        _zput(
            zf,
            "xl/workbook.xml",
            f"{xml_h}<workbook {ns}><sheets>"
            + "".join(
                f'<sheet name="{_esc(layout[t["id"]]["sheet"])}" sheetId="{i}" r:id="rId{i}"/>'
                for i, t in enumerate(tabs, 1)
            )
            + "</sheets><definedNames>"
            + "".join(
                f'<definedName name="_xlnm._FilterDatabase" localSheetId="{i}" hidden="1">'
                f'{_esc(_q(layout[t["id"]]["sheet"]))}!$A$1:${_col_letter(len(t["columns"]) - 1)}${layout[t["id"]]["last"]}</definedName>'
                f'<definedName name="_xlnm.Print_Titles" localSheetId="{i}">'
                f'{_esc(_q(layout[t["id"]]["sheet"]))}!$1:$1</definedName>'
                for i, t in enumerate(tabs)
            )
            + '</definedNames><calcPr calcId="191029" fullCalcOnLoad="1"/></workbook>',
        )
        _zput(
            zf,
            "xl/_rels/workbook.xml.rels",
            f'{xml_h}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "".join(
                f'<Relationship Id="rId{i}" Type="{rt_base}/worksheet" Target="worksheets/sheet{i}.xml"/>'
                for i in range(1, len(sheets_xml) + 1)
            )
            + f'<Relationship Id="rId{len(sheets_xml) + 1}" Type="{rt_base}/styles" Target="styles.xml"/>'
            + f'<Relationship Id="rId{len(sheets_xml) + 2}" Type="{rt_base}/sharedStrings" Target="sharedStrings.xml"/>'
            + "</Relationships>",
        )
        _zput(
            zf,
            "xl/styles.xml",
            f'{xml_h}<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<numFmts count="2"><numFmt numFmtId="164" formatCode="0.0"/><numFmt numFmtId="165" formatCode="yyyy-mm-dd"/></numFmts>'
            '<fonts count="2"><font><sz val="11"/><name val="맑은 고딕"/></font><font><b/><sz val="11"/><name val="맑은 고딕"/></font></fonts>'
            '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>'
            '<fill><patternFill patternType="solid"><fgColor rgb="FFE8EDF5"/></patternFill></fill></fills>'
            f'<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border>{thin_border}</borders>'
            '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
            f'<cellXfs count="{5 + 1 + 5}">{xfs}</cellXfs>'
            '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>',
        )
        _zput(
            zf,
            "xl/sharedStrings.xml",
            f'{xml_h}<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" uniqueCount="{len(sst_list)}">'
            + "".join(f'<si><t xml:space="preserve">{_esc(s)}</t></si>' for s in sst_list)
            + "</sst>",
        )
        for i, s_xml in enumerate(sheets_xml, 1):
            _zput(zf, f"xl/worksheets/sheet{i}.xml", s_xml)

    return layout, formulas, computed


def build_html(spec: dict[str, Any], out_path: Path) -> Path:
    """외부 네트워크·스크립트 0개, 영문 Arial 우선 폰트 지정(ll 합자 손실 0건) A4 HTML 생성."""
    layout, _, _, computed = compute_spec(spec)
    parts: list[str] = []
    for b in spec["blocks"]:
        if b["t"] == "heading":
            lvl = int(b.get("level", 1))
            parts.append(f"<h{lvl}>{_esc(_rtext(b))}</h{lvl}>")
        elif b["t"] == "para":
            inner = "".join(
                f"<u>{_esc(r['v'])}</u>" if r.get("u") else _esc(r["v"])
                for r in _runs_of(b)
            )
            parts.append(f"<p>{inner}</p>")
        elif b["t"] == "table" and not b.get("sheet_only"):
            g = _table_grid(spec, b, layout, computed)
            aligns = ["r" if c.get("type", "text") != "text" else "l" for c in b["columns"]]
            w_sum = sum(c.get("width", 12) for c in b["columns"]) or 1
            cols_html = "".join(f'<col style="width:{100.0 * c.get("width", 12) / w_sum:.2f}%">' for c in b["columns"])
            head_html = "".join(f"<th>{_esc(c)}</th>" for c in g[0])
            body_html = "".join(
                "<tr>" + "".join(f'<td class="{aligns[j]}">{_esc(cell)}</td>' for j, cell in enumerate(row)) + "</tr>"
                for row in g[1:]
            )
            parts.append(f"<table><colgroup>{cols_html}</colgroup><thead><tr>{head_html}</tr></thead><tbody>{body_html}</tbody></table>")

    css = (
        "@page{size:A4;margin:16mm 14mm}"
        "*{box-sizing:border-box}"
        "html{-webkit-print-color-adjust:exact;print-color-adjust:exact}"
        "body{padding:0 1px;font:10pt/1.55 Arial,'Apple SD Gothic Neo','Malgun Gothic',sans-serif;margin:0;color:#111}"
        "h1{font-size:16pt;margin:0 0 4mm}"
        "h2{font-size:12pt;margin:6mm 0 2mm;break-after:avoid}"
        "p{margin:0 0 2.5mm}"
        "table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:9pt;margin:0 0 4mm}"
        "thead{display:table-header-group}tr{break-inside:avoid}"
        "th,td{border:.5pt solid #999;padding:1.2mm 1.6mm;overflow-wrap:break-word;word-break:keep-all;vertical-align:middle}"
        "th{background:#e8edf5}"
        "p,h1,h2,th,td{white-space:pre-wrap}.r{text-align:right}"
    )
    html_doc = (
        '<!doctype html><html lang="ko"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
        f"<title>{_esc(spec['title'])}</title><style>{css}</style></head>"
        f"<body>{''.join(parts)}</body></html>"
    )
    out_path.write_text(html_doc, encoding="utf-8")
    return out_path


def build_hwpx_from_spec(spec: dict[str, Any], out_path: Path) -> Path:
    layout, _, _, computed = compute_spec(spec)
    h_blocks: list[dict[str, Any]] = []
    for b in spec["blocks"]:
        if b.get("sheet_only"):
            continue
        if b["t"] == "table":
            h_blocks.append(
                {
                    "t": "table",
                    "grid": _table_grid(spec, b, layout, computed),
                    "widths": [c.get("width", 12) for c in b["columns"]],
                    "right": [c.get("type", "text") != "text" for c in b["columns"]],
                }
            )
        else:
            h_blocks.append(b)
    return hwpx_writer.build_hwpx(spec["title"], h_blocks, out_path)


def build_pdf_from_html(html_path: Path, pdf_path: Path, work_dir: Path) -> Path:
    """HTML → A4 PDF 변환.

    우선순위 (stage2_contract.md 준수):
      1) sallim_os.native.native_html_to_pdf (stage2-ux 병합 시 자동 사용)
      2) sallim_native html-pdf 서브커맨드
      3) macOS 온디바이스 WebKit Swift PDF 렌더러 폴백
      4) LibreOffice 격리 프로필 PDF 변환 폴백
    """
    # 1) native_html_to_pdf 함수가 존재하면 최우선 사용
    fn = getattr(native_mod, "native_html_to_pdf", None)
    if callable(fn):
        res = fn(html_path, pdf_path)
        if res.get("ok") and pdf_path.exists():
            return pdf_path

    # 2) sallim_native html-pdf 서브커맨드 직접 시도
    if native_mod.NATIVE_BIN.exists():
        try:
            proc = subprocess.run(
                [str(native_mod.NATIVE_BIN), "html-pdf", str(html_path.resolve()), str(pdf_path.resolve())],
                capture_output=True,
                text=True,
                timeout=45,
            )
            if proc.returncode == 0 and pdf_path.exists() and pdf_path.stat().st_size > 100:
                return pdf_path
        except Exception:
            pass

    # 3) macOS WebKit Swift 폴백 (스크립트 비활성화, A4 규격)
    try:
        proc = subprocess.run(
            ["/usr/bin/swift", "-", str(html_path.resolve()), str(pdf_path.resolve())],
            input=_SWIFT_HTML_TO_PDF_SRC,
            capture_output=True,
            text=True,
            timeout=45,
        )
        if proc.returncode == 0 and pdf_path.exists() and pdf_path.stat().st_size > 100:
            return pdf_path
    except Exception:
        pass

    # 4) LibreOffice 격리 프로필 폴백
    if Path(SOFFICE_BIN).exists():
        lo_out = work_dir / "lo_pdf"
        lo_out.mkdir(parents=True, exist_ok=True)
        _run_soffice(work_dir, "pdf", ["--convert-to", "pdf", "--outdir", str(lo_out), str(html_path)])
        cand = lo_out / f"{html_path.stem}.pdf"
        if cand.exists() and cand.stat().st_size > 100:
            shutil.copy2(cand, pdf_path)
            return pdf_path

    raise ExportError("E_TOOL", "HTML→PDF 변환 도구를 실행하지 못했습니다")


# ── 독립 교차 검증기 ──────────────────────────────────────────────────────
def _same_val(a: Any, b: Any) -> bool:
    if a in (None, "") or b in (None, ""):
        return a in (None, "") and b in (None, "")
    try:
        return abs(float(a) - float(b)) < 1e-6
    except (TypeError, ValueError):
        return str(a).strip() == str(b).strip()


def _run_soffice(work_dir: Path, slot_name: str, args: list[str], timeout: int = 60) -> bool:
    """LibreOffice를 격리된 임시 프로필(-env:UserInstallation) + 파일 잠금(flock)으로 안전 실행."""
    if not Path(SOFFICE_BIN).exists():
        return False
    prof_root = Path(os.environ.get("SALLIM_LO_PROFILE", str(work_dir))).resolve()
    prof_root.mkdir(parents=True, exist_ok=True)
    lock_file = prof_root / f"lo_{slot_name}.lock"
    prof_dir = prof_root / f"lo_profile_{slot_name}"
    with lock_file.open("w") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        proc = subprocess.run(
            [SOFFICE_BIN, f"-env:UserInstallation={prof_dir.as_uri()}", "--headless", *args],
            capture_output=True,
            timeout=timeout,
        )
        return proc.returncode == 0


def _read_raw_xlsx_cells(path: Path) -> dict[tuple[str, str], dict[str, Any]]:
    """생 XML 파서로 xlsx의 모든 셀 (시트, A1) -> {v, t, f} 를 독립 추출한다."""
    with zipfile.ZipFile(path, "r") as zf:
        names = set(zf.namelist())
        sst: list[str] = []
        if "xl/sharedStrings.xml" in names:
            sroot = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in sroot:
                if _local(si) == "si":
                    sst.append("".join(t.text or "" for t in si.iter() if _local(t) == "t"))
        rels = {
            r.get("Id", ""): "xl/" + r.get("Target", "").lstrip("/").removeprefix("xl/")
            for r in ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
        }
        out: dict[tuple[str, str], dict[str, Any]] = {}
        wroot = ET.fromstring(zf.read("xl/workbook.xml"))
        for sh in wroot.iter():
            if _local(sh) != "sheet":
                continue
            sname = sh.get("name", "")
            rid = next((v for k, v in sh.attrib.items() if k.endswith("}id") or k == "id"), "")
            spath = rels.get(rid, "")
            if not spath or spath not in names:
                continue
            for c in ET.fromstring(zf.read(spath)).iter():
                if _local(c) != "c":
                    continue
                kids = {_local(x): x for x in c}
                raw_v = (kids["v"].text or "") if "v" in kids else None
                ctype = c.get("t", "n")
                val = sst[int(raw_v)] if (ctype == "s" and raw_v is not None) else raw_v
                f_txt = kids["f"].text if "f" in kids else None
                out[(sname, c.get("r", ""))] = {"v": val, "t": ctype, "f": f_txt}
    return out


class _IndependentFormulaEngine:
    """FormulaCalc와 완전히 독립된 제2 수식 검산 엔진 (4대 포맷 공통 교차 검산용).

    FormulaCalc에 버그나 변조가 주입되더라도 독립 파서/평가기로 즉시 불일치를 적발한다.
    """

    def __init__(self, cell_values: dict[tuple[str, str, int], Any]) -> None:
        self._cells = dict(cell_values)

    @staticmethod
    def _tokenize(expr: str) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        i, n = 0, len(expr)
        while i < n:
            ch = expr[i]
            if ch.isspace():
                i += 1
                continue
            if ch == '"':
                j = i + 1
                buf: list[str] = []
                while j < n:
                    if expr[j] == '"':
                        if j + 1 < n and expr[j + 1] == '"':
                            buf.append('"')
                            j += 2
                            continue
                        j += 1
                        break
                    buf.append(expr[j])
                    j += 1
                out.append(("STR", "".join(buf)))
                i = j
                continue
            if expr[i : i + 2] in ("<>", "<=", ">="):
                out.append(("OP", expr[i : i + 2]))
                i += 2
                continue
            if ch in "+-*/^&=<>(),":
                out.append(("OP", ch))
                i += 1
                continue
            m_ref = re.match(r"(?:'(?:[^']|'')+'!)?\$?[A-Z]{1,3}\$?\d+(?::\$?[A-Z]{1,3}\$?\d+)?", expr[i:])
            if m_ref:
                out.append(("REF", m_ref.group(0)))
                i += len(m_ref.group(0))
                continue
            m_num = re.match(r"\d+(?:\.\d+)?", expr[i:])
            if m_num:
                out.append(("NUM", m_num.group(0)))
                i += len(m_num.group(0))
                continue
            m_fn = re.match(r"[A-Z]+(?=\()", expr[i:])
            if m_fn:
                out.append(("FN", m_fn.group(0)))
                i += len(m_fn.group(0))
                continue
            raise ExportError("E_FORMULA", f"독립 검산기 해석 불가 토큰: {expr[i : i + 16]!r}")
        return out

    def evaluate(self, expr: str, default_sheet: str) -> Any:
        toks = self._tokenize(expr)
        pos = 0

        def cur() -> tuple[str, str] | None:
            return toks[pos] if pos < len(toks) else None

        def eat(kind: str, val: str | None = None) -> tuple[str, str] | None:
            nonlocal pos
            c = cur()
            if c and c[0] == kind and (val is None or c[1] == val):
                pos += 1
                return c
            return None

        def fnum(x: Any) -> float:
            return 0.0 if x in (None, "") else float(x)

        def read_ref(ref: str) -> Any:
            m = re.fullmatch(
                r"(?:'((?:[^']|'')+)'!)?\$?([A-Z]+)\$?(\d+)(?::\$?([A-Z]+)\$?(\d+))?", ref
            )
            if not m:
                raise ExportError("E_FORMULA", f"잘못된 참조: {ref}")
            sh = m.group(1).replace("''", "'") if m.group(1) else default_sheet
            c1, r1 = m.group(2), int(m.group(3))
            if m.group(5):
                r2 = int(m.group(5))
                return [self._cells.get((sh, c1, r)) for r in range(r1, r2 + 1)]
            return self._cells.get((sh, c1, r1))

        def p_cmp() -> Any:
            left = p_add()
            c = cur()
            if c and c[0] == "OP" and c[1] in ("=", "<>", "<", ">", "<=", ">="):
                op = eat("OP")[1]  # type: ignore[index]
                right = p_add()
                if not (isinstance(left, str) or isinstance(right, str)):
                    left, right = fnum(left), fnum(right)
                return {
                    "=": left == right,
                    "<>": left != right,
                    "<": left < right,
                    ">": left > right,
                    "<=": left <= right,
                    ">=": left >= right,
                }[op]
            return left

        def p_add() -> Any:
            val = p_mul()
            while True:
                c = cur()
                if c and c[0] == "OP" and c[1] in ("+", "-", "&"):
                    op = eat("OP")[1]  # type: ignore[index]
                    rhs = p_mul()
                    if op == "+":
                        val = fnum(val) + fnum(rhs)
                    elif op == "-":
                        val = fnum(val) - fnum(rhs)
                    else:
                        val = ("" if val is None else str(val)) + ("" if rhs is None else str(rhs))
                else:
                    return val

        def p_mul() -> Any:
            val = p_unary()
            while True:
                c = cur()
                if c and c[0] == "OP" and c[1] in ("*", "/"):
                    op = eat("OP")[1]  # type: ignore[index]
                    rhs = p_unary()
                    val = fnum(val) * fnum(rhs) if op == "*" else fnum(val) / fnum(rhs)
                else:
                    return val

        def p_unary() -> Any:
            if eat("OP", "-"):
                return -fnum(p_unary())
            return p_prim()

        def p_prim() -> Any:
            c = cur()
            if c is None:
                raise ExportError("E_FORMULA", "수식이 중간에 종료되었습니다")
            if eat("NUM"):
                return float(c[1])
            if eat("STR"):
                return c[1]
            if eat("REF"):
                return read_ref(c[1])
            if eat("FN"):
                fn = c[1]
                if not eat("OP", "("):
                    raise ExportError("E_FORMULA", f"함수 {fn} 여는 괄호 누락")
                args: list[Any] = []
                if not eat("OP", ")"):
                    while True:
                        args.append(p_cmp())
                        if eat("OP", ","):
                            continue
                        if eat("OP", ")"):
                            break
                        raise ExportError("E_FORMULA", f"함수 {fn} 닫는 괄호 누락")
                flat = [x for a in args for x in (a if isinstance(a, list) else [a])]
                nums = [float(x) for x in flat if isinstance(x, (int, float)) and not isinstance(x, bool)]
                if fn == "SUM":
                    return sum(nums)
                if fn == "AVERAGE":
                    return sum(nums) / len(nums) if nums else 0.0
                if fn == "MIN":
                    return min(nums) if nums else 0.0
                if fn == "MAX":
                    return max(nums) if nums else 0.0
                if fn == "COUNT":
                    return len(nums)
                if fn == "COUNTA":
                    return sum(1 for x in flat if x not in (None, ""))
                if fn == "ABS":
                    return abs(fnum(args[0]))
                if fn == "ROUND":
                    return float(_half_up(fnum(args[0]), int(args[1])))
                if fn == "IF":
                    return args[1] if args[0] else args[2]
                if fn == "COUNTIFS":
                    if len(args) < 2 or len(args) % 2 != 0:
                        raise ExportError("E_FORMULA", "COUNTIFS 인자 개수 오류")
                    pairs = list(zip(args[::2], args[1::2]))
                    n_len = len(pairs[0][0]) if pairs and isinstance(pairs[0][0], list) else 0
                    cnt = 0
                    for k in range(n_len):
                        if all(_match_criteria(rng[k] if k < len(rng) else None, crit) for rng, crit in pairs):
                            cnt += 1
                    return cnt
                if fn == "SUMIFS":
                    if len(args) < 3 or len(args) % 2 != 1:
                        raise ExportError("E_FORMULA", "SUMIFS 인자 개수 오류")
                    vals = args[0]
                    pairs = list(zip(args[1::2], args[2::2]))
                    n_len = len(vals) if isinstance(vals, list) else 0
                    total = 0.0
                    for k in range(n_len):
                        if all(_match_criteria(rng[k] if k < len(rng) else None, crit) for rng, crit in pairs):
                            total += fnum(vals[k])
                    return total
                raise ExportError("E_FORMULA", f"허용되지 않는 함수: {fn}")
            if eat("OP", "("):
                inner = p_cmp()
                if not eat("OP", ")"):
                    raise ExportError("E_FORMULA", "괄호 짝이 맞지 않습니다")
                return inner
            raise ExportError("E_FORMULA", f"예상 밖 토큰: {c}")

        res = p_cmp()
        if pos != len(toks):
            raise ExportError("E_FORMULA", "수식 끝에 남은 토큰이 있습니다")
        return round(res, 10) if isinstance(res, float) else res


def _cross_verify_all_formulas(spec: dict[str, Any], work_dir: Path) -> tuple[bool, str, list[str]]:
    """4대 포맷 전체에 공통 적용되는 독립 제2 수식 엔진 (+ LibreOffice 설치 시 격리 재계산) 교차 검산."""
    layout, _, formulas, computed = compute_spec(spec)
    prose_formulas: list[tuple[str, str, Any]] = []
    for bi, b in enumerate(spec["blocks"]):
        if b["t"] != "table":
            for ri, r in enumerate(b.get("runs", [])):
                if isinstance(r, dict) and "f" in r and "a1" in r:
                    prose_formulas.append((f"block[{bi}].run[{ri}]", str(r["a1"]), r.get("_calc")))

    total_f = len(formulas) + len(prose_formulas)
    if total_f == 0:
        return True, "수식 없음", []

    # 원시(비수식) 셀 값만 새로 추출해 독립 제2 엔진을 초기화
    raw_cells: dict[tuple[str, str, int], Any] = {}
    for t in (b for b in spec["blocks"] if b["t"] == "table"):
        info = layout[t["id"]]
        for i, row in enumerate(t.get("rows", [])):
            for j, cell in enumerate(row):
                k = (info["sheet"], _col_letter(j), info["first"] + i)
                if not (isinstance(cell, dict) and "f" in cell):
                    raw_cells[k] = _cell_excel_val(cell, t["columns"][j])

    indep = _IndependentFormulaEngine(raw_cells)
    mismatches: list[str] = []

    # 의존성 해결을 위해 최대 6회 반복 평가
    pending = list(formulas.keys())
    indep_results: dict[tuple[str, str, int], Any] = {}
    for _ in range(6):
        if not pending:
            break
        nxt: list[tuple[str, str, int]] = []
        for k in pending:
            try:
                v = indep.evaluate(formulas[k], k[0])
                indep._cells[k] = v
                indep_results[k] = v
            except Exception:
                nxt.append(k)
        pending = nxt

    for k in formulas:
        if k not in indep_results:
            mismatches.append(f"{k[0]}!{k[1]}{k[2]}: 독립 검산기 평가 실패(={formulas[k]})")
        elif not _same_val(computed.get(k), indep_results[k]):
            mismatches.append(f"{k[0]}!{k[1]}{k[2]}: 계산기={computed.get(k)} != 독립엔진={indep_results[k]}")

    for label, a1_f, calc_v in prose_formulas:
        try:
            iv = indep.evaluate(a1_f, "")
            if not _same_val(calc_v, iv):
                mismatches.append(f"{label}: 계산기={calc_v} != 독립엔진={iv}")
        except Exception as exc:
            mismatches.append(f"{label}: 독립 검산 실패({exc})")

    lo_ran = False
    if formulas and Path(SOFFICE_BIN).exists():
        try:
            probe_xlsx = work_dir / "_formula_probe.xlsx"
            build_xlsx(spec, probe_xlsx)
            lo_in = work_dir / "lo_common_in"
            lo_out = work_dir / "lo_common_out"
            lo_in.mkdir(parents=True, exist_ok=True)
            lo_out.mkdir(parents=True, exist_ok=True)
            stripped = lo_in / "probe.xlsx"
            with zipfile.ZipFile(probe_xlsx, "r") as zin, zipfile.ZipFile(stripped, "w") as zout:
                for n in zin.namelist():
                    d = zin.read(n)
                    if n.startswith("xl/worksheets/"):
                        d = re.sub(rb"(</f>)<v>[^<]*</v>", rb"\1", d)
                    zout.writestr(n, d)
            if _run_soffice(
                work_dir,
                "recalc_common",
                ["--convert-to", "xlsx:Calc MS Excel 2007 XML", "--outdir", str(lo_out), str(stripped)],
                timeout=60,
            ):
                out_f = lo_out / "probe.xlsx"
                if out_f.exists():
                    lo_ran = True
                    re_cells = _read_raw_xlsx_cells(out_f)
                    for k in formulas:
                        k2 = (k[0], f"{k[1]}{k[2]}")
                        lo_v = re_cells.get(k2, {}).get("v")
                        if not _same_val(computed.get(k), lo_v):
                            mismatches.append(f"{k2[0]}!{k2[1]}: 계산기={computed.get(k)} != LibreOffice={lo_v}")
        except Exception:
            pass

    if mismatches:
        return False, "; ".join(mismatches[:4]), mismatches
    if lo_ran:
        return True, f"LibreOffice 격리 재계산 + 독립 제2 엔진 일치 ({total_f}개)", []
    return True, f"독립 제2 파이썬 수식 엔진 교차 검산 일치 ({total_f}개, LibreOffice 미실행)", []


def _independent_recalc_xlsx(path: Path, work_dir: Path | None = None) -> tuple[dict[tuple[str, str], Any], str]:
    """xlsx 파일 내부 수식을 독립 재계산한다(LibreOffice 가능 시 격리 재계산, 불가 시 독립 제2 엔진)."""
    raw = _read_raw_xlsx_cells(path)
    formula_keys = [k for k, info in raw.items() if info.get("f")]
    if not formula_keys:
        return {}, "수식 없음"

    # 1) LibreOffice가 있으면 캐시값(<v>)을 지운 사본을 LibreOffice로 재계산!
    if work_dir is not None and Path(SOFFICE_BIN).exists():
        try:
            lo_in = work_dir / "lo_recalc_in"
            lo_out = work_dir / "lo_recalc_out"
            lo_in.mkdir(parents=True, exist_ok=True)
            lo_out.mkdir(parents=True, exist_ok=True)
            stripped = lo_in / "check.xlsx"
            with zipfile.ZipFile(path, "r") as zin, zipfile.ZipFile(stripped, "w") as zout:
                for n in zin.namelist():
                    d = zin.read(n)
                    if n.startswith("xl/worksheets/"):
                        d = re.sub(rb"(</f>)<v>[^<]*</v>", rb"\1", d)
                    zout.writestr(n, d)
            if _run_soffice(
                work_dir,
                "recalc",
                ["--convert-to", "xlsx:Calc MS Excel 2007 XML", "--outdir", str(lo_out), str(stripped)],
                timeout=60,
            ):
                out_f = lo_out / "check.xlsx"
                if out_f.exists():
                    re_cells = _read_raw_xlsx_cells(out_f)
                    return {k: re_cells.get(k, {}).get("v") for k in formula_keys}, f"LibreOffice 격리 재계산 {len(formula_keys)}개"
        except Exception:
            pass

    # 2) FormulaCalc와 완전히 분리된 독립 제2 수식 엔진으로 XML 셀만 읽어 재계산
    cell_map: dict[tuple[str, str, int], Any] = {}
    for (sh, ref), info in raw.items():
        m = re.fullmatch(r"([A-Z]+)(\d+)", ref)
        if not m:
            continue
        col, rnum = m.group(1), int(m.group(2))
        if not info.get("f"):
            v = info.get("v")
            if info.get("t", "n") == "n" and v not in (None, ""):
                try:
                    v = float(v)
                except ValueError:
                    pass
            cell_map[(sh, col, rnum)] = v

    indep_engine = _IndependentFormulaEngine(cell_map)
    recalc_out: dict[tuple[str, str], Any] = {}
    pending = list(formula_keys)
    for _ in range(6):
        if not pending:
            break
        nxt: list[tuple[str, str]] = []
        for k in pending:
            sh, ref = k
            m = re.fullmatch(r"([A-Z]+)(\d+)", ref)
            if not m:
                continue
            try:
                val = indep_engine.evaluate(raw[k]["f"], sh)
                indep_engine._cells[(sh, m.group(1), int(m.group(2)))] = val
                recalc_out[k] = val
            except Exception:
                nxt.append(k)
        pending = nxt
    return recalc_out, f"독립 제2 수식 엔진 재계산 {len(recalc_out)}/{len(formula_keys)}개 (LibreOffice 미실행)"


def verify_xlsx(path: Path, spec: dict[str, Any], *, work_dir: Path | None = None) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    def add(cid: str, ok: bool, detail: Any, required: bool = True) -> None:
        checks.append(
            {
                "id": cid,
                "result": "pass" if ok else "fail",
                "required": required,
                "detail": str(detail)[:260],
            }
        )

    layout, _, formulas, computed = compute_spec(spec)
    tabs = [b for b in spec["blocks"] if b["t"] == "table"]
    if not tabs:
        tabs = [
            {
                "t": "table",
                "id": "요약",
                "sheet": "요약",
                "columns": [{"title": "내용", "width": 60}],
                "rows": [[_rtext(b)] for b in spec["blocks"] if b["t"] != "table"],
            }
        ]
        layout = _table_layout({"blocks": tabs})
        formulas, computed = {}, {}

    # X1. package / macro / external links / hidden
    try:
        with zipfile.ZipFile(path, "r") as zf:
            bad_zip = zf.testzip()
            names = zf.namelist()
            bad_parts = [n for n in names if re.search(r"vbaProject|externalLink|activeX|embeddings|oleObject|connections", n)]
            ct = zf.read("[Content_Types].xml").decode("utf-8")
            untyped = [n for n in names if n.startswith("xl/worksheets/sheet") and f'PartName="/{n}"' not in ct]
            for n in names:
                if n.endswith((".xml", ".rels")):
                    ET.fromstring(zf.read(n))
            ext_links = [n for n in names if n.endswith(".rels") and b'TargetMode="External"' in zf.read(n)]
            hidden = [
                n
                for n in names
                if (n == "xl/workbook.xml" and re.search(rb'<sheet [^>]*state="(?:veryH|h)idden"', zf.read(n)))
                or (n.startswith("xl/worksheets/") and re.search(rb'<(?:row|col)\b[^>]*hidden="1"', zf.read(n)))
            ]
            ok_pkg = (
                bad_zip is None
                and len(names) == len(set(names))
                and not bad_parts
                and not untyped
                and not ext_links
                and not hidden
            )
            add("X1.package", ok_pkg, f"parts={len(names)}, bad={bad_parts}, ext={ext_links}, hidden={hidden}")
    except Exception as exc:
        add("X1.package", False, f"ZIP 오류: {exc}")
        return checks

    raw = _read_raw_xlsx_cells(path)
    expected_f = {(s, f"{c}{r}"): f for (s, c, r), f in formulas.items()}
    got_f = {k: v["f"] for k, v in raw.items() if v.get("f")}
    add("X2.formulas", got_f == expected_f, f"수식 {len(got_f)}/{len(expected_f)} 일치")

    bad_cache = [
        k
        for k in expected_f
        if raw.get(k, {}).get("v") is None
        or raw.get(k, {}).get("t") == "e"
        or (raw.get(k, {}).get("v") == "" and raw.get(k, {}).get("t") != "str")
    ]
    add("X3.cached", not bad_cache, bad_cache[:3] or f"캐시값 {len(expected_f)}개 정상")

    # X4. cells match
    want_cells: dict[tuple[str, str], Any] = {}
    for t in tabs:
        sh = layout[t["id"]]["sheet"]
        for j, c in enumerate(t["columns"]):
            want_cells[(sh, f"{_col_letter(j)}1")] = c["title"]
        for i, row in enumerate(t.get("rows", [])):
            for j, cell in enumerate(row):
                k3 = (sh, _col_letter(j), i + 2)
                v = computed[k3] if k3 in computed else _cell_excel_val(cell, t["columns"][j])
                if v not in (None, ""):
                    want_cells[(sh, f"{_col_letter(j)}{i + 2}")] = v
    got_nonempty = {k: info["v"] for k, info in raw.items() if info["v"] not in (None, "")}
    mismatches = [
        f"{k[0]}!{k[1]}: {got_nonempty.get(k)!r} != {want_cells.get(k)!r}"
        for k in sorted(set(got_nonempty) | set(want_cells))
        if not (k in got_nonempty and k in want_cells and _same_val(got_nonempty[k], int(want_cells[k]) if isinstance(want_cells[k], bool) else want_cells[k]))
    ]
    add("X4.cells", not mismatches, mismatches[:3] or f"{len(want_cells)}칸 일치")

    # X4b. 재색인 머리글 일치 (parsers.xlsx.parse_xlsx로 독립 재독해!)
    try:
        re_parsed = parse_xlsx(path)
        by_name = {tbl.name: tbl for tbl in re_parsed.tables}
        bad_hdrs = []
        for t in tabs:
            sh = layout[t["id"]]["sheet"]
            if not t.get("rows"):
                continue
            pt = by_name.get(sh)
            if pt is None or pt.header_row is None:
                bad_hdrs.append(f"{sh}: 머리글 미감지")
            elif [_sq(x) for x in pt.columns] != [_sq(c["title"]) for c in t["columns"]]:
                bad_hdrs.append(f"{sh}: 열 이름 불일치")
        add("X4b.header_reindex", not bad_hdrs, bad_hdrs[:3] or "재색인 머리글 일치")
    except Exception as exc:
        add("X4b.header_reindex", False, f"재색인 실패: {exc}")

    # X5. 독립 수식 재계산
    if expected_f:
        recalc_map, recalc_note = _independent_recalc_xlsx(path, work_dir=work_dir)
        bad_recalc = [
            f"{k}: 파일캐시={raw.get(k, {}).get('v')} != 재계산={recalc_map.get(k)}"
            for k in expected_f
            if not _same_val(raw.get(k, {}).get("v"), recalc_map.get(k))
        ]
        add("X5.recalc_independent", not bad_recalc, bad_recalc[:3] or f"{recalc_note} 일치")
    else:
        add("X5.recalc_independent", True, "수식 없음")

    # X6. types (숫자는 숫자로 저장)
    bad_types = []
    for t in tabs:
        info = layout[t["id"]]
        for i, row in enumerate(t.get("rows", [])):
            for j, cell in enumerate(row):
                k = (info["sheet"], f"{_col_letter(j)}{info['first'] + i}")
                k3 = (info["sheet"], _col_letter(j), info["first"] + i)
                want_v = computed[k3] if k3 in computed else _cell_excel_val(cell, t["columns"][j])
                is_num = isinstance(want_v, (int, float)) and not isinstance(want_v, bool)
                got_t = raw.get(k, {}).get("t", "n")
                if want_v not in (None, "") and is_num != (got_t == "n"):
                    bad_types.append(f"{k[0]}!{k[1]} type={got_t}")
    add("X6.types", not bad_types, bad_types[:3] or "자료형 일치")

    return checks


def verify_hwpx(path: Path, spec: dict[str, Any]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    def add(cid: str, ok: bool, detail: Any, required: bool = True) -> None:
        checks.append(
            {
                "id": cid,
                "result": "pass" if ok else "fail",
                "required": required,
                "detail": str(detail)[:260],
            }
        )

    tabs = [b for b in spec["blocks"] if b["t"] == "table" and not b.get("sheet_only")]
    try:
        with zipfile.ZipFile(path, "r") as zf:
            infolist = zf.infolist()
            names = zf.namelist()
            mime_ok = (
                bool(infolist)
                and infolist[0].filename == "mimetype"
                and infolist[0].compress_type == zipfile.ZIP_STORED
                and zf.read("mimetype") == b"application/hwp+zip"
            )
            need = ["version.xml", "Contents/header.xml", "Contents/section0.xml", "Contents/content.hpf", "META-INF/container.xml", "settings.xml"]
            miss = [x for x in need if x not in names]
            sx = zf.read("Contents/section0.xml").decode("utf-8")
            has_seg = "linesegarray" in sx
            raw_ctl = len(re.findall(r"[\x00-\x1f]", re.sub(r"^<\?xml.*?\?>\s*", "", sx)))
            ok_pkg = mime_ok and not miss and zf.testzip() is None and len(names) == len(set(names)) and not has_seg and raw_ctl == 0
            add("H1.package", ok_pkg, f"mimetype_first={mime_ok}, miss={miss}, lineseg={has_seg}, raw_ctrl={raw_ctl}")

            hroot = ET.fromstring(zf.read("Contents/header.xml"))
            sroot = ET.fromstring(zf.read("Contents/section0.xml"))

            # H2. idrefs & itemCnt
            ids = {k: {e.get("id") for e in hroot.iter() if _local(e) == k} for k in ("charPr", "paraPr", "borderFill", "tabPr", "style", "numbering")}
            bad_refs = []
            for e in hroot.iter():
                if e.get("itemCnt") and int(e.get("itemCnt", "0")) != len(list(e)):
                    bad_refs.append(f"{_local(e)} itemCnt 불일치")
            ref_map = {
                "charPrIDRef": "charPr",
                "paraPrIDRef": "paraPr",
                "borderFillIDRef": "borderFill",
                "tabPrIDRef": "tabPr",
                "styleIDRef": "style",
                "outlineShapeIDRef": "numbering",
            }
            for root in (hroot, sroot):
                for e in root.iter():
                    for attr, target in ref_map.items():
                        v = e.get(attr)
                        if v is not None and v != "4294967295" and v not in ids[target]:
                            bad_refs.append(f"{_local(e)}@{attr}={v}")
            add("H2.idrefs", not bad_refs, bad_refs[:3] or "모든 참조 ID 유효")

            # H3. table grid completeness (0 gaps, 0 overlaps)
            bad_grid = []
            tbl_cnt = 0
            for t in sroot.iter():
                if _local(t) != "tbl":
                    continue
                tbl_cnt += 1
                rc, cc = int(t.get("rowCnt", "0")), int(t.get("colCnt", "0"))
                seen: collections.Counter[tuple[int, int]] = collections.Counter()
                row_widths: collections.Counter[int] = collections.Counter()
                for tc in t.iter():
                    if _local(tc) != "tc":
                        continue
                    kids = {_local(x): x for x in tc}
                    r = int(kids["cellAddr"].get("rowAddr", "0"))
                    c = int(kids["cellAddr"].get("colAddr", "0"))
                    rs = int(kids["cellSpan"].get("rowSpan", "1"))
                    cs = int(kids["cellSpan"].get("colSpan", "1"))
                    row_widths[r] += int(kids["cellSz"].get("width", "0"))
                    for yy in range(r, r + rs):
                        for xx in range(c, c + cs):
                            seen[(yy, xx)] += 1
                full = {(yy, xx) for yy in range(rc) for xx in range(cc)}
                if set(seen) != full or (seen and max(seen.values()) > 1):
                    bad_grid.append(f"표{tbl_cnt}: 빈틈 {len(full - set(seen))}, 겹침 {sum(1 for v in seen.values() if v > 1)}")
                sz_el = next((x for x in t if _local(x) == "sz"), None)
                if sz_el is not None:
                    tw = int(sz_el.get("width", "0"))
                    if any(abs(w - tw) > cc for w in row_widths.values()):
                        bad_grid.append(f"표{tbl_cnt}: 칸 너비 합 불일치")
            add("H3.table_grid", not bad_grid and tbl_cnt == len(tabs), bad_grid[:3] or f"표 {tbl_cnt}개 격자 완전")

            # H8. unsupported emoji glyphs
            all_txt = "".join(sroot.itertext())
            emojis = sorted(set(re.findall("[\U0001F000-\U0001FAFF\u200d\ufe0f]", all_txt)))
            add("H8.glyphs", not emojis, f"미지원 그림글자: {emojis}" if emojis else "한컴 미지원 글자 없음")
    except Exception as exc:
        add("H1.package", False, f"HWPX 파싱 오류: {exc}")
        return checks

    # H5. 독립 재색인(parse_hwpx) 텍스트·표 일치
    try:
        re_parsed = parse_hwpx(path)
        layout, _, _, computed = compute_spec(spec)
        got_paras = [re.sub(r"⟦표\d+ \d+×\d+⟧", "⟦표⟧", b.text) for b in re_parsed.blocks if b.kind == "para"]
        want_paras = [
            "⟦표⟧"
            if b["t"] == "table"
            else "".join(f"<u>{r['v']}</u>" if r.get("u") else str(r["v"]) for r in _runs_of(b))
            for b in spec["blocks"]
            if not b.get("sheet_only")
        ]
        bad_back = []
        if len(got_paras) != len(want_paras):
            bad_back.append(f"문단 수 {len(got_paras)} != {len(want_paras)}")
        for idx, (a, b_w) in enumerate(zip(got_paras, want_paras), 1):
            if _sq(a) != _sq(b_w):
                bad_back.append(f"문단 {idx} 불일치")
        for t, pt in zip(tabs, re_parsed.tables):
            g_want = _table_grid(spec, t, layout, computed)
            if len(pt.grid) != len(g_want):
                bad_back.append(f"표 {t['id']} 행 수 {len(pt.grid)} != {len(g_want)}")
            for ri, (ra, rb) in enumerate(zip(pt.grid, g_want)):
                for ci, (ca, cb) in enumerate(zip(ra, rb)):
                    if _sq(ca) != _sq(cb):
                        bad_back.append(f"표 {t['id']} ({ri+1},{ci+1}) 불일치")
                        break
        add("H5.reread", not bad_back, bad_back[:3] or f"문단 {len(got_paras)}개, 표 {len(re_parsed.tables)}개 일치")
    except Exception as exc:
        add("H5.reread", False, f"재색인 실패: {exc}")

    return checks


def verify_pdf(path: Path, spec: dict[str, Any]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    def add(cid: str, ok: bool, detail: Any, required: bool = True) -> None:
        checks.append(
            {
                "id": cid,
                "result": "pass" if ok else "fail",
                "required": required,
                "detail": str(detail)[:260],
            }
        )

    if not path.exists() or path.stat().st_size < 100:
        add("P1.open", False, "PDF 파일이 없거나 비어 있음")
        return checks

    pdf_res = native_mod.native_pdf_text(path)
    pages = pdf_res.get("pages", []) if pdf_res.get("ok") else []
    add("P1.open", bool(pdf_res.get("ok")) and len(pages) >= 1, f"{len(pages)}쪽")
    if not pages:
        return checks

    blank_pages = [p.get("page") for p in pages if not "".join(str(p.get("text", "")).split())]
    add("P3.no_blank", not blank_pages, f"빈 쪽 {blank_pages}" if blank_pages else "빈 쪽 0건")

    # P2. 모든 쪽의 A4 규격(595.28×841.89 pt, 허용 오차 ±5pt) 감사 — 긴 1쪽짜리 스크롤 PDF 100% 거절!
    bad_sizes: list[str] = []
    for p in pages:
        pw = p.get("width")
        ph = p.get("height")
        if pw is None or ph is None:
            bad_sizes.append(f"{p.get('page')}쪽: 크기 정보 없음")
            continue
        if abs(float(pw) - 595.28) > 5.0 or abs(float(ph) - 841.89) > 5.0:
            bad_sizes.append(f"{p.get('page')}쪽: {float(pw):.1f}×{float(ph):.1f}pt (A4 595×842±5pt 벗어남)")
    add("P2.a4_page_size", not bad_sizes, bad_sizes[:3] or f"전 {len(pages)}쪽 A4 규격(595×842pt) 일치")

    # P5. PDFKit 재추출 텍스트·숫자 순서 대조 (합자 손실 + 문항 배점 뒤바뀜 100% 탐지!)
    layout, _, _, computed = compute_spec(spec)
    extracted_all = _sq("".join(str(p.get("row_text") or p.get("text", "")) for p in pages))
    missing_pieces: list[str] = []
    cursor = 0
    for b in spec["blocks"]:
        if b.get("sheet_only"):
            continue
        if b["t"] == "table":
            for r_idx, row in enumerate(_table_grid(spec, b, layout, computed)):
                for cell in row:
                    sq_c = _sq(cell)
                    if not sq_c:
                        continue
                    pos = extracted_all.find(sq_c, cursor)
                    if pos < 0:
                        missing_pieces.append(f"{b['id']} {r_idx}행 '{cell[:24]}'(순서불일치/누락)")
                        break
                    cursor = pos + len(sq_c)
                if len(missing_pieces) >= 6:
                    break
        else:
            txt = _rtext(b)
            for tok in re.findall(r"[A-Za-z가-힣0-9.]+", txt):
                sq_t = _sq(tok)
                if not sq_t:
                    continue
                pos = extracted_all.find(sq_t, cursor)
                if pos < 0:
                    missing_pieces.append(f"문단 '{tok[:24]}'(순서불일치/누락)")
                    break
                cursor = pos + len(sq_t)
        if len(missing_pieces) >= 6:
            break
    add("P5.reread", not missing_pieces, f"순서 불일치/누락: {missing_pieces[:4]}" if missing_pieces else "재추출 텍스트·숫자 순서 100% 일치")
    return checks


class _HtmlAuditParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.texts: list[str] = []
        self.skip_depth = 0
        self.bad_tags: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("style", "title"):
            self.skip_depth += 1
        if tag in ("script", "iframe", "img", "link", "object", "embed") or any(
            k in ("src", "href") or k.startswith("on") for k, _ in attrs
        ):
            self.bad_tags.append(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag in ("style", "title") and self.skip_depth > 0:
            self.skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self.skip_depth == 0:
            self.texts.append(data)


def verify_html(path: Path, spec: dict[str, Any]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    raw = path.read_text(encoding="utf-8")
    parser = _HtmlAuditParser()
    parser.feed(raw)
    ext_ref = bool(re.search(r"url\(|@import|https?://", raw))
    checks.append(
        {
            "id": "W1.self_contained",
            "result": "pass" if (not parser.bad_tags and not ext_ref) else "fail",
            "required": True,
            "detail": f"bad_tags={parser.bad_tags}, ext_ref={ext_ref}" if (parser.bad_tags or ext_ref) else "외부 참조·스크립트 0건",
        }
    )

    layout, _, _, computed = compute_spec(spec)
    want = _sq(
        "".join(
            _rtext(b) if b["t"] != "table" else "".join("".join(row) for row in _table_grid(spec, b, layout, computed))
            for b in spec["blocks"]
            if not b.get("sheet_only")
        )
    )
    got = _sq("".join(parser.texts))
    checks.append(
        {
            "id": "W2.reread",
            "result": "pass" if got == want else "fail",
            "required": True,
            "detail": f"{len(want)}자 일치" if got == want else "HTML 재추출 텍스트 불일치",
        }
    )
    return checks


# ── 사슬형 출고 증명서 (sallim.export_cert/1) ─────────────────────────────
def build_certificate(
    file_path: Path,
    fmt: str,
    spec: dict[str, Any],
    checks: list[dict[str, Any]],
    *,
    sources: list[dict[str, Any]],
    numbers_summary: dict[str, int],
    labels: list[str],
    prev_cert_sha256: str = GENESIS_HASH,
) -> dict[str, Any]:
    raw_bytes = file_path.read_bytes()
    _, _, formulas, _ = compute_spec(spec)
    unverified_map = {
        "hwpx": ["한컴 2쪽 이후 화면 렌더", "Windows 한글 열기"],
        "xlsx": ["Excel·Numbers 화면 렌더"],
        "pdf": ["실제 프린터 출력"],
        "html": ["외부 브라우저 렌더"],
    }
    verdict = "pass" if all(c["result"] == "pass" for c in checks if c.get("required", True)) else "fail"
    body: dict[str, Any] = {
        "schema": "sallim.export_cert/1",
        "format": fmt,
        "file": {
            "name": file_path.name,
            "bytes": len(raw_bytes),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        },
        "spec_sha256": hashlib.sha256(json.dumps(spec, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest(),
        "sources": sources,
        "formulas": len(formulas),
        "numbers": numbers_summary,
        "labels": labels,
        "checks": checks,
        "verdict": verdict,
        "unverified": [c["id"] for c in checks if c["result"] == "unverified"] + unverified_map.get(fmt, []),
        "prev_cert": prev_cert_sha256,
    }
    body["cert_sha256"] = hashlib.sha256(json.dumps(body, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()
    return body


def verify_certificate(cert: dict[str, Any], file_path: Path | None = None) -> list[str]:
    """출고 증명서 무결성(해시 변조·파일 변조)을 검증해 오류 목록을 반환한다."""
    errs: list[str] = []
    body = {k: v for k, v in cert.items() if k != "cert_sha256"}
    calc = hashlib.sha256(json.dumps(body, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()
    if calc != cert.get("cert_sha256"):
        errs.append("증명서 해시가 일치하지 않음(변조 감지)")
    if file_path is not None:
        if not file_path.exists():
            errs.append("출고 파일이 존재하지 않음")
        else:
            fsha = hashlib.sha256(file_path.read_bytes()).hexdigest()
            if fsha != cert.get("file", {}).get("sha256"):
                errs.append("출고 파일이 증명서 발급 이후 변경됨")
    return errs


# ── 통합 출고 진입점 (stage2_contract.md 시그니처 준수) ────────────────────
def export_document(
    ledger: Ledger,
    matter_id: str,
    occ: str,
    title: str,
    blocks: list[dict[str, Any]],
    formats: list[str] = ["xlsx", "hwpx", "pdf", "html"],
    out_dir: Path | None = None,
    *,
    dry_run: bool = False,
    base_version: int | None = None,
) -> dict[str, Any]:
    """문서 명세를 검증·생성·독립 교차 검수하고 통과한 파일만 버전 폴더로 출고한다."""
    matter = ledger.get_matter(matter_id, include_locked=False)
    if matter is None:
        raise DomainRefusal("NOT_VISIBLE", "건을 찾을 수 없거나 잠긴 서랍입니다.")

    req_formats = [f.lower() for f in formats]
    bad_fmt = [f for f in req_formats if f not in SUPPORTED_FORMATS]
    if bad_fmt or not req_formats:
        raise DomainRefusal("INVALID_ARGUMENT", f"지원하지 않는 출고 형식: {bad_fmt}")

    safe_occ = re.sub(r"[/\\:\*\?\"<>\|]+", "_", occ.strip()) or "문서"
    safe_title = re.sub(r"[/\\:\*\?\"<>\|]+", "_", title.strip()) or safe_occ

    # 선제적 버전 충돌 확인(작업 전 빠른 거절)
    cur_ver = ledger.get_latest_export_version(matter_id, occ)
    if base_version is not None and int(base_version) != cur_ver:
        return {
            "ok": False,
            "code": "E_VERSION",
            "export_id": "",
            "version": cur_ver,
            "files": [],
            "failures": [
                {
                    "code": "E_VERSION",
                    "at": occ,
                    "detail": f"요청 base_version={base_version} != 현재 최신 판 {cur_ver}",
                    "fix": "최신 판 번호를 확인한 뒤 다시 출고하세요",
                }
            ],
            "warnings": [],
        }

    raw_spec = {"title": title, "blocks": blocks}
    try:
        spec = _resolve_spec(ledger, matter_id, raw_spec)
    except ExportError as exc:
        return {
            "ok": False,
            "code": exc.code,
            "export_id": "",
            "version": cur_ver,
            "files": [],
            "failures": [{"code": exc.code, "at": occ, "detail": exc.msg}],
            "warnings": [],
        }

    # 1. 숫자 출처 헌법 검사 (파일 생성 전 즉시 차단!)
    prov_errors, num_counts, label_list, sources_used = check_number_provenance(spec, ledger, matter_id)
    if prov_errors:
        return {
            "ok": False,
            "code": prov_errors[0]["code"],
            "export_id": "",
            "version": cur_ver,
            "files": [],
            "failures": prov_errors,
            "warnings": [],
        }

    prov_check = {
        "id": "NUM.provenance",
        "result": "pass",
        "required": True,
        "detail": json.dumps(num_counts, ensure_ascii=False),
    }

    spec_sha = hashlib.sha256(json.dumps(spec, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()
    warnings: list[str] = []
    if label_list:
        warnings.append(f"사람이 확인할 이름표 숫자(from='label'): {', '.join(label_list)}")

    if out_dir is None:
        out_root = ledger.db_path.parent / "exports"
    else:
        out_root = Path(out_dir)

    failures: list[dict[str, Any]] = []
    staged_passing: list[tuple[str, Path, list[dict[str, Any]]]] = []

    with tempfile.TemporaryDirectory(prefix="sallim-export-stage-") as stage_tmp:
        stage_dir = Path(stage_tmp)
        html_tmp: Path | None = None

        # 2. 4대 포맷 공통 독립 제2 수식 엔진 (+ LibreOffice) 교차 검산 — 수식 불일치 시 전 포맷 즉시 차단!
        f_ok, f_detail, f_mismatches = _cross_verify_all_formulas(spec, stage_dir)
        if not f_ok:
            return {
                "ok": False,
                "code": "E_FORMULA",
                "export_id": "",
                "version": cur_ver,
                "files": [],
                "failures": [
                    {
                        "code": "E_FORMULA",
                        "at": occ,
                        "detail": f"독립 수식 교차 검산 불일치(전 포맷 출고 차단): {f_detail}",
                        "mismatches": f_mismatches[:6],
                    }
                ],
                "warnings": warnings,
            }
        formula_check = {
            "id": "F0.recalc_independent",
            "result": "pass",
            "required": True,
            "detail": f_detail,
        }

        for fmt in req_formats:
            target_tmp = stage_dir / f"{safe_title}.{fmt}"
            try:
                if fmt == "xlsx":
                    build_xlsx(spec, target_tmp)
                    checks = [prov_check, formula_check, *verify_xlsx(target_tmp, spec, work_dir=stage_dir)]
                elif fmt == "hwpx":
                    build_hwpx_from_spec(spec, target_tmp)
                    checks = [prov_check, formula_check, *verify_hwpx(target_tmp, spec)]
                elif fmt == "html":
                    build_html(spec, target_tmp)
                    html_tmp = target_tmp
                    checks = [prov_check, formula_check, *verify_html(target_tmp, spec)]
                elif fmt == "pdf":
                    if html_tmp is None:
                        html_tmp = stage_dir / f"{safe_title}.__for_pdf.html"
                        build_html(spec, html_tmp)
                    build_pdf_from_html(html_tmp, target_tmp, work_dir=stage_dir)
                    checks = [prov_check, formula_check, *verify_pdf(target_tmp, spec)]
                else:
                    continue

                failed_checks = [c for c in checks if c.get("required", True) and c["result"] != "pass"]
                if failed_checks:
                    fail_code = "E_PDF_AUDIT" if fmt == "pdf" else "EXPORT_VERIFICATION_FAILED"
                    failures.append(
                        {
                            "format": fmt,
                            "code": fail_code,
                            "failed_checks": failed_checks,
                            "detail": "; ".join(f"{c['id']}: {c['detail']}" for c in failed_checks[:3]),
                        }
                    )
                else:
                    staged_passing.append((fmt, target_tmp, checks))
            except ExportError as exc:
                failures.append({"format": fmt, "code": exc.code, "detail": exc.msg})
            except Exception as exc:
                failures.append({"format": fmt, "code": "E_TOOL", "detail": f"{type(exc).__name__}: {exc}"})

        if dry_run:
            return {
                "ok": len(failures) == 0 and len(staged_passing) == len(req_formats),
                "dry_run": True,
                "export_id": "",
                "version": cur_ver,
                "files": [
                    {
                        "format": fmt,
                        "path": "",
                        "size": p.stat().st_size,
                        "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                        "cert_id": "",
                        "verdict": "pass",
                    }
                    for fmt, p, _ in staged_passing
                ],
                "failures": failures,
                "warnings": warnings,
            }

        # 하나라도 검증 실패하면 원자적으로 전체 출고 취소 (반쪽 파일·.tmp 잔여물 0건, side_effect="none" 정직!)
        if failures or not staged_passing:
            return {
                "ok": False,
                "code": failures[0]["code"] if failures else "EXPORT_VERIFICATION_FAILED",
                "export_id": "",
                "version": cur_ver,
                "files": [],
                "failures": failures,
                "warnings": warnings,
            }

        # BEGIN IMMEDIATE 안에서 base_version 낙관적 잠금 확인 + 판 번호 확정 + 증명서 사슬 기록
        export_id = f"exp:{secrets.token_hex(6)}"
        now = now_ts()
        final_files: list[dict[str, Any]] = []

        with ledger.immediate() as conn:
            row_v = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS v FROM export_record WHERE matter_id = ? AND occ = ?",
                (matter_id, occ),
            ).fetchone()
            latest_v = int(row_v["v"])
            if base_version is not None and int(base_version) != latest_v:
                return {
                    "ok": False,
                    "code": "E_VERSION",
                    "export_id": "",
                    "version": latest_v,
                    "files": [],
                    "failures": [
                        {
                            "code": "E_VERSION",
                            "at": occ,
                            "detail": f"동시 출고 충돌: base_version={base_version} != 최신 판 {latest_v}",
                        }
                    ],
                    "warnings": [],
                }
            new_version = latest_v + 1
            safe_mid = _safe_name(matter_id)
            occ_parent = out_root / safe_mid / safe_occ
            ver_dir = occ_parent / f"v{new_version}"
            occ_parent.mkdir(parents=True, exist_ok=True)
            staging_final = occ_parent / f".tmp_{export_id}"
            staging_final.mkdir(parents=True, exist_ok=True)

            try:
                prev_row = conn.execute(
                    "SELECT cert_sha256 FROM export_cert WHERE matter_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1",
                    (matter_id,),
                ).fetchone()
                prev_sha = str(prev_row["cert_sha256"]) if prev_row else GENESIS_HASH

                cert_rows: list[tuple[Any, ...]] = []
                for fmt, tmp_path, checks in staged_passing:
                    dst_in_stage = staging_final / f"{safe_title}.{fmt}"
                    shutil.copy2(tmp_path, dst_in_stage)
                    final_path = ver_dir / f"{safe_title}.{fmt}"
                    cert = build_certificate(
                        dst_in_stage,
                        fmt,
                        spec,
                        checks,
                        sources=sources_used,
                        numbers_summary=num_counts,
                        labels=label_list,
                        prev_cert_sha256=prev_sha,
                    )
                    cert_id = f"cert:{cert['cert_sha256'][:12]}"
                    cert_file = staging_final / f"{safe_title}.{fmt}.cert.json"
                    cert_file.write_text(json.dumps(cert, ensure_ascii=False, indent=2), encoding="utf-8")

                    cert_rows.append(
                        (
                            cert_id,
                            export_id,
                            matter_id,
                            fmt,
                            final_path.name,
                            str(final_path.resolve()),
                            cert["file"]["bytes"],
                            cert["file"]["sha256"],
                            spec_sha,
                            cert["verdict"],
                            json.dumps(cert, ensure_ascii=False),
                            prev_sha,
                            cert["cert_sha256"],
                            now,
                        )
                    )
                    prev_sha = cert["cert_sha256"]
                    final_files.append(
                        {
                            "format": fmt,
                            "path": str(final_path.resolve()),
                            "cert_path": str((ver_dir / f"{safe_title}.{fmt}.cert.json").resolve()),
                            "size": cert["file"]["bytes"],
                            "sha256": cert["file"]["sha256"],
                            "cert_id": cert_id,
                            "cert_sha256": cert["cert_sha256"],
                            "verdict": cert["verdict"],
                        }
                    )

                # 폴더째 원자적 이동 (반쯤 나온 판 0건!)
                if ver_dir.exists():
                    shutil.rmtree(ver_dir)
                os.replace(staging_final, ver_dir)
            except Exception:
                shutil.rmtree(staging_final, ignore_errors=True)
                raise

            verdict_overall = "pass" if not failures else "partial"
            ev_seq = ledger._append_event(
                conn,
                "maker",
                "none",
                "document_export",
                matter_id,
                {"export_id": export_id, "occ": occ, "version": new_version, "formats": [f["format"] for f in final_files]},
            )
            conn.execute(
                """
                INSERT INTO export_record(
                    id, matter_id, occ, version, title, spec_sha256, out_dir,
                    files_json, warnings_json, verdict, event_seq, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    export_id,
                    matter_id,
                    occ,
                    new_version,
                    title,
                    spec_sha,
                    str(ver_dir.resolve()),
                    json.dumps(final_files, ensure_ascii=False),
                    json.dumps(warnings, ensure_ascii=False),
                    verdict_overall,
                    ev_seq,
                    now,
                ),
            )
            for cr in cert_rows:
                conn.execute(
                    """
                    INSERT INTO export_cert(
                        id, export_id, matter_id, format, file_name, file_path,
                        file_bytes, file_sha256, spec_sha256, verdict, cert_json,
                        prev_cert_sha256, cert_sha256, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    cr,
                )

    return {
        "ok": len(failures) == 0,
        "export_id": export_id,
        "version": new_version,
        "files": final_files,
        "failures": failures,
        "warnings": warnings,
    }
