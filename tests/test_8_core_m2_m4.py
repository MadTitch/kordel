"""졸업 시험 8 (Stage 2A): 실전 7대 포맷 구조 파서 · AI 친화 MCP · M2 웹 심부름꾼 · M4 4종 출고 · 구독 CLI 이어달리기."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import struct
import subprocess
import tempfile
import time
import zipfile
import zlib
from pathlib import Path

from sallim_os.brain import (
    BrainRunResult,
    OfflineNoModelAdapter,
    QuotaRelayOrchestrator,
    SALLIM_BIN,
    _build_codex_config_toml,
)
from sallim_os.errors import DomainRefusal
from sallim_os.exporter import (
    export_document,
    verify_certificate,
    verify_html,
    verify_hwpx,
    verify_xlsx,
)
from sallim_os.ingest import file_sha256, ingest_path
from sallim_os.ledger import Ledger
from sallim_os.mcp_server import SallimMCPDispatcher, TOOL_DEFINITIONS
from sallim_os.recipe import run_schedule_tuition_recipe
from sallim_os.scout import run_scout_web
from tests.fixtures import _dir_entry, _pad, build_real_xlsx_file

OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
FREESECT = 0xFFFFFFFF
ENDOFCHAIN = 0xFFFFFFFE
FATSECT = 0xFFFFFFFD


def _rec(tag: int, level: int, payload: bytes) -> bytes:
    if len(payload) < 0xFFF:
        hdr = (tag & 0x3FF) | ((level & 0x3FF) << 10) | ((len(payload) & 0xFFF) << 20)
        return struct.pack("<I", hdr) + payload
    hdr = (tag & 0x3FF) | ((level & 0x3FF) << 10) | (0xFFF << 20)
    return struct.pack("<II", hdr, len(payload)) + payload


def _hwp_para_text_bytes(parts: list[str | int]) -> bytes:
    units: list[int] = []
    for p in parts:
        if isinstance(p, int):
            units.extend([p, 0, 0, 0, 0, 0, 0, 0])
        else:
            for ch in p:
                units.append(ord(ch))
    units.append(13)
    return struct.pack(f"<{len(units)}H", *units)


def _build_rich_hwp5(path: Path) -> Path:
    """DocInfo(밑줄 1 vs 없음 2) + 표(77+72) + 그림(gso 76+85) + 미주(en  )가 모두 포함된 구조화 HWP 5.0 생성."""
    fh = bytearray(4096)
    fh[0:17] = b"HWP Document File"
    struct.pack_into("<I", fh, 32, 0x05010100)
    struct.pack_into("<I", fh, 36, 0x00000001)  # compressed

    # DocInfo: charPr 0 (normal), charPr 1 (underline=1 -> 밑줄!), charPr 2 (underline=2 -> 없음!)
    docinfo = bytearray()
    for ul_type in (0, 1, 2):
        cs = bytearray(72)
        struct.pack_into("<I", cs, 46, (ul_type & 3) << 2)
        docinfo.extend(_rec(21, 1, bytes(cs)))

    def make_para(level: int, text_parts: list[str | int], char_runs: list[tuple[int, int]] | None = None, ctrls: bytes = b"") -> bytes:
        ph = bytearray(22)
        out = bytearray(_rec(66, level, bytes(ph)))
        out.extend(_rec(67, level + 1, _hwp_para_text_bytes(text_parts)))
        if char_runs:
            cb = b"".join(struct.pack("<II", pos, cid) for pos, cid in char_runs)
            out.extend(_rec(68, level + 1, cb))
        out.extend(ctrls)
        return bytes(out)

    sec = bytearray()
    # 1번 문항: 밑줄(charPr=1) vs 밑줄아님(charPr=2) + 그림(gso 76->85) + 미주(en  )
    pic_ctrl = (
        _rec(71, 1, b" osg" + b"\x00" * 16)
        + _rec(76, 2, b"\x00" * 16)
        + _rec(85, 3, b"\x00" * 16)
    )
    en_ctrl = (
        _rec(71, 1, b"  ne" + b"\x00" * 16)
        + _rec(72, 2, b"\x00" * 16)
        + make_para(3, ["정답: 3번 해설입니다."])
    )
    # "1. 다음 중 밑줄 친 부분과 일반 글의 그림과 미주 확인 (3.5점)"
    t1 = "1. 다음 중 밑줄과 일반 "
    sec.extend(
        make_para(
            0,
            [t1, 11, " 뒤 문장 ", 17, " (3.5점)"],
            char_runs=[(0, 0), (len("1. 다음 중 "), 1), (len("1. 다음 중 밑줄"), 2), (len("1. 다음 중 밑줄과 일반"), 0)],
            ctrls=pic_ctrl + en_ctrl,
        )
    )

    # 2번 문항: 2×2 표(tbl )
    tbl_data = bytearray(18)
    struct.pack_into("<HH", tbl_data, 4, 2, 2)  # 2 rows, 2 cols

    def make_cell(col: int, row: int, text: str) -> bytes:
        lh = bytearray(26)
        struct.pack_into("<HHHH", lh, 8, col, row, 1, 1)
        return _rec(72, 2, bytes(lh)) + make_para(3, [text])

    tbl_ctrl = (
        _rec(71, 1, b" lbt" + b"\x00" * 16)
        + _rec(77, 2, bytes(tbl_data))
        + make_cell(0, 0, "유형")
        + make_cell(1, 0, "배점")
        + make_cell(0, 1, "빈칸추론")
        + make_cell(1, 1, "4.2")
    )
    sec.extend(make_para(0, ["2. 다음 표를 보고 답하시오. ", 11, " (4.2점)"], ctrls=tbl_ctrl))

    def deflate(b: bytes) -> bytes:
        c = zlib.compressobj(6, zlib.DEFLATED, -15)
        return c.compress(b) + c.flush()

    di_c = deflate(bytes(docinfo))
    s0_c = deflate(bytes(sec))
    di_pad = di_c.ljust(max(4096, ((len(di_c) + 511) // 512) * 512), b"\x00")
    s0_pad = s0_c.ljust(max(4096, ((len(s0_c) + 511) // 512) * 512), b"\x00")

    fh_secs = len(fh) // 512
    di_secs = len(di_pad) // 512
    s0_secs = len(s0_pad) // 512
    dir_bytes = (
        _dir_entry("Root Entry", 5, -1, -1, 1, ENDOFCHAIN, 0)
        + _dir_entry("FileHeader", 2, -1, 2, -1, 0, len(fh))  # placeholder start filled below
    )
    dir_secs = (5 * 128 + 511) // 512  # 2 sectors (sectors 1..2)
    fh_st = 1 + dir_secs
    di_st = fh_st + fh_secs
    s0_st = di_st + di_secs

    fat = [FREESECT] * 128
    fat[0] = FATSECT
    for s in range(1, 1 + dir_secs - 1):
        fat[s] = s + 1
    fat[1 + dir_secs - 1] = ENDOFCHAIN
    for start, count in ((fh_st, fh_secs), (di_st, di_secs), (s0_st, s0_secs)):
        for s in range(start, start + count - 1):
            fat[s] = s + 1
        fat[start + count - 1] = ENDOFCHAIN

    dir_bytes = (
        _dir_entry("Root Entry", 5, -1, -1, 1, ENDOFCHAIN, 0)
        + _dir_entry("FileHeader", 2, -1, 2, -1, fh_st, len(fh))
        + _dir_entry("DocInfo", 2, -1, 3, -1, di_st, len(di_c))
        + _dir_entry("BodyText", 1, -1, -1, 4, 0, 0)
        + _dir_entry("Section0", 2, -1, -1, -1, s0_st, len(s0_c))
    )
    dir_sector = _pad(dir_bytes, 512)
    fat_sector = struct.pack("<128I", *fat)

    header = bytearray(512)
    header[0:8] = OLE2_MAGIC
    struct.pack_into("<HHHH", header, 24, 0x003E, 0x0003, 0xFFFE, 9)
    struct.pack_into("<H", header, 32, 6)
    struct.pack_into("<I", header, 44, 1)
    struct.pack_into("<I", header, 48, 1)
    struct.pack_into("<I", header, 56, 4096)
    struct.pack_into("<I", header, 60, ENDOFCHAIN)
    struct.pack_into("<I", header, 68, ENDOFCHAIN)
    difat = [FREESECT] * 109
    difat[0] = 0
    struct.pack_into("<109I", header, 76, *difat)

    path.write_bytes(bytes(header) + fat_sector + dir_sector + bytes(fh) + di_pad + s0_pad)
    return path


def _build_rich_hwpx(path: Path) -> Path:
    """<hp:tab/> tail 손실 테스트 + 중첩 표 중복 방지 + section 숫자순 정렬 HWPX 생성."""
    ns = 'xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section" xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph" xmlns:hh="http://www.hancom.co.kr/hwpml/2011/head"'
    hdr = f"""<?xml version="1.0" encoding="UTF-8"?>
    <hh:head {ns}><hh:refList><hh:charProperties itemCnt="2">
      <hh:charPr id="0"/>
      <hh:charPr id="1"><hh:underline type="BOTTOM" shape="SOLID" color="#000000"/></hh:charPr>
    </hh:charProperties></hh:refList></hh:head>"""
    sec0 = f"""<?xml version="1.0" encoding="UTF-8"?>
    <hs:sec {ns}>
      <hp:p><hp:run charPrIDRef="0"><hp:t>1. 다음 글에서 <hp:tab/>꼬리글자보존<hp:lineBreak/>줄바꿈뒤텍스트를 읽으시오. (4.0점)</hp:t></hp:run></hp:p>
      <hp:p><hp:run charPrIDRef="0"><hp:t>under</hp:t></hp:run><hp:run charPrIDRef="1"><hp:t>stand</hp:t></hp:run><hp:run charPrIDRef="0"><hp:t> 정확결합</hp:t></hp:run></hp:p>
      <hp:p><hp:run charPrIDRef="0">
        <hp:tbl rowCnt="2" colCnt="2">
          <hp:tr>
            <hp:tc><hp:subList><hp:p><hp:run charPrIDRef="0"><hp:t>항목</hp:t></hp:run></hp:p></hp:subList><hp:cellAddr rowAddr="0" colAddr="0"/><hp:cellSpan rowSpan="1" colSpan="1"/></hp:tc>
            <hp:tc><hp:subList><hp:p><hp:run charPrIDRef="0"><hp:t>값</hp:t></hp:run></hp:p></hp:subList><hp:cellAddr rowAddr="0" colAddr="1"/><hp:cellSpan rowSpan="1" colSpan="1"/></hp:tc>
          </hp:tr>
          <hp:tr>
            <hp:tc><hp:subList><hp:p><hp:run charPrIDRef="0"><hp:t>고유셀값</hp:t></hp:run></hp:p></hp:subList><hp:cellAddr rowAddr="1" colAddr="0"/><hp:cellSpan rowSpan="1" colSpan="1"/></hp:tc>
            <hp:tc><hp:subList><hp:p><hp:run charPrIDRef="0"><hp:t>98.5</hp:t></hp:run></hp:p></hp:subList><hp:cellAddr rowAddr="1" colAddr="1"/><hp:cellSpan rowSpan="1" colSpan="1"/></hp:tc>
          </hp:tr>
        </hp:tbl>
      </hp:run></hp:p>
    </hs:sec>"""
    sec2 = f'<?xml version="1.0" encoding="UTF-8"?><hs:sec {ns}><hp:p><hp:run charPrIDRef="0"><hp:t>섹션2먼저</hp:t></hp:run></hp:p></hs:sec>'
    sec10 = f'<?xml version="1.0" encoding="UTF-8"?><hs:sec {ns}><hp:p><hp:run charPrIDRef="0"><hp:t>섹션10나중</hp:t></hp:run></hp:p></hs:sec>'
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("mimetype", "application/hwp+zip")
        zf.writestr("Contents/header.xml", hdr)
        zf.writestr("Contents/section0.xml", sec0)
        zf.writestr("Contents/section10.xml", sec10)
        zf.writestr("Contents/section2.xml", sec2)
    return path


def _build_large_smart_xlsx(path: Path, n_rows: int = 800) -> Path:
    """절대 경로 /xl/... 타깃 + 세로 병합 + 미계산 수식 + 날짜/% + 대용량(800행) + 머리글 없는 지문 시트."""
    strings = ["번호", "장", "표현", "뜻", "비율", "일자", "수식열", "공통그룹", "on the basis of", "~에 근거하여", "take place", "발생하다", "in place of", "~을 대신하여"]
    sidx = {s: i for i, s in enumerate(strings)}
    extra_s = [f"expr_{i}" for i in range(n_rows)]
    for s in extra_s:
        sidx[s] = len(strings)
        strings.append(s)

    long_passage = "Some city schools have turned their empty rooftops into small gardens where students can observe insects closely throughout the semester."
    sidx[long_passage] = len(strings)
    strings.append(long_passage)

    sst = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" uniqueCount="{len(strings)}">'
        + "".join(f"<si><t>{s}</t></si>" for s in strings)
        + "</sst>"
    )
    wb = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<sheets>"
        '<sheet name="표현" sheetId="1" r:id="rId1"/>'
        '<sheet name="지문원문" sheetId="2" r:id="rId2"/>'
        "</sheets></workbook>"
    )
    # 절대 경로 /xl/worksheets/... (기존 파서가 시트 이름을 날리던 바로 그 패턴!)
    rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="/xl/worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="/xl/worksheets/sheet2.xml"/>'
        "</Relationships>"
    )
    styles = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<cellXfs count="3">'
        '<xf numFmtId="0"/><xf numFmtId="9"/><xf numFmtId="14"/>'
        "</cellXfs></styleSheet>"
    )

    rows_xml = [
        f'<row r="1">'
        f'<c r="A1" t="s"><v>{sidx["번호"]}</v></c>'
        f'<c r="B1" t="s"><v>{sidx["장"]}</v></c>'
        f'<c r="C1" t="s"><v>{sidx["표현"]}</v></c>'
        f'<c r="D1" t="s"><v>{sidx["뜻"]}</v></c>'
        f'<c r="E1" t="s"><v>{sidx["비율"]}</v></c>'
        f'<c r="F1" t="s"><v>{sidx["일자"]}</v></c>'
        f'<c r="G1" t="s"><v>{sidx["수식열"]}</v></c>'
        f"</row>",
        # 2~4행: 세로 병합(B2:B4 = "공통그룹"), 85%(style 1), 날짜 46383(style 2 = 2026-12-27), 미계산 수식
        f'<row r="2"><c r="A2"><v>1</v></c><c r="B2" t="s"><v>{sidx["공통그룹"]}</v></c><c r="C2" t="s"><v>{sidx["on the basis of"]}</v></c><c r="D2" t="s"><v>{sidx["~에 근거하여"]}</v></c><c r="E2" s="1"><v>0.85</v></c><c r="F2" s="2"><v>46383</v></c><c r="G2"><f>SUM(A2:A4)</f></c></row>',
        f'<row r="3"><c r="A3"><v>2</v></c><c r="C3" t="s"><v>{sidx["take place"]}</v></c><c r="D3" t="s"><v>{sidx["발생하다"]}</v></c></row>',
        f'<row r="4"><c r="A4"><v>3</v></c><c r="C4" t="s"><v>{sidx["in place of"]}</v></c><c r="D4" t="s"><v>{sidx["~을 대신하여"]}</v></c></row>',
    ]
    for i in range(n_rows):
        rno = i + 5
        rows_xml.append(f'<row r="{rno}"><c r="A{rno}"><v>{rno}</v></c><c r="B{rno}"><v>2</v></c><c r="C{rno}" t="s"><v>{sidx[extra_s[i]]}</v></c></row>')

    sheet1 = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(rows_xml)}</sheetData>'
        '<mergeCells count="1"><mergeCell ref="B2:B4"/></mergeCells>'
        f'<autoFilter ref="A1:G{n_rows + 4}"/>'
        "</worksheet>"
    )
    sheet2 = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        f'<row r="1"><c r="A1" t="s"><v>{sidx[long_passage]}</v></c></row>'
        f'<row r="2"><c r="A2" t="s"><v>{sidx[long_passage]}</v></c></row>'
        "</sheetData></worksheet>"
    )
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", wb)
        zf.writestr("xl/_rels/workbook.xml.rels", rels)
        zf.writestr("xl/sharedStrings.xml", sst)
        zf.writestr("xl/styles.xml", styles)
        zf.writestr("xl/worksheets/sheet1.xml", sheet1)
        zf.writestr("xl/worksheets/sheet2.xml", sheet2)
    return path


def _build_scan_only_pdf(path: Path, text_to_draw: str) -> Path:
    """텍스트 레이어가 0자인 순수 이미지(스캔본) PDF를 macOS AppKit/PDFKit으로 생성한다."""
    swift_src = r"""
import AppKit
import PDFKit

let outPath = CommandLine.arguments[1]
let txt = CommandLine.arguments[2]
let w: CGFloat = 595, h: CGFloat = 842
let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(w), pixelsHigh: Int(h), bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
NSColor.white.setFill()
NSRect(x: 0, y: 0, width: w, height: h).fill()
let attrs: [NSAttributedString.Key: Any] = [
    .font: NSFont.systemFont(ofSize: 28),
    .foregroundColor: NSColor.black
]
(txt as NSString).draw(in: NSRect(x: 50, y: 500, width: 495, height: 280), withAttributes: attrs)
NSGraphicsContext.restoreGraphicsState()

let img = NSImage(size: NSSize(width: w, height: h))
img.addRepresentation(rep)
let pdfDoc = PDFDocument()
if let page = PDFPage(image: img) {
    pdfDoc.insert(page, at: 0)
}
pdfDoc.write(toFile: outPath)
"""
    subprocess.run(["/usr/bin/swift", "-", str(path), text_to_draw], input=swift_src, check=True, capture_output=True, text=True, timeout=30)
    return path


def run_suite_8(*, skip_live_cli: bool = False) -> dict:
    checks: list[tuple[str, bool, str]] = []
    metrics: dict = {}

    with tempfile.TemporaryDirectory(prefix="sallim-test-s8-") as tmpdir:
        tmp = Path(tmpdir)

        # 1. ./sallim -P 런처 하이재킹 차단 시험
        hijack_dir = tmp / "hijack_cwd"
        hijack_dir.mkdir()
        (hijack_dir / "sallim_os.py").write_text('raise RuntimeError("HIJACKED")\n', encoding="utf-8")
        proc_h = subprocess.run([str(SALLIM_BIN), "--help"], cwd=str(hijack_dir), capture_output=True, text=True, timeout=15)
        checks.append(
            (
                "./sallim -P 런처 CWD 모듈 하이재킹 차단",
                proc_h.returncode == 0 and "HIJACKED" not in proc_h.stderr,
                f"rc={proc_h.returncode}",
            )
        )

        # 2. HWP 5.0 구조 파서 (표·문항번호·밑줄 1 vs 없음 2·그림·미주 분리·순서)
        ledger = Ledger(tmp / "ledger.db")
        ledger.create_matter("m:core", "Stage 2A 핵심 시험 건")
        hwp_p = _build_rich_hwp5(tmp / "구조시험지.hwp")
        ing_hwp = ingest_path(ledger, hwp_p, matter_id="m:core")
        with ledger.connect() as conn:
            hwp_blocks = [dict(r) for r in conn.execute("SELECT * FROM block WHERE blob_id = ? ORDER BY ord", (ing_hwp["files"][0]["blob_id"],)).fetchall()]
            hwp_tables = [dict(r) for r in conn.execute("SELECT * FROM doc_table WHERE blob_id = ?", (ing_hwp["files"][0]["blob_id"],)).fetchall()]
        p1_txt = hwp_blocks[0]["text"] if hwp_blocks else ""
        hwp_ok = (
            "<u>밑줄</u>" in p1_txt
            and "<u>과 일반</u>" not in p1_txt  # underline=2는 밑줄 아님!
            and "⟦그림⟧" in p1_txt
            and "⟦주1⟧" in p1_txt
            and any(b["kind"] == "endnote" and "정답: 3번" in b["text"] for b in hwp_blocks)
            and len(hwp_tables) == 1
            and json.loads(hwp_tables[0]["grid_json"]) == [["유형", "배점"], ["빈칸추론", "4.2"]]
            and hwp_blocks[0]["question_no"] == "1"
            and any(b["question_no"] == "2" for b in hwp_blocks)
        )
        checks.append(
            (
                "HWP 5.0 구조 파서 (표·문항번호·밑줄(1만)·그림·미주 분리)",
                hwp_ok,
                f"blocks={len(hwp_blocks)}, tables={len(hwp_tables)}, p1={p1_txt[:60]}",
            )
        )

        # 3. HWPX 무손실 구조 파서 (<hp:tab/> tail 손실 0·가짜공백 0·중복 0·섹션 숫자순)
        hwpx_p = _build_rich_hwpx(tmp / "무손실시험지.hwpx")
        ing_hwpx = ingest_path(ledger, hwpx_p, matter_id="m:core")
        with ledger.connect() as conn:
            hx_blocks = [dict(r) for r in conn.execute("SELECT * FROM block WHERE blob_id = ? ORDER BY ord", (ing_hwpx["files"][0]["blob_id"],)).fetchall()]
            hx_tables = [dict(r) for r in conn.execute("SELECT * FROM doc_table WHERE blob_id = ?", (ing_hwpx["files"][0]["blob_id"],)).fetchall()]
        hx_joined = "\n".join(b["text"] for b in hx_blocks)
        hwpx_ok = (
            "꼬리글자보존" in hx_joined
            and "줄바꿈뒤텍스트" in hx_joined
            and "under<u>stand</u>" in hx_joined  # 가짜 공백 0!
            and hx_joined.count("고유셀값") == 2  # table 마크다운 1 + row 1 (바깥 para 중복 0!)
            and len(hx_tables) == 1
            and hx_joined.index("섹션2먼저") < hx_joined.index("섹션10나중")
        )
        checks.append(
            (
                "HWPX 무손실 파서 (tail 손실 0 · 가짜공백 0 · 중첩중복 0 · 섹션 숫자순)",
                hwpx_ok,
                f"blocks={len(hx_blocks)}, tables={len(hx_tables)}",
            )
        )

        # 4. XLSX 고속 스마트 파서 (시트명 복원 · 스마트 헤더 · 세로병합 · 날짜/% · 미계산 수식 · <1s)
        xlsx_p = _build_large_smart_xlsx(tmp / "대용량원고.xlsx", n_rows=800)
        t0 = time.perf_counter()
        ing_xlsx = ingest_path(ledger, xlsx_p, matter_id="m:core")
        xlsx_sec = round(time.perf_counter() - t0, 3)
        with ledger.connect() as conn:
            x_tables = [dict(r) for r in conn.execute("SELECT * FROM doc_table WHERE blob_id = ? ORDER BY id", (ing_xlsx["files"][0]["blob_id"],)).fetchall()]
            x_facts_cnt = int(conn.execute("SELECT COUNT(*) FROM fact WHERE source_blob_id = ?", (ing_xlsx["files"][0]["blob_id"],)).fetchone()[0])
        t_expr = next((t for t in x_tables if t["name"] == "표현"), None)
        t_pass = next((t for t in x_tables if t["name"] == "지문원문"), None)
        expr_grid = json.loads(t_expr["grid_json"]) if t_expr else []
        xlsx_ok = (
            xlsx_sec < 1.0
            and t_expr is not None
            and t_expr["header_by"] == "autofilter"
            and t_pass is not None
            and t_pass["header_row"] is None  # 긴 지문을 헤더로 오인 금지!
            and expr_grid[2][1] == "공통그룹"  # 세로 병합 내려 채움!
            and expr_grid[3][1] == "공통그룹"
            and expr_grid[1][4] == "85%"
            and expr_grid[1][5] == "2026-12-27"
            and "⟦미계산 =SUM(A2:A4)⟧" in expr_grid[1][6]
            and x_facts_cnt == 0  # 대용량 시트 fact 폭증 방지!
        )
        metrics["xlsx_800rows_sec"] = xlsx_sec
        checks.append(
            (
                "XLSX 고속 스마트 파서 (800행 <1초 · 시트명 복원 · 스마트 헤더 · 병합/수식/날짜)",
                xlsx_ok,
                f"elapsed={xlsx_sec}s, sheets={[t['name'] for t in x_tables]}, auto_facts={x_facts_cnt}",
            )
        )

        # 5. 스캔본 PDF needs_ocr 정직 감지 + Vision OCR 색인
        scan_pdf = _build_scan_only_pdf(tmp / "스캔시험지.pdf", "SCAN EXAM 2027 ENGLISH TEST")
        ing_scan_0 = ingest_path(ledger, scan_pdf, matter_id="m:core", ocr_scans=False)
        ing_scan_1 = ingest_path(ledger, scan_pdf, matter_id="m:core", ocr_scans=True)
        with ledger.connect() as conn:
            ocr_blks = [dict(r) for r in conn.execute("SELECT * FROM block WHERE blob_id = ?", (ing_scan_1["files"][0]["blob_id"],)).fetchall()]
        pdf_ocr_ok = (
            ing_scan_0["files_needs_ocr"] == 1
            and ing_scan_0["files"][0]["ingest_status"] == "needs_ocr"
            and ing_scan_1["files_indexed"] == 1
            and any("[OCR]" in b["text"] and "ENGLISH" in b["text"].upper() for b in ocr_blks)
        )
        checks.append(
            (
                "스캔 PDF needs_ocr 정직 감지 & Vision OCR [OCR] 색인",
                pdf_ocr_ok,
                f"default={ing_scan_0['files'][0]['ingest_status']}, ocr_blocks={len(ocr_blks)}",
            )
        )

        # 6. 색인 견고성 5원칙 (깨진 파일 격리 · unchanged ID 유지 · source_changed · same_as · unsupported)
        rob_dir = tmp / "robust_folder"
        rob_dir.mkdir()
        good_md = rob_dir / "정상문서.md"
        good_md.write_text("토요반 정상 지문 테스트: The change took place on the basis of careful research.", encoding="utf-8")
        dup_md = rob_dir / "복사본.md"
        dup_md.write_text(good_md.read_text(encoding="utf-8"), encoding="utf-8")
        (rob_dir / "깨진파일.xlsx").write_bytes(b"NOT A ZIP FILE AT ALL")
        (rob_dir / "구버전.xls").write_bytes(b"legacy xls")

        r_ing1 = ingest_path(ledger, rob_dir, matter_id="m:core")
        good_rec = next(r for r in r_ing1["files"] if r["path"].endswith("정상문서.md"))
        dup_rec = next(r for r in r_ing1["files"] if r["path"].endswith("복사본.md"))
        with ledger.connect() as conn:
            ids_before = [r[0] for r in conn.execute("SELECT id FROM block WHERE blob_id = ?", (good_rec["blob_id"],)).fetchall()]
        r_ing2 = ingest_path(ledger, rob_dir, matter_id="m:core")
        good_rec2 = next(r for r in r_ing2["files"] if r["path"].endswith("정상문서.md"))
        with ledger.connect() as conn:
            ids_after = [r[0] for r in conn.execute("SELECT id FROM block WHERE blob_id = ?", (good_rec["blob_id"],)).fetchall()]
        # 원본 수정 후 source_changed 감지
        good_md.write_text(good_md.read_text(encoding="utf-8") + "\n수정된 줄 추가", encoding="utf-8")
        disp = SallimMCPDispatcher(ledger)
        opened_changed = disp.call_tool("sallim_open", {"block_id": ids_before[0]})
        same_as_linked = (
            dup_rec["same_as"] == good_rec["blob_id"]
            or good_rec["same_as"] == dup_rec["blob_id"]
        )
        robust_ok = (
            r_ing1["files_indexed"] == 2
            and r_ing1["files_failed"] == 1
            and r_ing1["files_unsupported"] == 1
            and same_as_linked
            and good_rec2["status"] == "unchanged"
            and ids_before == ids_after
            and opened_changed["source_changed"] is True
        )
        checks.append(
            (
                "색인 견고성 5원칙 (failed 격리 · unchanged ID유지 · source_changed · same_as · unsupported)",
                robust_ok,
                f"indexed={r_ing1['files_indexed']}, failed={r_ing1['files_failed']}, unsup={r_ing1['files_unsupported']}, same_as={same_as_linked}",
            )
        )

        # 7. AI 친화 MCP 시스템콜 (take <= 5KB, docs/read/table/match, find none, note/ask, 구조화 오류)
        # 암호화 사실 추가해도 take JSON 직렬화 안전 검증
        dek_id = ledger.create_dek("dek:s8", "m:core")
        ledger.add_encrypted_fact("f:enc_s8", "m:core", "비밀", "감춰진메모", dek_id=dek_id)
        take_res = disp.call_tool("sallim_take", {"matter_id": "m:core"})
        take_bytes = len(json.dumps(take_res, ensure_ascii=False).encode("utf-8"))

        docs_res = disp.call_tool("sallim_docs", {"matter_id": "m:core"})
        hwp_doc_h = next(d["doc"] for d in docs_res["docs"] if d["name"] == "구조시험지.hwp")
        xlsx_doc_h = next(d["doc"] for d in docs_res["docs"] if d["name"] == "대용량원고.xlsx")
        md_doc_h = next(d["doc"] for d in docs_res["docs"] if d["name"] == "정상문서.md")

        read_q2 = disp.call_tool("sallim_read", {"doc": hwp_doc_h, "q": "2", "matter_id": "m:core"})
        tbl_res = disp.call_tool("sallim_table", {"table": f"{xlsx_doc_h}!표현", "where": {"장": "공통그룹"}, "select": ["표현", "뜻"]})
        match_res = disp.call_tool("sallim_match", {"left": f"{xlsx_doc_h}!표현!표현", "right": md_doc_h, "matter_id": "m:core"})
        find_none = disp.call_tool("sallim_find", {"query": "존재하지않는17번정답", "matter_id": "m:core"})

        # note 저장 & ask 답변 확인
        note_r = disp.call_tool("sallim_note", {"matter_id": "m:core", "note": "메모 본문이 실제로 저장되어야 한다."})
        ask_r = disp.call_tool("sallim_ask", {"matter_id": "m:core", "about": "시험일정", "question": "확정할까요?", "options": ["예", "아니오"]})
        ledger.answer_ask(ask_r["ask_id"], "예")
        take_after = disp.call_tool("sallim_take", {"matter_id": "m:core"})

        # 구조화 오류 검증: 알 수 없는 인자, NO_SUCH_COLUMN, TEMPLATE_RAW_DIGITS/RENDER_MISMATCH, FACT_IMMUTABLE, CROSS_MATTER
        err_codes: dict[str, str] = {}
        try:
            disp.call_tool("sallim_take", {"matter_id": "m:core", "unknown_extra_arg": 123})
        except DomainRefusal as e:
            err_codes["unknown_arg"] = e.code
        try:
            disp.call_tool("sallim_table", {"table": f"{xlsx_doc_h}!표현", "select": ["없는열"]})
        except DomainRefusal as e:
            err_codes["bad_col"] = e.code
        # sallim_op_propose 새 AI 아티팩트 자동 생성 + 타 건 교차 참조 차단
        ledger.create_matter("m:other", "다른 건")
        op_new = disp.call_tool("sallim_op_propose", {"matter_id": "m:core", "artifact_id": "art:ai_new", "path": "요약", "new_val": "자동생성성공", "kind": "card"})
        try:
            disp.call_tool("sallim_op_propose", {"matter_id": "m:other", "artifact_id": "art:ai_new", "path": "요약", "new_val": "교차공격"})
        except DomainRefusal as e:
            err_codes["cross_matter"] = e.code
        # sallim_publish 거짓 rendered 차단 & sallim_fix 원본 등급3 보호
        fid_g3 = ledger.add_fact("m:core", "총점", "100점", grade=3, anchor="배점!A1", actor="maker")
        try:
            disp.call_tool("sallim_publish", {"matter_id": "m:core", "occ": "t1", "template": "총점은 {f:배점!A1}", "rendered": "총점은 999점"})
        except DomainRefusal as e:
            err_codes["render_mismatch"] = e.code
        try:
            disp.call_tool("sallim_fix", {"fact_id": fid_g3, "new_value": "999점"})
        except DomainRefusal as e:
            err_codes["fact_immutable"] = e.code

        # 잠긴 건 오프라인/레시피 차단 + 등급 1 레시피 준비완료 불가
        ledger.create_matter("m:locked_s8", "잠긴건", locked=True)
        locked_recipe_blocked = False
        locked_offline_blocked = False
        try:
            run_schedule_tuition_recipe(ledger, matter_id="m:locked_s8")
        except DomainRefusal as e:
            locked_recipe_blocked = e.code == "NOT_VISIBLE"
        try:
            OfflineNoModelAdapter().run(ledger, "m:locked_s8", "질문")
        except DomainRefusal as e:
            locked_offline_blocked = e.code == "NOT_VISIBLE"

        ledger.create_matter("m:g1_only", "등급1전용건")
        ledger.add_fact("m:g1_only", "시간표!B2", "화요일 17:00", grade=1, anchor="시간표!B2", actor="steward")
        ledger.add_fact("m:g1_only", "정산!C2", "300000", grade=1, anchor="정산!C2", actor="steward")
        g1_rec = run_schedule_tuition_recipe(ledger, matter_id="m:g1_only", require_verified_source=True)

        mcp_ergo_ok = (
            take_bytes <= 5120
            and any(f.get("encrypted") and f.get("value") == "[암호화 보호됨]" for f in take_res["facts"])
            and read_q2["ok"] and any("빈칸추론" in b["text"] for b in read_q2["blocks"])
            and tbl_res["total"] == 3 and tbl_res["header_by"] == "autofilter"
            and match_res["matched_terms_count"] >= 2  # took place -> take place + on the basis of!
            and find_none["match"] == "none" and len(find_none["hits"]) == 0
            and note_r["note_recorded"] and any("메모 본문이 실제로" in n["content"] for n in take_after["notes"])
            and any(a["id"] == ask_r["ask_id"] and a["state"] == "answered" and a["answer"] == "예" for a in take_after["asks"])
            and op_new["ok"]
            and err_codes == {
                "unknown_arg": "INVALID_ARGUMENT",
                "bad_col": "NO_SUCH_COLUMN",
                "cross_matter": "CROSS_MATTER_FORBIDDEN",
                "render_mismatch": "RENDER_MISMATCH",
                "fact_immutable": "FACT_IMMUTABLE",
            }
            and locked_recipe_blocked
            and locked_offline_blocked
            and (not g1_rec["verified_ready"])
            and ("준비 완료" not in g1_rec["ready_badge"])
        )
        metrics["take_bytes"] = take_bytes
        checks.append(
            (
                "AI 친화 MCP(take<=5KB · read/table/match · none 정직 · note/ask · 구조화 거절 · 등급1/잠금 방어)",
                mcp_ergo_ok,
                f"take={take_bytes}B, match_terms={match_res['matched_terms_count']}, errs={err_codes}, g1_ready={g1_rec['verified_ready']}",
            )
        )

        # 8. M2 빈손 공개 웹 심부름꾼 (민감 쪽지 차단 · 공개 일정 반입 grade=1 · 비승격 불변식)
        ledger.create_matter("m:m2", "M2 웹 심부름 시험")
        ledger.add_contact("c:priv", "홍길동", "문자", "010-7777-8888", status="verified", integ=3)
        ledger.add_fact("m:m2", "비밀메모", "청록수첩특수코드", grade=3, anchor="메모!1줄", actor="owner")
        env_web = ledger.create_envelope("m:m2", ["web.search", "sms.send"], ["provider:public-edu-fixture", "c:priv"])

        bad_notes = [
            ["010-7777-8888", "일정"],          # 전화번호
            ["9501011234567"],                  # 주민번호
            ["test@example.com"],               # 이메일
            ["/etc/passwd"],                    # 경로
            ["fact:abc12345"],                  # 내부 ID
            ["aB3dE5fG7hI9jK1lM3nO"],           # 고엔트로피
            ["충남\u200b교육청"],               # 제로폭 문자
            ["홍길동", "학사일정"],              # 장부 연락처 이름 대조 차단!
            ["청록수첩특수코드", "2027"],        # 장부 비공개 사실 대조 차단!
        ]
        denied_count = 0
        leaked_secret = False
        for kw_list in bad_notes:
            try:
                run_scout_web(ledger, matter_id="m:m2", envelope_id=env_web, provider="public-edu-fixture", keywords=kw_list)
            except DomainRefusal as e:
                if e.code == "SCOUT_NOTE_DENIED":
                    denied_count += 1
                if "홍길동" in e.error or "청록수첩" in e.error or "7777" in e.error:
                    leaked_secret = True

        scout_ok_res = disp.call_tool(
            "sallim_scout_web",
            {
                "matter_id": "m:m2",
                "envelope_id": env_web,
                "provider": "public-edu-fixture",
                "keywords": ["충남", "교육청", "학사일정", "2027"],
            },
        )
        wf_id = scout_ok_res["public_evidence"][0]["id"]

        # 비승격 불변식: UPDATE web_fact 차단, fact에 web:* 삽입 차단, effect fact_refs 차단, finish verified 차단
        web_upd_blocked = False
        web_fact_ins_blocked = False
        web_eff_blocked = False
        web_fin_blocked = False
        with ledger.connect() as conn:
            try:
                conn.execute("UPDATE web_fact SET value = 'tampered' WHERE id = ?", (wf_id,))
            except sqlite3.IntegrityError as exc:
                web_upd_blocked = "WEB_IMMUTABLE" in str(exc)
            try:
                conn.execute(
                    "INSERT INTO fact(id, matter_id, key, value, grade, anchor, created_at) VALUES (?, 'm:m2', 'k', 'v', 3, 'a', 1)",
                    (wf_id,),
                )
            except sqlite3.IntegrityError as exc:
                web_fact_ins_blocked = "WEB_UNTRUSTED" in str(exc)
        try:
            disp.call_tool(
                "sallim_effect_propose",
                {
                    "matter_id": "m:m2",
                    "contact_id": "c:priv",
                    "envelope_id": env_web,
                    "occ": "2027-01-05",
                    "purpose": "일정안내",
                    "body": "참고 일정 안내",
                    "fact_refs": [wf_id],
                },
            )
        except DomainRefusal as e:
            web_eff_blocked = e.code == "WEB_UNTRUSTED"
        try:
            disp.call_tool(
                "sallim_finish",
                {"matter_id": "m:m2", "hypothesis": "웹 승격 시도", "verified_fact_ids": [wf_id], "last_model": "test"},
            )
        except DomainRefusal as e:
            web_fin_blocked = e.code == "WEB_UNTRUSTED"

        m2_ok = (
            denied_count == len(bad_notes)
            and not leaked_secret
            and scout_ok_res["ok"]
            and scout_ok_res["grade"] == 1
            and wf_id.startswith("web:")
            and web_upd_blocked
            and web_fact_ins_blocked
            and web_eff_blocked
            and web_fin_blocked
        )
        checks.append(
            (
                "M2 빈손 공개 웹 심부름꾼 (민감쪽지 9/9 차단 · grade=1 반입 · 비승격 불변식 4/4)",
                m2_ok,
                f"denied={denied_count}/{len(bad_notes)}, imported={scout_ok_res['imported_count']}, non_promo=4/4",
            )
        )

        # 9. M4 무손상 4종 문서 출고 (xlsx·hwpx·pdf·html + 증명서 사슬 + rows_from + 변조/오류 거절)
        ledger.create_matter("m:m4", "M4 배점표 출고 시험")
        src_md = tmp / "배점원문.md"
        src_md.write_text("1번 문항 배점 4.2점\n2번 문항 배점 3.8점\n영어 합자 검사: will skill fulfill", encoding="utf-8")
        ing_m4 = ingest_path(ledger, src_md, matter_id="m:m4")
        with ledger.connect() as conn:
            m4_blks = [dict(r) for r in conn.execute("SELECT * FROM block WHERE blob_id = ? ORDER BY ord", (ing_m4["files"][0]["blob_id"],)).fetchall()]
        b1_id, b2_id = m4_blks[0]["id"], m4_blks[1]["id"]

        m4_blocks = [
            {"t": "heading", "level": 1, "runs": ["학교 시험 배점표 (", {"v": "2027학년도", "from": "label"}, ")"]},
            {"t": "para", "runs": ["총 문항 수 ", {"f": "COUNTA({배점!문항})"}, "개, 영문 합자 확인: will skill fulfill"]},
            {
                "t": "table",
                "id": "배점",
                "sheet": "문항배점",
                "columns": [
                    {"title": "문항", "width": 16, "role": "label"},
                    {"title": "배점", "type": "num1", "width": 12},
                ],
                "rows": [
                    ["1번", {"v": 4.2, "from": f"unit:{b1_id}"}],
                    ["2번", {"v": 3.8, "from": f"unit:{b2_id}"}],
                    ["합계", {"f": "ROUND(SUM({배점!배점}),1)"}],
                ],
                "summary_rows": 1,
            },
        ]
        exp_dir = tmp / "exports"
        exp_res = export_document(
            ledger,
            "m:m4",
            "배점표",
            "시험배점표",
            m4_blocks,
            formats=["xlsx", "hwpx", "pdf", "html"],
            out_dir=exp_dir,
            base_version=0,
        )
        fmt_map = {f["format"]: f for f in exp_res["files"]}
        certs_valid = all(
            not verify_certificate(json.loads(Path(f["cert_path"]).read_text(encoding="utf-8")), Path(f["path"]))
            for f in exp_res["files"]
        )
        # 해시 사슬 연결 확인 (두 번째 증명서의 prev_cert == 첫 번째 증명서의 cert_sha256)
        c0 = json.loads(Path(exp_res["files"][0]["cert_path"]).read_text(encoding="utf-8"))
        c1 = json.loads(Path(exp_res["files"][1]["cert_path"]).read_text(encoding="utf-8"))
        cert_chained = c1["prev_cert"] == c0["cert_sha256"]

        # 고의 오류 거절 시험: 생숫자(E_RAW_NUMBER), 원문불일치(E_MISMATCH), 버전충돌(E_VERSION)
        bad_raw = export_document(ledger, "m:m4", "bad1", "bad1", [{"t": "para", "runs": ["생숫자 99점"]}], formats=["html"], out_dir=exp_dir)
        bad_mis = export_document(
            ledger,
            "m:m4",
            "bad2",
            "bad2",
            [{"t": "table", "id": "t", "columns": [{"title": "점수", "type": "num1"}], "rows": [[{"v": 9.9, "from": f"unit:{b1_id}"}]]}],
            formats=["xlsx"],
            out_dir=exp_dir,
        )
        bad_ver = export_document(ledger, "m:m4", "배점표", "시험배점표", m4_blocks, formats=["html"], out_dir=exp_dir, base_version=0)

        # 고의로 망가뜨린 출력 파일 독립 검증기 거절 시험:
        # (a) xlsx 캐시 수식 값 변조 (8.0 -> 99.0) -> X5.recalc_independent 실패
        tampered_xlsx = tmp / "tampered.xlsx"
        with zipfile.ZipFile(fmt_map["xlsx"]["path"], "r") as zin, zipfile.ZipFile(tampered_xlsx, "w") as zout:
            for n in zin.namelist():
                d = zin.read(n)
                if n == "xl/worksheets/sheet1.xml":
                    d = d.replace(b"</f><v>8</v>", b"</f><v>99</v>").replace(b"</f><v>8.0</v>", b"</f><v>99</v>")
                zout.writestr(n, d)
        vx_bad = verify_xlsx(tampered_xlsx, {"title": "시험배점표", "blocks": m4_blocks})
        xlsx_tamper_caught = any(c["id"] == "X5.recalc_independent" and c["result"] == "fail" for c in vx_bad)

        # (b) hwpx 날것 탭(\t) 주입 -> H1.package 실패
        tampered_hwpx = tmp / "tampered.hwpx"
        with zipfile.ZipFile(fmt_map["hwpx"]["path"], "r") as zin, zipfile.ZipFile(tampered_hwpx, "w") as zout:
            for item in zin.infolist():
                d = zin.read(item.filename)
                if item.filename == "Contents/section0.xml":
                    d = d.replace(b"will", b"wi\tll")
                zout.writestr(item, d)
        vh_bad = verify_hwpx(tampered_hwpx, {"title": "시험배점표", "blocks": m4_blocks})
        hwpx_tamper_caught = any(c["id"] == "H1.package" and c["result"] == "fail" for c in vh_bad)

        # (c) html <script> 주입 -> W1.self_contained 실패
        tampered_html = tmp / "tampered.html"
        tampered_html.write_text(Path(fmt_map["html"]["path"]).read_text(encoding="utf-8") + "<script>alert(1)</script>", encoding="utf-8")
        vw_bad = verify_html(tampered_html, {"title": "시험배점표", "blocks": m4_blocks})
        html_tamper_caught = any(c["id"] == "W1.self_contained" and c["result"] == "fail" for c in vw_bad)

        m4_ok = (
            exp_res["ok"]
            and set(fmt_map.keys()) == {"xlsx", "hwpx", "pdf", "html"}
            and certs_valid
            and cert_chained
            and bad_raw["ok"] is False and bad_raw["code"] == "E_RAW_NUMBER"
            and bad_mis["ok"] is False and bad_mis["code"] == "E_MISMATCH"
            and bad_ver["ok"] is False and bad_ver["code"] == "E_VERSION"
            and xlsx_tamper_caught
            and hwpx_tamper_caught
            and html_tamper_caught
        )
        checks.append(
            (
                "M4 무손상 4종 출고(xlsx·hwpx·pdf·html) · 사슬 증명서 · 생숫자/변조/버전 거절",
                m4_ok,
                f"formats={sorted(fmt_map.keys())}, chained={cert_chained}, rejects=raw/mis/ver/xlsx/hwpx/html",
            )
        )

        # 10. brain.py 수리 검증 (Codex 전체 22도구 동적 approval_mode TOML · sallim_look · 거짓 마감 박멸 · wake v2 9/9)
        codex_toml = _build_codex_config_toml(tmp / "ledger.db", run_id="run:demo")
        all_tool_names = [t["name"] for t in TOOL_DEFINITIONS]
        missing_in_toml = [
            tn
            for tn in all_tool_names
            if (f'"{tn}"' not in codex_toml) or (f'[mcp_servers.sallim.tools.{tn}]\napproval_mode = "approve"' not in codex_toml)
        ]
        toml_ok = (
            'approval_policy = "never"' in codex_toml
            and 'default_permissions = "kordel"' in codex_toml
            and '":root" = "deny"' in codex_toml
            and "shell_tool = false" in codex_toml
            and "enabled_tools = [" in codex_toml
            and len(all_tool_names) >= 28
            and not missing_in_toml
        )

        # sallim_look: PDF 페이지 PNG 렌더링 확인 + 범위 초과 및 잠긴 서랍 차단
        look_res = disp.call_tool("sallim_look", {"doc": "스캔시험지.pdf", "page": 1, "matter_id": "m:core"})
        look_png = Path(look_res["image_path"]) if look_res.get("image_path") else None
        look_oor_blocked = False
        try:
            disp.call_tool("sallim_look", {"doc": "스캔시험지.pdf", "page": 99, "matter_id": "m:core"})
        except DomainRefusal as exc:
            look_oor_blocked = exc.code == "INVALID_ARGUMENT"
        look_ok = bool(
            look_res.get("ok")
            and look_res.get("kind") == "pdf_page"
            and look_png is not None
            and look_png.exists()
            and look_res.get("width", 0) > 500
            and look_oor_blocked
        )

        # 거짓 마감(exit 0 without sallim_finish receipt) → interrupted 처리 + 자동 이어달리기(AttributeError 없음!)
        ledger.create_matter("m:relay_unit", "거짓마감 박멸 시험")
        ledger.add_fact("m:relay_unit", "수업시각", "화요일 17:20", grade=3, anchor="시간표!B2", actor="owner")
        orch = QuotaRelayOrchestrator(ledger)
        events_seen: list[str] = []

        class _FakeNoReceiptAdapter:
            name = "fake_claude"
            model_label = "fake-claude"

            def run(self, db_path, prompt, *, timeout=90, run_id="", on_event=None):
                return BrainRunResult(ok=True, adapter=self.name, model_label=self.model_label, output_text="끝난 척", elapsed_ms=5)

        class _FakeCrashAdapter:
            name = "fake_codex"
            model_label = "fake-codex"

            def run(self, db_path, prompt, *, timeout=90, run_id="", on_event=None):
                return BrainRunResult(ok=False, adapter=self.name, model_label=self.model_label, output_text="", elapsed_ms=5, error="missing cli")

        orch.claude = _FakeNoReceiptAdapter()  # type: ignore[assignment]
        orch.codex = _FakeCrashAdapter()  # type: ignore[assignment]
        unit_relay = orch.ask("m:relay_unit", "수업시각 확인", mode="auto", on_event=lambda e: events_seen.append(e["type"]))
        false_done_killed = (
            unit_relay["chain"][0]["ok"] is False
            and unit_relay["chain"][0]["outcome"] == "interrupted"
            and unit_relay["chain"][0]["finish_receipt"] is False
            and unit_relay.get("degraded_to_offline") is True
            and "relay_handoff" in events_seen
        )

        # wake v2 단독 복원 9/9 확인
        run_w = ledger.start_brain_run("m:core", "test_adapter", model_label="test-v2")
        disp_w = SallimMCPDispatcher(ledger, run_id=run_w["id"])
        disp_w.call_tool("sallim_open", {"block_id": ids_before[0]})
        # 주인 편집 거절 스텝 발생시키기
        ledger.apply_op("m:core", "art:ai_new", "인사말", "주인원문", actor="owner", voice="input")
        try:
            disp_w.call_tool("sallim_op_propose", {"matter_id": "m:core", "artifact_id": "art:ai_new", "path": "인사말", "new_val": "AI시도"})
        except DomainRefusal:
            pass
        disp_w.call_tool("sallim_publish", {"matter_id": "m:core", "occ": "w2", "template": "총점은 {f:배점!A1}"})
        disp_w.call_tool(
            "sallim_finish",
            {
                "matter_id": "m:core",
                "hypothesis": "wake v2 단독 복원 점검",
                "verified_fact_ids": [fid_g3],
                "open_proposals": ["교육청 일정 확인"],
                "last_model": "test-v2",
                "todos": ["교육청 일정 확인"],
            },
        )
        w2 = ledger.load_wake("m:core", include_locked=False)
        wake_v2_ok = (
            w2 is not None
            and w2["schema_version"] == 2
            and w2["run_id"] == run_w["id"]
            and len(w2["facts"]) == 1 and w2["facts"][0]["value"] == "100점"
            and len(w2["read_set"]) >= 1
            and any(fs["code"] == "OWNER_EDITED" for fs in w2["failed_steps"])
            and any(d["type"] == "view_artifact" and d["id"] == "view:6:m:core:w2" for d in w2["drafts"])
            and any(d["type"] == "artifact" and d["id"] == "art:ai_new" for d in w2["drafts"])
            and len(w2["pending_asks"]) >= 1
            and len(w2["notes"]) >= 1
            and w2["todos"] == ["교육청 일정 확인"]
        )
        checks.append(
            (
                "Codex 22도구 동적 승인 TOML · sallim_look · 거짓 마감 박멸 · wake v2 9/9 단독 복원",
                toml_ok and look_ok and false_done_killed and wake_v2_ok,
                f"toml={toml_ok}(missing={len(missing_in_toml)}), look={look_ok}, false_done_killed={false_done_killed}, wake_v2={wake_v2_ok}",
            )
        )

        # 11. 실제 구독 CLI (Claude ↔ Codex) 새 20도구 + wake v2 + on_event 스트리밍 이어달리기 실증!
        if skip_live_cli:
            checks.append(("실제 Claude ↔ Codex 구독 CLI 이어달리기 (건너뜀)", True, "skipped via --skip-live-cli"))
        else:
            live_db = tmp / "live_relay.db"
            live_ledger = Ledger(live_db)
            live_ledger.create_matter("m:live", "실전 구독 이어달리기 건")
            live_xlsx = build_real_xlsx_file(tmp / "live_schedule.xlsx", class_name="별빛반", class_time="화요일 17:20", classroom="솔방")
            ingest_path(live_ledger, live_xlsx, matter_id="m:live")

            user_codex_cfg = Path.home() / ".codex" / "config.toml"
            cfg_before = hashlib.sha256(user_codex_cfg.read_bytes()).hexdigest() if user_codex_cfg.exists() else None

            live_events: list[str] = []
            live_orch = QuotaRelayOrchestrator(live_ledger)
            live_res = live_orch.run_relay_handoff(
                "m:live",
                stage1_prompt="sallim_take(matter_id='m:live')와 sallim_docs(matter_id='m:live')로 별빛반 수업시각과 강의실을 확인한 뒤, 반드시 sallim_finish(matter_id='m:live', last_model='claude-sub', handoff_reason='quota_relay_to_codex', hypothesis='별빛반 화요일 17:20 솔방 확인', open_proposals=['Codex 최종 마감'])를 호출하세요.",
                stage2_prompt="sallim_wake(matter_id='m:live')로 Claude가 남긴 wake v2 인수인계표를 읽고, 확인된 수업시각과 강의실을 요약하며 반드시 sallim_finish(matter_id='m:live', last_model='codex-sub', handoff_reason='relay_completed', hypothesis='별빛반 화요일 17:20 솔방 마감 완료', open_proposals=[])를 호출하세요.",
                timeout=90,
                on_event=lambda e: live_events.append(e["type"]),
            )
            cfg_after = hashlib.sha256(user_codex_cfg.read_bytes()).hexdigest() if user_codex_cfg.exists() else None
            s1 = live_res["stage1_claude"]
            s2 = live_res["stage2_codex"]
            live_ok = (
                cfg_before == cfg_after
                and s1["ok"] and s1["finish_receipt"]
                and s2["ok"] and s2["finish_receipt"]
                and not live_res["fallback_used"]
                and live_res["both_receipts_verified"]
                and "tool_call" in live_events
                and live_ledger.verify_chain()["ok"]
            )
            metrics["live_relay"] = {
                "claude_ok": s1["ok"],
                "claude_receipt": s1["finish_receipt"],
                "claude_ms": s1["elapsed_ms"],
                "codex_ok": s2["ok"],
                "codex_receipt": s2["finish_receipt"],
                "codex_ms": s2["elapsed_ms"],
                "codex_tools": len(s2.get("tool_calls", [])),
                "events_count": len(live_events),
                "cfg_untouched": cfg_before == cfg_after,
            }
            checks.append(
                (
                    "실제 Claude ↔ Codex 구독 CLI 이어달리기 (거짓 마감 0 · 양측 실제 finish 영수증 · 스트리밍)",
                    live_ok,
                    f"claude={s1['ok']}/rcpt={s1['finish_receipt']}({s1['elapsed_ms']}ms), codex={s2['ok']}/rcpt={s2['finish_receipt']}({s2['elapsed_ms']}ms), events={len(live_events)}, cfg_untouched={cfg_before == cfg_after}",
                )
            )

    passed = sum(1 for _, ok, _ in checks if ok)
    return {
        "suite": "8. Stage 2A 코어 파서 · AI MCP · M2 웹 심부름꾼 · M4 출고 · 구독 이어달리기",
        "passed": passed,
        "total": len(checks),
        "checks": checks,
        "metrics": metrics,
    }


if __name__ == "__main__":
    import sys

    skip = "--skip-live-cli" in sys.argv
    r = run_suite_8(skip_live_cli=skip)
    print(f"[{ 'PASS' if r['passed'] == r['total'] else 'FAIL' }] {r['suite']} ({r['passed']}/{r['total']})")
    for name, ok, detail in r["checks"]:
        print(f"  {'✓' if ok else '✗'} {name} — {detail}")
    raise SystemExit(0 if r["passed"] == r["total"] else 1)
