"""M4 HWPX (OWPML) 무손실 표준 문서 생성기.

핵심 안전 규칙:
  - mimetype('application/hwp+zip')을 ZIP 첫 엔트리에 비압축(ZIP_STORED) 배치
  - linesegarray(조판 캐시) 생략 → 한글이 열 때 스스로 깔끔하게 조판
  - 표 머리행 반복(repeatHeader="1", header="1")
  - <hp:t> 내부 날것 제어문자(\t, \n 등 < 0x20) 완전 차단:
      \t → <hp:tab width="4000" leader="0" type="1"/> (한컴 100% CPU 무한루프 방지!)
      \n → <hp:lineBreak/>
  - 고정 ZIP 타임스탬프 사용 → 동일 명세는 바이트까지 동일한 결정론적 출력
"""

from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

ZDATE = (2026, 1, 1, 0, 0, 0)
MM = 283.465
PAGE_W = 59528  # A4 210mm in HWPUNIT
PAGE_H = 84188  # A4 297mm in HWPUNIT

XML_DECL = '<?xml version="1.0" encoding="UTF-8" standalone="yes" ?>'
OWPML_NS = (
    'xmlns:ha="http://www.hancom.co.kr/hwpml/2011/app" '
    'xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph" '
    'xmlns:hp10="http://www.hancom.co.kr/hwpml/2016/paragraph" '
    'xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section" '
    'xmlns:hc="http://www.hancom.co.kr/hwpml/2011/core" '
    'xmlns:hh="http://www.hancom.co.kr/hwpml/2011/head" '
    'xmlns:hhs="http://www.hancom.co.kr/hwpml/2011/history" '
    'xmlns:hm="http://www.hancom.co.kr/hwpml/2011/master-page" '
    'xmlns:hpf="http://www.hancom.co.kr/schema/2011/hpf" '
    'xmlns:dc="http://purl.org/dc/elements/1.1/" '
    'xmlns:opf="http://www.idpf.org/2007/opf/" '
    'xmlns:ooxmlchart="http://www.hancom.co.kr/hwpml/2016/ooxmlchart" '
    'xmlns:epub="http://www.idpf.org/2007/ops" '
    'xmlns:config="urn:oasis:names:tc:opendocument:xmlns:config:1.0"'
)
LANGS = ("HANGUL", "LATIN", "HANJA", "JAPANESE", "OTHER", "SYMBOL", "USER")
LANG_KEYS = ("hangul", "latin", "hanja", "japanese", "other", "symbol", "user")

# charPr: 0 본문, 1 굵게, 2 제목1, 3 제목2, 4 표본문, 5 표머리, 6 밑줄
CHAR_SPECS: list[dict[str, int]] = [
    {"h": 1000},
    {"h": 1000, "b": 1},
    {"h": 1600, "b": 1},
    {"h": 1200, "b": 1},
    {"h": 900},
    {"h": 900, "b": 1},
    {"h": 1000, "u": 1},
]

# paraPr: 0 본문, 1 제목1, 2 제목2, 3 칸(좌), 4 칸(중), 5 칸(우)
PARA_SPECS: list[tuple[str, int, int, int]] = [
    ("JUSTIFY", 160, 0, 0),
    ("LEFT", 160, 0, 600),
    ("LEFT", 150, 800, 300),
    ("LEFT", 130, 0, 0),
    ("CENTER", 130, 0, 0),
    ("RIGHT", 130, 0, 0),
]

CTRL_ELEMENTS = {
    "\n": "<hp:lineBreak/>",
    "\t": '<hp:tab width="4000" leader="0" type="1"/>',
}


def _esc(s: Any) -> str:
    return escape(str(s), {'"': "&quot;"})


def _zput(zf: zipfile.ZipFile, name: str, data: str | bytes, *, stored: bool = False) -> None:
    info = zipfile.ZipInfo(name, ZDATE)
    info.compress_type = zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    zf.writestr(info, data.encode("utf-8") if isinstance(data, str) else data)


def _all7(val: int) -> str:
    return " ".join(f'{k}="{val}"' for k in LANG_KEYS)


def _runs_of(block: dict[str, Any]) -> list[dict[str, Any]]:
    return [r if isinstance(r, dict) else {"v": str(r)} for r in block.get("runs", [])]


def _run_text(block: dict[str, Any]) -> str:
    return "".join(str(r.get("v", "")) for r in _runs_of(block))


def _encode_hwpx_text(text: str) -> str:
    """날것 제어문자(\t, \n 등 < 0x20)를 완전히 제거·치환해 안전한 <hp:t> 내부 XML을 만든다."""
    norm = str(text).replace("\r\n", "\n").replace("\r", "\n")
    out: list[str] = []
    for ch in norm:
        if ord(ch) < 0x20:
            out.append(CTRL_ELEMENTS.get(ch, ""))
        else:
            out.append(_esc(ch))
    return "".join(out)


def _build_header_xml() -> str:
    def side_borders(btype: str) -> str:
        return "".join(
            f'<hh:{side}Border type="{btype}" width="0.12 mm" color="#000000"/>'
            for side in ("left", "right", "top", "bottom")
        )

    def border_fill(bid: int, btype: str, fill_xml: str = "") -> str:
        return (
            f'<hh:borderFill id="{bid}" threeD="0" shadow="0" centerLine="NONE" breakCellSeparateLine="0">'
            '<hh:slash type="NONE" Crooked="0" isCounter="0"/>'
            '<hh:backSlash type="NONE" Crooked="0" isCounter="0"/>'
            f"{side_borders(btype)}"
            '<hh:diagonal type="SOLID" width="0.1 mm" color="#000000"/>'
            f"{fill_xml}</hh:borderFill>"
        )

    def fill_brush(color: str) -> str:
        return f'<hc:fillBrush><hc:winBrush faceColor="{color}" hatchColor="#000000" alpha="0"/></hc:fillBrush>'

    bfs = [
        border_fill(1, "NONE"),
        border_fill(2, "NONE", fill_brush("none")),
        border_fill(3, "SOLID"),
        border_fill(4, "SOLID", fill_brush("#E8EDF5")),
    ]
    fonts = "".join(
        f'<hh:fontface lang="{lang}" fontCnt="1">'
        '<hh:font id="0" face="맑은 고딕" type="TTF" isEmbedded="0"/>'
        "</hh:fontface>"
        for lang in LANGS
    )
    chars = "".join(
        f'<hh:charPr id="{i}" height="{c["h"]}" textColor="#000000" shadeColor="none" '
        'useFontSpace="0" useKerning="0" symMark="NONE" borderFillIDRef="2">'
        f"<hh:fontRef {_all7(0)}/><hh:ratio {_all7(100)}/><hh:spacing {_all7(0)}/>"
        f"<hh:relSz {_all7(100)}/><hh:offset {_all7(0)}/>"
        + ("<hh:bold/>" if c.get("b") else "")
        + ('<hh:underline type="BOTTOM" shape="SOLID" color="#000000"/>' if c.get("u") else "")
        + "</hh:charPr>"
        for i, c in enumerate(CHAR_SPECS)
    )
    num_xml = (
        '<hh:numbering id="1" start="0">'
        + "".join(
            f'<hh:paraHead start="1" level="{lv}" align="LEFT" useInstWidth="1" autoIndent="1" '
            'widthAdjust="0" textOffsetType="PERCENT" textOffset="50" numFormat="DIGIT" '
            f'charPrIDRef="4294967295" checkable="0">^{lv}.</hh:paraHead>'
            for lv in range(1, 8)
        )
        + "</hh:numbering>"
    )
    paras = "".join(
        f'<hh:paraPr id="{i}" tabPrIDRef="0" condense="0" fontLineHeight="0" snapToGrid="1" '
        'suppressLineNumbers="0" checked="0">'
        f'<hh:align horizontal="{align}" vertical="BASELINE"/>'
        '<hh:heading type="NONE" idRef="0" level="0"/>'
        f'<hh:breakSetting breakLatinWord="KEEP_WORD" breakNonLatinWord="KEEP_WORD" widowOrphan="0" '
        f'keepWithNext="{int(i == 2)}" keepLines="0" pageBreakBefore="0" lineWrap="BREAK"/>'
        '<hh:autoSpacing eAsianEng="0" eAsianNum="0"/>'
        '<hh:margin><hc:intent value="0" unit="HWPUNIT"/><hc:left value="0" unit="HWPUNIT"/>'
        f'<hc:right value="0" unit="HWPUNIT"/><hc:prev value="{pv}" unit="HWPUNIT"/>'
        f'<hc:next value="{nx}" unit="HWPUNIT"/></hh:margin>'
        f'<hh:lineSpacing type="PERCENT" value="{ls}" unit="HWPUNIT"/>'
        '<hh:border borderFillIDRef="2" offsetLeft="0" offsetRight="0" offsetTop="0" offsetBottom="0" connect="0" ignoreMargin="0"/>'
        "</hh:paraPr>"
        for i, (align, ls, pv, nx) in enumerate(PARA_SPECS)
    )
    return (
        f'{XML_DECL}<hh:head {OWPML_NS} version="1.3" secCnt="1">'
        '<hh:beginNum page="1" footnote="1" endnote="1" pic="1" tbl="1" equation="1"/>'
        "<hh:refList>"
        f'<hh:fontfaces itemCnt="7">{fonts}</hh:fontfaces>'
        f'<hh:borderFills itemCnt="{len(bfs)}">{"".join(bfs)}</hh:borderFills>'
        f'<hh:charProperties itemCnt="{len(CHAR_SPECS)}">{chars}</hh:charProperties>'
        '<hh:tabProperties itemCnt="1"><hh:tabPr id="0" autoTabLeft="0" autoTabRight="0"/></hh:tabProperties>'
        f'<hh:numberings itemCnt="1">{num_xml}</hh:numberings>'
        f'<hh:paraProperties itemCnt="{len(PARA_SPECS)}">{paras}</hh:paraProperties>'
        '<hh:styles itemCnt="1"><hh:style id="0" type="PARA" name="바탕글" engName="Normal" '
        'paraPrIDRef="0" charPrIDRef="0" nextStyleIDRef="0" langID="1042" lockForm="0"/></hh:styles>'
        "</hh:refList>"
        '<hh:compatibleDocument targetProgram="HWP201X"><hh:layoutCompatibility/></hh:compatibleDocument>'
        '<hh:docOption><hh:linkinfo path="" pageInherit="0" footnoteInherit="0"/></hh:docOption>'
        '<hh:trackchageConfig flags="56"/></hh:head>'
    )


def _para_xml(inner: str, para_pr: int = 0) -> str:
    return (
        f'<hp:p id="0" paraPrIDRef="{para_pr}" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0">'
        f"{inner}</hp:p>"
    )


def _run_xml(text: str, char_pr: int = 0) -> str:
    if text:
        return f'<hp:run charPrIDRef="{char_pr}"><hp:t>{_encode_hwpx_text(text)}</hp:t></hp:run>'
    return f'<hp:run charPrIDRef="{char_pr}"/>'


def _sec_pr_xml(mg_tb: int, mg_lr: int) -> str:
    def note_pr(tag: str, line_len: int, between: int, place: str) -> str:
        return (
            f"<hp:{tag}>"
            '<hp:autoNumFormat type="DIGIT" userChar="" prefixChar="" suffixChar=")" supscript="0"/>'
            f'<hp:noteLine length="{line_len}" type="SOLID" width="0.12 mm" color="#000000"/>'
            f'<hp:noteSpacing betweenNotes="{between}" belowLine="567" aboveLine="850"/>'
            '<hp:numbering type="CONTINUOUS" newNum="1"/>'
            f'<hp:placement place="{place}" beneathText="0"/>'
            f"</hp:{tag}>"
        )

    pb = "".join(
        f'<hp:pageBorderFill type="{t}" borderFillIDRef="1" textBorder="PAPER" headerInside="0" footerInside="0" fillArea="PAPER">'
        '<hp:offset left="1417" right="1417" top="1417" bottom="1417"/></hp:pageBorderFill>'
        for t in ("BOTH", "EVEN", "ODD")
    )
    return (
        '<hp:run charPrIDRef="0">'
        '<hp:secPr id="" textDirection="HORIZONTAL" spaceColumns="1134" tabStop="8000" '
        'outlineShapeIDRef="1" memoShapeIDRef="0" textVerticalWidthHead="0" masterPageCnt="0">'
        '<hp:grid lineGrid="0" charGrid="0" wonggojiFormat="0"/>'
        '<hp:startNum pageStartsOn="BOTH" page="0" pic="0" tbl="0" equation="0"/>'
        '<hp:visibility hideFirstHeader="0" hideFirstFooter="0" hideFirstMasterPage="0" '
        'border="SHOW_ALL" fill="SHOW_ALL" hideFirstPageNum="0" hideFirstEmptyLine="0" showLineNumber="0"/>'
        '<hp:lineNumberShape restartType="0" countBy="0" distance="0" startNumber="0"/>'
        f'<hp:pagePr landscape="WIDELY" width="{PAGE_W}" height="{PAGE_H}" gutterType="LEFT_ONLY">'
        f'<hp:margin header="2834" footer="2834" gutter="0" left="{mg_lr}" right="{mg_lr}" top="{mg_tb}" bottom="{mg_tb}"/>'
        "</hp:pagePr>"
        f'{note_pr("footNotePr", -1, 283, "EACH_COLUMN")}'
        f'{note_pr("endNotePr", 14692344, 0, "END_OF_DOCUMENT")}'
        f"{pb}</hp:secPr>"
        '<hp:ctrl><hp:colPr id="" type="NEWSPAPER" layout="LEFT" colCount="1" sameSz="1" sameGap="0"/></hp:ctrl>'
        "</hp:run>"
    )


def _table_xml(tbl: dict[str, Any], tid: int, total_width: int) -> str:
    grid: list[list[str]] = tbl["grid"]
    widths: list[float] = tbl["widths"]
    right_flags: list[bool] = tbl["right"]
    w_sum = sum(widths) or 1.0
    col_widths = [max(1, int(total_width * w / w_sum)) for w in widths]
    col_widths[-1] += total_width - sum(col_widths)
    row_h = 1700
    aligns = [5 if flag else 3 for flag in right_flags]

    rows_xml: list[str] = []
    for r_idx, row in enumerate(grid):
        is_hdr = r_idx == 0
        cells_xml: list[str] = []
        for c_idx, val_s in enumerate(row):
            ch_pr = 5 if is_hdr else 4
            pa_pr = 4 if is_hdr else aligns[c_idx]
            bf_id = 4 if is_hdr else 3
            cells_xml.append(
                f'<hp:tc name="" header="{int(is_hdr)}" hasMargin="0" protect="0" editable="0" dirty="0" borderFillIDRef="{bf_id}">'
                '<hp:subList id="" textDirection="HORIZONTAL" lineWrap="BREAK" vertAlign="CENTER" '
                'linkListIDRef="0" linkListNextIDRef="0" textWidth="0" textHeight="0" hasTextRef="0" hasNumRef="0">'
                f"{_para_xml(_run_xml(val_s, ch_pr), pa_pr)}</hp:subList>"
                f'<hp:cellAddr colAddr="{c_idx}" rowAddr="{r_idx}"/>'
                '<hp:cellSpan colSpan="1" rowSpan="1"/>'
                f'<hp:cellSz width="{col_widths[c_idx]}" height="{row_h}"/>'
                '<hp:cellMargin left="510" right="510" top="141" bottom="141"/>'
                "</hp:tc>"
            )
        rows_xml.append(f"<hp:tr>{''.join(cells_xml)}</hp:tr>")

    return (
        f'<hp:tbl id="{tid}" zOrder="{tid}" numberingType="TABLE" textWrap="TOP_AND_BOTTOM" '
        f'textFlow="BOTH_SIDES" lock="0" dropcapstyle="None" pageBreak="CELL" repeatHeader="1" '
        f'rowCnt="{len(grid)}" colCnt="{len(col_widths)}" cellSpacing="0" borderFillIDRef="3" noAdjust="0">'
        f'<hp:sz width="{total_width}" widthRelTo="ABSOLUTE" height="{row_h * len(grid)}" heightRelTo="ABSOLUTE" protect="0"/>'
        '<hp:pos treatAsChar="0" affectLSpacing="0" flowWithText="1" allowOverlap="0" holdAnchorAndSO="0" '
        'vertRelTo="PARA" horzRelTo="COLUMN" vertAlign="TOP" horzAlign="LEFT" vertOffset="0" horzOffset="0"/>'
        '<hp:outMargin left="0" right="0" top="283" bottom="1134"/>'
        '<hp:inMargin left="510" right="510" top="141" bottom="141"/>'
        f"{''.join(rows_xml)}</hp:tbl>"
    )


def build_hwpx(title: str, blocks: list[dict[str, Any]], out_path: str | Path) -> Path:
    """정규화된 블록 목록을 표준 OWPML .hwpx 파일로 기록한다."""
    out = Path(out_path)
    mg_tb = int(16 * MM)
    mg_lr = int(14 * MM)
    content_w = PAGE_W - 2 * mg_lr

    body_xml: list[str] = []
    tid = 1
    first_prefix = _sec_pr_xml(mg_tb, mg_lr)

    for b in blocks:
        pre, first_prefix = first_prefix, ""
        btype = b["t"]
        if btype == "heading":
            lvl = int(b.get("level", 1))
            ch = 2 if lvl == 1 else 3
            pa = 1 if lvl == 1 else 2
            body_xml.append(_para_xml(pre + _run_xml(_run_text(b), ch), pa))
        elif btype == "para":
            runs_xml = "".join(_run_xml(str(r.get("v", "")), 6 if r.get("u") else 0) for r in _runs_of(b))
            body_xml.append(_para_xml(pre + runs_xml, 0))
        elif btype == "table":
            body_xml.append(_para_xml(pre + f'<hp:run charPrIDRef="0">{_table_xml(b, tid, content_w)}<hp:t/></hp:run>', 0))
            tid += 1

    if not body_xml:
        body_xml.append(_para_xml(first_prefix + _run_xml(title, 2), 1))

    preview_lines: list[str] = []
    for b in blocks:
        if b["t"] == "table":
            preview_lines.append("\r\n".join("".join(f"<{c}>" for c in row) for row in b["grid"]))
        else:
            preview_lines.append(_run_text(b))
    preview_txt = "\r\n".join(preview_lines)[:2000]

    pkg_ns = "http://www.hancom.co.kr/hwpml/2016/meta/pkg#"
    rdf_parts = "".join(
        f'<rdf:Description rdf:about=""><ns0:hasPart xmlns:ns0="{pkg_ns}" rdf:resource="{name}"/></rdf:Description>'
        f'<rdf:Description rdf:about="{name}"><rdf:type rdf:resource="{pkg_ns}{kind}"/></rdf:Description>'
        for name, kind in (("Contents/header.xml", "HeaderFile"), ("Contents/section0.xml", "SectionFile"))
    )

    with zipfile.ZipFile(out, "w") as zf:
        # 반드시 첫 엔트리 + 비압축(ZIP_STORED)
        _zput(zf, "mimetype", "application/hwp+zip", stored=True)
        _zput(
            zf,
            "version.xml",
            f'{XML_DECL}<hv:HCFVersion xmlns:hv="http://www.hancom.co.kr/hwpml/2011/version" '
            'tagetApplication="WORDPROCESSOR" major="5" minor="1" micro="0" buildNumber="1" '
            'os="1" xmlVersion="1.3" application="Sallim" appVersion="2.0"/>',
        )
        _zput(zf, "Contents/header.xml", _build_header_xml())
        _zput(zf, "Contents/section0.xml", f'{XML_DECL}<hs:sec {OWPML_NS}>{"".join(body_xml)}</hs:sec>')
        _zput(zf, "Preview/PrvText.txt", preview_txt)
        _zput(
            zf,
            "settings.xml",
            f'{XML_DECL}<ha:HWPApplicationSetting xmlns:ha="http://www.hancom.co.kr/hwpml/2011/app" '
            'xmlns:config="urn:oasis:names:tc:opendocument:xmlns:config:1.0">'
            '<ha:CaretPosition listIDRef="0" paraIDRef="0" pos="0"/></ha:HWPApplicationSetting>',
        )
        _zput(
            zf,
            "META-INF/container.rdf",
            f'{XML_DECL}<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">{rdf_parts}'
            f'<rdf:Description rdf:about=""><rdf:type rdf:resource="{pkg_ns}Document"/></rdf:Description></rdf:RDF>',
        )
        _zput(
            zf,
            "Contents/content.hpf",
            f'{XML_DECL}<opf:package {OWPML_NS} version="" unique-identifier="" id="">'
            f'<opf:metadata><opf:title>{_esc(title)}</opf:title><opf:language>ko</opf:language>'
            '<opf:meta name="creator" content="text">Sallim</opf:meta></opf:metadata>'
            '<opf:manifest>'
            '<opf:item id="header" href="Contents/header.xml" media-type="application/xml"/>'
            '<opf:item id="section0" href="Contents/section0.xml" media-type="application/xml"/>'
            '<opf:item id="settings" href="settings.xml" media-type="application/xml"/>'
            "</opf:manifest>"
            '<opf:spine><opf:itemref idref="header" linear="yes"/><opf:itemref idref="section0" linear="yes"/></opf:spine>'
            "</opf:package>",
        )
        _zput(
            zf,
            "META-INF/container.xml",
            f'{XML_DECL}<ocf:container xmlns:ocf="urn:oasis:names:tc:opendocument:xmlns:container" '
            'xmlns:hpf="http://www.hancom.co.kr/schema/2011/hpf"><ocf:rootfiles>'
            '<ocf:rootfile full-path="Contents/content.hpf" media-type="application/hwpml-package+xml"/>'
            '<ocf:rootfile full-path="Preview/PrvText.txt" media-type="text/plain"/>'
            '<ocf:rootfile full-path="META-INF/container.rdf" media-type="application/rdf+xml"/>'
            "</ocf:rootfiles></ocf:container>",
        )
        _zput(
            zf,
            "META-INF/manifest.xml",
            f'{XML_DECL}<odf:manifest xmlns:odf="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"/>',
        )
    return out
