"""7대 포맷 실파일 픽스처 생성기 (.hwp, .hwpx, .xlsx, .docx, .pdf, .png, .md).

- .hwp: 순수 파이썬으로 실제 HWP 5.0 OLE2 Compound File + raw deflate 압축 BodyText/Section0 +
  HWPTAG_PARA_TEXT(67) 레코드(인라인/확장 제어문자 포함)를 생성한다.
- .pdf / .png: macOS Swift CoreGraphics/CoreText 헬퍼로 실제 한국어 PDF 및 한국어 PNG 이미지를 렌더링한다.
"""

from __future__ import annotations

import struct
import zipfile
import zlib
from pathlib import Path

from sallim_os.native import native_render_fixture

OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
FREESECT = 0xFFFFFFFF
ENDOFCHAIN = 0xFFFFFFFE
FATSECT = 0xFFFFFFFD


def _pad(data: bytes, block: int = 512) -> bytes:
    rem = len(data) % block
    return data if rem == 0 else data + b"\x00" * (block - rem)


def _dir_entry(name: str, obj_type: int, left: int, right: int, child: int, start: int, size: int) -> bytes:
    encoded = name.encode("utf-16le") + b"\x00\x00"
    name_buf = encoded[:64].ljust(64, b"\x00")
    buf = bytearray(128)
    buf[0:64] = name_buf
    struct.pack_into("<H", buf, 64, min(64, len(encoded)))
    buf[66] = obj_type
    buf[67] = 1  # black node
    struct.pack_into("<iii", buf, 68, left, right, child)
    struct.pack_into("<I", buf, 116, start)
    struct.pack_into("<Q", buf, 120, size)
    return bytes(buf)


def build_real_hwp5_file(path: Path, paragraphs: list[str]) -> Path:
    """실제 HWP 5.0 바이너리 OLE2 복합 문서(.hwp)를 생성한다(압축 플래그 ON + 제어문자 포함)."""
    # 1. FileHeader (256 bytes, padded to 4096 so it lives in regular FAT, avoiding mini-stream ambiguity)
    fh = bytearray(4096)
    sig = b"HWP Document File"
    fh[0 : len(sig)] = sig
    struct.pack_into("<I", fh, 32, 0x05000300)  # version 5.0.3.0
    struct.pack_into("<I", fh, 36, 0x00000001)  # bit 0 = compressed
    file_header_bytes = bytes(fh)

    # 2. BodyText/Section0: HWPTAG_PARA_TEXT(tag=67) records with an inline tab(9) & extended control(11)
    rec_buf = bytearray()
    for idx, para in enumerate(paragraphs):
        units: list[int] = []
        if idx == 0:
            # 테스트용 확장 제어문자(0x000B + 7 dummy uint16) 삽입 — 파서가 정확히 8 uint16 건너뛰어야 함
            units.extend([11, 0x4142, 0x4344, 0, 0, 0, 0, 0])
        for ch in para:
            if ch == "\t":
                units.extend([9, 0, 0, 0, 0, 0, 0, 0])
            else:
                units.append(ord(ch))
        units.append(13)  # HWP para break
        payload = struct.pack(f"<{len(units)}H", *units)
        tag_id = 67
        level = 1
        if len(payload) < 0xFFF:
            hdr = (tag_id & 0x3FF) | ((level & 0x3FF) << 10) | ((len(payload) & 0xFFF) << 20)
            rec_buf.extend(struct.pack("<I", hdr))
        else:
            hdr = (tag_id & 0x3FF) | ((level & 0x3FF) << 10) | (0xFFF << 20)
            rec_buf.extend(struct.pack("<II", hdr, len(payload)))
        rec_buf.extend(payload)

    # raw deflate (wbits=-15)
    comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-15)
    sec0_compressed = comp.compress(bytes(rec_buf)) + comp.flush()
    # Keep actual compressed length; pad stream storage to >= 4096 bytes for regular FAT storage
    sec0_actual_len = len(sec0_compressed)
    sec0_padded = sec0_compressed.ljust(max(4096, ((sec0_actual_len + 511) // 512) * 512), b"\x00")

    # Sector allocation:
    # 0: FAT sector
    # 1: Directory sector
    # 2..9: FileHeader (8 sectors = 4096 bytes)
    # 10..: Section0
    fh_secs = len(file_header_bytes) // 512
    sec0_secs = len(sec0_padded) // 512

    fh_start = 2
    sec0_start = fh_start + fh_secs

    fat = [FREESECT] * 128
    fat[0] = FATSECT
    fat[1] = ENDOFCHAIN
    for s in range(fh_start, fh_start + fh_secs - 1):
        fat[s] = s + 1
    fat[fh_start + fh_secs - 1] = ENDOFCHAIN
    for s in range(sec0_start, sec0_start + sec0_secs - 1):
        fat[s] = s + 1
    fat[sec0_start + sec0_secs - 1] = ENDOFCHAIN

    # Directory entries:
    # 0: Root Entry (child=1)
    # 1: FileHeader (type=2, right=2)
    # 2: BodyText (type=1, child=3)
    # 3: Section0 (type=2)
    dir_bytes = (
        _dir_entry("Root Entry", 5, -1, -1, 1, ENDOFCHAIN, 0)
        + _dir_entry("FileHeader", 2, -1, 2, -1, fh_start, len(file_header_bytes))
        + _dir_entry("BodyText", 1, -1, -1, 3, 0, 0)
        + _dir_entry("Section0", 2, -1, -1, -1, sec0_start, sec0_actual_len)
    )
    dir_sector = _pad(dir_bytes, 512)
    fat_sector = struct.pack("<128I", *fat)

    header = bytearray(512)
    header[0:8] = OLE2_MAGIC
    struct.pack_into("<HHHH", header, 24, 0x003E, 0x0003, 0xFFFE, 9)  # minor, major, byte order, sector shift 512
    struct.pack_into("<H", header, 32, 6)  # mini sector shift 64
    struct.pack_into("<I", header, 44, 1)  # num FAT sectors
    struct.pack_into("<I", header, 48, 1)  # first dir sector = 1
    struct.pack_into("<I", header, 56, 4096)  # mini stream cutoff
    struct.pack_into("<I", header, 60, ENDOFCHAIN)  # first minifat
    struct.pack_into("<I", header, 64, 0)  # num minifat
    struct.pack_into("<I", header, 68, ENDOFCHAIN)  # first difat
    struct.pack_into("<I", header, 72, 0)  # num difat
    difat = [FREESECT] * 109
    difat[0] = 0  # FAT is at sector 0
    struct.pack_into("<109I", header, 76, *difat)

    path.write_bytes(bytes(header) + fat_sector + dir_sector + file_header_bytes + sec0_padded)
    return path


def build_real_hwpx_file(path: Path, paragraphs: list[str]) -> Path:
    body = "".join(
        f"<hp:p><hp:run><hp:t>{p}</hp:t></hp:run></hp:p>"
        for p in paragraphs
    )
    sec_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<hs:sec xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section" '
        'xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph">'
        f"{body}</hs:sec>"
    )
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("mimetype", "application/hwp+zip")
        zf.writestr("Contents/section0.xml", sec_xml)
    return path


def build_real_xlsx_file(
    path: Path,
    *,
    class_name: str = "복자여고2 토요반",
    class_time: str = "토요일 14:00",
    classroom: str = "301호",
    unit_fee: int = 80000,
    sessions: int = 4,
    extra_rows: list[tuple[str, str, str]] | None = None,
) -> Path:
    total = unit_fee * sessions
    strings = [
        "반이름",
        "수업시각",
        "강의실",
        "비고",
        class_name,
        class_time,
        classroom,
        "빈칸추론과 순서삽입 집중",
        "항목",
        "회당단가",
        "수업료합계",
        "토요반 정산",
        "교재비 정산",
    ]
    if extra_rows:
        for r in extra_rows:
            for cell in r:
                if cell not in strings:
                    strings.append(cell)
    s_idx = {s: i for i, s in enumerate(strings)}

    sst = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="{len(strings)}" uniqueCount="{len(strings)}">'
        + "".join(f"<si><t>{s}</t></si>" for s in strings)
        + "</sst>"
    )
    wb = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<sheets>"
        '<sheet name="시간표" sheetId="1" r:id="rId1"/>'
        '<sheet name="정산" sheetId="2" r:id="rId2"/>'
        "</sheets></workbook>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
        "</Relationships>"
    )
    extra_xml = ""
    if extra_rows:
        for row_no, (c1, c2, c3) in enumerate(extra_rows, 3):
            extra_xml += (
                f'<row r="{row_no}">'
                f'<c r="A{row_no}" t="s"><v>{s_idx[c1]}</v></c>'
                f'<c r="B{row_no}" t="s"><v>{s_idx[c2]}</v></c>'
                f'<c r="C{row_no}" t="s"><v>{s_idx[c3]}</v></c>'
                "</row>"
            )

    sheet1 = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        f'<row r="1"><c r="A1" t="s"><v>{s_idx["반이름"]}</v></c><c r="B1" t="s"><v>{s_idx["수업시각"]}</v></c><c r="C1" t="s"><v>{s_idx["강의실"]}</v></c><c r="D1" t="s"><v>{s_idx["비고"]}</v></c></row>'
        f'<row r="2"><c r="A2" t="s"><v>{s_idx[class_name]}</v></c><c r="B2" t="s"><v>{s_idx[class_time]}</v></c><c r="C2" t="s"><v>{s_idx[classroom]}</v></c><c r="D2" t="s"><v>{s_idx["빈칸추론과 순서삽입 집중"]}</v></c></row>'
        f"{extra_xml}"
        "</sheetData></worksheet>"
    )
    sheet2 = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        f'<row r="1"><c r="A1" t="s"><v>{s_idx["항목"]}</v></c><c r="B1" t="s"><v>{s_idx["회당단가"]}</v></c><c r="C1" t="s"><v>{s_idx["수업료합계"]}</v></c></row>'
        f'<row r="2"><c r="A2" t="s"><v>{s_idx["토요반 정산"]}</v></c><c r="B2"><v>{unit_fee}</v></c><c r="C2"><f>B2*{sessions}</f><v>{total}</v></c></row>'
        f'<row r="3"><c r="A3" t="s"><v>{s_idx["교재비 정산"]}</v></c><c r="B3"><v>18000</v></c><c r="C3"><f>B3*1</f><v>18000</v></c></row>'
        "</sheetData></worksheet>"
    )
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", wb)
        zf.writestr("xl/_rels/workbook.xml.rels", rels)
        zf.writestr("xl/sharedStrings.xml", sst)
        zf.writestr("xl/worksheets/sheet1.xml", sheet1)
        zf.writestr("xl/worksheets/sheet2.xml", sheet2)
    return path


def build_real_docx_file(path: Path, paragraphs: list[str]) -> Path:
    body = "".join(f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in paragraphs)
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{body}</w:body></w:document>"
    )
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", doc_xml)
    return path


def build_seven_format_corpus(root_dir: Path) -> dict[str, Path]:
    """7대 포맷 실파일 코퍼스를 지정 폴더에 생성하고 경로 딕셔너리를 반환한다."""
    root_dir.mkdir(parents=True, exist_ok=True)

    hwp_path = build_real_hwp5_file(
        root_dir / "복자여고2_기출분석.hwp",
        [
            "복자여고2 1학기 중간고사 영어 기출 분석 보고서",
            "빈칸 추론 문항과 순서삽입 유형의 배점이 총 42점으로 가장 높았다.",
            "서술형 영작은 조건에 맞는 관계대명사와 분사구문 활용이 핵심이다.",
            "학생별 오답노트와 단어시험 결과를 매주 금요일 학부모께 발송한다.",
            "천안 지역 내신 대비 특강 일정은 별도 공지문에서 확인한다.",
        ],
    )

    hwpx_path = build_real_hwpx_file(
        root_dir / "가정통신문_휴관안내.hwpx",
        [
            "학부모님 안녕하십니까. 1월 둘째 주 학원 휴관 및 보강 안내문입니다.",
            "설 연휴 기간에는 정상 휴관하며 보강 수업은 일요일 오전 10시에 진행합니다.",
            "교재 주문과 모의고사 응시료 정산은 월말 영수증으로 일괄 처리됩니다.",
            "출결 확인 및 지각 알림은 보호자 확인 연락처로만 전달됩니다.",
        ],
    )

    xlsx_path = build_real_xlsx_file(
        root_dir / "토요반_시간표_정산표.xlsx",
        class_name="복자여고2 토요반",
        class_time="토요일 14:00",
        classroom="301호",
        unit_fee=80000,
        sessions=4,
        extra_rows=[
            ("천안고1 심화반", "일요일 16:00", "205호"),
            ("수능 독해반", "수요일 19:00", "402호"),
        ],
    )

    docx_path = build_real_docx_file(
        root_dir / "생활_보험_병원기록.docx",
        [
            "실손 보험 청구 서류 목록: 진료비 세부내역서, 약제비 영수증, 진단서 사본.",
            "서울아산병원 내과 정기 검진 예약은 다음 달 12일 오전 9시 30분이다.",
            "자동차 보험 갱신 만기일은 5월 20일이며 특약 할인 비교표가 필요하다.",
            "치과 스케일링 및 건강검진 결과표는 연말정산 의료비 공제에 사용한다.",
            "어머니 생신 가족 모임 식당 후보: 솔밭한정식, 들꽃마루, 남산가든.",
        ],
    )

    pdf_path = root_dir / "수능어법_핵심정리.pdf"
    png_path = root_dir / "영수증_처방전_스캔.png"
    res = native_render_fixture(
        pdf_path,
        png_path,
        {
            "pdf_pages": [
                "제1쪽 수능 어법과 어휘 핵심 정리\n관계대명사 what과 접속사 that의 구별\n동사의 수일치와 도치 구문은 기출 최다 빈출이다.\n독해 지문의 주제와 요지를 먼저 파악해야 빈칸을 맞힌다.",
                "제2쪽 모의고사 풀이 시간 배분 전략\n듣기 평가 중 도표와 일치불일치 문항을 선처리한다.\n장문 독해와 무관한 문장 고르기는 5분 이내에 마무리한다.\n최종 마킹 검산 시간을 반드시 3분 확보한다.",
            ],
            "png_text": (
                "약국 영수증 및 처방전 안내\n"
                "방문 병원: 한빛내과의원\n"
                "조제 일자: 2026년 12월 20일\n"
                "본인부담금: 14500원\n"
                "실손보험 청구용 영수증 보관 필수\n"
                "혈압약 아침 식후 30분 복용"
            ),
        },
    )
    if not res.get("ok"):
        raise RuntimeError(f"Failed to render PDF/PNG fixtures: {res}")

    md_path = root_dir / "살림_메모_체크리스트.md"
    md_path.write_text(
        "# 이번 주 살림 체크리스트\n\n"
        "- 아파트 관리비 182,000원 자동이체 잔액 확인\n"
        "- 토요반 단어시험지 인쇄 및 어휘 테스트 채점표 준비\n"
        "- 부교재 워크북 제본 발주 및 표지 시안 검토\n"
        "- 전기요금 고지서와 통신비 내역서 월간 가계부 반영\n"
        "- 도서관 대출 도서 반납 기한 연장 신청\n",
        encoding="utf-8",
    )

    return {
        "hwp": hwp_path,
        "hwpx": hwpx_path,
        "xlsx": xlsx_path,
        "docx": docx_path,
        "pdf": pdf_path,
        "png": png_path,
        "md": md_path,
    }
