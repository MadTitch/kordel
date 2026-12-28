"""문서 구조 파서 공통 데이터 모델 및 문항 번호 감지기."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field


def normalize_nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text).replace("\u2060", "")


@dataclass
class ParsedBlock:
    ord: int
    kind: str
    anchor: str
    text: str
    question_no: str | None = None
    table_idx: int | None = None
    row_idx: int | None = None
    fact_key: str | None = None
    fact_val: str | None = None


@dataclass
class ParsedTable:
    name: str
    rows_count: int
    cols_count: int
    header_row: int | None
    header_by: str | None
    columns: list[str]
    grid: list[list[str]]
    rownos: list[int] = field(default_factory=list)


@dataclass
class ParseResult:
    blocks: list[ParsedBlock] = field(default_factory=list)
    tables: list[ParsedTable] = field(default_factory=list)
    ingest_status: str = "indexed"
    ingest_note: str = ""


QUESTION_KINDS = "서답형|서술형|단답형|논술형|주관식|영작형"
QUESTION_HEAD_RE = re.compile(
    rf"^\s*(?:<u>)?\s*(\d{{1,2}})\s*[.)．]\s?|^\s*[\[【(<]?\s*({QUESTION_KINDS})(?:\s*\([^)]*\))?\s*(\d{{1,2}})"
)
QUESTION_RANGE_RE = re.compile(r"^\s*[\[【(<]\s*(\d{1,2})\s*[~∼～-]\s*(\d{1,2})\s*[\]】)>]")
QUESTION_STEM_RE = re.compile(
    r"[\[(]\s*\d+(?:\.\d+)?\s*점\s*[\])]|[?？]\s*$|(?:고르|쓰|하|답)시오|것은|고르면"
)


def number_questions(blocks: list[ParsedBlock]) -> None:
    """시험지 문항 번호(1., 2., [서술형 1], [1~3] 등)를 자동 감지해 question_no를 부여한다.

    배점·발문 단서가 3개 이상이면 조건 목록('1. 13개의 단어로…')을 문항 머리로 오인하지 않는다.
    """
    candidates = [
        (blk, QUESTION_HEAD_RE.match(blk.text))
        for blk in blocks
        if blk.kind in ("para", "box", "hwp_para", "hwpx_para", "pdf_page")
    ]
    strong = [bool(m and m.group(1) and QUESTION_STEM_RE.search(blk.text)) for blk, m in candidates]
    use_strong = sum(strong) >= 3

    cur_q: str | None = None
    last_num = 0
    cand_idx = -1

    for blk in blocks:
        if blk.kind in ("para", "box", "hwp_para", "hwpx_para", "pdf_page"):
            cand_idx += 1
            m = candidates[cand_idx][1]
            rm = QUESTION_RANGE_RE.match(blk.text)
            if rm and int(rm.group(1)) < int(rm.group(2)) <= int(rm.group(1)) + 6:
                cur_q = f"{int(rm.group(1))}~{int(rm.group(2))}"
            elif m and m.group(2):
                cur_q = f"{m.group(2)} {int(m.group(3))}"
            elif m and m.group(1):
                num_val = int(m.group(1))
                is_para = blk.kind in ("para", "hwp_para", "hwpx_para", "pdf_page")
                if use_strong:
                    if strong[cand_idx] and (0 < num_val - last_num <= 3 or num_val == 1):
                        last_num = num_val
                        cur_q = str(last_num)
                else:
                    if is_para and num_val == last_num + 1:
                        last_num = num_val
                        cur_q = str(last_num)
        # 미주(endnote)나 머리말/꼬리말(aside)은 본문 문항에 묶지 않음
        if blk.kind not in ("endnote", "aside"):
            blk.question_no = cur_q


def q_match(q: str | None, want: str) -> bool:
    """문항 번호 질의 매칭 ('12'가 '11~13' 범위 문항에도 일치)."""
    if not q:
        return False
    w = want.strip()
    if q == w:
        return True
    if "~" in q and w.isdigit():
        parts = q.split("~", 1)
        if parts[0].isdigit() and parts[1].isdigit():
            return int(parts[0]) <= int(w) <= int(parts[1])
    # '서술형1' vs '서술형 1' 공백 정규화 일치
    return re.sub(r"\s+", "", q) == re.sub(r"\s+", "", w)
