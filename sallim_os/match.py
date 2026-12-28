"""표현·어휘 대량 교차 대조 엔진 (sallim_match).

교재 엑셀의 한 열(예: 1,080개 표현) 전체를 대상 시험지·문제지 문서들과 단 1회 호출로 고속 대조한다.
활용형(불규칙 동사 포함), 끼움말(부사 등), 빈자리(~, A, B, sb, sth)까지 정규식으로 정밀 매칭하고,
더 긴 표현에 완전히 포함되는 짧은 표현(in place ⊂ in place of)은 자동으로 걸러낸다.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .errors import DomainRefusal
from .ledger import Ledger
from .search import build_doc_handles, normalize_nfc, resolve_doc_filter, resolve_single_doc

IRREGULAR_VERBS: dict[str, str] = {
    "be": "be|am|is|are|was|were|been|being",
    "have": "have|has|had|having",
    "do": "do|does|did|done|doing",
    "go": "go|goes|went|gone|going",
    "take": "take|takes|took|taken|taking",
    "make": "make|makes|made|making",
    "come": "come|comes|came|coming",
    "get": "get|gets|got|gotten|getting",
    "give": "give|gives|gave|given|giving",
    "lead": "lead|leads|led|leading",
    "keep": "keep|keeps|kept|keeping",
    "hold": "hold|holds|held|holding",
    "bring": "bring|brings|brought|bringing",
    "think": "think|thinks|thought|thinking",
    "find": "find|finds|found|finding",
    "leave": "leave|leaves|left|leaving",
    "lose": "lose|loses|lost|losing",
    "pay": "pay|pays|paid|paying",
    "put": "put|puts|putting",
    "set": "set|sets|setting",
    "cut": "cut|cuts|cutting",
    "let": "let|lets|letting",
    "run": "run|runs|ran|running",
    "fall": "fall|falls|fell|fallen|falling",
    "stand": "stand|stands|stood|standing",
    "break": "break|breaks|broke|broken|breaking",
    "build": "build|builds|built|building",
    "see": "see|sees|saw|seen|seeing",
    "know": "know|knows|knew|known|knowing",
    "grow": "grow|grows|grew|grown|growing",
    "draw": "draw|draws|drew|drawn|drawing",
    "throw": "throw|throws|threw|thrown|throwing",
    "feel": "feel|feels|felt|feeling",
    "deal": "deal|deals|dealt|dealing",
    "send": "send|sends|sent|sending",
    "spend": "spend|spends|spent|spending",
    "tell": "tell|tells|told|telling",
    "speak": "speak|speaks|spoke|spoken|speaking",
    "catch": "catch|catches|caught|catching",
    "lie": "lie|lies|lay|lain|lying",
    "rise": "rise|rises|rose|risen|rising",
    "wear": "wear|wears|wore|worn|wearing",
    "bear": "bear|bears|bore|born|borne|bearing",
    "hang": "hang|hangs|hung|hanging",
    "stick": "stick|sticks|stuck|sticking",
    "strike": "strike|strikes|struck|striking",
    "write": "write|writes|wrote|written|writing",
    "meet": "meet|meets|met|meeting",
    "sell": "sell|sells|sold|selling",
    "shake": "shake|shakes|shook|shaken|shaking",
    "begin": "begin|begins|began|begun|beginning",
    "choose": "choose|chooses|chose|chosen|choosing",
    "mean": "mean|means|meant|meaning",
    "say": "say|says|said|saying",
    "sit": "sit|sits|sat|sitting",
    "win": "win|wins|won|winning",
    "blow": "blow|blows|blew|blown|blowing",
    "buy": "buy|buys|bought|buying",
    "read": "read|reads|reading",
    "show": "show|shows|showed|shown|showing",
    "lay": "lay|lays|laid|laying",
    "bind": "bind|binds|bound|binding",
    "seek": "seek|seeks|sought|seeking",
}


def inflect_word(word: str) -> str:
    if word in IRREGULAR_VERBS:
        return f"(?:{IRREGULAR_VERBS[word]})"
    if word in ("one's", "your", "his", "their"):
        return r"(?:one's|my|your|his|her|its|our|their|[A-Za-z]+'s)"
    if word == "oneself":
        return r"(?:oneself|myself|yourself|himself|herself|itself|ourselves|yourselves|themselves)"
    if len(word) < 3 or not word.isalpha():
        return re.escape(word)
    base = re.escape(word)
    stem = re.escape(word[:-1])
    if word.endswith("e"):
        return f"(?:{base}(?:s|d)?|{stem}ing)"
    if word.endswith("y") and word[-2] not in "aeiou":
        return f"(?:{base}(?:ing)?|{stem}(?:ies|ied))"
    last = re.escape(word[-1])
    return f"(?:{base}(?:s|es|ed|ing|{last}ed|{last}ing)?)"


def compile_expression_pattern(expr: str) -> re.Pattern[str] | None:
    """영어 표현/숙어 문자열을 활용형·끼움말·빈자리 대응 정규식으로 컴파일한다."""
    s = normalize_nfc(expr).strip()
    if not s:
        return None
    if re.search(r"비교급|형용사|기간|명사|동사원형|최상급", s):
        return None
    # 한국어 단어가 포함된 일반 텍스트면 그대로 리터럴 매칭
    if re.search(r"[가-힣]", s) and not re.search(r"[A-Za-z]{2,}", s):
        return re.compile(re.escape(s), re.IGNORECASE)

    raw = re.sub(r"\([^)]*\)", " ", s).replace("’", "'")
    alts: list[str] = []
    for alt in re.split(r"\s*[/,]\s*", raw):
        words_raw = alt.split()
        words = [
            "~" if re.fullmatch(r"[AB]|~|sth|sb|V|[가-힣+]+|\.\.\.|…", w) else w.lower()
            for w in words_raw
        ]
        while words and words[0] == "~":
            words.pop(0)
        while words and words[-1] == "~":
            words.pop()
        if len(words) > 1 and words[-1] == "do":
            words.pop()
        if not words:
            continue

        out_parts: list[str] = []
        for idx, tok in enumerate(words):
            if tok == "~":
                min_gap = 0 if words[0] in ("have", "bear", "keep") else 1
                out_parts.append(r"(?:[A-Za-z'’\-]+,?\s+){%d,8}?" % min_gap)
            elif tok == "be" and idx == 0 and len(words) >= 3:
                out_parts.append(
                    r"(?:(?:be|am|is|are|was|were|been|being)\s+(?:[a-z]+ly\s+|more\s+|less\s+|always\s+|often\s+|not\s+|quite\s+){0,2})?"
                )
            else:
                piece = inflect_word(tok)
                if idx + 1 < len(words):
                    piece += r",?\s+(?:(?:vast|very|great|heavily|[a-z]+ly)\s+)?"
                out_parts.append(piece)
        alts.append("".join(out_parts))

    if not alts:
        return None
    # 낱말 경계는 \w 대신 [A-Za-z'’] 사용 (①~⑤가 \w에 걸리는 문제 회피)
    return re.compile(r"(?<![A-Za-z'’])(?:" + "|".join(alts) + r")(?![A-Za-z'’])", re.IGNORECASE)


def match_expressions(
    rows: list[tuple[int, str]],
    passages: list[tuple[dict[str, Any], str]],
) -> tuple[list[dict[str, Any]], list[str]]:
    """rows=[(row_no, expr)], passages=[(meta, text)] → (hits, unparsed)."""
    compiled: list[tuple[int, str, re.Pattern[str]]] = []
    unparsed: list[str] = []
    for row_no, expr in rows:
        pat = compile_expression_pattern(expr)
        if pat is None:
            unparsed.append(expr)
        else:
            compiled.append((row_no, expr, pat))

    hits: list[dict[str, Any]] = []
    for meta, text in passages:
        found: list[tuple[int, int, int, str]] = []
        for row_no, expr, pat in compiled:
            for m in pat.finditer(text):
                found.append((m.start(), m.end(), row_no, expr))
        found.sort(key=lambda x: (x[0], -x[1]))
        for s, e, row_no, expr in found:
            # 더 긴 표현에 완전히 포함되는 짧은 표현 제거
            subsumed = any(
                s2 <= s
                and e <= e2
                and (e2 - s2) > (e - s)
                and r2 != row_no
                and len(expr2) > len(expr)
                and "~" not in expr2
                and " A" not in expr2
                for s2, e2, r2, expr2 in found
            )
            if subsumed:
                continue
            quote = re.sub(r"\s+", " ", text[max(0, s - 20) : e + 24]).strip()
            hits.append(
                {
                    "row": row_no,
                    "term": expr,
                    "matched": text[s:e],
                    "quote": quote,
                    **meta,
                }
            )
    return hits, unparsed


def resolve_table(
    ledger: Ledger,
    table_spec: str,
    *,
    matter_id: str | None = None,
) -> dict[str, Any]:
    """'T1' 또는 'D1!표현' 표 지정자를 doc_table 레코드로 찾는다."""
    spec = table_spec.strip()
    blob_to_handle, _ = build_doc_handles(ledger, matter_id=matter_id, include_locked=False)

    with ledger.connect() as conn:
        if re.fullmatch(r"T\d+", spec, re.IGNORECASE):
            tid = int(spec[1:])
            row = conn.execute(
                """
                SELECT dt.*, bl.path AS file_path
                FROM doc_table dt
                JOIN blob bl ON bl.id = dt.blob_id
                JOIN matter m ON m.id = dt.matter_id
                WHERE dt.id = ? AND m.locked = 0 AND (? IS NULL OR dt.matter_id = ?)
                """,
                (tid, matter_id, matter_id),
            ).fetchone()
            if row is None:
                raise DomainRefusal("NO_SUCH_TABLE", f"표를 찾을 수 없습니다: {table_spec}")
            d = dict(row)
            d["doc"] = blob_to_handle.get(d["blob_id"], d["blob_id"])
            return d

        if "!" in spec:
            doc_part, sheet_part = spec.split("!", 1)
            doc_rec = resolve_single_doc(ledger, doc_part, matter_id=matter_id, include_locked=False)
            blobs = {doc_rec["id"]}
            sheet_norm = normalize_nfc(sheet_part).strip()
            for bid in blobs:
                row = conn.execute(
                    """
                    SELECT dt.*, bl.path AS file_path
                    FROM doc_table dt
                    JOIN blob bl ON bl.id = dt.blob_id
                    JOIN matter m ON m.id = dt.matter_id
                    WHERE dt.blob_id = ? AND dt.name = ? AND m.locked = 0
                    """,
                    (bid, sheet_norm),
                ).fetchone()
                if row is not None:
                    d = dict(row)
                    d["doc"] = blob_to_handle.get(d["blob_id"], d["blob_id"])
                    return d
            # 시트 이름 오타 시 가용 시트 목록 안내
            avail = conn.execute(
                f"SELECT name FROM doc_table WHERE blob_id IN ({','.join('?' * len(blobs))})",
                tuple(blobs),
            ).fetchall()
            raise DomainRefusal(
                "NO_SUCH_TABLE",
                f"표/시트를 찾을 수 없습니다: {sheet_part}",
                context={"asked": sheet_part, "have": [r["name"] for r in avail]},
            )

        # 이름만으로 검색
        row = conn.execute(
            """
            SELECT dt.*, bl.path AS file_path
            FROM doc_table dt
            JOIN blob bl ON bl.id = dt.blob_id
            JOIN matter m ON m.id = dt.matter_id
            WHERE dt.name = ? AND m.locked = 0 AND (? IS NULL OR dt.matter_id = ?)
            LIMIT 1
            """,
            (normalize_nfc(spec), matter_id, matter_id),
        ).fetchone()
        if row is None:
            raise DomainRefusal("NO_SUCH_TABLE", f"표를 찾을 수 없습니다: {table_spec}")
        d = dict(row)
        d["doc"] = blob_to_handle.get(d["blob_id"], d["blob_id"])
        return d


def match_table_column_against_docs(
    ledger: Ledger,
    left: str,
    right: str | list[str],
    *,
    matter_id: str | None = None,
    limit: int = 200,
) -> dict[str, Any]:
    """sallim_match 본체: left='D1!표현!표현' 또는 'T1!표현' 열 전체를 right 문서들과 단 1회 대조."""
    parts = left.split("!")
    if len(parts) == 3:
        table_spec = f"{parts[0]}!{parts[1]}"
        col_name = normalize_nfc(parts[2]).strip()
    elif len(parts) == 2:
        table_spec = parts[0]
        col_name = normalize_nfc(parts[1]).strip()
    else:
        raise DomainRefusal("INVALID_ARGUMENT", "left는 'D1!시트!열' 또는 'T1!열' 형식이어야 합니다.")

    tbl = resolve_table(ledger, table_spec, matter_id=matter_id)
    columns: list[str] = json.loads(tbl["columns_json"])
    grid: list[list[str]] = json.loads(tbl["grid_json"])
    rownos: list[int] = json.loads(tbl["rownos_json"]) or list(range(1, len(grid) + 1))
    header_row: int | None = tbl["header_row"]

    if col_name not in columns:
        raise DomainRefusal(
            "NO_SUCH_COLUMN",
            f"표 '{tbl['name']}'에 '{col_name}' 열이 없습니다.",
            context={"asked": [col_name], "have": columns},
        )
    col_idx = columns.index(col_name)

    term_rows: list[tuple[int, str]] = []
    for i, row in enumerate(grid):
        if header_row is not None and i <= header_row:
            continue
        if col_idx < len(row) and row[col_idx].strip():
            rno = rownos[i] if i < len(rownos) else (i + 1)
            term_rows.append((rno, row[col_idx].strip()))

    target_blobs = resolve_doc_filter(ledger, right, matter_id=matter_id, include_locked=False)
    if not target_blobs:
        raise DomainRefusal("NO_SUCH_DOC", f"대조 대상 문서를 찾을 수 없습니다: {right}")

    blob_to_handle, _ = build_doc_handles(ledger, matter_id=matter_id, include_locked=False)
    passages: list[tuple[dict[str, Any], str]] = []
    with ledger.connect() as conn:
        qmarks = ",".join("?" * len(target_blobs))
        rows = conn.execute(
            f"""
            SELECT b.id, b.blob_id, b.anchor, b.question_no, b.text, bl.path AS file_path
            FROM block b
            JOIN blob bl ON bl.id = b.blob_id
            WHERE b.blob_id IN ({qmarks}) AND b.kind NOT IN ('xlsx_cell', 'aside')
            ORDER BY b.blob_id ASC, b.ord ASC
            """,
            tuple(sorted(target_blobs)),
        ).fetchall()
        for r in rows:
            passages.append(
                (
                    {
                        "doc": blob_to_handle.get(r["blob_id"], r["blob_id"]),
                        "file_name": Path(r["file_path"]).name,
                        "block_id": r["id"],
                        "anchor": r["anchor"],
                        "q": r["question_no"],
                    },
                    r["text"],
                )
            )

    hits, unparsed = match_expressions(term_rows, passages)
    matched_terms = sorted({h["term"] for h in hits})
    return {
        "ok": True,
        "left": left,
        "table": f"T{tbl['id']} ({tbl['doc']}!{tbl['name']})",
        "total_terms": len(term_rows),
        "matched_terms_count": len(matched_terms),
        "unparsed_count": len(unparsed),
        "unparsed": unparsed[:20],
        "total_hits": len(hits),
        "hits": hits[: max(1, int(limit))],
    }
