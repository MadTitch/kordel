"""한국어 NFC 2-gram + FTS5 검색 엔진 (Stage 2).

특징:
  - Unicode NFC 정규화 후 어절 + 음절 2-gram을 FTS5에 색인
  - 한국어 조사 결합형("보험을", "시간표가", "수업료는", "복자여고2") 50ms 이내 정밀 검색
  - match 등급 정직 보고: exact | all_words | partial | none (없는 것을 억지로 끼워 넣지 않음!)
  - 문서 핸들(D1, D2…), 문항 번호(q), 표 이름, 원본 변경 경고(source_changed), docs/kinds/context 필터 지원
  - 잠긴 건(locked=1)과 제외 목록(exclude)은 검색 결과에서 완전 차단
"""

from __future__ import annotations

import os
import re
import time
import unicodedata
from pathlib import Path
from typing import Any

from .errors import DomainRefusal
from .ledger import Ledger

TOKEN_RUN_RE = re.compile(r"[가-힣A-Za-z0-9]+")

KO_PARTICLES = (
    "에서는", "에서도", "으로의", "으로는", "으로도", "에게는", "한테는", "까지는", "부터는",
    "에서", "으로", "에게", "한테", "까지", "부터", "보다", "처럼", "같이", "이랑", "하고",
    "이나", "라도", "마저", "조차", "밖에", "은", "는", "이", "가", "을", "를", "의", "에",
    "로", "과", "와", "도", "만", "께", "야", "아",
)

# 사용자 친화적 kind 별칭 매핑
KIND_GROUPS: dict[str, set[str]] = {
    "para": {"para", "hwp_para", "hwpx_para", "docx_para", "pdf_page", "pdf_ocr", "text_line", "image_ocr", "image_ocr_full"},
    "table": {"table", "row", "head", "csv_row", "xlsx_row", "xlsx_cell"},
    "row": {"row", "csv_row", "xlsx_row"},
    "head": {"head"},
    "box": {"box"},
    "note": {"endnote", "note"},
    "endnote": {"endnote", "note"},
    "aside": {"aside"},
}


def normalize_nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text)


def strip_korean_particle(token: str) -> str:
    tok = normalize_nfc(token).strip()
    if len(tok) <= 2:
        return tok
    for p in KO_PARTICLES:
        if tok.endswith(p) and len(tok) - len(p) >= 2:
            stem = tok[: -len(p)]
            if re.search(r"[가-힣]", stem):
                return stem
    return tok


def extract_bigrams(run: str) -> list[str]:
    low = run.lower()
    if len(low) < 2:
        return [low] if low else []
    return [low[i : i + 2] for i in range(len(low) - 1)]


def build_index_tokens(text: str) -> str:
    """FTS5에 색인할 한국어 NFC 어절 + 2-gram 토큰 문자열을 만든다."""
    nfc = normalize_nfc(text)
    seen: list[str] = []
    seen_set: set[str] = set()
    for match in TOKEN_RUN_RE.finditer(nfc):
        raw = match.group(0).lower()
        for piece in (raw, strip_korean_particle(raw)):
            if piece and piece not in seen_set:
                seen_set.add(piece)
                seen.append(piece)
        for sub in re.findall(r"[가-힣]+|[a-z]+|[0-9]+", raw):
            if sub not in seen_set:
                seen_set.add(sub)
                seen.append(sub)
            for bg in extract_bigrams(sub):
                if bg not in seen_set:
                    seen_set.add(bg)
                    seen.append(bg)
        for bg in extract_bigrams(raw):
            if bg not in seen_set:
                seen_set.add(bg)
                seen.append(bg)
    return " ".join(seen)


def _query_terms(query: str) -> tuple[list[str], list[str], list[str]]:
    nfc = normalize_nfc(query).strip()
    runs = [m.group(0).lower() for m in TOKEN_RUN_RE.finditer(nfc)]
    stems: list[str] = []
    must_bigrams: list[str] = []
    all_bigrams: list[str] = []

    for r in runs:
        stem = strip_korean_particle(r)
        stems.append(stem)
        hangul_parts = re.findall(r"[가-힣]+", stem)
        if hangul_parts:
            for hp in hangul_parts:
                bgs = extract_bigrams(hp)
                must_bigrams.extend(bgs)
                all_bigrams.extend(bgs)
        else:
            bgs = extract_bigrams(stem)
            must_bigrams.extend(bgs)
            all_bigrams.extend(bgs)
        for bg in extract_bigrams(r):
            if bg not in all_bigrams:
                all_bigrams.append(bg)

    return runs, stems, list(dict.fromkeys(must_bigrams or all_bigrams))


def _fts_quote(tok: str) -> str:
    return '"' + tok.replace('"', '""') + '"'


def build_doc_handles(ledger: Ledger, *, matter_id: str | None = None, include_locked: bool = False) -> tuple[dict[str, str], dict[str, dict[str, Any]]]:
    """열린 문서(blob)에 장부 전체 불변 단일 핸들(D1, D2… = blob.rowid)을 부여한다.

    건 필터(matter_id) 유무나 타 건 잠금 여부와 무관하게 한 문서의 D 번호는 영구 불변이다.
    반환: (blob_id -> 'D<rowid>', handle -> blob_row_dict)
    """
    with ledger.connect() as conn:
        rows = conn.execute(
            """
            SELECT bl.rowid AS doc_seq, bl.*
            FROM blob bl
            JOIN matter m ON m.id = bl.matter_id
            WHERE (? = 1 OR m.locked = 0)
              AND (? IS NULL OR bl.matter_id = ?)
            ORDER BY bl.rowid ASC
            """,
            (int(include_locked), matter_id, matter_id),
        ).fetchall()
    blob_to_handle: dict[str, str] = {}
    handle_to_blob: dict[str, dict[str, Any]] = {}
    for r in rows:
        handle = f"D{int(r['doc_seq'])}"
        d = dict(r)
        d.pop("doc_seq", None)
        d["doc"] = handle
        blob_to_handle[r["id"]] = handle
        handle_to_blob[handle] = d
    return blob_to_handle, handle_to_blob


def resolve_single_doc(
    ledger: Ledger,
    doc_spec: str,
    *,
    matter_id: str | None = None,
    include_locked: bool = False,
) -> dict[str, Any]:
    """단일 문서 지정자(D<n>, blob_id, 파일명 일부)를 정확히 1개 문서로 해석한다.

    일치 문서가 0개이면 NO_SUCH_DOC, 2개 이상이면 후보 목록과 함께 AMBIGUOUS_DOCUMENT를 발생시킨다.
    """
    s = (doc_spec or "").strip()
    if not s:
        raise DomainRefusal("NO_SUCH_DOC", "문서 지정자가 비어 있습니다.")
    _, handle_to_blob = build_doc_handles(ledger, matter_id=matter_id, include_locked=include_locked)

    if re.fullmatch(r"D\d+", s, re.IGNORECASE):
        key = s.upper()
        if key in handle_to_blob:
            return handle_to_blob[key]
        raise DomainRefusal("NO_SUCH_DOC", f"문서를 찾을 수 없습니다: {doc_spec}")

    if s.startswith("blob:"):
        for d in handle_to_blob.values():
            if d["id"] == s:
                return d
        raise DomainRefusal("NO_SUCH_DOC", f"문서를 찾을 수 없습니다: {doc_spec}")

    s_low = normalize_nfc(s).lower()
    exact_matches = [d for d in handle_to_blob.values() if normalize_nfc(Path(d["path"]).name).lower() == s_low]
    if len(exact_matches) == 1:
        return exact_matches[0]
    partial_matches = [d for d in handle_to_blob.values() if s_low in normalize_nfc(Path(d["path"]).name).lower()]
    if not partial_matches:
        raise DomainRefusal("NO_SUCH_DOC", f"문서를 찾을 수 없습니다: {doc_spec}")
    if len(partial_matches) > 1:
        cands = [
            {
                "doc": d["doc"],
                "blob_id": d["id"],
                "name": Path(d["path"]).name,
                "matter_id": d["matter_id"],
            }
            for d in partial_matches[:12]
        ]
        raise DomainRefusal(
            "AMBIGUOUS_DOCUMENT",
            f"'{doc_spec}'과 일치하는 문서가 {len(partial_matches)}개입니다. 정확한 문서 번호(예: {cands[0]['doc']})나 blob_id를 지정하세요.",
            context={"query": doc_spec, "count": len(partial_matches), "candidates": cands},
        )
    return partial_matches[0]


def resolve_doc_filter(
    ledger: Ledger,
    docs: str | list[str] | None,
    *,
    matter_id: str | None = None,
    include_locked: bool = False,
) -> set[str] | None:
    """'D1', 'blob:...', 또는 파일명 일부를 blob_id 집합으로 해석한다.

    중요: 'D1' 같은 핸들은 정확히 핸들로만 매칭하고 파일명 부분 검색으로 흘리지 않는다!
    """
    if docs is None:
        return None
    specs = [docs] if isinstance(docs, str) else list(docs)
    if not specs:
        return None
    _, handle_to_blob = build_doc_handles(ledger, matter_id=matter_id, include_locked=include_locked)
    matched: set[str] = set()
    for sp in specs:
        s = sp.strip()
        if not s:
            continue
        if re.fullmatch(r"D\d+", s, re.IGNORECASE):
            key = s.upper()
            if key in handle_to_blob:
                matched.add(handle_to_blob[key]["id"])
            continue
        if s.startswith("blob:"):
            for d in handle_to_blob.values():
                if d["id"] == s:
                    matched.add(d["id"])
            continue
        s_low = normalize_nfc(s).lower()
        for d in handle_to_blob.values():
            fname = normalize_nfc(Path(d["path"]).name).lower()
            if s_low in fname:
                matched.add(d["id"])
    return matched


def _check_changed(path_str: str, size: int, mtime: int) -> bool:
    try:
        st = os.stat(path_str)
        return st.st_size != int(size) or int(st.st_mtime) != int(mtime)
    except OSError:
        return True


def search_blocks(
    ledger: Ledger,
    query: str,
    *,
    matter_id: str | None = None,
    docs: str | list[str] | None = None,
    kinds: list[str] | None = None,
    limit: int = 10,
    context: int = 0,
    max_chars: int = 260,
    include_locked: bool = False,
) -> dict[str, Any]:
    """한국어 2글자 검색어 및 조사 결합형을 <50ms 내에 정밀 검색하고 match 등급을 정직하게 보고한다."""
    t0 = time.perf_counter()
    if not isinstance(query, str):
        raise ValueError("query must be a string")
    nfc_q = normalize_nfc(query).strip()
    if not nfc_q:
        return {"ok": True, "query": query, "match": "none", "total": 0, "elapsed_ms": 0.0, "hits": []}

    limit = max(1, min(int(limit), 50))
    runs, stems, bigrams = _query_terms(nfc_q)
    if not bigrams and not stems:
        return {"ok": True, "query": nfc_q, "match": "none", "total": 0, "elapsed_ms": 0.0, "hits": []}

    blob_to_handle, _ = build_doc_handles(ledger, matter_id=matter_id, include_locked=include_locked)
    allowed_blobs = resolve_doc_filter(ledger, docs, matter_id=matter_id, include_locked=include_locked)
    if allowed_blobs is not None and not allowed_blobs:
        return {
            "ok": True,
            "query": nfc_q,
            "match": "none",
            "total": 0,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "hits": [],
        }

    allowed_kinds: set[str] | None = None
    if kinds:
        allowed_kinds = set()
        for k in kinds:
            allowed_kinds.update(KIND_GROUPS.get(k, {k}))

    and_expr = " AND ".join(_fts_quote(bg) for bg in bigrams) if bigrams else " AND ".join(_fts_quote(s) for s in stems)
    or_expr = " OR ".join(_fts_quote(bg) for bg in bigrams) if bigrams else " OR ".join(_fts_quote(s) for s in stems)

    extra_clauses: list[str] = []
    extra_params: list[Any] = []
    if allowed_blobs is not None:
        sorted_blobs = sorted(allowed_blobs)
        qmarks = ",".join("?" for _ in sorted_blobs)
        extra_clauses.append(f"AND b.blob_id IN ({qmarks})")
        extra_params.extend(sorted_blobs)
    if allowed_kinds is not None:
        sorted_kinds = sorted(allowed_kinds)
        qmarks = ",".join("?" for _ in sorted_kinds)
        extra_clauses.append(f"AND b.kind IN ({qmarks})")
        extra_params.extend(sorted_kinds)
    extra_sql = ("\n          " + "\n          ".join(extra_clauses)) if extra_clauses else ""

    base_sql = f"""
        SELECT
            b.id, b.matter_id, b.blob_id, b.ord, b.kind, b.anchor, b.text,
            b.question_no, b.table_id, b.row_idx,
            bl.path AS file_path, bl.sha256 AS file_sha256, bl.mime, bl.norm_hash,
            bl.size AS file_size, bl.mtime AS file_mtime,
            dt.name AS table_name,
            m.title AS matter_title, m.locked AS matter_locked,
            bm25(block_fts) AS fts_rank
        FROM block_fts
        JOIN block b ON b.id = block_fts.rowid
        JOIN blob bl ON bl.id = b.blob_id
        JOIN matter m ON m.id = b.matter_id
        LEFT JOIN doc_table dt ON dt.id = b.table_id
        WHERE block_fts MATCH ?
          AND (? = 1 OR m.locked = 0)
          AND (? IS NULL OR b.matter_id = ?){extra_sql}
          AND NOT EXISTS (
              SELECT 1 FROM exclude ex
              WHERE ex.matter_id = b.matter_id AND ex.norm_hash = bl.norm_hash AND ex.active = 1
          )
        ORDER BY fts_rank ASC
        LIMIT 500
    """

    with ledger.connect() as conn:
        rows = conn.execute(base_sql, (and_expr, int(include_locked), matter_id, matter_id, *extra_params)).fetchall()
        if len(rows) < limit and or_expr != and_expr:
            seen_ids = {r["id"] for r in rows}
            extra = conn.execute(base_sql, (or_expr, int(include_locked), matter_id, matter_id, *extra_params)).fetchall()
            rows = list(rows) + [r for r in extra if r["id"] not in seen_ids]

        q_low = nfc_q.lower()
        distinct_stems = [s for s in dict.fromkeys(stems) if s]
        # 검색어가 여러 어절이면 파일명에 든 토큰도 필터 단서로 보되, 본문에서 핵심 어절이 하나도 안 맞으면 거른다
        scored: list[tuple[int, float, dict[str, Any]]] = []
        changed_cache: dict[str, bool] = {}

        for r in rows:
            if allowed_blobs is not None and r["blob_id"] not in allowed_blobs:
                continue
            if allowed_kinds is not None and r["kind"] not in allowed_kinds:
                continue

            txt_nfc = normalize_nfc(r["text"])
            txt_low = txt_nfc.lower()
            fname_low = normalize_nfc(Path(r["file_path"]).name).lower()
            anchor_low = normalize_nfc(r["anchor"]).lower()
            combined_low = f"{txt_low} {fname_low} {anchor_low}"

            exact = q_low in txt_low
            stem_in_text = sum(1 for s in distinct_stems if s in txt_low)
            stem_in_combined = sum(1 for s in distinct_stems if s in combined_low)
            run_hits = sum(1 for rn in runs if rn and rn in txt_low)
            bg_hits = sum(1 for bg in bigrams if bg in txt_low)

            # 정직한 매칭 판정: 핵심 어간이 본문+메타에 전혀 없고 2-gram 일치율도 낮으면 잡음으로 버림!
            if not exact and stem_in_combined == 0:
                if len(distinct_stems) >= 1 and (not bigrams or bg_hits / len(bigrams) < 0.75):
                    continue
            # 숫자(문항 번호 등)가 포함된 질의에서 숫자가 전혀 없으면(예: '17번 정답'인데 17이 없음) 정직하게 제외!
            q_nums = re.findall(r"\d+", nfc_q)
            if q_nums and not all(
                (num in txt_low or (r["question_no"] and num == str(r["question_no"])))
                for num in q_nums
            ):
                continue

            if exact:
                tier = 3  # exact
            elif distinct_stems and stem_in_combined == len(distinct_stems):
                tier = 2  # all_words
            else:
                tier = 1  # partial

            score = 0.0
            if exact:
                score += 120.0
            if distinct_stems:
                score += 70.0 * (stem_in_text / len(distinct_stems))
                score += 20.0 * (stem_in_combined / len(distinct_stems))
            if runs:
                score += 20.0 * (run_hits / len(runs))
            if bigrams:
                score += 20.0 * (bg_hits / len(bigrams))
            # 엑셀 검색 시 셀 조각보다 뜻·열 이름이 함께 있는 행 조각(row)을 우대!
            if r["kind"] in ("row", "xlsx_row"):
                score += 12.0
            score += max(0.0, min(15.0, -float(r["fts_rank"])))

            snippet = txt_nfc.strip()
            if len(snippet) > max_chars:
                pos = -1
                for cand in [q_low, *distinct_stems, *bigrams]:
                    pos = txt_low.find(cand)
                    if pos >= 0:
                        break
                start = max(0, pos - 60) if pos >= 0 else 0
                snippet = (
                    ("…" if start > 0 else "")
                    + txt_nfc[start : start + max_chars]
                    + ("…" if start + max_chars < len(txt_nfc) else "")
                )

            bid_blob = r["blob_id"]
            if bid_blob not in changed_cache:
                changed_cache[bid_blob] = _check_changed(r["file_path"], r["file_size"], r["file_mtime"])

            item: dict[str, Any] = {
                "block_id": r["id"],
                "doc": blob_to_handle.get(bid_blob, bid_blob),
                "matter_id": r["matter_id"],
                "matter_title": r["matter_title"],
                "blob_id": bid_blob,
                "file_name": Path(r["file_path"]).name,
                "file_path": r["file_path"],
                "file_sha256": r["file_sha256"],
                "mime": r["mime"],
                "kind": r["kind"],
                "anchor": r["anchor"],
                "q": r["question_no"],
                "table": r["table_name"],
                "text": txt_nfc,
                "snippet": snippet,
                "score": round(score, 2),
                "source_changed": changed_cache[bid_blob],
            }
            scored.append((tier, score, item))

        scored.sort(key=lambda x: (-x[0], -x[1], x[2]["block_id"]))
        top_hits = [item for _, _, item in scored[:limit]]

        # 앞뒤 문맥(context > 0) 요청 시 인접 블록 첨부
        if context > 0 and top_hits:
            for hit in top_hits:
                ord_row = conn.execute("SELECT ord FROM block WHERE id = ?", (hit["block_id"],)).fetchone()
                if ord_row:
                    cur_ord = int(ord_row["ord"])
                    nbrs = conn.execute(
                        """
                        SELECT id, anchor, text FROM block
                        WHERE blob_id = ? AND ord BETWEEN ? AND ? AND id <> ?
                        ORDER BY ord ASC
                        """,
                        (hit["blob_id"], cur_ord - context, cur_ord + context, hit["block_id"]),
                    ).fetchall()
                    hit["context_blocks"] = [
                        {"block_id": n["id"], "anchor": n["anchor"], "text": n["text"][:200]} for n in nbrs
                    ]

    best_tier = scored[0][0] if scored else 0
    match_level = {3: "exact", 2: "all_words", 1: "partial", 0: "none"}[best_tier]
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "ok": True,
        "query": nfc_q,
        "match": match_level,
        "stems": stems,
        "bigrams": bigrams,
        "elapsed_ms": elapsed_ms,
        "total": len(scored),
        "total_candidates": len(scored),
        "hits": top_hits,
    }
