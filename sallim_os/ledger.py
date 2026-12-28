"""살림 × 이음 (Sallim × Ieum) 단일 기록자 SQLite 장부 (Stage 2).

불변식:
  - 모든 상태 변경은 SHA-256 해시 사슬(event)에 append-only 기록
  - 잠긴 서랍(locked=1)은 열쇠를 풀기 전까지 조회/검색/인수인계/레시피에서 완전 비가시화
  - 개별 열쇠(DEK) 파기(forget) 시 해시 사슬을 깨지 않고 암호문 복호화 불능화 + FTS 재구축/VACUUM
  - 주인이 놓은 자리(placed_by='owner') 및 주인이 고친 문장(op_yields_to_owner)은 AI가 덮어쓰지 못함
  - view_artifact는 {f:anchor} 자리표 외 생숫자(전각 포함) 삽입 차단 + 서버 직접 렌더링 검증
  - 타 건(matter_id)의 artifact·envelope·fact 교차 참조 차단(BEGIN IMMEDIATE)
  - web_fact(grade=1)는 절대 fact/contact/envelope/effect/도장 근거로 승격 불가
  - brain_run/run_step + wake v2로 구독 두뇌 이어달리기 9/9 단독 복원
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
import unicodedata
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .errors import DomainRefusal
from .gate import (
    AddressBook,
    EffectSpec,
    PermitSpec,
    TextSpec,
    Val,
    build_face,
    evaluate_gate,
    job_digest,
)
from .witness import IndependentWitness

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"
GENESIS_HASH = "0" * 64
ALLOWED_ARTIFACT_KINDS = frozenset({"card", "table", "lens_spec", "notice"})
PLACEHOLDER_RE = re.compile(r"\{f:([^}]+)\}")
ANY_DIGIT_RE = re.compile(r"[0-9\uFF10-\uFF19]")


def now_ts() -> int:
    return int(time.time())


def now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def ts_to_utc_iso(ts: int) -> str:
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_text_hash(text: str) -> str:
    nfc = unicodedata.normalize("NFC", text)
    compact = "".join(nfc.split()).lower()
    return hashlib.sha256(compact.encode("utf-8")).hexdigest()


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        blk = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
        out.extend(blk)
        counter += 1
    return bytes(out[:length])


def encrypt_bytes(key: bytes, plaintext: bytes) -> bytes:
    """표준 라이브러리 기반 인증 암호화 (SHA256-CTR + HMAC-SHA256)."""
    nonce = secrets.token_bytes(16)
    stream = _keystream(key, nonce, len(plaintext))
    ct = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(key, nonce + ct, hashlib.sha256).digest()
    return nonce + tag + ct


def decrypt_bytes(key: bytes, blob: bytes) -> bytes:
    if len(blob) < 48:
        raise ValueError("invalid ciphertext length")
    nonce = blob[:16]
    tag = blob[16:48]
    ct = blob[48:]
    expected = hmac.new(key, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("decryption authentication failed")
    stream = _keystream(key, nonce, len(ct))
    return bytes(a ^ b for a, b in zip(ct, stream))


def _strip_placeholders(template: str) -> str:
    return PLACEHOLDER_RE.sub("", template)


class Ledger:
    """살림 단일 기록자 장부."""

    def __init__(self, db_path: str | Path, witness_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        if witness_path is None:
            witness_path = self.db_path.parent / f"{self.db_path.stem}_witness.db"
        self.witness_path = Path(witness_path)
        self.witness = IndependentWitness(self.witness_path)
        self.init_db()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA recursive_triggers = ON")
        conn.execute("PRAGMA secure_delete = ON")
        conn.execute("PRAGMA busy_timeout = 30000")
        try:
            yield conn
        except Exception:
            try:
                conn.rollback()
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    @contextmanager
    def immediate(self) -> Iterator[sqlite3.Connection]:
        """BEGIN IMMEDIATE 쓰기 잠금 트랜잭션 컨텍스트."""
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA recursive_triggers = ON")
        conn.execute("PRAGMA secure_delete = ON")
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def _migrate_columns(self, conn: sqlite3.Connection) -> None:
        """구버전 Stage 1 DB를 열었을 때 Stage 2 추가 컬럼을 안전하게 보강한다."""
        migrations: list[tuple[str, str, str]] = [
            ("blob", "ingest_status", "TEXT NOT NULL DEFAULT 'indexed'"),
            ("blob", "same_as_blob_id", "TEXT"),
            ("blob", "ingest_note", "TEXT NOT NULL DEFAULT ''"),
            ("block", "question_no", "TEXT"),
            ("block", "table_id", "INTEGER"),
            ("block", "row_idx", "INTEGER"),
            ("approval", "invalidated_seq", "INTEGER"),
            ("approval", "invalid_reason", "TEXT NOT NULL DEFAULT ''"),
            ("wake", "schema_version", "INTEGER NOT NULL DEFAULT 2"),
            ("wake", "run_id", "TEXT"),
            ("wake", "parent_wake_id", "INTEGER"),
            ("wake", "snapshot_seq", "INTEGER NOT NULL DEFAULT 0"),
            ("wake", "status", "TEXT NOT NULL DEFAULT 'completed'"),
            ("wake", "context_json", "TEXT NOT NULL DEFAULT '{}'"),
        ]
        col_cache: dict[str, set[str]] = {}
        for table, col, ddl in migrations:
            if table not in col_cache:
                rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
                col_cache[table] = {r["name"] for r in rows}
            if col_cache[table] and col not in col_cache[table]:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
                col_cache[table].add(col)

    def init_db(self) -> None:
        schema = SCHEMA_PATH.read_text(encoding="utf-8")
        with self.connect() as conn:
            conn.executescript(schema)
            self._migrate_columns(conn)
            row = conn.execute("SELECT id FROM home_state WHERE id = 1").fetchone()
            if row is None:
                now = now_ts()
                conn.execute(
                    """
                    INSERT INTO home_state(id, home_id, epoch, outbound_enabled, witness_path, updated_at)
                    VALUES (1, ?, 1, 1, ?, ?)
                    """,
                    (f"home:{secrets.token_hex(4)}", str(self.witness_path), now),
                )
            conn.commit()

    def get_epoch(self, conn: sqlite3.Connection | None = None) -> int:
        if conn is not None:
            return int(conn.execute("SELECT epoch FROM home_state WHERE id = 1").fetchone()[0])
        with self.connect() as c:
            return int(c.execute("SELECT epoch FROM home_state WHERE id = 1").fetchone()[0])

    def latest_event_seq(self, conn: sqlite3.Connection | None = None) -> int:
        if conn is not None:
            row = conn.execute("SELECT COALESCE(MAX(seq), 0) AS s FROM event").fetchone()
            return int(row["s"])
        with self.connect() as c:
            row = c.execute("SELECT COALESCE(MAX(seq), 0) AS s FROM event").fetchone()
            return int(row["s"])

    def bump_epoch(self, actor: str = "owner", voice: str = "seal", reason: str = "epoch_bump") -> int:
        with self.immediate() as conn:
            cur_epoch = self.get_epoch(conn)
            new_epoch = cur_epoch + 1
            conn.execute("UPDATE home_state SET epoch = ?, updated_at = ? WHERE id = 1", (new_epoch, now_ts()))
            self._append_event(conn, actor, voice, "epoch_bump", None, {"epoch": new_epoch, "reason": reason})
            return new_epoch

    def _append_event(
        self,
        conn: sqlite3.Connection,
        actor: str,
        voice: str,
        kind: str,
        matter_id: str | None,
        body: dict[str, Any],
        *,
        device_id: str | None = None,
        device_seq: int | None = None,
    ) -> int:
        now = now_ts()
        epoch = self.get_epoch(conn)
        last = conn.execute("SELECT curr_hash FROM event ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = last["curr_hash"] if last else GENESIS_HASH
        body_json = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        preimage = (
            f"{prev_hash}|{now}|{epoch}|{actor}|{voice}|{kind}|{matter_id or ''}|"
            f"{body_json}|{device_id or ''}|{device_seq if device_seq is not None else ''}"
        )
        curr_hash = hashlib.sha256(preimage.encode("utf-8")).hexdigest()
        cur = conn.execute(
            """
            INSERT INTO event(at, epoch, actor, voice, kind, matter_id, body_json, prev_hash, curr_hash, device_id, device_seq)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (now, epoch, actor, voice, kind, matter_id, body_json, prev_hash, curr_hash, device_id, device_seq),
        )
        return int(cur.lastrowid)

    def append_event(
        self,
        actor: str,
        voice: str,
        kind: str,
        matter_id: str | None,
        body: dict[str, Any],
        *,
        device_id: str | None = None,
        device_seq: int | None = None,
    ) -> int:
        with self.immediate() as conn:
            return self._append_event(
                conn, actor, voice, kind, matter_id, body, device_id=device_id, device_seq=device_seq
            )

    def verify_chain(self) -> dict[str, Any]:
        """event 해시 사슬 전체 무결성을 처음부터 끝까지 재계산 검증한다."""
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM event ORDER BY seq ASC").fetchall()
        expected_prev = GENESIS_HASH
        for r in rows:
            if r["prev_hash"] != expected_prev:
                return {"ok": False, "count": len(rows), "broken_seq": r["seq"], "reason": "prev_hash_mismatch"}
            preimage = (
                f"{r['prev_hash']}|{r['at']}|{r['epoch']}|{r['actor']}|{r['voice']}|"
                f"{r['kind']}|{r['matter_id'] or ''}|{r['body_json']}|"
                f"{r['device_id'] or ''}|{r['device_seq'] if r['device_seq'] is not None else ''}"
            )
            calc = hashlib.sha256(preimage.encode("utf-8")).hexdigest()
            if calc != r["curr_hash"]:
                return {"ok": False, "count": len(rows), "broken_seq": r["seq"], "reason": "curr_hash_mismatch"}
            expected_prev = r["curr_hash"]
        return {"ok": True, "count": len(rows), "head_hash": expected_prev}

    # ── Matter (건) ───────────────────────────────────────────────────────
    def create_matter(
        self,
        matter_id: str,
        title: str,
        *,
        locked: bool = False,
        hush: bool = False,
        purposes: list[str] | None = None,
        actor: str = "owner",
    ) -> dict[str, Any]:
        now = now_ts()
        pjson = json.dumps(purposes or ["안내", "정산", "일정"], ensure_ascii=False)
        with self.immediate() as conn:
            seq = self._append_event(
                conn,
                actor,
                "input" if actor == "owner" else "none",
                "matter_create",
                matter_id,
                {"title": title, "locked": int(locked), "hush": int(hush)},
            )
            conn.execute(
                """
                INSERT INTO matter(id, title, status, locked, hush, purposes_json, created_at, updated_at, updated_seq)
                VALUES (?, ?, 'open', ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    title = excluded.title,
                    locked = excluded.locked,
                    hush = excluded.hush,
                    purposes_json = excluded.purposes_json,
                    updated_at = excluded.updated_at,
                    updated_seq = excluded.updated_seq
                """,
                (matter_id, title, int(locked), int(hush), pjson, now, now, seq),
            )
        return self.get_matter(matter_id, include_locked=True)  # type: ignore[return-value]

    def set_matter_locked(self, matter_id: str, locked: bool, actor: str = "owner") -> dict[str, Any]:
        now = now_ts()
        with self.immediate() as conn:
            seq = self._append_event(
                conn, actor, "seal" if actor == "owner" else "none", "matter_lock", matter_id, {"locked": int(locked)}
            )
            conn.execute(
                "UPDATE matter SET locked = ?, updated_at = ?, updated_seq = ? WHERE id = ?",
                (int(locked), now, seq, matter_id),
            )
        return self.get_matter(matter_id, include_locked=True)  # type: ignore[return-value]

    def set_matter_hush(self, matter_id: str, hush: bool, actor: str = "owner") -> dict[str, Any]:
        """비밀 서랍으로 지정하거나 푼다. 켜는 순간부터 원격 두뇌와 모바일은 이 건을 읽지 못한다."""
        now = now_ts()
        with self.immediate() as conn:
            seq = self._append_event(
                conn, actor, "input" if actor == "owner" else "none", "matter_hush", matter_id, {"hush": int(hush)}
            )
            conn.execute(
                "UPDATE matter SET hush = ?, updated_at = ?, updated_seq = ? WHERE id = ?",
                (int(hush), now, seq, matter_id),
            )
        return self.get_matter(matter_id, include_locked=True)  # type: ignore[return-value]

    def get_matter(
        self, matter_id: str, *, include_locked: bool = False, include_hush: bool = True
    ) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM matter WHERE id = ?", (matter_id,)).fetchone()
        if row is None:
            return None
        if row["locked"] and not include_locked:
            return None
        if row["hush"] and not include_hush:
            return None
        return dict(row)

    def list_matters(
        self, *, include_locked: bool = False, include_hush: bool = True
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        if not include_locked:
            clauses.append("locked = 0")
        if not include_hush:
            clauses.append("hush = 0")
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.connect() as conn:
            rows = conn.execute(f"SELECT * FROM matter{where} ORDER BY updated_at DESC").fetchall()
        return [dict(r) for r in rows]

    # ── DEK & Forget (개별 열쇠 파기) ────────────────────────────────────
    def create_dek(self, dek_id: str, matter_id: str) -> str:
        key = secrets.token_bytes(32)
        now = now_ts()
        with self.immediate() as conn:
            conn.execute(
                "INSERT INTO dek(id, matter_id, key_material, created_at, shredded_at) VALUES (?, ?, ?, ?, NULL)",
                (dek_id, matter_id, key, now),
            )
            self._append_event(conn, "owner", "input", "dek_create", matter_id, {"dek_id": dek_id})
        return dek_id

    def add_encrypted_fact(
        self,
        fact_id: str,
        matter_id: str,
        key: str,
        plaintext: str,
        *,
        dek_id: str,
        grade: int = 3,
        source_blob_id: str | None = None,
        anchor: str = "비밀메모",
    ) -> dict[str, Any]:
        now = now_ts()
        with self.immediate() as conn:
            dek_row = conn.execute(
                "SELECT matter_id, key_material, shredded_at FROM dek WHERE id = ?", (dek_id,)
            ).fetchone()
            if dek_row is None or dek_row["key_material"] is None:
                raise ValueError("DEK missing or already shredded")
            if dek_row["matter_id"] != matter_id:
                raise DomainRefusal("CROSS_MATTER_FORBIDDEN", "다른 건의 DEK 열쇠를 사용할 수 없습니다.")
            ct = encrypt_bytes(bytes(dek_row["key_material"]), plaintext.encode("utf-8"))
            seq = self._append_event(
                conn, "owner", "input", "fact_claim_encrypted", matter_id, {"fact_id": fact_id, "dek_id": dek_id}
            )
            conn.execute(
                """
                INSERT INTO fact(id, matter_id, key, value, ciphertext, grade, source_blob_id, anchor, dek_id, checked_at, created_seq, updated_seq, created_at)
                VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (fact_id, matter_id, key, ct, grade, source_blob_id, anchor, dek_id, now_iso(), seq, seq, now),
            )
            from . import security_fixes as boundary

            conn.execute(
                "INSERT INTO private_tag(fact_id, n, tag) VALUES (?, ?, ?)",
                (fact_id, len(boundary.compact(plaintext)), boundary.private_tag(bytes(dek_row["key_material"]), plaintext)),
            )
        return {"id": fact_id, "dek_id": dek_id, "encrypted": True}

    def read_encrypted_fact(self, fact_id: str) -> str:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT f.ciphertext, d.key_material, d.shredded_at
                FROM fact f JOIN dek d ON d.id = f.dek_id
                WHERE f.id = ?
                """,
                (fact_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"fact not found: {fact_id}")
        if row["key_material"] is None or row["shredded_at"] is not None:
            raise PermissionError("DEK shredded: ciphertext permanently unreadable")
        return decrypt_bytes(bytes(row["key_material"]), bytes(row["ciphertext"])).decode("utf-8")

    def forget_dek(self, dek_id: str, actor: str = "owner") -> dict[str, Any]:
        """개별 DEK 열쇠를 파기하고 관련 FTS 평문을 완전히 제거한 뒤 색인 재구축 + VACUUM."""
        now = now_ts()
        with self.immediate() as conn:
            row = conn.execute("SELECT matter_id, shredded_at FROM dek WHERE id = ?", (dek_id,)).fetchone()
            if row is None:
                raise KeyError(f"dek not found: {dek_id}")
            matter_id = row["matter_id"]
            conn.execute(
                "UPDATE dek SET key_material = NULL, shredded_at = ? WHERE id = ?",
                (now, dek_id),
            )
            conn.execute("DELETE FROM private_tag WHERE fact_id IN (SELECT id FROM fact WHERE dek_id = ?)", (dek_id,))
            conn.execute("DELETE FROM block WHERE dek_id = ?", (dek_id,))
            self._append_event(conn, actor, "seal", "forget", matter_id, {"dek_id": dek_id})
            conn.execute("DROP TABLE IF EXISTS block_fts")
            conn.execute("CREATE VIRTUAL TABLE block_fts USING fts5(tokens, content='', contentless_delete=1)")
            from .search import build_index_tokens

            remaining = conn.execute("SELECT id, text FROM block").fetchall()
            for r in remaining:
                conn.execute(
                    "INSERT INTO block_fts(rowid, tokens) VALUES (?, ?)",
                    (r["id"], build_index_tokens(r["text"])),
                )
        c2 = sqlite3.connect(str(self.db_path), isolation_level=None)
        try:
            c2.execute("PRAGMA secure_delete = ON")
            c2.execute("VACUUM")
            c2.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            c2.close()
        return {"ok": True, "dek_id": dek_id, "shredded_at": now}

    # ── Blob / Exclude / Pin / Artifact / Fact / Op / ViewArtifact ────────
    def add_exclude(self, matter_id: str, norm_hash: str, reason: str = "") -> str:
        eid = f"excl:{secrets.token_hex(4)}"
        now = now_ts()
        with self.immediate() as conn:
            conn.execute(
                """
                INSERT INTO exclude(id, matter_id, norm_hash, reason, actor, active, created_at)
                VALUES (?, ?, ?, ?, 'owner', 1, ?)
                ON CONFLICT(matter_id, norm_hash) DO UPDATE SET active = 1, reason = excluded.reason
                """,
                (eid, matter_id, norm_hash, reason, now),
            )
            self._append_event(conn, "owner", "input", "exclude_add", matter_id, {"norm_hash": norm_hash[:16]})
        return eid

    def is_excluded(self, matter_id: str, norm_hash: str) -> bool:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM exclude WHERE matter_id = ? AND norm_hash = ? AND active = 1",
                (matter_id, norm_hash),
            ).fetchone()
        return row is not None

    def add_pin(self, matter_id: str, occ: str, key: str, value: str) -> str:
        pid = f"pin:{secrets.token_hex(4)}"
        now = now_ts()
        with self.immediate() as conn:
            conn.execute(
                """
                INSERT INTO pin(id, matter_id, occ, key, value, actor, active, created_at)
                VALUES (?, ?, ?, ?, ?, 'owner', 1, ?)
                ON CONFLICT(matter_id, occ, key) DO UPDATE SET value = excluded.value, active = 1
                """,
                (pid, matter_id, occ, key, value, now),
            )
            self._append_event(conn, "owner", "input", "pin_set", matter_id, {"occ": occ, "key": key})
        return pid

    def get_pins(self, matter_id: str, occ: str) -> dict[str, str]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT key, value FROM pin WHERE matter_id = ? AND occ = ? AND active = 1",
                (matter_id, occ),
            ).fetchall()
        return {r["key"]: r["value"] for r in rows}

    def blob_id_for_path(self, matter_id: str, path: str | Path) -> str:
        return f"blob:{hashlib.sha256(f'{matter_id}|{path}'.encode()).hexdigest()[:12]}"

    def get_blob(self, blob_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM blob WHERE id = ?", (blob_id,)).fetchone()
        return dict(row) if row else None

    def find_same_hash_blob(self, matter_id: str, sha256_hex: str, exclude_blob_id: str) -> str | None:
        if not sha256_hex:
            return None
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT id FROM blob
                WHERE matter_id = ? AND sha256 = ? AND id <> ?
                ORDER BY ingested_at ASC LIMIT 1
                """,
                (matter_id, sha256_hex, exclude_blob_id),
            ).fetchone()
        return str(row["id"]) if row else None

    def register_blob(
        self,
        matter_id: str,
        path: str | Path,
        sha256_hex: str,
        size: int,
        mtime: int,
        mime: str,
        norm_hash: str,
        *,
        store: str = "ref",
        ingest_status: str = "indexed",
        same_as_blob_id: str | None = None,
        ingest_note: str = "",
        conn: sqlite3.Connection | None = None,
    ) -> str:
        blob_id = self.blob_id_for_path(matter_id, path)
        now = now_ts()

        def _do(c: sqlite3.Connection) -> None:
            c.execute(
                """
                INSERT INTO blob(
                    id, matter_id, store, path, sha256, size, mtime, mime, norm_hash,
                    ingested_at, ingest_status, same_as_blob_id, ingest_note
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    sha256 = excluded.sha256,
                    size = excluded.size,
                    mtime = excluded.mtime,
                    mime = excluded.mime,
                    norm_hash = excluded.norm_hash,
                    ingested_at = excluded.ingested_at,
                    ingest_status = excluded.ingest_status,
                    same_as_blob_id = excluded.same_as_blob_id,
                    ingest_note = excluded.ingest_note
                """,
                (
                    blob_id,
                    matter_id,
                    store,
                    str(path),
                    sha256_hex,
                    size,
                    mtime,
                    mime,
                    norm_hash,
                    now,
                    ingest_status,
                    same_as_blob_id,
                    ingest_note,
                ),
            )
            self._append_event(
                c,
                "maker",
                "none",
                "blob_ingest",
                matter_id,
                {"blob_id": blob_id, "store": store, "sha256": sha256_hex[:16], "status": ingest_status},
            )

        if conn is not None:
            _do(conn)
        else:
            with self.immediate() as c:
                _do(c)
        return blob_id

    def upsert_artifact(
        self,
        artifact_id: str,
        matter_id: str,
        title: str,
        *,
        kind: str = "card",
        placed_by: str = "owner",
        slot_pos: int = 0,
        pinned: bool = False,
        content: str = "",
        checked_at: str | None = None,
        actor: str = "owner",
    ) -> dict[str, Any]:
        now = now_ts()
        with self.immediate() as conn:
            existing = conn.execute("SELECT id, matter_id FROM artifact WHERE id = ?", (artifact_id,)).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO artifact(id, matter_id, title, kind, placed_by, slot_pos, pinned, content, checked_at, last_actor, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (artifact_id, matter_id, title, kind, placed_by, slot_pos, int(pinned), content, checked_at, actor, now),
                )
            else:
                if existing["matter_id"] != matter_id:
                    raise DomainRefusal("CROSS_MATTER_FORBIDDEN", "다른 건에 속한 아티팩트를 수정할 수 없습니다.")
                conn.execute(
                    """
                    UPDATE artifact
                    SET title = ?, kind = ?, placed_by = ?, slot_pos = ?, pinned = ?, content = ?, checked_at = ?, last_actor = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (title, kind, placed_by, slot_pos, int(pinned), content, checked_at, actor, now, artifact_id),
                )
            self._append_event(
                conn,
                actor if actor in ("owner", "steward", "maker") else "steward",
                "input" if actor == "owner" else "none",
                "artifact_upsert",
                matter_id,
                {"artifact_id": artifact_id, "placed_by": placed_by, "slot_pos": slot_pos},
            )
            row = conn.execute("SELECT * FROM artifact WHERE id = ?", (artifact_id,)).fetchone()
        return dict(row)

    def add_fact(
        self,
        matter_id: str,
        key: str,
        value: str,
        *,
        grade: int = 3,
        source_blob_id: str | None = None,
        anchor: str = "직접입력",
        checked_at: str | None = None,
        actor: str = "maker",
        fact_id: str | None = None,
        conn: sqlite3.Connection | None = None,
        append_event_record: bool = True,
    ) -> str:
        fid = fact_id or f"fact:{secrets.token_hex(6)}"
        if fid.startswith("web:"):
            raise DomainRefusal("WEB_UNTRUSTED", "web:* 네임스페이스는 일반 fact 테이블에 저장할 수 없습니다.")
        now = now_ts()
        chk = checked_at or now_iso()

        def _do(c: sqlite3.Connection) -> None:
            if source_blob_id is not None:
                brow = c.execute("SELECT matter_id FROM blob WHERE id = ?", (source_blob_id,)).fetchone()
                if brow is None:
                    raise DomainRefusal("INVALID_REFERENCE", f"원본 문서를 찾을 수 없습니다: {source_blob_id}")
                if brow["matter_id"] != matter_id:
                    raise DomainRefusal("CROSS_MATTER_FORBIDDEN", "다른 건의 문서를 근거로 연결할 수 없습니다.")
            if append_event_record:
                seq = self._append_event(
                    c,
                    actor if actor in ("owner", "steward", "maker", "system") else "maker",
                    "input" if actor == "owner" else "none",
                    "fact_claim",
                    matter_id,
                    {"fact_id": fid, "key": key, "anchor": anchor, "grade": grade},
                )
            else:
                seq = self.latest_event_seq(c)
            c.execute(
                """
                INSERT INTO fact(id, matter_id, key, value, ciphertext, grade, source_blob_id, anchor, dek_id, checked_at, created_seq, updated_seq, created_at)
                VALUES (?, ?, ?, ?, NULL, ?, ?, ?, NULL, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    value = excluded.value,
                    grade = excluded.grade,
                    source_blob_id = excluded.source_blob_id,
                    anchor = excluded.anchor,
                    checked_at = excluded.checked_at,
                    updated_seq = excluded.updated_seq
                """,
                (fid, matter_id, key, value, grade, source_blob_id, anchor, chk, seq, seq, now),
            )

        if conn is not None:
            _do(conn)
        else:
            with self.immediate() as c:
                _do(c)
        return fid

    def update_fact_value(
        self,
        fact_id: str,
        new_value: str,
        actor: str = "maker",
        *,
        guard_verified: bool = False,
    ) -> int:
        with self.immediate() as conn:
            row = conn.execute(
                """
                SELECT f.matter_id, f.key, f.anchor, f.grade, f.source_blob_id, f.ciphertext, m.locked
                FROM fact f JOIN matter m ON m.id = f.matter_id
                WHERE f.id = ?
                """,
                (fact_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"fact not found: {fact_id}")
            if actor != "owner" and row["locked"]:
                raise DomainRefusal("NOT_VISIBLE", "사실을 찾을 수 없거나 잠긴 서랍입니다.")
            if row["ciphertext"] is not None:
                raise DomainRefusal("FACT_IMMUTABLE", "암호화된 사실은 임의로 수정할 수 없습니다.")
            if guard_verified and int(row["grade"]) >= 3 and actor != "owner":
                raise DomainRefusal(
                    "FACT_IMMUTABLE",
                    f"원본 추출 또는 주인 확정 사실(등급 {row['grade']})은 AI가 임의로 변조할 수 없습니다.",
                    context={"fact_id": fact_id, "grade": int(row["grade"]), "anchor": row["anchor"]},
                )
            seq = self._append_event(
                conn,
                actor if actor in ("owner", "steward", "maker") else "maker",
                "input" if actor == "owner" else "none",
                "fact_update",
                row["matter_id"],
                {"fact_id": fact_id, "key": row["key"]},
            )
            conn.execute(
                "UPDATE fact SET value = ?, checked_at = ?, updated_seq = ? WHERE id = ?",
                (new_value, now_iso(), seq, fact_id),
            )
            return seq

    def list_facts(self, matter_id: str, *, include_locked: bool = False) -> list[dict[str, Any]]:
        if self.get_matter(matter_id, include_locked=include_locked) is None:
            return []
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT f.*, b.path AS blob_path, b.sha256 AS blob_sha256
                FROM fact f
                LEFT JOIN blob b ON b.id = f.source_blob_id
                WHERE f.matter_id = ? AND f.superseded_by IS NULL
                ORDER BY f.created_at ASC, f.id ASC
                """,
                (matter_id,),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            if d.get("ciphertext") is not None:
                # 암호화된 사실은 절대 bytes 원문으로 직렬화하지 않고 안전한 DTO로 보호
                d["encrypted"] = True
                d["value"] = "[암호화 보호됨]"
                d["ciphertext"] = None
            else:
                d["encrypted"] = False
            out.append(d)
        return out

    def apply_op(
        self,
        matter_id: str,
        artifact_id: str,
        path: str,
        new_val: str,
        *,
        actor: str = "owner",
        voice: str = "input",
        yields_to_owner: bool = True,
        unseen: bool = False,
        undoes_op_id: int | None = None,
        auto_create_artifact: bool = False,
        artifact_kind: str = "card",
        artifact_title: str | None = None,
    ) -> int:
        now = now_ts()
        with self.immediate() as conn:
            mrow = conn.execute("SELECT id, locked FROM matter WHERE id = ?", (matter_id,)).fetchone()
            if mrow is None or (actor != "owner" and mrow["locked"]):
                raise DomainRefusal("NOT_VISIBLE", "건을 찾을 수 없거나 잠긴 서랍입니다.")

            art = conn.execute("SELECT id, matter_id, placed_by, kind FROM artifact WHERE id = ?", (artifact_id,)).fetchone()
            created_new = False
            kind_clean = artifact_kind if artifact_kind in ALLOWED_ARTIFACT_KINDS else "card"
            actor_clean = actor if actor in ("owner", "ai", "maker", "steward") else "steward"
            if art is not None:
                if art["matter_id"] != matter_id:
                    raise DomainRefusal(
                        "CROSS_MATTER_FORBIDDEN",
                        f"아티팩트({artifact_id})는 현재 건({matter_id}) 소속이 아닙니다.",
                        context={"artifact_id": artifact_id, "matter_id": matter_id},
                    )
                if art["placed_by"] == "owner" and actor != "owner":
                    raise DomainRefusal(
                        "OWNER_PLACED",
                        f"주인이 놓은 아티팩트({artifact_id})는 AI가 수정할 수 없습니다.",
                        context={"artifact_id": artifact_id, "path": path},
                    )
                kind_clean = art["kind"]
            elif auto_create_artifact:
                created_new = True
                init_content = new_val if (path == "content" or kind_clean in ("table", "lens_spec", "card")) else ""
                conn.execute(
                    """
                    INSERT INTO artifact(id, matter_id, title, kind, placed_by, slot_pos, pinned, content, checked_at, last_actor, updated_at)
                    VALUES (?, ?, ?, ?, 'ai', 0, 0, ?, ?, ?, ?)
                    """,
                    (
                        artifact_id,
                        matter_id,
                        artifact_title or artifact_id,
                        kind_clean,
                        init_content,
                        now_iso(),
                        actor_clean,
                        now,
                    ),
                )
            else:
                raise DomainRefusal(
                    "INVALID_REFERENCE",
                    f"아티팩트를 찾을 수 없습니다: {artifact_id}",
                    context={"artifact_id": artifact_id},
                )

            prev = conn.execute(
                "SELECT new_val FROM op WHERE artifact_id = ? AND path = ? ORDER BY id DESC LIMIT 1",
                (artifact_id, path),
            ).fetchone()
            old_val = prev["new_val"] if prev else None
            seq = self._append_event(
                conn,
                actor if actor in ("owner", "steward", "maker") else "steward",
                voice,
                "op_apply",
                matter_id,
                {"artifact_id": artifact_id, "path": path, "unseen": int(unseen)},
            )
            cur = conn.execute(
                """
                INSERT INTO op(matter_id, artifact_id, path, old_val, new_val, actor, voice, yields_to_owner, unseen, event_seq, undoes_op_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    matter_id,
                    artifact_id,
                    path,
                    old_val,
                    new_val,
                    actor,
                    voice,
                    int(yields_to_owner),
                    int(unseen),
                    seq,
                    undoes_op_id,
                    now,
                ),
            )
            is_owner_placed = art is not None and art["placed_by"] == "owner"
            if (not is_owner_placed or actor == "owner") and (
                path == "content" or (created_new and kind_clean in ("table", "lens_spec", "card"))
            ):
                conn.execute(
                    "UPDATE artifact SET content = ?, updated_at = ?, last_actor = ? WHERE id = ?",
                    (new_val, now, actor_clean, artifact_id),
                )
            return int(cur.lastrowid)

    def current_artifact_fields(self, artifact_id: str) -> dict[str, dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT o.*
                FROM op o
                INNER JOIN (
                    SELECT path, MAX(id) AS max_id
                    FROM op
                    WHERE artifact_id = ?
                    GROUP BY path
                ) latest ON latest.max_id = o.id
                ORDER BY o.path ASC
                """,
                (artifact_id,),
            ).fetchall()
        return {r["path"]: dict(r) for r in rows}

    def mark_ops_seen(self, matter_id: str, artifact_id: str | None = None) -> int:
        with self.immediate() as conn:
            if artifact_id:
                cur = conn.execute(
                    "UPDATE op SET unseen = 0 WHERE matter_id = ? AND artifact_id = ? AND unseen = 1",
                    (matter_id, artifact_id),
                )
            else:
                cur = conn.execute(
                    "UPDATE op SET unseen = 0 WHERE matter_id = ? AND unseen = 1",
                    (matter_id,),
                )
            self._append_event(conn, "owner", "input", "ops_seen", matter_id, {"count": cur.rowcount})
            return cur.rowcount

    def _render_template_from_facts(
        self, conn: sqlite3.Connection, matter_id: str, template: str
    ) -> tuple[str, list[str]]:
        """템플릿의 모든 {f:anchor}를 현재 건의 활성 사실로 서버에서 직접 렌더링한다."""
        # 닫히지 않은 {f: 검사
        stripped = _strip_placeholders(template)
        if "{f:" in stripped:
            raise DomainRefusal("ANCHOR_UNKNOWN", "닫히지 않은 {f:...} 자리표가 있습니다.")
        if ANY_DIGIT_RE.search(stripped):
            raise DomainRefusal(
                "TEMPLATE_RAW_DIGITS",
                "템플릿의 {f:자리표} 바깥에 생숫자(전각 포함)를 직접 적을 수 없습니다.",
            )

        anchors = PLACEHOLDER_RE.findall(template)
        rows = conn.execute(
            """
            SELECT id, key, anchor, value, ciphertext, grade
            FROM fact
            WHERE matter_id = ? AND superseded_by IS NULL
            ORDER BY updated_seq DESC, created_at DESC
            """,
            (matter_id,),
        ).fetchall()
        by_anchor: dict[str, str] = {}
        by_key: dict[str, str] = {}
        for r in rows:
            if r["ciphertext"] is not None or r["value"] is None:
                continue
            by_anchor.setdefault(r["anchor"], str(r["value"]))
            by_key.setdefault(r["key"], str(r["value"]))

        missing: list[str] = []
        used: list[str] = []

        def _repl(m: re.Match[str]) -> str:
            ref = m.group(1)
            if ref in by_anchor:
                used.append(ref)
                return by_anchor[ref]
            if ref in by_key:
                used.append(ref)
                return by_key[ref]
            missing.append(ref)
            return m.group(0)

        rendered = PLACEHOLDER_RE.sub(_repl, template)
        if missing:
            raise DomainRefusal(
                "ANCHOR_UNKNOWN",
                f"등록되지 않은 자리표가 있습니다: {', '.join(missing[:5])}",
                context={"missing_anchors": missing[:8], "available_anchors": sorted(by_anchor.keys())[:20]},
            )
        return rendered, used

    def publish_view_artifact(
        self,
        view_id: str,
        matter_id: str,
        occ: str,
        template: str,
        rendered: str | None,
        checked_at: str | None,
        *,
        input_gen: int = 1,
        verify_server_render: bool = False,
    ) -> dict[str, Any]:
        now = now_ts()
        with self.immediate() as conn:
            mrow = conn.execute("SELECT id, locked FROM matter WHERE id = ?", (matter_id,)).fetchone()
            if mrow is None or mrow["locked"]:
                raise DomainRefusal("NOT_VISIBLE", "건을 찾을 수 없거나 잠긴 서랍입니다.")
            existing_view = conn.execute(
                "SELECT v.matter_id, m.locked FROM view_artifact v JOIN matter m ON m.id = v.matter_id WHERE v.id = ?",
                (view_id,),
            ).fetchone()
            if existing_view is not None:
                if existing_view["matter_id"] != matter_id:
                    raise DomainRefusal(
                        "CROSS_MATTER_FORBIDDEN",
                        f"발행 화면 ID({view_id})가 다른 건({existing_view['matter_id']}) 소속입니다.",
                        context={"view_id": view_id, "matter_id": matter_id},
                    )
                if existing_view["locked"]:
                    raise DomainRefusal("NOT_VISIBLE", "잠긴 서랍의 발행 화면은 수정할 수 없습니다.")

            # 전각 숫자(０-９)도 {f:...} 바깥에서 차단
            stripped = _strip_placeholders(template)
            if re.search(r"[\uFF10-\uFF19]", stripped):
                raise DomainRefusal(
                    "TEMPLATE_RAW_DIGITS",
                    "템플릿에 전각 생숫자를 직접 적을 수 없습니다.",
                )

            final_rendered = rendered if rendered is not None else ""
            if verify_server_render:
                server_rendered, _ = self._render_template_from_facts(conn, matter_id, template)
                if rendered is not None and rendered.strip() != server_rendered.strip():
                    raise DomainRefusal(
                        "RENDER_MISMATCH",
                        "제출한 rendered 문자열이 실제 장부 사실 렌더링 결과와 일치하지 않습니다.",
                        context={"expected_rendered": server_rendered},
                    )
                final_rendered = server_rendered

            conn.execute(
                """
                INSERT INTO view_artifact(id, matter_id, occ, template, rendered, checked_at, input_gen, stale, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                ON CONFLICT(id) DO UPDATE SET
                    occ = excluded.occ,
                    template = excluded.template,
                    rendered = excluded.rendered,
                    checked_at = excluded.checked_at,
                    input_gen = excluded.input_gen,
                    stale = 0,
                    created_at = excluded.created_at
                """,
                (view_id, matter_id, occ, template, final_rendered, checked_at, input_gen, now),
            )
            self._append_event(
                conn,
                "maker",
                "none",
                "view_publish",
                matter_id,
                {"view_id": view_id, "occ": occ, "has_checked_at": bool(checked_at)},
            )
            row = conn.execute("SELECT * FROM view_artifact WHERE id = ?", (view_id,)).fetchone()
        return dict(row)

    # ── Contacts, Envelopes, Slots, Effects, Approvals, Witness Execution ─
    def add_contact(
        self,
        contact_id: str,
        name: str,
        channel: str,
        address: str,
        *,
        status: str = "verified",
        integ: int = 3,
        alias: str = "",
    ) -> dict[str, Any]:
        cid_clean = str(contact_id or "").strip()
        if cid_clean.lower().startswith("web:") or cid_clean.lower().startswith("c:web:"):
            raise DomainRefusal(
                "WEB_UNTRUSTED",
                "웹 네임스페이스(web:*)는 연락처로 등록할 수 없습니다.",
                context={"contact_id": cid_clean},
            )
        now = now_ts()
        with self.immediate() as conn:
            seq = self._append_event(
                conn,
                "owner",
                "input",
                "contact_upsert",
                None,
                {"contact_id": contact_id, "status": status, "integ": integ},
            )
            conn.execute(
                """
                INSERT INTO contact(id, name, alias, channel, address, status, integ, verified_at, updated_seq)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    alias = excluded.alias,
                    channel = excluded.channel,
                    address = excluded.address,
                    status = excluded.status,
                    integ = excluded.integ,
                    verified_at = excluded.verified_at,
                    updated_seq = excluded.updated_seq
                """,
                (contact_id, name, alias, channel, address, status, integ, now if status == "verified" else None, seq),
            )
            row = conn.execute("SELECT * FROM contact WHERE id = ?", (contact_id,)).fetchone()
        return dict(row)

    def build_address_book(self, conn: sqlite3.Connection | None = None) -> AddressBook:
        if conn is not None:
            contacts = conn.execute("SELECT * FROM contact").fetchall()
            matters = conn.execute("SELECT id, title FROM matter").fetchall()
        else:
            with self.connect() as c:
                contacts = c.execute("SELECT * FROM contact").fetchall()
                matters = c.execute("SELECT id, title FROM matter").fetchall()
        return AddressBook(
            names=tuple((c["id"], c["name"]) for c in contacts),
            alias=tuple((c["id"], c["alias"]) for c in contacts if c["alias"]),
            ways=tuple((c["id"], f"{c['channel']}:{c['address']}") for c in contacts),
            titles=tuple((m["id"], m["title"]) for m in matters),
        )

    def create_envelope(
        self,
        matter_id: str,
        allowed_verbs: list[str],
        allowed_contacts: list[str],
        allowed_fields: list[str] | None = None,
        *,
        ttl_seconds: int = 86400,
    ) -> str:
        eid = f"env:{secrets.token_hex(5)}"
        now = now_ts()
        with self.immediate() as conn:
            seq = self._append_event(
                conn,
                "owner",
                "input",
                "envelope_freeze",
                matter_id,
                {"envelope_id": eid, "verbs": allowed_verbs},
            )
            conn.execute(
                """
                INSERT INTO envelope(id, matter_id, allowed_verbs_json, allowed_contacts_json, allowed_fields_json, frozen_at, expires_at, created_by_event)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eid,
                    matter_id,
                    json.dumps(allowed_verbs, ensure_ascii=False),
                    json.dumps(allowed_contacts, ensure_ascii=False),
                    json.dumps(allowed_fields or [], ensure_ascii=False),
                    now,
                    now + ttl_seconds,
                    seq,
                ),
            )
        return eid

    def _get_or_create_slot_in_tx(
        self,
        conn: sqlite3.Connection,
        matter_id: str,
        contact_id: str | None,
        purpose: str,
        occ_window: str,
        *,
        target_key: str | None = None,
    ) -> dict[str, Any]:
        slot_key = f"{matter_id}|{contact_id or target_key or 'web'}|{purpose}|{occ_window}"
        now = now_ts()
        row = conn.execute("SELECT * FROM slot WHERE slot_key = ?", (slot_key,)).fetchone()
        if row is not None:
            return dict(row)
        sid = f"slot:{hashlib.sha256(slot_key.encode()).hexdigest()[:12]}"
        conn.execute(
            """
            INSERT INTO slot(id, slot_key, matter_id, contact_id, purpose, occ_window, state, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 'open', ?)
            """,
            (sid, slot_key, matter_id, contact_id, purpose, occ_window, now),
        )
        row = conn.execute("SELECT * FROM slot WHERE id = ?", (sid,)).fetchone()
        return dict(row)

    def get_or_create_slot(self, matter_id: str, contact_id: str, purpose: str, occ_window: str) -> dict[str, Any]:
        with self.immediate() as conn:
            return self._get_or_create_slot_in_tx(conn, matter_id, contact_id, purpose, occ_window)

    def propose_effect(
        self,
        *,
        matter_id: str,
        contact_id: str | None,
        envelope_id: str,
        verb: str,
        cls: str,
        occ: str,
        purpose: str,
        body: str,
        web_target: str = "",
        fact_refs: list[str] | None = None,
        carried: list[dict[str, Any]] | None = None,
        files: list[list[str]] | None = None,
        amount: int = 0,
        at_time: str = "",
        until_time: str = "",
        actor: str = "steward",
    ) -> dict[str, Any]:
        with self.immediate() as conn:
            matter = conn.execute("SELECT * FROM matter WHERE id = ?", (matter_id,)).fetchone()
            if matter is None or (actor != "owner" and matter["locked"]):
                raise DomainRefusal("NOT_VISIBLE", "건을 찾을 수 없거나 잠긴 서랍입니다.")
            env_row = conn.execute("SELECT * FROM envelope WHERE id = ?", (envelope_id,)).fetchone()
            if env_row is None:
                raise KeyError(f"envelope not found: {envelope_id}")
            if env_row["matter_id"] != matter_id:
                raise DomainRefusal(
                    "CROSS_MATTER_FORBIDDEN",
                    f"권한 봉투({envelope_id})는 현재 건({matter_id}) 소속이 아닙니다.",
                )

            contact = None
            target_id = ""
            if contact_id is not None:
                contact = conn.execute("SELECT * FROM contact WHERE id = ?", (contact_id,)).fetchone()
                if contact is None:
                    raise KeyError(f"contact not found: {contact_id}")
                target_id = contact_id
                via = f"{contact['channel']}:{contact['address']}"
                to_integ = int(contact["integ"])
                to_verified = contact["status"] == "verified"
                to_until = float(contact["valid_until"])
            else:
                if not web_target or verb not in ("web.submit", "web.aside_prepare"):
                    raise DomainRefusal(
                        "INVALID_ARGUMENT",
                        "contact_id가 없는 효과는 web_target과 web.submit/web.aside_prepare 행위만 허용됩니다.",
                    )
                import urllib.parse as _up
                thost = (_up.urlparse(web_target).hostname or "").lower()
                allowed_who = json.loads(env_row["allowed_contacts_json"])
                if f"domain:{thost}" in allowed_who:
                    target_id = f"domain:{thost}"
                else:
                    target_id = f"web_target:{web_target}"
                via = f"web:{web_target}"
                to_integ = 3
                to_verified = True
                to_until = float(env_row["expires_at"])

            # 웹 사실(web:*) 및 타 건/없는/등급 1 사실 참조 차단
            for fid in fact_refs or []:
                if not isinstance(fid, str) or fid.startswith("web:"):
                    raise DomainRefusal(
                        "WEB_UNTRUSTED",
                        "웹 참고 자료(web:*)는 외부 발송 근거로 승격할 수 없습니다.",
                    )
                frow = conn.execute(
                    "SELECT id, matter_id, grade, superseded_by FROM fact WHERE id = ?", (fid,)
                ).fetchone()
                if frow is None or frow["matter_id"] != matter_id or frow["superseded_by"] is not None:
                    raise DomainRefusal(
                        "EVIDENCE_INVALID",
                        f"참조한 근거 사실({fid})을 현재 건에서 찾을 수 없거나 대체되었습니다.",
                    )
                if int(frow["grade"]) < 2:
                    raise DomainRefusal(
                        "EVIDENCE_INVALID",
                        f"등급 1 참고 사실({fid})만으로는 발송 근거로 사용할 수 없습니다.",
                    )

            slot_key = f"{matter_id}|{contact_id or target_id}|{purpose}|{occ}"
            epoch = self.get_epoch(conn)
            eff_id = f"eff:{secrets.token_hex(6)}"
            salt = secrets.token_hex(8)

            carried_vals = tuple(
                Val(
                    ref=c.get("ref", ""),
                    kind=c.get("kind", "값"),
                    integ=int(c.get("integ", 3)),
                    value=str(c.get("value", "")),
                )
                for c in (carried or [])
            )
            files_tuple = tuple((f[0], f[1]) for f in (files or []))
            unseen_ops = conn.execute(
                "SELECT path, new_val FROM op WHERE matter_id = ? AND unseen = 1", (matter_id,)
            ).fetchall()
            spoken = tuple(f"{r['path']}: {r['new_val']}" for r in unseen_ops)

            spec = EffectSpec(
                id=eff_id,
                verb=verb,
                cls=cls,
                matter=matter_id,
                to=frozenset({target_id}),
                via=via,
                occ=occ,
                purpose=purpose,
                carried=carried_vals,
                text=TextSpec(form="", integ=1 if actor != "owner" else 4, body=body),
                files=files_tuple,
                at=at_time,
                until=until_time,
                amount=amount,
                again="",
                epoch=epoch,
                salt=salt,
                to_integ=to_integ,
                to_verified=to_verified,
                to_until=to_until,
                spoken=spoken,
                slot_key=slot_key,
                envelope_id=envelope_id,
            )

            permits = [
                PermitSpec(
                    verb=v,
                    matter=env_row["matter_id"],
                    who=frozenset(json.loads(env_row["allowed_contacts_json"])),
                    may_tell=frozenset(json.loads(env_row["allowed_fields_json"])),
                    times=10,
                    until=float(env_row["expires_at"]),
                )
                for v in json.loads(env_row["allowed_verbs_json"])
            ]
            book = self.build_address_book(conn)
            verdict, card_lines = evaluate_gate(spec, permits, now=now_ts(), hush=bool(matter["hush"]), book=book)
            if verdict == "거절":
                # 대문 거절 시 slot 고아 행도 생성하지 않고 즉시 중단!
                raise PermissionError("대문 거절: " + "; ".join(card_lines))

            slot = self._get_or_create_slot_in_tx(conn, matter_id, contact_id, purpose, occ, target_key=target_id)
            dig = job_digest(spec)
            face_lines = build_face(spec, book)
            warn_lines = [line for line in card_lines if line not in face_lines]

            seq = self._append_event(
                conn,
                actor if actor in ("owner", "steward", "maker") else "steward",
                "none",
                "effect_propose",
                matter_id,
                {"effect_id": eff_id, "slot_id": slot["id"], "digest": dig[:16], "cls": cls, "web_target": web_target},
            )
            conn.execute(
                """
                INSERT INTO effect(
                    id, matter_id, slot_id, envelope_id, contact_id, web_target, verb, cls, via, occ, purpose,
                    carried_json, body, files_json, warnings_json, at_time, until_time, amount, again_id,
                    epoch, salt, digest, face_json, fact_refs_json, state, created_seq, updated_seq
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, 'draft', ?, ?)
                """,
                (
                    eff_id,
                    matter_id,
                    slot["id"],
                    envelope_id,
                    contact_id,
                    web_target,
                    verb,
                    cls,
                    via,
                    occ,
                    purpose,
                    json.dumps(carried or [], ensure_ascii=False),
                    body,
                    json.dumps(files or [], ensure_ascii=False),
                    json.dumps(warn_lines, ensure_ascii=False),
                    at_time,
                    until_time,
                    amount,
                    epoch,
                    salt,
                    dig,
                    json.dumps(card_lines, ensure_ascii=False),
                    json.dumps(fact_refs or [], ensure_ascii=False),
                    seq,
                    seq,
                ),
            )
            row = conn.execute("SELECT * FROM effect WHERE id = ?", (eff_id,)).fetchone()
            return dict(row)

    def get_effect(self, effect_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM effect WHERE id = ?", (effect_id,)).fetchone()
        return dict(row) if row else None

    def list_effects_summary(self, matter_id: str) -> list[dict[str, Any]]:
        """건의 외부 효과 목록을 반환하며, 승인 후 변동(moved)이 있으면 needs_reapproval 파생 상태를 노출한다."""
        with self.connect() as conn:
            effs = conn.execute(
                """
                SELECT id, verb, cls, purpose, occ, state, created_seq, updated_seq
                FROM effect WHERE matter_id = ?
                ORDER BY created_seq DESC LIMIT 20
                """,
                (matter_id,),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for e in effs:
                d = dict(e)
                if d["state"] == "approved":
                    app = conn.execute(
                        "SELECT id, invalidated_seq, invalid_reason FROM approval WHERE effect_id = ? ORDER BY created_at DESC LIMIT 1",
                        (d["id"],),
                    ).fetchone()
                    if app:
                        mv = conn.execute(
                            "SELECT reason FROM moved WHERE approval_id = ?", (app["id"],)
                        ).fetchall()
                        if app["invalidated_seq"] is not None or mv:
                            d["state"] = "needs_reapproval"
                            d["moved_reasons"] = [r["reason"] for r in mv] or ([app["invalid_reason"]] if app["invalid_reason"] else [])
                out.append(d)
        return out

    def approve_effect(
        self,
        effect_id: str,
        *,
        seal_token: str,
        voice: str = "seal",
        seen_lines: list[str] | None = None,
    ) -> dict[str, Any]:
        """네이티브 도장(voice='seal')으로 일회성 결재 레코드를 기록한다."""
        if voice != "seal" or not seal_token or len(seal_token) < 16:
            raise PermissionError("R2/R3 결재는 유효한 브라우저 밖 네이티브 도장(seal_token)이 필수입니다")
        now = now_ts()
        with self.immediate() as conn:
            eff = conn.execute("SELECT * FROM effect WHERE id = ?", (effect_id,)).fetchone()
            if eff is None:
                raise KeyError(f"effect not found: {effect_id}")
            if str(eff["verb"]).startswith(("plugin.", "channel.")):
                raise PermissionError("native Outbound.seal required")
            if eff["contact_id"] is not None:
                contact = conn.execute("SELECT * FROM contact WHERE id = ?", (eff["contact_id"],)).fetchone()
                if contact is None or contact["status"] != "verified":
                    raise PermissionError("미검증(unverified) 수신처는 승인할 수 없습니다")
            elif not eff["web_target"]:
                raise PermissionError("수신처 또는 웹 제출 대상이 없는 효과는 승인할 수 없습니다")
            face_lines = json.loads(eff["face_json"])
            if seen_lines is not None and set(face_lines) - set(seen_lines):
                raise PermissionError("사람이 읽지 않은 카드 줄이 남아 있어 승인할 수 없습니다")

            app_id = f"app:{secrets.token_hex(6)}"
            seq = self._append_event(
                conn,
                "owner",
                "seal",
                "effect_approve",
                eff["matter_id"],
                {"approval_id": app_id, "effect_id": effect_id, "digest": eff["digest"][:16]},
            )
            conn.execute(
                """
                INSERT INTO approval(id, effect_id, digest, face_json, approved_seq, voice, seal_token, used, created_at)
                VALUES (?, ?, ?, ?, ?, 'seal', ?, 0, ?)
                """,
                (app_id, effect_id, eff["digest"], eff["face_json"], seq, seal_token, now),
            )
            conn.execute("UPDATE effect SET state = 'approved' WHERE id = ?", (effect_id,))
            row = conn.execute("SELECT * FROM approval WHERE id = ?", (app_id,)).fetchone()
        return dict(row)

    def check_moved(self, approval_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM moved WHERE approval_id = ?", (approval_id,)).fetchall()
        return [dict(r) for r in rows]

    def execute_approved_effect(
        self,
        effect_id: str,
        approval_id: str,
        sender_fn,
    ) -> dict[str, Any]:
        """3중 결속 대문 검증 + 발송 전 독립 증인 선점(CAS) 후 단 1회 발송을 집행한다."""
        from .outbound import Outbound

        if type(sender_fn) is Outbound and sender_fn.ledger is self:
            return sender_fn._execute(effect_id, approval_id)
        with self.immediate() as conn:
            eff = conn.execute("SELECT * FROM effect WHERE id = ?", (effect_id,)).fetchone()
            app = conn.execute("SELECT * FROM approval WHERE id = ?", (approval_id,)).fetchone()
            if eff is None or app is None:
                raise KeyError("effect or approval not found")
            if str(eff["verb"]).startswith(("plugin.", "channel.")):
                raise PermissionError("protected route, generic sender refused")
            if app["effect_id"] != effect_id:
                raise PermissionError("approval does not match effect")
            if app["used"]:
                raise PermissionError("one-time approval already consumed")
            if app["invalidated_seq"] is not None:
                raise PermissionError(f"승인 후 변동 감지(moved): 이미 무효화된 승인입니다 ({app['invalid_reason']})")
            moved_rows = conn.execute("SELECT * FROM moved WHERE approval_id = ?", (approval_id,)).fetchall()
            if moved_rows:
                reasons = [r["detail"] for r in moved_rows]
                reason_codes = ",".join(sorted({r["reason"] for r in moved_rows}))
                inv_seq = self._append_event(
                    conn,
                    "gate",
                    "none",
                    "approval_invalidated",
                    eff["matter_id"],
                    {"approval_id": approval_id, "effect_id": effect_id, "reasons": reason_codes},
                )
                conn.execute(
                    "UPDATE approval SET invalidated_seq = ?, invalid_reason = ? WHERE id = ?",
                    (inv_seq, reason_codes, approval_id),
                )
                # Commit invalidation before raising!
                eff_dict = None
                raise_msg = "승인 후 변동 감지(moved): " + " | ".join(reasons)
            else:
                raise_msg = None
                if app["digest"] != eff["digest"]:
                    raise PermissionError("digest mismatch between approval and effect")
                slot = conn.execute("SELECT * FROM slot WHERE id = ?", (eff["slot_id"],)).fetchone()
                if slot["state"] in ("reserved", "uncertain", "sent"):
                    raise PermissionError(f"slot already locked/used: {slot['state']}")
                eff_dict = dict(eff)
                slot_dict = dict(slot)

        if raise_msg is not None:
            raise PermissionError(raise_msg)

        assert eff_dict is not None
        # 핵심 불변식: 외부 전송 직전 독립 증인에게 CAS 선점 요청!
        claim = self.witness.reserve_before_send(slot_dict["slot_key"], effect_id, eff_dict["digest"])
        if not claim.granted:
            raise PermissionError(f"독립 증인 거절(이중 발송 차단): {claim.reason}")

        att_id = f"att:{secrets.token_hex(6)}"
        now = now_ts()
        with self.immediate() as conn:
            conn.execute("UPDATE approval SET used = 1 WHERE id = ?", (approval_id,))
            conn.execute(
                "UPDATE slot SET state = 'uncertain', locked_by_effect = ? WHERE id = ?",
                (effect_id, slot_dict["id"]),
            )
            conn.execute("UPDATE effect SET state = 'uncertain' WHERE id = ?", (effect_id,))
            conn.execute(
                """
                INSERT INTO attempt(id, effect_id, approval_id, slot_key, digest, witness_seq, state, started_at)
                VALUES (?, ?, ?, ?, ?, ?, 'uncertain', ?)
                """,
                (att_id, effect_id, approval_id, slot_dict["slot_key"], eff_dict["digest"], claim.seq, now),
            )
            self._append_event(
                conn,
                "gate",
                "none",
                "attempt_depart",
                eff_dict["matter_id"],
                {"attempt_id": att_id, "effect_id": effect_id, "witness_seq": claim.seq},
            )

        try:
            result = sender_fn(eff_dict, claim.seq)
        except Exception as exc:
            with self.immediate() as conn:
                conn.execute(
                    "UPDATE attempt SET state = 'failed', finished_at = ?, error = ? WHERE id = ?",
                    (now_ts(), str(exc), att_id),
                )
                conn.execute("UPDATE effect SET state = 'failed' WHERE id = ?", (effect_id,))
                self._append_event(
                    conn,
                    "world",
                    "channel",
                    "attempt_failed",
                    eff_dict["matter_id"],
                    {"attempt_id": att_id, "error": str(exc)[:120]},
                )
            self.witness.mark_outcome(slot_dict["slot_key"], effect_id, "failed")
            raise

        with self.immediate() as conn:
            conn.execute(
                "UPDATE attempt SET state = 'confirmed', finished_at = ? WHERE id = ?",
                (now_ts(), att_id),
            )
            conn.execute("UPDATE slot SET state = 'sent' WHERE id = ?", (slot_dict["id"],))
            conn.execute("UPDATE effect SET state = 'confirmed' WHERE id = ?", (effect_id,))
            self._append_event(
                conn,
                "world",
                "channel",
                "attempt_confirmed",
                eff_dict["matter_id"],
                {"attempt_id": att_id, "witness_seq": claim.seq},
            )
        self.witness.mark_outcome(slot_dict["slot_key"], effect_id, "confirmed")
        return {"ok": True, "attempt_id": att_id, "witness_seq": claim.seq, "result": result}

    # ── Ask (물음 및 주인 답변) & Note (메모 본문 저장) ───────────────────
    def create_ask(
        self,
        matter_id: str,
        about: str,
        question: str,
        options: list[str],
        *,
        actor: str = "steward",
        run_id: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(options, list) or not options or not all(isinstance(o, str) and o.strip() for o in options):
            raise DomainRefusal("INVALID_ARGUMENT", "options는 비어 있지 않은 문자열 목록이어야 합니다.")
        now = now_ts()
        with self.immediate() as conn:
            mrow = conn.execute("SELECT locked FROM matter WHERE id = ?", (matter_id,)).fetchone()
            if mrow is None or (actor != "owner" and mrow["locked"]):
                raise DomainRefusal("NOT_VISIBLE", "건을 찾을 수 없거나 잠긴 서랍입니다.")
            # 동일 (matter_id, about, question) 대기 질문 중복 방지
            dup = conn.execute(
                """
                SELECT * FROM ask
                WHERE matter_id = ? AND about = ? AND question = ? AND state = 'queued'
                ORDER BY created_at DESC LIMIT 1
                """,
                (matter_id, about, question),
            ).fetchone()
            if dup is not None:
                d = dict(dup)
                d["options"] = json.loads(d["options_json"])
                d["deduplicated"] = True
                return d
            aid = f"ask:{secrets.token_hex(4)}"
            conn.execute(
                """
                INSERT INTO ask(id, matter_id, about, question, options_json, state, created_at)
                VALUES (?, ?, ?, ?, ?, 'queued', ?)
                """,
                (aid, matter_id, about, question, json.dumps(options, ensure_ascii=False), now),
            )
            self._append_event(
                conn,
                actor if actor in ("owner", "steward", "maker") else "steward",
                "none",
                "ask_create",
                matter_id,
                {"ask_id": aid, "about": about, "run_id": run_id or ""},
            )
            row = conn.execute("SELECT * FROM ask WHERE id = ?", (aid,)).fetchone()
        d = dict(row)
        d["options"] = json.loads(d["options_json"])
        d["deduplicated"] = False
        return d

    def answer_ask(self, ask_id: str, answer: str) -> dict[str, Any]:
        """주인이 질문(ask)에 답변을 기록한다 (stage2_contract.md 규격)."""
        if not isinstance(answer, str) or not answer.strip():
            raise DomainRefusal("INVALID_ARGUMENT", "답변 내용이 비어 있습니다.")
        with self.immediate() as conn:
            row = conn.execute("SELECT * FROM ask WHERE id = ?", (ask_id,)).fetchone()
            if row is None:
                raise KeyError(f"ask not found: {ask_id}")
            conn.execute(
                "UPDATE ask SET state = 'answered', answer = ? WHERE id = ?",
                (answer.strip(), ask_id),
            )
            self._append_event(
                conn,
                "owner",
                "input",
                "ask_answer",
                row["matter_id"],
                {"ask_id": ask_id, "about": row["about"]},
            )
            updated = conn.execute("SELECT * FROM ask WHERE id = ?", (ask_id,)).fetchone()
        d = dict(updated)
        d["options"] = json.loads(d["options_json"])
        return d

    def list_asks(self, matter_id: str, *, include_answered: bool = True, limit: int = 20) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if include_answered:
                rows = conn.execute(
                    """
                    SELECT * FROM ask
                    WHERE matter_id = ? AND state IN ('queued', 'answered')
                    ORDER BY CASE WHEN state = 'queued' THEN 0 ELSE 1 END, created_at DESC
                    LIMIT ?
                    """,
                    (matter_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM ask WHERE matter_id = ? AND state = 'queued' ORDER BY created_at DESC LIMIT ?",
                    (matter_id, limit),
                ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["options"] = json.loads(d["options_json"])
            out.append(d)
        return out

    def add_note(
        self,
        matter_id: str,
        content: str,
        *,
        model: str = "steward",
        run_id: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(content, str) or not content.strip():
            raise DomainRefusal("INVALID_ARGUMENT", "메모 내용이 비어 있습니다.")
        now = now_ts()
        nid = f"note:{secrets.token_hex(5)}"
        with self.immediate() as conn:
            mrow = conn.execute("SELECT locked FROM matter WHERE id = ?", (matter_id,)).fetchone()
            if mrow is None or mrow["locked"]:
                raise DomainRefusal("NOT_VISIBLE", "건을 찾을 수 없거나 잠긴 서랍입니다.")
            seq = self._append_event(
                conn,
                "steward",
                "none",
                "steward_note",
                matter_id,
                {"note_id": nid, "model": model, "note_len": len(content)},
            )
            conn.execute(
                """
                INSERT INTO note(id, matter_id, run_id, model, content, event_seq, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (nid, matter_id, run_id, model, content.strip(), seq, now),
            )
        return {"note_id": nid, "event_seq": seq, "note_recorded": True, "content_len": len(content.strip())}

    def list_notes(self, matter_id: str, *, limit: int = 10) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT id, run_id, model, content, event_seq, created_at FROM note WHERE matter_id = ? ORDER BY created_at DESC, event_seq DESC LIMIT ?",
                (matter_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    # ── Brain Run / Run Step / Wake v2 (단독 복원 9/9) ────────────────────
    def start_brain_run(
        self,
        matter_id: str,
        adapter: str,
        *,
        model_label: str = "",
        task_id: str = "",
    ) -> dict[str, Any]:
        now = now_ts()
        rid = f"run:{secrets.token_hex(6)}"
        with self.immediate() as conn:
            mrow = conn.execute("SELECT id, locked FROM matter WHERE id = ?", (matter_id,)).fetchone()
            if mrow is None or mrow["locked"]:
                raise DomainRefusal("NOT_VISIBLE", "건을 찾을 수 없거나 잠긴 서랍입니다.")
            start_seq = self.latest_event_seq(conn)
            gen_row = conn.execute(
                "SELECT COALESCE(MAX(generation), 0) AS g FROM brain_run WHERE matter_id = ?", (matter_id,)
            ).fetchone()
            gen = int(gen_row["g"]) + 1
            conn.execute(
                """
                INSERT INTO brain_run(id, matter_id, task_id, adapter, model_label, start_seq, generation, state, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'running', ?, ?)
                """,
                (rid, matter_id, task_id, adapter, model_label, start_seq, gen, now, now),
            )
            row = conn.execute("SELECT * FROM brain_run WHERE id = ?", (rid,)).fetchone()
        return dict(row)

    def record_run_step(
        self,
        run_id: str,
        tool: str,
        outcome: str,
        *,
        error_code: str = "",
        object_type: str = "",
        object_id: str = "",
        detail: dict[str, Any] | None = None,
        event_seq: int | None = None,
    ) -> int | None:
        if not run_id:
            return None
        now = now_ts()
        try:
            with self.immediate() as conn:
                exists = conn.execute("SELECT id FROM brain_run WHERE id = ?", (run_id,)).fetchone()
                if exists is None:
                    return None
                row = conn.execute(
                    "SELECT COALESCE(MAX(step_no), 0) AS s FROM run_step WHERE run_id = ?", (run_id,)
                ).fetchone()
                step_no = int(row["s"]) + 1
                conn.execute(
                    """
                    INSERT INTO run_step(run_id, step_no, tool, outcome, error_code, object_type, object_id, detail_json, event_seq, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        step_no,
                        tool,
                        outcome,
                        error_code,
                        object_type,
                        object_id,
                        json.dumps(detail or {}, ensure_ascii=False),
                        event_seq,
                        now,
                    ),
                )
                return step_no
        except sqlite3.Error:
            return None

    def complete_brain_run(
        self,
        run_id: str,
        state: str,
        *,
        reason: str = "",
        finished_seq: int | None = None,
    ) -> None:
        now = now_ts()
        with self.immediate() as conn:
            seq = finished_seq if finished_seq is not None else self.latest_event_seq(conn)
            conn.execute(
                "UPDATE brain_run SET state = ?, reason = ?, finished_seq = ?, updated_at = ? WHERE id = ?",
                (state, reason[:240], seq, now, run_id),
            )

    def get_run_steps(self, run_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM run_step WHERE run_id = ? ORDER BY step_no ASC", (run_id,)
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["detail"] = json.loads(d["detail_json"])
            out.append(d)
        return out

    def get_run_finish_receipt(self, run_id: str, matter_id: str, after_seq: int) -> dict[str, Any] | None:
        """해당 brain_run에서 실제 모델이 서버 고정 run_id로 sallim_finish를 호출해 남긴 wake 영수증만 인정한다."""
        if not run_id:
            return None
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT w.*, e.actor AS event_actor
                FROM wake w JOIN event e ON e.seq = w.event_seq
                WHERE w.matter_id = ? AND w.run_id = ? AND w.event_seq > ? AND e.actor <> 'system'
                ORDER BY w.id DESC LIMIT 1
                """,
                (matter_id, run_id, after_seq),
            ).fetchone()
        if row is None:
            return None
        return dict(row)

    def has_run_ask_created(self, matter_id: str, after_seq: int, *, run_id: str | None = None) -> bool:
        """해당 실행이 남긴 미답변(queued) 자기 질문이 실제로 존재하는지 확인한다."""
        with self.connect() as conn:
            ev_rows = conn.execute(
                """
                SELECT body_json FROM event
                WHERE matter_id = ? AND seq > ? AND kind = 'ask_create' AND actor = 'steward'
                ORDER BY seq DESC
                """,
                (matter_id, after_seq),
            ).fetchall()
            for er in ev_rows:
                try:
                    payload = json.loads(er["body_json"])
                except json.JSONDecodeError:
                    continue
                if run_id and payload.get("run_id") != run_id:
                    continue
                aid = payload.get("ask_id")
                if not aid:
                    continue
                arow = conn.execute("SELECT state FROM ask WHERE id = ? AND matter_id = ?", (aid, matter_id)).fetchone()
                if arow is not None and arow["state"] == "queued":
                    return True
        return False

    def build_wake_context(
        self,
        conn: sqlite3.Connection,
        matter_id: str,
        *,
        run_id: str | None = None,
        todos: list[str] | None = None,
    ) -> dict[str, Any]:
        """wake v2 단독 복원(9/9)을 위한 자동 컨텍스트(read_set, failed_steps, drafts, pending_asks, notes, todos)를 조립한다."""
        read_set: list[dict[str, Any]] = []
        failed_steps: list[dict[str, Any]] = []

        if run_id:
            steps = conn.execute(
                "SELECT * FROM run_step WHERE run_id = ? ORDER BY step_no ASC", (run_id,)
            ).fetchall()
            seen_reads: set[str] = set()
            for st in steps:
                det = json.loads(st["detail_json"])
                if st["outcome"] == "ok" and st["tool"] in ("sallim_open", "sallim_open_batch", "sallim_read"):
                    key = f"{st['object_type']}:{st['object_id']}"
                    if key not in seen_reads and st["object_id"]:
                        seen_reads.add(key)
                        read_set.append(
                            {
                                "tool": st["tool"],
                                "object_type": st["object_type"],
                                "object_id": st["object_id"],
                                "anchor": det.get("anchor", ""),
                                "blob_id": det.get("blob_id", ""),
                            }
                        )
                elif st["outcome"] in ("refused", "error"):
                    failed_steps.append(
                        {
                            "tool": st["tool"],
                            "code": st["error_code"],
                            "object_id": st["object_id"],
                            "detail": det.get("detail", ""),
                        }
                    )

        # 발행 화면(view_artifact)과 편집 카드(artifact)를 type으로 명확히 구분!
        views = conn.execute(
            "SELECT id, occ, input_gen, rendered, checked_at FROM view_artifact WHERE matter_id = ? ORDER BY created_at DESC LIMIT 5",
            (matter_id,),
        ).fetchall()
        arts = conn.execute(
            "SELECT id, title, kind, placed_by FROM artifact WHERE matter_id = ? ORDER BY updated_at DESC LIMIT 8",
            (matter_id,),
        ).fetchall()
        drafts: list[dict[str, Any]] = [
            {
                "type": "view_artifact",
                "id": v["id"],
                "occ": v["occ"],
                "input_gen": v["input_gen"],
                "rendered": v["rendered"][:400],
                "checked_at": v["checked_at"],
            }
            for v in views
        ] + [
            {
                "type": "artifact",
                "id": a["id"],
                "title": a["title"],
                "kind": a["kind"],
                "placed_by": a["placed_by"],
            }
            for a in arts
        ]

        asks = conn.execute(
            "SELECT id, about, question, state, answer FROM ask WHERE matter_id = ? AND state IN ('queued', 'answered') ORDER BY created_at DESC LIMIT 8",
            (matter_id,),
        ).fetchall()
        pending_asks = [dict(a) for a in asks]

        notes = conn.execute(
            "SELECT id, model, content, event_seq FROM note WHERE matter_id = ? ORDER BY created_at DESC LIMIT 5",
            (matter_id,),
        ).fetchall()

        return {
            "read_set": read_set[:20],
            "failed_steps": failed_steps[:12],
            "drafts": drafts,
            "pending_asks": pending_asks,
            "notes": [dict(n) for n in notes],
            "todos": list(todos or []),
        }

    def save_wake(
        self,
        matter_id: str,
        hypothesis: str,
        verified_fact_ids: list[str],
        open_proposals: list[str],
        *,
        last_model: str,
        handoff_reason: str = "",
        actor: str = "steward",
        run_id: str | None = None,
        status: str = "completed",
        todos: list[str] | None = None,
        validate_refs: bool = False,
    ) -> dict[str, Any]:
        now = now_ts()
        with self.immediate() as conn:
            if run_id and actor != "system":
                br = conn.execute("SELECT * FROM brain_run WHERE id = ?", (run_id,)).fetchone()
                if br is not None:
                    if br["matter_id"] != matter_id:
                        raise DomainRefusal(
                            "CROSS_MATTER_FORBIDDEN",
                            f"실행 ID({run_id})가 현재 건({matter_id}) 소속이 아닙니다.",
                        )
                    dup_fin = conn.execute(
                        """
                        SELECT w.id FROM wake w JOIN event e ON e.seq = w.event_seq
                        WHERE w.run_id = ? AND e.actor <> 'system'
                        LIMIT 1
                        """,
                        (run_id,),
                    ).fetchone()
                    if dup_fin is not None:
                        raise DomainRefusal(
                            "WAKE_STALE",
                            f"한 실행({run_id})에서는 sallim_finish 영수증을 최대 1회만 기록할 수 있습니다.",
                        )
                    max_gen_row = conn.execute(
                        "SELECT COALESCE(MAX(generation), 0) AS g FROM brain_run WHERE matter_id = ?",
                        (matter_id,),
                    ).fetchone()
                    max_gen = int(max_gen_row["g"]) if max_gen_row else 0
                    if int(br["generation"]) < max_gen or br["state"] != "running":
                        raise DomainRefusal(
                            "WAKE_STALE",
                            f"이전 세대 또는 이미 종료된 실행({run_id})의 지연 마감은 차단됩니다.",
                        )

            if validate_refs:
                for fid in verified_fact_ids:
                    if not isinstance(fid, str) or fid.startswith("web:"):
                        raise DomainRefusal("WEB_UNTRUSTED", "웹 참고 자료(web:*)는 검증 사실 목록에 넣을 수 없습니다.")
                    frow = conn.execute(
                        "SELECT id, matter_id, grade, superseded_by FROM fact WHERE id = ?", (fid,)
                    ).fetchone()
                    if frow is None or frow["matter_id"] != matter_id or frow["superseded_by"] is not None:
                        raise DomainRefusal(
                            "INVALID_REFERENCE",
                            f"존재하지 않거나 폐기된 사실 ID가 포함되었습니다: {fid}",
                            context={"invalid_fact_id": fid},
                        )
                    if int(frow["grade"]) < 2:
                        raise DomainRefusal(
                            "EVIDENCE_INVALID",
                            f"등급 1 참고 사실({fid})은 검증 사실 목록(verified_fact_ids)에 넣을 수 없습니다.",
                            context={"invalid_fact_id": fid, "grade": int(frow["grade"])},
                        )

            prev_row = conn.execute(
                "SELECT id FROM wake WHERE matter_id = ? ORDER BY id DESC LIMIT 1", (matter_id,)
            ).fetchone()
            parent_wake_id = int(prev_row["id"]) if prev_row else None

            ctx = self.build_wake_context(
                conn,
                matter_id,
                run_id=run_id,
                todos=todos if todos is not None else list(open_proposals),
            )
            seq = self._append_event(
                conn,
                actor if actor in ("owner", "steward", "maker", "system") else "steward",
                "none",
                "wake_save",
                matter_id,
                {"last_model": last_model, "reason": handoff_reason, "run_id": run_id or "", "status": status},
            )
            cur = conn.execute(
                """
                INSERT INTO wake(
                    matter_id, hypothesis, verified_fact_ids_json, open_proposals_json,
                    last_model, handoff_reason, event_seq, updated_at,
                    schema_version, run_id, parent_wake_id, snapshot_seq, status, context_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 2, ?, ?, ?, ?, ?)
                """,
                (
                    matter_id,
                    hypothesis,
                    json.dumps(verified_fact_ids, ensure_ascii=False),
                    json.dumps(open_proposals, ensure_ascii=False),
                    last_model,
                    handoff_reason,
                    seq,
                    now,
                    run_id,
                    parent_wake_id,
                    seq,
                    status,
                    json.dumps(ctx, ensure_ascii=False),
                ),
            )
            row = conn.execute("SELECT * FROM wake WHERE id = ?", (cur.lastrowid,)).fetchone()
        return self._hydrate_wake_row(dict(row))

    def _hydrate_wake_row(self, d: dict[str, Any]) -> dict[str, Any]:
        d["verified_fact_ids"] = json.loads(d["verified_fact_ids_json"])
        d["open_proposals"] = json.loads(d["open_proposals_json"])
        try:
            d["context"] = json.loads(d.get("context_json") or "{}")
        except json.JSONDecodeError:
            d["context"] = {}
        return d

    def load_wake(self, matter_id: str, *, include_locked: bool = False) -> dict[str, Any] | None:
        if self.get_matter(matter_id, include_locked=include_locked) is None:
            return None
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM wake WHERE matter_id = ? ORDER BY id DESC LIMIT 1",
                (matter_id,),
            ).fetchone()
            if row is None:
                return None
            d = self._hydrate_wake_row(dict(row))
            snap_seq = int(d.get("snapshot_seq") or d.get("event_seq") or 0)
            # 검증 사실 요약 및 변경 여부(changed_since)를 현재 권한 아래 실시간 결합
            facts_detail: list[dict[str, Any]] = []
            changed_since: list[dict[str, Any]] = []
            for fid in d["verified_fact_ids"][:20]:
                fr = conn.execute(
                    "SELECT id, key, value, ciphertext, grade, anchor, updated_seq, superseded_by FROM fact WHERE id = ? AND matter_id = ?",
                    (fid, matter_id),
                ).fetchone()
                if fr is None:
                    changed_since.append({"type": "fact_missing", "id": fid})
                    continue
                needs_recheck = bool(fr["updated_seq"] > snap_seq or fr["superseded_by"] is not None)
                if needs_recheck:
                    changed_since.append({"type": "fact_changed", "id": fid, "anchor": fr["anchor"]})
                facts_detail.append(
                    {
                        "id": fr["id"],
                        "key": fr["key"],
                        "anchor": fr["anchor"],
                        "grade": fr["grade"],
                        "value": "[암호화 보호됨]" if fr["ciphertext"] is not None else fr["value"],
                        "needs_recheck": needs_recheck,
                    }
                )
            d["facts"] = facts_detail

            # 저장 당시 스냅샷이 아니라 현재 DB의 실시간 질문(ask)·발행 화면(view_artifact)·아티팩트 상태를 동적 투영!
            ctx = dict(d["context"])
            snap_asks_by_id = {
                a.get("id"): a for a in (ctx.get("pending_asks") or []) if isinstance(a, dict) and a.get("id")
            }
            live_ask_rows = conn.execute(
                "SELECT id, about, question, state, answer FROM ask WHERE matter_id = ? ORDER BY created_at DESC LIMIT 12",
                (matter_id,),
            ).fetchall()
            live_asks = [dict(a) for a in live_ask_rows]
            for a in live_asks:
                prev_a = snap_asks_by_id.get(a["id"])
                if prev_a is not None and prev_a.get("state") == "queued" and a["state"] == "answered":
                    changed_since.append(
                        {"type": "ask_answered", "id": a["id"], "about": a["about"], "answer": a["answer"]}
                    )

            snap_views_by_id = {
                v.get("id"): v
                for v in (ctx.get("drafts") or [])
                if isinstance(v, dict) and v.get("type") == "view_artifact" and v.get("id")
            }
            live_views = conn.execute(
                "SELECT id, occ, input_gen, rendered, checked_at FROM view_artifact WHERE matter_id = ? ORDER BY created_at DESC LIMIT 5",
                (matter_id,),
            ).fetchall()
            live_arts = conn.execute(
                "SELECT id, title, kind, placed_by FROM artifact WHERE matter_id = ? ORDER BY updated_at DESC LIMIT 8",
                (matter_id,),
            ).fetchall()
            live_drafts: list[dict[str, Any]] = []
            for v in live_views:
                vd = {
                    "type": "view_artifact",
                    "id": v["id"],
                    "occ": v["occ"],
                    "input_gen": v["input_gen"],
                    "rendered": v["rendered"][:400],
                    "checked_at": v["checked_at"],
                }
                prev_v = snap_views_by_id.get(v["id"])
                if prev_v is not None and prev_v.get("rendered") != vd["rendered"]:
                    changed_since.append({"type": "view_changed", "id": v["id"], "occ": v["occ"]})
                live_drafts.append(vd)
            for a in live_arts:
                live_drafts.append(
                    {
                        "type": "artifact",
                        "id": a["id"],
                        "title": a["title"],
                        "kind": a["kind"],
                        "placed_by": a["placed_by"],
                    }
                )

            live_notes = [
                dict(n)
                for n in conn.execute(
                    "SELECT id, model, content, event_seq FROM note WHERE matter_id = ? ORDER BY created_at DESC LIMIT 5",
                    (matter_id,),
                ).fetchall()
            ]

            d["changed_since"] = changed_since
            d["read_set"] = ctx.get("read_set", [])
            d["failed_steps"] = ctx.get("failed_steps", [])
            d["drafts"] = live_drafts
            d["pending_asks"] = live_asks
            d["notes"] = live_notes
            d["todos"] = ctx.get("todos", d["open_proposals"])
            d["context"] = {
                **ctx,
                "drafts": live_drafts,
                "pending_asks": live_asks,
                "notes": live_notes,
            }
        return d

    # ── Web Facts (M2 등급 1 격리 조회) ──────────────────────────────────
    def list_web_facts(self, matter_id: str, *, include_expired: bool = False) -> list[dict[str, Any]]:
        if self.get_matter(matter_id, include_locked=False) is None:
            return []
        now = now_ts()
        with self.connect() as conn:
            if include_expired:
                rows = conn.execute(
                    "SELECT * FROM web_fact WHERE matter_id = ? ORDER BY checked_at DESC LIMIT 30",
                    (matter_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM web_fact WHERE matter_id = ? AND expires_at > ? ORDER BY checked_at DESC LIMIT 30",
                    (matter_id, now),
                ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["checked_at_iso"] = ts_to_utc_iso(d["checked_at"])
            d["expires_at_iso"] = ts_to_utc_iso(d["expires_at"])
            d["usage"] = "reference_only"
            out.append(d)
        return out

    def list_browse_reports(
        self,
        matter_id: str,
        *,
        limit: int = 10,
        shot_url_prefix: str = "/api/browser-shot",
    ) -> list[dict[str, Any]]:
        if self.get_matter(matter_id, include_locked=False) is None:
            return []
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM browse_report WHERE matter_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (matter_id, limit),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["tables"] = json.loads(d["tables_json"])
            d["web_fact_ids"] = json.loads(d["web_fact_ids_json"])
            d["grade"] = 1
            d["usage"] = "reference_only"
            d["created_at_iso"] = ts_to_utc_iso(d["created_at"])
            d["screenshot_url"] = (
                f"{shot_url_prefix}/{d['screenshot_name']}" if d["screenshot_name"] else ""
            )
            out.append(d)
        return out

    # ── Export Records & Chained Certificates (M4) ────────────────────────
    def get_latest_export_version(self, matter_id: str, occ: str) -> int:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS v FROM export_record WHERE matter_id = ? AND occ = ?",
                (matter_id, occ),
            ).fetchone()
        return int(row["v"])

    def get_last_cert_sha256(self, matter_id: str) -> str:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT cert_sha256 FROM export_cert WHERE matter_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (matter_id,),
            ).fetchone()
        return str(row["cert_sha256"]) if row else GENESIS_HASH

    # ── Turn Buffer & Knot (수다는 흘러가고 매듭만 장부에 남음) ──────────
    def add_turn(
        self,
        matter_id: str,
        speaker: str,
        text: str,
        *,
        device_id: str = "mac-local",
        draft_artifact_id: str | None = None,
        draft_path: str | None = None,
        draft_val: str | None = None,
    ) -> int:
        with self.immediate() as conn:
            cur = conn.execute(
                """
                INSERT INTO turn_buffer(matter_id, device_id, speaker, text, draft_artifact_id, draft_path, draft_val, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (matter_id, device_id, speaker, text, draft_artifact_id, draft_path, draft_val, now_ts()),
            )
            return int(cur.lastrowid)

    def list_open_turns(self, matter_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM turn_buffer WHERE matter_id = ? AND committed_knot_id IS NULL ORDER BY id ASC",
                (matter_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def commit_knot(
        self,
        matter_id: str,
        *,
        summary: str = "됐어 (매듭 확정)",
        seen_on_screen: bool = False,
    ) -> dict[str, Any]:
        """열린 말 버퍼의 순 변경(net change)만 추려 장부 op와 knot으로 커밋하고 수다는 비운다."""
        with self.immediate() as conn:
            turns = conn.execute(
                """
                SELECT * FROM turn_buffer
                WHERE matter_id = ? AND committed_knot_id IS NULL
                ORDER BY id ASC
                """,
                (matter_id,),
            ).fetchall()
            latest_drafts: dict[tuple[str, str], str] = {}
            for t in turns:
                if t["draft_artifact_id"] and t["draft_path"] and t["draft_val"] is not None:
                    latest_drafts[(t["draft_artifact_id"], t["draft_path"])] = t["draft_val"]

            knot_id = f"knot:{secrets.token_hex(5)}"
            seq = self._append_event(
                conn,
                "owner",
                "input" if seen_on_screen else "live",
                "knot_commit",
                matter_id,
                {"knot_id": knot_id, "net_count": len(latest_drafts), "seen": int(seen_on_screen)},
            )
            op_ids: list[int] = []
            now = now_ts()
            for (art_id, path), new_val in latest_drafts.items():
                prev = conn.execute(
                    "SELECT new_val FROM op WHERE artifact_id = ? AND path = ? ORDER BY id DESC LIMIT 1",
                    (art_id, path),
                ).fetchone()
                old_val = prev["new_val"] if prev else None
                if old_val == new_val:
                    continue
                cur = conn.execute(
                    """
                    INSERT INTO op(matter_id, artifact_id, path, old_val, new_val, actor, voice, yields_to_owner, unseen, event_seq, created_at)
                    VALUES (?, ?, ?, ?, ?, 'owner', ?, 1, ?, ?, ?)
                    """,
                    (
                        matter_id,
                        art_id,
                        path,
                        old_val,
                        new_val,
                        "input" if seen_on_screen else "live",
                        0 if seen_on_screen else 1,
                        seq,
                        now,
                    ),
                )
                op_ids.append(int(cur.lastrowid))

            conn.execute(
                """
                INSERT INTO knot(id, matter_id, summary, net_op_ids_json, event_seq, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (knot_id, matter_id, summary, json.dumps(op_ids), seq, now),
            )
            conn.execute("DELETE FROM turn_buffer WHERE matter_id = ? AND committed_knot_id IS NULL", (matter_id,))
        return {"knot_id": knot_id, "net_op_ids": op_ids, "unseen": not seen_on_screen}

    # ── Offline Sequence Patch 3-way Merge ────────────────────────────────
    def apply_offline_patch(
        self,
        *,
        device_id: str,
        device_seq: int,
        matter_id: str,
        artifact_id: str,
        path: str,
        base_val: str | None,
        new_val: str,
        voice: str = "live",
    ) -> dict[str, Any]:
        """기기 순번 기반 3방향 병합(base vs phone vs home)."""
        now = now_ts()
        with self.immediate() as conn:
            dup = conn.execute(
                "SELECT * FROM offline_patch WHERE device_id = ? AND device_seq = ?",
                (device_id, device_seq),
            ).fetchone()
            if dup is not None:
                return {"status": "duplicate_noop", "existing_status": dup["status"], "device_seq": device_seq}

            latest = conn.execute(
                "SELECT * FROM op WHERE artifact_id = ? AND path = ? ORDER BY id DESC LIMIT 1",
                (artifact_id, path),
            ).fetchone()
            cur_val = latest["new_val"] if latest else None
            cur_actor = latest["actor"] if latest else None

            if cur_val == new_val:
                status = "noop"
                conn.execute(
                    """
                    INSERT INTO offline_patch(device_id, device_seq, matter_id, artifact_id, path, base_val, new_val, voice, status, merged_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (device_id, device_seq, matter_id, artifact_id, path, base_val, new_val, voice, status, now),
                )
                return {"status": status, "device_seq": device_seq}

            if cur_val != base_val and cur_actor == "owner":
                ask_id = f"ask:{secrets.token_hex(4)}"
                conn.execute(
                    """
                    INSERT INTO ask(id, matter_id, about, question, options_json, state, created_at)
                    VALUES (?, ?, ?, ?, ?, 'queued', ?)
                    """,
                    (
                        ask_id,
                        matter_id,
                        path,
                        f"'{path}' 자리를 집과 폰에서 다르게 고쳤습니다. 어느 쪽으로 둘까요?",
                        json.dumps([cur_val, new_val], ensure_ascii=False),
                        now,
                    ),
                )
                status = "conflict"
                conn.execute(
                    """
                    INSERT INTO offline_patch(device_id, device_seq, matter_id, artifact_id, path, base_val, new_val, voice, status, merged_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (device_id, device_seq, matter_id, artifact_id, path, base_val, new_val, voice, status, now),
                )
                self._append_event(
                    conn,
                    "owner",
                    "device",
                    "offline_merge_conflict",
                    matter_id,
                    {"ask_id": ask_id, "path": path, "device_seq": device_seq},
                    device_id=device_id,
                    device_seq=device_seq,
                )
                return {"status": status, "ask_id": ask_id, "options": [cur_val, new_val]}

            seq = self._append_event(
                conn,
                "owner",
                voice,
                "offline_patch_merge",
                matter_id,
                {"artifact_id": artifact_id, "path": path, "device_seq": device_seq},
                device_id=device_id,
                device_seq=device_seq,
            )
            cur = conn.execute(
                """
                INSERT INTO op(matter_id, artifact_id, path, old_val, new_val, actor, voice, yields_to_owner, unseen, event_seq, created_at)
                VALUES (?, ?, ?, ?, ?, 'owner', ?, 1, ?, ?, ?)
                """,
                (
                    matter_id,
                    artifact_id,
                    path,
                    cur_val,
                    new_val,
                    voice,
                    1 if voice == "live" else 0,
                    seq,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO offline_patch(device_id, device_seq, matter_id, artifact_id, path, base_val, new_val, voice, status, merged_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'merged', ?)
                """,
                (device_id, device_seq, matter_id, artifact_id, path, base_val, new_val, voice, now),
            )
            return {"status": "merged", "op_id": int(cur.lastrowid), "device_seq": device_seq}
