"""발송 전 독립 증인 (Independent Witness).

메인 장부 DB와 물리적으로 분리된 독립 SQLite 파일에 실제 외부 발송 직전
(slot_key, effect_id, digest)를 CAS(Compare-And-Swap)로 먼저 선점 기록한다.

메인 장부가 백업으로 되감기거나 발송 도중 SIGKILL로 죽어 uncertain이 남더라도,
독립 증인이 이미 해당 slot_key를 선점했기 때문에 자동 재시도·이중 발송은 원천 차단된다.
"""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path


WITNESS_SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS witness_store (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    identity TEXT NOT NULL UNIQUE
) STRICT;

CREATE TABLE IF NOT EXISTS witness_claim (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    slot_key TEXT NOT NULL UNIQUE,
    effect_id TEXT NOT NULL,
    digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('reserved', 'confirmed', 'failed')),
    prev_hash TEXT NOT NULL,
    curr_hash TEXT NOT NULL UNIQUE,
    claimed_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TRIGGER IF NOT EXISTS witness_claim_no_delete
BEFORE DELETE ON witness_claim
BEGIN
    SELECT RAISE(ABORT, 'witness claims are permanent');
END;
"""


@dataclass(frozen=True)
class WitnessClaimResult:
    granted: bool
    seq: int
    slot_key: str
    effect_id: str
    digest: str
    state: str
    reason: str = ""


class IndependentWitness:
    """메인 DB와 분리된 외부 단조 증인 저장소."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(WITNESS_SCHEMA)
            conn.execute("INSERT OR IGNORE INTO witness_store VALUES (1, ?)", (secrets.token_hex(32),))
            self.identity = conn.execute("SELECT identity FROM witness_store WHERE id = 1").fetchone()[0]
        finally:
            conn.close()

    def reserve_before_send(
        self, slot_key: str, effect_id: str, digest: str, *, identity: str | None = None
    ) -> WitnessClaimResult:
        """실제 외부 전송 실행 직전 CAS로 발송 자리를 선점한다.

        이미 같은 slot_key가 선점(reserved/confirmed/failed 포함)되어 있으면 절대 재허용하지 않는다.
        """
        now = int(time.time())
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if identity is not None:
                current = conn.execute("SELECT identity FROM witness_store WHERE id = 1").fetchone()
                if not current or current[0] != identity:
                    raise PermissionError("witness identity changed")
            existing = conn.execute(
                "SELECT seq, slot_key, effect_id, digest, state FROM witness_claim WHERE slot_key = ?",
                (slot_key,),
            ).fetchone()
            if existing is not None:
                conn.execute("ROLLBACK")
                return WitnessClaimResult(
                    granted=False,
                    seq=int(existing["seq"]),
                    slot_key=existing["slot_key"],
                    effect_id=existing["effect_id"],
                    digest=existing["digest"],
                    state=existing["state"],
                    reason=f"slot_already_claimed_by_witness(state={existing['state']}, effect={existing['effect_id']})",
                )

            last = conn.execute("SELECT curr_hash FROM witness_claim ORDER BY seq DESC LIMIT 1").fetchone()
            prev_hash = last["curr_hash"] if last else "0" * 64
            payload = f"{prev_hash}|{slot_key}|{effect_id}|{digest}|{now}".encode("utf-8")
            curr_hash = hashlib.sha256(payload).hexdigest()

            cur = conn.execute(
                """
                INSERT INTO witness_claim(slot_key, effect_id, digest, state, prev_hash, curr_hash, claimed_at, updated_at)
                VALUES (?, ?, ?, 'reserved', ?, ?, ?, ?)
                """,
                (slot_key, effect_id, digest, prev_hash, curr_hash, now, now),
            )
            seq = int(cur.lastrowid)
            conn.execute("COMMIT")
            return WitnessClaimResult(
                granted=True,
                seq=seq,
                slot_key=slot_key,
                effect_id=effect_id,
                digest=digest,
                state="reserved",
            )
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def mark_outcome(self, slot_key: str, effect_id: str, state: str) -> None:
        if state not in ("confirmed", "failed"):
            raise ValueError(f"invalid witness outcome state: {state}")
        now = int(time.time())
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                UPDATE witness_claim
                SET state = ?, updated_at = ?
                WHERE slot_key = ? AND effect_id = ? AND state = 'reserved'
                """,
                (state, now, slot_key, effect_id),
            )
            conn.execute("COMMIT")
        finally:
            conn.close()

    def lookup(self, slot_key: str) -> dict | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT seq, slot_key, effect_id, digest, state, claimed_at, updated_at FROM witness_claim WHERE slot_key = ?",
                (slot_key,),
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def count_claims(self) -> int:
        conn = self._connect()
        try:
            return int(conn.execute("SELECT COUNT(*) FROM witness_claim").fetchone()[0])
        finally:
            conn.close()
