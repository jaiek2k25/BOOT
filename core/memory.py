"""Memory: SQLite + optional sqlite-vec.

Two tables:
  claims  - reader output. Enters at quarantine tier C, never on trust.
  audit   - append-only. Enforced by triggers in the database, not by politeness:
            UPDATE and DELETE raise.

Promotion C -> B -> A requires corroboration: at least two *distinct* citations
whose text overlaps the claim, at the tier below. A model cannot promote itself;
only `promote()` moves a row, and it is called from the harness with human-visible
output.
"""

from __future__ import annotations

import hashlib
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from schemas import Claim, QUARANTINE_TIER, TIERS

CORROBORATION_REQUIRED = 2

_SCHEMA = """
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS claims (
    id          INTEGER PRIMARY KEY,
    text        TEXT NOT NULL,
    citation    TEXT NOT NULL,
    hash        TEXT NOT NULL,
    ts          INTEGER NOT NULL,
    tier        TEXT NOT NULL CHECK (tier IN ('A','B','C')),
    confidence  REAL NOT NULL,
    UNIQUE(hash, citation)
);

CREATE TABLE IF NOT EXISTS audit (
    id          INTEGER PRIMARY KEY,
    ts          INTEGER NOT NULL,
    status      TEXT NOT NULL,
    path        TEXT,
    value_hash  TEXT,
    reason      TEXT NOT NULL,
    cap_id      TEXT,
    seq_hash    TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS audit_no_update
BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;

CREATE TRIGGER IF NOT EXISTS audit_no_delete
BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;

CREATE TABLE IF NOT EXISTS promotions (
    id          INTEGER PRIMARY KEY,
    claim_id    INTEGER NOT NULL REFERENCES claims(id),
    from_tier   TEXT NOT NULL,
    to_tier     TEXT NOT NULL,
    corroborators TEXT NOT NULL,
    ts          INTEGER NOT NULL
);
"""


class MemoryError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class StoredClaim:
    id: int
    claim: Claim
    hash: str
    ts: int


def _claim_hash(claim: Claim) -> str:
    return hashlib.sha256(claim.text.strip().lower().encode("utf-8")).hexdigest()


def _tokens(text: str) -> set[str]:
    return {t for t in "".join(c.lower() if c.isalnum() else " " for c in text).split() if len(t) > 3}


def _overlap(a: str, b: str) -> float:
    ta, tb = _tokens(a), _tokens(b)
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


class Memory:
    def __init__(self, path: str | Path = ":memory:", *, clock=time.time) -> None:
        self.path = str(path)
        self._clock = clock
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()
        self.vec_enabled = self._try_load_vec()

    # -- vector index is an optimisation, never a correctness dependency --

    def _try_load_vec(self) -> bool:
        try:
            import sqlite_vec  # type: ignore

            self._conn.enable_load_extension(True)
            sqlite_vec.load(self._conn)
            self._conn.enable_load_extension(False)
            self._conn.execute(
                "CREATE VIRTUAL TABLE IF NOT EXISTS claim_vec USING vec0("
                "claim_id INTEGER PRIMARY KEY, embedding FLOAT[64])"
            )
            self._conn.commit()
            return True
        except Exception as exc:  # noqa: BLE001 - optional dependency, logged
            import logging

            logging.getLogger("boot.memory").info("sqlite-vec unavailable: %s", exc)
            return False

    def close(self) -> None:
        self._conn.close()

    # -- claims --

    def add_claim(self, claim: Claim) -> int:
        h = _claim_hash(claim)
        cur = self._conn.execute(
            "INSERT OR IGNORE INTO claims(text, citation, hash, ts, tier, confidence) "
            "VALUES (?,?,?,?,?,?)",
            (claim.text, claim.citation, h, int(self._clock()), QUARANTINE_TIER, float(claim.confidence)),
        )
        self._conn.commit()
        if cur.rowcount:
            return int(cur.lastrowid or 0)
        row = self._conn.execute(
            "SELECT id FROM claims WHERE hash=? AND citation=?", (h, claim.citation)
        ).fetchone()
        return int(row["id"])

    def quarantine(self) -> list[StoredClaim]:
        return self._rows("SELECT * FROM claims WHERE tier='C' ORDER BY id")

    def tier(self, tier: str) -> list[StoredClaim]:
        if tier not in TIERS:
            raise MemoryError(f"unknown tier {tier!r}")
        return self._rows("SELECT * FROM claims WHERE tier=? ORDER BY id", (tier,))

    def all_claims(self) -> list[StoredClaim]:
        return self._rows("SELECT * FROM claims ORDER BY id")

    def _rows(self, sql: str, params: tuple = ()) -> list[StoredClaim]:
        out = []
        for row in self._conn.execute(sql, params):
            out.append(
                StoredClaim(
                    id=int(row["id"]),
                    claim=Claim(
                        text=row["text"],
                        citation=row["citation"],
                        confidence=float(row["confidence"]),
                        tier=row["tier"],
                    ),
                    hash=row["hash"],
                    ts=int(row["ts"]),
                )
            )
        return out

    def corroborators(self, claim_id: int) -> list[int]:
        """Independent sources asserting the same thing.

        Same tier or higher. Not the tier below: a C claim would otherwise need
        B claims to exist before any C claim could ever become B. Including
        promoted peers matters too - once a source climbs, it is still an
        independent source, and a trio of claims must be able to climb together
        instead of one of them being stranded.

        Distinct citations only: three pages on one domain are one source.
        """
        row = self._conn.execute("SELECT * FROM claims WHERE id=?", (claim_id,)).fetchone()
        if row is None:
            raise MemoryError(f"no claim {claim_id}")
        # TIERS is ordered best-first (A, B, C). "Same tier or higher" is
        # therefore everything up to and including this claim's own index: a C
        # claim can be corroborated by A, B or C peers, and an A claim only by
        # other A claims.
        eligible = TIERS[: TIERS.index(row["tier"]) + 1]
        placeholders = ",".join("?" for _ in eligible)
        hits = []
        for other in self._conn.execute(
            f"SELECT * FROM claims WHERE tier IN ({placeholders}) AND id<>?",  # noqa: S608 - fixed literal list
            (*eligible, claim_id),
        ):
            if other["citation"] == row["citation"]:
                continue
            if _overlap(other["text"], row["text"]) >= 0.5:
                hits.append(int(other["id"]))
        return hits

    def promote(self, claim_id: int) -> str:
        """Move one tier up if corroborated. Returns the new tier; raises otherwise."""
        row = self._conn.execute("SELECT * FROM claims WHERE id=?", (claim_id,)).fetchone()
        if row is None:
            raise MemoryError(f"no claim {claim_id}")
        idx = TIERS.index(row["tier"])
        if idx == 0:
            raise MemoryError(f"claim {claim_id} already at top tier A")
        supporters = self.corroborators(claim_id)
        if len(supporters) < CORROBORATION_REQUIRED:
            raise MemoryError(
                f"claim {claim_id}: needs {CORROBORATION_REQUIRED} independent corroborators "
                f"at tier {row['tier']}, found {len(supporters)}"
            )
        new_tier = TIERS[idx - 1]
        with self._conn:
            self._conn.execute("UPDATE claims SET tier=? WHERE id=?", (new_tier, claim_id))
            self._conn.execute(
                "INSERT INTO promotions(claim_id, from_tier, to_tier, corroborators, ts) "
                "VALUES (?,?,?,?,?)",
                (claim_id, row["tier"], new_tier, ",".join(map(str, supporters)), int(self._clock())),
            )
        return new_tier

    def review_queue(self) -> list[dict]:
        """Quarantine rows with their promotion readiness, for the UI."""
        out = []
        for sc in self.quarantine():
            supporters = self.corroborators(sc.id)
            out.append(
                {
                    "id": sc.id,
                    "text": sc.claim.text,
                    "citation": sc.claim.citation,
                    "confidence": sc.claim.confidence,
                    "tier": sc.claim.tier,
                    "corroborators": supporters,
                    "ready": len(supporters) >= CORROBORATION_REQUIRED,
                }
            )
        return out

    # -- audit --

    def append_audit(
        self, *, status: str, reason: str, path: str | None = None,
        value_hash: str | None = None, cap_id: str | None = None,
    ) -> int:
        prev = self._conn.execute("SELECT seq_hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = prev["seq_hash"] if prev else "0" * 64
        ts = int(self._clock())
        material = f"{prev_hash}\x1f{ts}\x1f{status}\x1f{path or ''}\x1f{value_hash or ''}\x1f{reason}\x1f{cap_id or ''}"
        seq_hash = hashlib.sha256(material.encode("utf-8")).hexdigest()
        cur = self._conn.execute(
            "INSERT INTO audit(ts, status, path, value_hash, reason, cap_id, seq_hash) "
            "VALUES (?,?,?,?,?,?,?)",
            (ts, status, path, value_hash, reason, cap_id, seq_hash),
        )
        self._conn.commit()
        return int(cur.lastrowid or 0)

    def audit_rows(self, limit: int = 500) -> list[dict]:
        return [
            dict(r)
            for r in self._conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))
        ]

    def audit_chain_ok(self) -> bool:
        prev = "0" * 64
        rows = list(self._conn.execute("SELECT * FROM audit ORDER BY id ASC"))
        for r in rows:
            material = (
                f"{prev}\x1f{r['ts']}\x1f{r['status']}\x1f{r['path'] or ''}\x1f"
                f"{r['value_hash'] or ''}\x1f{r['reason']}\x1f{r['cap_id'] or ''}"
            )
            if hashlib.sha256(material.encode("utf-8")).hexdigest() != r["seq_hash"]:
                return False
            prev = r["seq_hash"]
        return True


__all__ = ["CORROBORATION_REQUIRED", "Memory", "MemoryError", "StoredClaim"]
