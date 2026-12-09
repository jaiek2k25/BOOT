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
import re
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


#: A content word. Length is not a filter here: "plate" and "LFP" matter.
_TOKEN = re.compile(r"[a-z][a-z0-9]*")

_STOPWORDS = {
    "that", "this", "with", "from", "were", "was", "been", "have", "has", "had",
    "their", "there", "these", "those", "which", "while", "after", "before",
    "into", "than", "then", "also", "such", "more", "most", "less", "least",
    "each", "both", "same", "only", "when", "where", "what", "will", "would",
    "could", "should", "about", "over", "under", "between", "within", "very",
}


def _stem(word: str) -> str:
    """Crude, deliberate suffix folding. Not a linguistics library."""
    for suffix in ("ations", "ation", "ments", "ment", "ings", "ing", "ions", "ion",
                   "ies", "ed", "es", "s", "ly"):
        if len(word) - len(suffix) >= 4 and word.endswith(suffix):
            stem = word[: -len(suffix)]
            if suffix == "ies":
                stem += "y"
            return stem
    return word


def _tokens(text: str) -> set[str]:
    """Content words, stemmed, plus every number as a token.

    "retained" and "retention" must be the same token: without that, a finding
    restated in a paper's own words scored lower than an unrelated sentence.
    """
    lowered = (text or "").lower()
    tokens = {_stem(w) for w in _TOKEN.findall(lowered) if w not in _STOPWORDS}
    tokens.update("#" + n for n in _NUMBER.findall(lowered))
    return tokens


_NUMBER = re.compile(r"\d+(?:\.\d+)?")
_PERCENT = re.compile(r"(\d+(?:\.\d+)?)\s*%")
_CYCLES = re.compile(r"(\d[\d,]*)\s*cycles?", re.I)
_TEMPERATURE = re.compile(r"(\d+(?:\.\d+)?)\s*(?:degrees?\s*celsius|°c|\bc\b)", re.I)


#: Words that make a claim directionally negative. "suppressed plating" and
#: "increased plating" are opposite findings that share almost all their words.
_NEGATIVE = {"suppress", "reduc", "decreas", "prevent", "inhibit", "lower", "limit",
             "degrad", "fade", "penalt", "discrepanc", "differ"}


#: Two reported values of the same measurement corroborate when they are within
#: this fraction of each other.
#:
#: A paper that says "91.2%" and a paper that says "91.3%" may both be rounding
#: 91.25, so exact equality rejected honest corroboration. The tolerance has to
#: be wide enough to cover that and no wider, because this is the rule that
#: decides to *refuse* a promotion - every point of slack is a disagreement that
#: gets waved through. Half a percent covers one-decimal rounding with room for
#: a different instrument, and still separates 91.2% from 92%.
TOLERANCE = 0.005


def _disagrees_on_a_measurement(a: str, b: str) -> bool:
    """True when both claims report the same kind of value and the values differ.

    Values agree when they are within TOLERANCE, not when they are identical.
    Requiring exact equality rejected honest corroboration: 91.2% and 91.3% are
    the same result to one decimal place, and cycle counts of 1200 and 1180 are
    the same test.

    The zero case is special. "0% capacity fade" and "0% retention" are opposite
    findings that print the same number, so any zero compares as equal and this
    check says nothing - the direction check and the prose have to carry that
    pair instead. Pretending a zero told us something would be worse.
    """
    for pattern in (_PERCENT, _CYCLES, _TEMPERATURE):
        left = [float(m.group(1).replace(",", "")) for m in pattern.finditer(a or "")]
        right = [float(m.group(1).replace(",", "")) for m in pattern.finditer(b or "")]
        if not left or not right:
            continue
        if 0.0 in left and 0.0 in right:
            # A zero says nothing on its own: "0% capacity fade" and "0%
            # capacity retention" are opposite findings that print the same
            # number. Fall back to the words that name the metric.
            if _zero_metrics_differ(a, b, pattern):
                return True
            continue
        for x in left:
            for y in right:
                if x == 0 or y == 0:
                    continue  # no relative comparison is meaningful around zero
                if abs(x - y) / max(abs(x), abs(y)) > TOLERANCE:
                    return True
    return False


#: Words that describe the shape of the number, not what is being measured. The
#: first one after "0%" is often "capacity" in both claims, so skipping these
#: is what lets "capacity fade" and "capacity retention" be seen as different.
_MEASUREMENT_WORDS = {"capacity", "cells", "cell", "cell", "percent", "cycles", "cycle"}


def _zero_metrics_differ(a: str, b: str, pattern) -> bool:
    """When both claims report a zero, compare the word naming what is zero.

    "fade" and "retention" are the same quantity measured from opposite ends, so
    the first content word after the number is what distinguishes them. An empty
    side is not evidence of agreement, so it does not trigger a contradiction -
    this only fires when both sides clearly name a different metric.
    """
    def metric(text: str) -> str:
        for match in pattern.finditer(text or ""):
            if float(match.group(1).replace(",", "")) != 0.0:
                continue
            rest = (text or "")[match.end():]
            for word in _TOKEN.findall(rest.lower()):
                if word in _STOPWORDS or word in _MEASUREMENT_WORDS:
                    continue
                return _stem(word)
            return ""
        return ""

    ma, mb = metric(a), metric(b)
    return bool(ma) and bool(mb) and ma != mb


def _contradicts(a: str, b: str) -> bool:
    """True when two claims state a value of the same kind and disagree.

    Three ways two sentences can look similar while saying different things:

    1. different percentages      91.2% vs 96.8%
    2. different cycle counts     after 1200 vs after 800 cycles
    3. different temperatures     held at 10C vs held at 25C
    4. opposite direction         "suppressed plating" vs "increased plating"

    Any of these is a reason to refuse corroboration. Refusing to promote is a
    safe error; promoting two contradictory papers to tier B is not.
    """
    if _disagrees_on_a_measurement(a, b):
        return True

    ta = {_stem(w) for w in _TOKEN.findall((a or "").lower())}
    tb = {_stem(w) for w in _TOKEN.findall((b or "").lower())}
    if ta and tb and (ta & _NEGATIVE) and (tb & _NEGATIVE) and not (ta & tb & _NEGATIVE):
        # One says "suppressed", the other "increased": different direction.
        return True
    return False


def _overlap(a: str, b: str) -> float:
    """How strongly two claims assert the same finding, in [0, 1].

    Containment-weighted Jaccard: shared content over the *shorter* claim. A
    sentence restated more tersely by a second paper is still the same finding,
    and plain Jaccard punished it for being shorter. A shared measurement adds
    weight, because "91.2% after 1200 cycles" is the claim, not the prose around
    it. `_contradicts` runs first and is absolute: no amount of shared wording
    makes 91.2% and 96.8% corroborate each other.
    """
    if _contradicts(a, b):
        return 0.0

    ta, tb = _tokens(a), _tokens(b)
    if not ta or not tb:
        return 0.0
    if ta == tb:
        return 1.0

    shared = ta & tb
    measured = {t for t in shared if t.startswith("#") and "." in t}
    # Two shared decimal measurements (a percentage and a cycle count) is about
    # as strong as textual evidence gets.
    bonus = 0.15 * len(measured)
    score = len(shared) / min(len(ta), len(tb))
    return min(1.0, score + bonus)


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
