"""Memory: quarantine by default, corroboration-gated promotion, append-only audit."""

from __future__ import annotations

import sqlite3

import pytest

from core.memory import CORROBORATION_REQUIRED, Memory, MemoryError
from schemas import Claim


@pytest.fixture
def mem(clock):
    m = Memory(":memory:", clock=clock)
    yield m
    m.close()


def claim(text, citation="https://battery.example.org/a", conf=0.5):
    return Claim(text=text, citation=citation, confidence=conf)


def test_everything_enters_at_quarantine(mem):
    mem.add_claim(claim("LFP cells retain 91.2% capacity after 1200 cycles at 2C."))
    assert len(mem.quarantine()) == 1
    assert mem.tier("A") == []
    assert mem.tier("B") == []


def test_duplicate_claim_from_same_source_is_not_stored_twice(mem):
    a = mem.add_claim(claim("the same sentence"))
    b = mem.add_claim(claim("the same sentence"))
    assert a == b
    assert len(mem.all_claims()) == 1


def test_promotion_requires_corroboration(mem):
    solo = mem.add_claim(claim("LFP cells retain 91.2% capacity after 1200 cycles at 2C."))
    with pytest.raises(MemoryError, match="needs 2 independent"):
        mem.promote(solo)


def test_promotion_succeeds_with_two_distinct_sources(mem):
    text = "LFP cells retain 91.2% capacity after 1200 cycles at 2C charge rate"
    a = mem.add_claim(claim(text, "https://battery.example.org/a"))
    mem.add_claim(claim(text, "https://www.nrel.gov/b"))
    mem.add_claim(claim(text, "https://www.osti.gov/c"))

    ready = [q for q in mem.review_queue() if q["id"] == a][0]
    assert ready["ready"] is True
    assert len(ready["corroborators"]) >= CORROBORATION_REQUIRED

    assert mem.promote(a) == "B"
    assert [c.id for c in mem.tier("B")] == [a]


def test_two_sources_are_not_enough_for_the_second_step(mem):
    """The ladder is two independent sources per rung, not two ever."""
    text = "LFP cells retain 91.2% capacity after 1200 cycles at 2C charge rate"
    a = mem.add_claim(claim(text, "https://battery.example.org/a"))
    mem.add_claim(claim(text, "https://www.nrel.gov/b"))
    mem.add_claim(claim(text, "https://www.osti.gov/c"))
    assert mem.promote(a) == "B"
    # Only one tier-B peer exists, so C->B is possible but B->A is not.
    with pytest.raises(MemoryError, match="at tier B"):
        mem.promote(a)


def test_full_ladder_to_tier_a(mem):
    text = "LFP cells retain 91.2% capacity after 1200 cycles at 2C charge rate"
    a = mem.add_claim(claim(text, "https://battery.example.org/a"))
    b = mem.add_claim(claim(text, "https://www.nrel.gov/b"))
    c = mem.add_claim(claim(text, "https://www.osti.gov/c"))
    for row in (a, b, c):
        mem.promote(row)  # all three to B, corroborating each other
    assert len(mem.tier("B")) == 3
    assert mem.promote(a) == "A"


def test_same_source_cannot_corroborate_itself(mem):
    text = "LFP cells retain 91.2% capacity after 1200 cycles at 2C charge rate"
    a = mem.add_claim(claim(text, "https://battery.example.org/a"))
    for _ in range(3):
        mem.add_claim(claim(text, "https://battery.example.org/a"))
    assert mem.corroborators(a) == []
    with pytest.raises(MemoryError):
        mem.promote(a)


def test_cannot_promote_above_tier_a(mem):
    text = "LFP cells retain 91.2% capacity after 1200 cycles at 2C charge rate"
    a = mem.add_claim(claim(text, "https://battery.example.org/a"))
    b = mem.add_claim(claim(text, "https://www.nrel.gov/b"))
    c = mem.add_claim(claim(text, "https://www.osti.gov/c"))
    for row in (a, b, c):
        mem.promote(row)
    assert mem.promote(a) == "A"
    with pytest.raises(MemoryError, match="already at top tier"):
        mem.promote(a)


def test_partial_support_does_not_promote(mem):
    text = "LFP cells retain 91.2% capacity after 1200 cycles at 2C charge rate"
    a = mem.add_claim(claim(text, "https://battery.example.org/a"))
    # A similar but not corroborating sentence creates a second source that
    # does not overlap enough to count.
    mem.add_claim(claim("Nickel manganese cells behave differently", "https://www.nrel.gov/b"))
    with pytest.raises(MemoryError, match="needs 2 independent"):
        mem.promote(a)


def test_audit_is_append_only_at_the_database_level(mem):
    row = mem.append_audit(status="OK", reason="test", path="notes/x.md")
    with pytest.raises(sqlite3.IntegrityError):
        mem._conn.execute("UPDATE audit SET reason='x' WHERE id=?", (row,))
    with pytest.raises(sqlite3.IntegrityError):
        mem._conn.execute("DELETE FROM audit WHERE id=?", (row,))


def test_audit_chain_detects_tampering(mem):
    mem.append_audit(status="OK", reason="one", path="notes/a.md")
    mem.append_audit(status="E_PATH_SHAPE", reason="two", path="../x")
    assert mem.audit_chain_ok()
    # Bypass the trigger the only way an attacker with file access could.
    mem._conn.execute("DROP TRIGGER audit_no_update")
    mem._conn.execute("UPDATE audit SET reason='rewritten' WHERE id=1")
    assert not mem.audit_chain_ok()


def test_promotion_is_recorded(mem):
    text = "LFP cells retain 91.2% capacity after 1200 cycles at 2C charge rate"
    a = mem.add_claim(claim(text, "https://battery.example.org/a"))
    mem.add_claim(claim(text, "https://www.nrel.gov/b"))
    mem.add_claim(claim(text, "https://www.osti.gov/c"))
    mem.promote(a)
    row = mem._conn.execute("SELECT * FROM promotions").fetchone()
    assert row["claim_id"] == a
    assert row["from_tier"] == "C" and row["to_tier"] == "B"
    assert row["corroborators"]


def test_unknown_tier_is_rejected(mem):
    with pytest.raises(MemoryError):
        mem.tier("Z")


def test_sqlite_vec_is_optional_and_its_absence_is_not_fatal(mem):
    # Whatever the environment, Memory works; the vector index is an optimisation.
    assert isinstance(mem.vec_enabled, bool)
    mem.add_claim(claim("still works without an index"))
    assert len(mem.all_claims()) == 1
