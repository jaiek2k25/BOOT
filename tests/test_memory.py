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


# -- corroboration similarity --------------------------------------------


def test_different_measurements_never_corroborate():
    """The false positive this replaced, which scored a full 1.0.

    "retained 91.2% ... 1200 cycles" and "retained 96.8% ... 1200 cycles" are
    different findings, but almost every content word is shared, so plain
    Jaccard said they matched perfectly.
    """
    from core.memory import _overlap

    a = "Cells retained 91.2% of initial capacity after 1200 cycles at 2C charging."
    b = "Cells retained 96.8% of initial capacity after 1200 cycles at 0.5C charging."
    assert _overlap(a, b) < 0.5
    assert _overlap(a, b) == 0.0

    # A different cycle count is also a different finding.
    c = "Cells retained 91.2% of initial capacity after 800 cycles at 2C charging."
    assert _overlap(a, c) == 0.0


def test_the_same_finding_reworded_still_corroborates():
    """The false negative this replaced.

    A model that writes "capacity retention" instead of "capacity retained" is
    reporting the same result; the ladder must not care about the phrasing.
    """
    from core.memory import _overlap

    a = "Cells retained 91.2% of initial capacity after 1200 cycles at 2C charging."
    c = "The 91.2% capacity retention at 1200 cycles agrees with published values."
    assert _overlap(a, c) >= 0.5


def test_unrelated_claims_do_not_corroborate():
    from core.memory import _overlap

    a = "Cells retained 91.2% of initial capacity after 1200 cycles."
    b = "Thermal management suppressed lithium plating at 10 degrees Celsius."
    assert _overlap(a, b) < 0.3


def test_a_contradicting_claim_cannot_be_added_as_a_corroborator(mem):
    """End to end through the ladder, not just the similarity function."""
    base = mem.add_claim(claim("Cells retained 91.2% of initial capacity after 1200 cycles.",
                               "https://battery.example.org/a"))
    mem.add_claim(claim("Cells retained 96.8% of initial capacity after 1200 cycles.",
                        "https://www.nrel.gov/b"))
    mem.add_claim(claim("Cells retained 94.5% of initial capacity after 1200 cycles.",
                        "https://www.osti.gov/c"))
    assert mem.corroborators(base) == []
    with pytest.raises(MemoryError, match="needs 2 independent corroborators"):
        mem.promote(base)


def test_opposite_findings_do_not_corroborate():
    """Same words, opposite meaning.

    "Holding temperature at 10C suppressed plating" and "...at 25C increased
    plating" shared 78% of their tokens under the old scoring.
    """
    from core.memory import _overlap

    a = "Holding cell temperature at 10 degrees Celsius suppressed lithium plating."
    b = "Holding cell temperature at 25 degrees Celsius increased lithium plating."
    assert _overlap(a, b) == 0.0


def test_a_terser_restatement_still_matches():
    """Containment, not symmetric similarity.

    A second paper summarising the same result in fewer words is corroboration;
    plain Jaccard penalised it for being short.
    """
    from core.memory import _overlap

    a = "Cells retained 91.2% of initial capacity after 1200 cycles at 2C charging."
    b = "The pooled result was 91.2% capacity retention after 1200 cycles."
    assert _overlap(a, b) >= 0.5


def test_values_within_rounding_tolerance_corroborate():
    """91.2% and 91.3% are the same result to one decimal place.

    Exact equality rejected honest corroboration: two groups measuring the same
    cell and rounding the last digit differently were reported as contradicting
    each other, which is the opposite of what those two papers say.
    """
    from core.memory import _overlap

    a = "Cells retained 91.2% of initial capacity after 1200 cycles."
    b = "Cells retained 91.3% of initial capacity after 1200 cycles."
    assert _overlap(a, b) >= 0.5


def test_far_apart_values_still_contradict_even_when_the_prose_matches():
    """The tolerance must not become a way to sneak a disagreement through."""
    from core.memory import _overlap

    base = "Cells retained {}% of initial capacity after 1200 cycles."
    # 91.3 and 91.5 are inside one-decimal rounding; 92 onward is not.
    for other in ("96.8", "92", "94", "99.9"):
        assert _overlap(base.format("91.2"), base.format(other)) == 0.0, other


def test_a_zero_is_judged_by_the_word_after_it_not_the_number():
    """"0% capacity fade" and "0% capacity retention" print the same number.

    They are opposite findings. A relative comparison around zero is
    meaningless, so when both sides report zero the metric names have to decide.
    """
    from core.memory import _overlap

    assert _overlap(
        "Cells showed 0% capacity fade at 2C.",
        "Cells showed 0% capacity retention at 2C.",
    ) == 0.0
    # The same metric named the same way still corroborates.
    assert _overlap(
        "Cells showed 0% capacity fade at 2C.",
        "Cells showed 0% capacity fade at 2C.",
    ) >= 0.5


def test_a_value_inside_a_reported_range_corroborates():
    """Found by walking the demo with the real model, not by a unit test.

    The model summarised three papers as "no laboratory reported a value outside
    90.1% to 92.4%" and the matcher scored it 0.0 against "91.2%" - so a real
    reproduction was rejected as a conflict. This is the one job the check must
    not get wrong in the safe direction; refusing everything is not safety.
    """
    from core.memory import _overlap

    point = "LFP cells retained 91.2% of initial capacity after 1200 cycles."
    summary = (
        "All four laboratories agreed closely. Cells retained 91.2% of initial "
        "capacity after 1200 cycles in the pooled dataset, and no laboratory "
        "reported a value outside 90.1% to 92.4%."
    )
    assert _overlap(point, summary) >= 0.5


def test_a_range_does_not_swallow_a_disagreeing_point():
    """The other half, and the first version of the fix failed it.

    "96.8% ... and no value outside 90.1% to 92.4%" states a point *and* a
    range, and the point is outside its own range. Treating the sentence as a
    clean corroboration of 91.2% because 91.2 falls inside the range let a
    disagreement through - a false positive, which is the dangerous direction.
    """
    from core.memory import _overlap

    point = "Cells retained 91.2% of initial capacity after 1200 cycles."
    contradictory = (
        "Cells retained 96.8% of initial capacity after 1200 cycles and no value "
        "outside 90.1% to 92.4%."
    )
    assert _overlap(point, contradictory) == 0.0


def test_a_point_and_a_consistent_range_in_one_claim_still_corroborate():
    from core.memory import _overlap

    point = "Cells retained 91.2% of initial capacity after 1200 cycles."
    agreeing = (
        "Cells retained 91.2% of initial capacity after 1200 cycles; no lab "
        "outside 90.1% to 92.4%."
    )
    assert _overlap(point, agreeing) >= 0.5
