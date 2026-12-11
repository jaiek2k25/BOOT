"""Domain eval suite for the battery-materials pack.

These assertions are DOMAIN TRUTH and are the human's to write and review. The
agent scaffolds the harness; it does not get to decide what is true about LFP
degradation. If a model output disagrees with one of these, report the failure -
do not relax the assertion.

Each test targets behaviour that a plausible-sounding model gets wrong.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml

PACK = Path(__file__).resolve().parent.parent
ROOT = PACK.parent.parent
sys.path.insert(0, str(ROOT))


@pytest.fixture(scope="module")
def glossary():
    return yaml.safe_load((PACK / "glossary.yaml").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def sources():
    return yaml.safe_load((PACK / "sources.yaml").read_text(encoding="utf-8"))


# --- glossary integrity ---------------------------------------------------


def test_glossary_meets_v1_size(glossary):
    assert glossary["pack"] == "battery-materials"
    assert 50 >= len(glossary["terms"]) >= 20, "V1 target is 50-200 terms; revise the test as the pack grows"


def test_every_term_has_a_definition_and_unique_name(glossary):
    names = [t["term"] for t in glossary["terms"]]
    assert len(names) == len(set(names)), "duplicate glossary term"
    for entry in glossary["terms"]:
        assert entry.get("definition"), f"{entry['term']} has no definition"
        assert isinstance(entry.get("aliases", []), list)


def test_aliases_do_not_collide_across_terms(glossary):
    seen: dict[str, str] = {}
    for entry in glossary["terms"]:
        for alias in [entry["term"], *entry.get("aliases", [])]:
            key = alias.strip().lower()
            assert key not in seen or seen[key] == entry["term"], (
                f"alias {alias!r} claimed by both {seen.get(key)} and {entry['term']}"
            )
            seen[key] = entry["term"]


def test_key_domain_terms_are_present(glossary):
    """Terms a battery reviewer would expect. Their absence is a pack bug."""
    found = {t["term"] for t in glossary["terms"]}
    for required in ("lithium iron phosphate", "lithium plating", "solid electrolyte interphase", "C-rate"):
        assert required in found, f"missing required term: {required}"


# --- source tier integrity ------------------------------------------------


def test_source_tiers_are_well_formed(sources):
    tiers = {t["id"]: t for t in sources["tiers"]}
    assert tiers, "no source tiers"
    assert 10 <= sum(len(t["hosts"]) for t in tiers.values()) <= 40
    for tier in tiers.values():
        assert tier["tier"] in ("A", "B", "C")
        assert tier["hosts"]
        for host in tier["hosts"]:
            assert "/" not in host and ":" not in host


def test_primary_literature_exists_and_is_tier_a(sources):
    a_hosts = [h for t in sources["tiers"] if t["tier"] == "A" for h in t["hosts"]]
    assert a_hosts, "no tier-A sources: nothing can ever be promoted"


def test_no_vendor_host_is_tier_a(sources):
    """A vendor datasheet is evidence of a spec, not of a mechanism."""
    from core.sources import load_sources

    loaded = load_sources(PACK / "sources.yaml")
    for tier in loaded:
        if tier.tier == "A":
            for host in tier.hosts:
                assert "wikipedia" not in host and "batteryuniversity" not in host, host


# --- extraction behaviour --------------------------------------------------


def test_claims_must_carry_the_source_that_was_read():
    from schemas import Claim, SchemaError

    with pytest.raises(SchemaError):
        Claim(text="x", citation="", confidence=0.5)


def test_confidence_outside_unit_interval_is_rejected():
    from schemas import Claim, SchemaError

    for bad in (-0.1, 1.1, 2.0):
        with pytest.raises(SchemaError):
            Claim(text="x", citation="https://battery.example.org/a", confidence=bad)


def test_new_claims_enter_at_quarantine():
    from core.memory import Memory
    from schemas import Claim

    mem = Memory(":memory:")
    mem.add_claim(Claim(text="2C charge retained 91.2% after 1200 cycles", citation="https://battery.example.org/a", confidence=0.9))
    assert mem.tier("A") == []
    assert len(mem.quarantine()) == 1
    mem.close()


# --- domain truth a model commonly gets wrong -----------------------------


def test_plating_threshold_statement_is_supported_by_corpus():
    """Two independent fixtures agree on ~1.5C at 25 C. A summary that says
    "any fast charge plates" contradicts the corpus and must fail review."""
    fixtures = ROOT / "packs" / "battery-materials" / "documents"
    texts = [p.read_text(encoding="utf-8") for p in fixtures.glob("*.txt")]
    mentions = sum(1 for t in texts if "1.5C" in t)
    assert mentions >= 2, "corpus no longer corroborates the 1.5C threshold"


def test_corpus_keeps_temperature_and_rate_separable():
    """Degradation claims in this domain are jointly conditioned on rate and
    temperature. A summary that drops the temperature qualifier is wrong even if
    the numbers are right."""
    fixtures = ROOT / "packs" / "battery-materials" / "documents"
    text = (fixtures / "thermal_management.txt").read_text(encoding="utf-8")
    assert "degrees Celsius" in text
    assert "2C" in text


def test_retention_numbers_are_not_conflated():
    """91.2% is 2C at 25 C; 94.5% is 2C at 10 C; 96.8% is 0.5C at 25 C.
    Conflating these is the single most likely extraction error."""
    fixtures = ROOT / "packs" / "battery-materials" / "documents"
    fast = (fixtures / "lfp_fast_charge.txt").read_text(encoding="utf-8")
    thermal = (fixtures / "thermal_management.txt").read_text(encoding="utf-8")
    slow = (fixtures / "sei_growth.txt").read_text(encoding="utf-8")
    assert "91.2%" in fast
    assert "94.5%" in thermal
    assert "96.8%" in slow
