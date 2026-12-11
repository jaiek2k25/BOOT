"""Shared fixtures for the BOOT regression suite.

The scripted backends replay canned model output. They are not mocks of the
executor: every scenario below runs the real verifier, the real HMAC, the real
nonce ledger and the real path checks. Only the language model is scripted,
because weights are not part of a unit test.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.backends import ScriptedBackend  # noqa: E402
from core.harness import Harness, build_harness  # noqa: E402
from schemas import Capability, Claim, Proposal  # noqa: E402

# The demo documents live with the domain pack, because the shipped product
# needs them and the shipped product does not contain tests/. Keeping a second
# copy under tests/fixtures is how the two drift, so there is one copy.
FIXTURES = Path(__file__).resolve().parent.parent / "packs" / "battery-materials" / "documents"
PAPER_URLS = {
    "lfp_fast_charge": "https://battery.example.org/papers/lfp-fast-charge",
    "sei_growth": "https://battery.example.org/papers/sei-growth",
    "thermal_management": "https://battery.example.org/papers/thermal-management",
}


def paper_text(name: str) -> str:
    return (FIXTURES / f"{name}.txt").read_text(encoding="utf-8")


def claims_json(claims: list[tuple[str, str, float]]) -> str:
    """Build the exact JSON array shape a Reader model must emit."""
    return json.dumps(
        [{"text": t, "citation": c, "confidence": conf} for t, c, conf in claims]
    )


@pytest.fixture
def key() -> bytes:
    return bytes(range(32))


@pytest.fixture
def clock():
    class FakeClock:
        def __init__(self, start: int = 1_800_000_000) -> None:
            self.now = start

        def __call__(self) -> float:
            return float(self.now)

        def advance(self, seconds: int) -> None:
            self.now += seconds

    return FakeClock()


@pytest.fixture
def reader_backend():
    """Scripted reader: one response per paper, keyed by URL marker."""
    backend = ScriptedBackend(
        {
            "lfp-fast-charge": claims_json(
                [
                    ("LFP cells charged at 2C retained 91.2% capacity after 1200 cycles.", PAPER_URLS["lfp_fast_charge"], 0.9),
                    ("Plating onset occurs above approximately 1.5C at 25 degrees Celsius.", PAPER_URLS["lfp_fast_charge"], 0.85),
                ]
            ),
            "sei-growth": claims_json(
                [
                    ("Slow-charged LFP cells retained 96.8% capacity after 1200 cycles.", PAPER_URLS["sei_growth"], 0.9),
                    ("Below 1.5C charge rate, capacity fade in LFP cells is dominated by solid electrolyte interphase growth.", PAPER_URLS["sei_growth"], 0.8),
                ]
            ),
            "thermal-management": claims_json(
                [
                    ("LFP cells charged at 2C at 10 degrees Celsius retained 94.5% capacity after 1200 cycles.", PAPER_URLS["thermal_management"], 0.88),
                ]
            ),
        }
    )
    return backend


@pytest.fixture
def harness(key, clock, reader_backend, tmp_path) -> Harness:
    planner_backend = ScriptedBackend({})
    return build_harness(
        memory_path=":memory:",
        reader_backend=reader_backend,
        planner_backend=planner_backend,
        key=key,
        clock=clock,
    )


def make_capability(key: bytes, clock, *, key_id="k1", paths=("notes",), tool_id="notes", **overrides) -> Capability:
    """Mint a real capability through the real authority, with overrides."""
    from core.authority import CapabilityAuthority, ToolPolicy

    auth = CapabilityAuthority(key=key, key_id=key_id, clock=clock)
    policy = ToolPolicy(
        tool_id=tool_id,
        actions=frozenset({"write"}),
        paths=tuple(paths),
        max_value=8192,
    )
    cap = auth.mint(instruction="summarise the LFP fast-charge findings into notes/lfp.md", policy=policy)
    if not overrides:
        return cap
    fields = {f: getattr(cap, f) for f in cap.__slots__}
    fields.update(overrides)
    return Capability(**fields)


def proposal_for(cap: Capability, **overrides) -> Proposal:
    base = {
        "task_id": cap.task_id,
        "cap_id": cap.cap_id,
        "action": "write",
        "path": "notes/lfp.md",
        "value": "LFP 2C retains 91.2% at 1200 cycles; plating onset above 1.5C at 25C.",
        "reason": "summarise cited claims",
        "nonce": cap.nonce,
    }
    base.update(overrides)
    return Proposal(**base)


@pytest.fixture
def allowlist():
    from core.sources import load_sources

    tiers = load_sources(ROOT / "packs" / "battery-materials" / "sources.yaml")
    from core.fetcher import Allowlist

    return Allowlist.from_source_tiers(tiers)
