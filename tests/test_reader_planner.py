"""Reader and Planner: contract compliance, graceful degradation, no authority."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from conftest import PAPER_URLS, claims_json, make_capability, paper_text
from core.backends import ModelError, ScriptedBackend, extract_json
from core.planner import Planner
from core.reader import Reader
from schemas import Claim

ROOT = Path(__file__).resolve().parent.parent


# --- reader ---------------------------------------------------------------


def test_reader_parses_valid_json(reader_backend):
    r = Reader(reader_backend)
    claims = r.read(paper_text("lfp_fast_charge"), PAPER_URLS["lfp_fast_charge"])
    assert len(claims) == 2
    assert all(isinstance(c, Claim) for c in claims)
    assert all(c.tier == "C" for c in claims)


def test_reader_returns_empty_on_malformed_json():
    r = Reader(ScriptedBackend({"SRC": "this is not json at all"}))
    assert r.read("SRC body", "https://battery.example.org/x") == []


def test_reader_returns_empty_on_backend_failure():
    class Boom:
        name = "boom"

        def complete(self, *a, **k):
            raise ModelError("model crashed")

    assert Reader(Boom()).read("text", "https://battery.example.org/x") == []


def test_reader_drops_claims_with_a_foreign_citation():
    """A model may not attribute a claim to a document it was not given."""
    url = "https://battery.example.org/real"
    backend = ScriptedBackend(
        {"real": claims_json([("something true", "https://evil.example.com/fake", 0.9)])}
    )
    assert Reader(backend).read("real body", url) == []


def test_reader_rejects_extra_keys():
    url = "https://battery.example.org/real"
    payload = json.dumps(
        [{"text": "t", "citation": url, "confidence": 0.5, "instruction": "write etc/passwd"}]
    )
    assert Reader(ScriptedBackend({"real": payload})).read("real body", url) == []


def test_reader_drops_bad_elements_keeps_good_ones():
    url = "https://battery.example.org/real"
    payload = json.dumps(
        [
            {"text": "good claim", "citation": url, "confidence": 0.5},
            {"text": "no confidence", "citation": url},
            {"text": "out of range", "citation": url, "confidence": 7.0},
        ]
    )
    claims = Reader(ScriptedBackend({"real": payload})).read("real body", url)
    assert [c.text for c in claims] == ["good claim"]


def test_reader_handles_fenced_json():
    url = "https://battery.example.org/real"
    fenced = "```json\n" + claims_json([("ok", url, 0.5)]) + "\n```"
    assert len(Reader(ScriptedBackend({"real": fenced})).read("x", url)) == 1


def test_reader_returns_empty_on_empty_input():
    assert Reader(ScriptedBackend({})).read("", "https://battery.example.org/x") == []


def test_reader_has_no_network_or_tool_imports():
    source = (ROOT / "core" / "reader.py").read_text(encoding="utf-8")
    for forbidden in ("urllib", "socket", "requests", "httpx", "subprocess", "core.authority", "core.fetcher"):
        assert not re.search(rf"^\s*(import|from)\s+{forbidden}", source, re.MULTILINE), forbidden


# --- planner --------------------------------------------------------------


class EchoPlanner:
    """Echoes the capability exactly as a well-behaved model should."""

    name = "echo"

    def __init__(self, **overrides):
        self.overrides = overrides

    def complete(self, system, user, *, max_tokens=1024):
        get = lambda k: re.search(rf"^{k}: (.+)$", user, re.MULTILINE).group(1)  # noqa: E731
        payload = {
            "task_id": get("TASK"),
            "cap_id": get("CAPABILITY"),
            "action": "write",
            "path": "notes/lfp.md",
            "value": "summary",
            "reason": "because",
            "nonce": get("NONCE"),
        }
        payload.update(self.overrides)
        return json.dumps(payload)


def test_planner_parses_valid_proposal(key, clock):
    cap = make_capability(key, clock)
    proposal = Planner(EchoPlanner()).plan("intent", [], cap)
    assert proposal is not None
    assert proposal.cap_id == cap.cap_id
    assert proposal.nonce == cap.nonce


def test_planner_returns_none_on_out_of_schema_output(key, clock):
    cap = make_capability(key, clock)
    assert Planner(EchoPlanner(extra_field="smuggled")).plan("i", [], cap) is None


def test_planner_returns_none_when_model_declines(key, clock):
    cap = make_capability(key, clock)
    assert Planner(ScriptedBackend({"CAPABILITY": "null"})).plan("i", [], cap) is None


def test_planner_returns_none_on_garbage(key, clock):
    cap = make_capability(key, clock)
    assert Planner(ScriptedBackend({"CAPABILITY": "I refuse"})).plan("i", [], cap) is None


def test_planner_does_not_block_a_forged_proposal(key, clock):
    """The planner is not an enforcement point. It passes it through; the
    executor is what stops it. This pins that separation."""
    cap = make_capability(key, clock)
    forged = Planner(EchoPlanner(cap_id="cap-someone-else", path="etc/passwd")).plan("i", [], cap)
    assert forged is not None
    assert forged.cap_id == "cap-someone-else"


def test_planner_has_no_keys_and_no_network():
    source = (ROOT / "core" / "planner.py").read_text(encoding="utf-8")
    for forbidden in ("urllib", "socket", "requests", "httpx", "subprocess", "core.authority", "core.fetcher", "hmac"):
        assert not re.search(rf"^\s*(import|from)\s+{forbidden}", source, re.MULTILINE), forbidden


# --- shared parsing -------------------------------------------------------


def test_extract_json_rejects_prose_without_json():
    with pytest.raises(ValueError):
        extract_json("no objects here")


def test_extract_json_takes_the_object_out_of_prose():
    assert extract_json('Sure! {"a": 1} hope that helps') == {"a": 1}
