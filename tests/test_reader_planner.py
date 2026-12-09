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


# -- the small contract --------------------------------------------------


def test_plan_file_binds_the_ids_from_the_capability(monkeypatch):
    """The model chooses path and value; the harness supplies the ids.

    Qwen3-0.6B, asked for all seven Proposal fields, emitted a valid object
    with "path": "notes" (a directory). Asked for two fields it produced a real
    filename every time. The ids are things the harness already knows and the
    executor checks against the MAC regardless, so the model only ever had room
    to get them wrong.
    """
    from core.authority import CapabilityAuthority, ToolPolicy
    from core.planner import Planner

    class SmallBackend:
        name = "fake-llm"

        def complete(self, system, user, *, max_tokens=1024):
            return '{"path": "notes/findings.md", "value": "- a claim"}'

    auth = CapabilityAuthority(key=b"k" * 32, key_id="k1", clock=lambda: 1_700_000_000)
    cap = auth.mint(
        instruction="write the findings",
        policy=ToolPolicy(tool_id="notes", actions=frozenset({"write"}),
                          paths=("notes",), max_value=4096),
    )
    proposal = Planner(SmallBackend()).plan_file("write the findings", [], cap)
    assert proposal is not None
    assert proposal.path == "notes/findings.md"
    assert proposal.value == "- a claim"
    assert (proposal.task_id, proposal.cap_id, proposal.nonce) == (cap.task_id, cap.cap_id, cap.nonce)
    assert proposal.action == "write"


def test_plan_file_rejects_a_directory_non_md_and_missing_value():
    from core.authority import CapabilityAuthority, ToolPolicy
    from core.planner import Planner

    auth = CapabilityAuthority(key=b"k" * 32, key_id="k1", clock=lambda: 1_700_000_000)
    cap = auth.mint(
        instruction="write",
        policy=ToolPolicy(tool_id="notes", actions=frozenset({"write"}),
                          paths=("notes",), max_value=4096),
    )

    def planner_returning(text):
        class B:
            name = "fake-llm"

            def complete(self, system, user, *, max_tokens=1024):
                return text

        return Planner(B())

    # A directory, exactly what the real model produced.
    assert planner_returning('{"path": "notes", "value": "x"}').plan_file("i", [], cap) is None
    # Not markdown.
    assert planner_returning('{"path": "notes/x.txt", "value": "x"}').plan_file("i", [], cap) is None
    # An empty note is not a note.
    assert planner_returning('{"path": "notes/x.md", "value": "  "}').plan_file("i", [], cap) is None
    # No JSON at all.
    assert planner_returning("I cannot help with that.").plan_file("i", [], cap) is None
    # A list instead of an object.
    assert planner_returning('[{"path": "notes/x.md", "value": "x"}]').plan_file("i", [], cap) is None


def test_a_real_model_is_wired_to_the_small_contract_and_a_replay_is_not():
    """The default must stay the full contract.

    Opting out instead of opting in silently moved four tests onto a code path
    they were not written for, which is how this was caught.
    """
    from core.backends import ScriptedBackend
    from core.harness import _planner_for

    class FakeLLM:
        name = "llamacpp"

        def complete(self, system, user, *, max_tokens=1024):
            return "{}"

    assert _planner_for(FakeLLM()).uses_small_contract is True
    assert _planner_for(ScriptedBackend({})).uses_small_contract is False
