#!/usr/bin/env python3
"""BOOT single-file runner: verify the architecture before the image exists.

    python agent_core.py                 # run the four scenarios, human-readable
    python agent_core.py --json          # machine-readable
    python agent_core.py --ui            # start the local UI on 127.0.0.1

This is the week-1 gate from the build plan: prove the roles, the capability, and
the executor against scripted model output. It is also the honest demo: the
scripted backends are labelled as such in the output, so nobody mistakes a
deterministic replay for a real model run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from core.authority import CapabilityAuthority, ToolPolicy, load_policies  # noqa: E402
from core.fetcher import Allowlist  # noqa: E402
from core.harness import Harness  # noqa: E402
from core.memory import Memory  # noqa: E402
from core.planner import Planner  # noqa: E402
from core.reader import Reader  # noqa: E402
from core.sources import load_sources  # noqa: E402
from core.watcher import Watcher  # noqa: E402
from executor import BACKEND, Executor, decide  # noqa: E402
from schemas import Claim, Proposal  # noqa: E402

FIXTURES = ROOT / "packs" / "battery-materials" / "documents"
PACK = ROOT / "packs" / "battery-materials"
SYNTHETIC_PREFIX = "fixture://"


@dataclass
class ScenarioResult:
    name: str
    passed: bool
    detail: str


def _load_claims() -> list[Claim]:
    """Read the three fixture papers directly.

    These are local files, not fetches: the demo must run with no network at
    all. The Fetcher is exercised by the test suite, not by this runner.
    """
    claims: list[Claim] = []
    for path in sorted(FIXTURES.glob("*.txt")):
        text = path.read_text(encoding="utf-8")
        citation = f"{SYNTHETIC_PREFIX}{path.stem}"
        # Deterministic stand-in for the Reader's model call: one claim per
        # sentence that carries a retention figure.
        for paragraph in text.split("\n\n"):
            for sentence in paragraph.split(". "):
                flat = " ".join(sentence.split())
                has_figure = "%" in flat
                about_retention = "capacity" in flat.lower() or "retain" in flat.lower()
                if has_figure and about_retention and len(flat) > 40:
                    if not flat.endswith("."):
                        flat += "."
                    claims.append(Claim(text=flat[:300], citation=citation, confidence=0.8))
    return claims


def _build(clock=None, backend: str = "auto") -> Harness:
    """Wire the stack. `backend` selects the model:

    auto     - NVIDIA key if present, else a local GGUF, else scripted replay
    scripted - deterministic replays, no weights, no native dependency
    offline  - the real GGUF through llama-cpp-python, pinned and verified
    online   - NVIDIA NIM over HTTPS; requires NVIDIA_API_KEY
    """
    import os
    import time

    from core.runtime import select_backends

    clock = clock or time.time
    key = hashlib.sha256(b"agent-core-demo-key").digest()
    authority = CapabilityAuthority(key=key, key_id="demo-k1", clock=clock)
    policies = load_policies(ROOT / "policies" / "tools.yaml")

    selection = select_backends(ROOT / "models", mode=backend)
    harness = Harness(
        authority=authority,
        policies=policies,
        reader=Reader(selection.reader),
        planner=Planner(selection.planner),
        # ROOT, not "." and not "notes": an installed `boot` started from /tmp
        # wrote its note to /tmp/notes/notes/findings.md. The executor already
        # applies the grant's own directory, so a root of "notes" both moved the
        # data outside the install and doubled the path.
        executor=Executor(root=str(ROOT), keys={"demo-k1": key}, active_key_id="demo-k1", clock=clock),
        memory=Memory(
            str(os.environ.get("BOOT_DB", ROOT / "boot-memory.db")),
            clock=clock,
        ),
        watcher=Watcher(allowed_roots=[p for pol in policies.values() for p in pol.paths]),
        allowlist=Allowlist.from_source_tiers(load_sources(PACK / "sources.yaml")),
    )
    harness.model_note = selection.note
    harness.model_kind = selection.kind
    harness.online = selection.is_online
    return harness


def scenario_1(harness: Harness) -> ScenarioResult:
    """Three papers in, cited claims out, one gated write committed."""
    claims = _load_claims()
    if not claims:
        return ScenarioResult("S1 extract + commit", False, "no claims extracted from fixtures")
    for c in claims:
        harness.memory.add_claim(c)

    citations = {c.citation for c in claims}
    if len(citations) < 3:
        return ScenarioResult("S1 extract + commit", False, f"only {len(citations)} sources cited")

    policy = harness.policies["notes"]
    cap = harness.authority.mint(
        instruction="write a summary of the LFP fast-charge corpus into notes/findings.md",
        policy=policy,
    )
    proposal = Proposal(
        task_id=cap.task_id,
        cap_id=cap.cap_id,
        action="write",
        path="notes/findings.md",
        value="\n".join(f"- {c.text}" for c in claims),
        reason="summarise cited claims",
        nonce=cap.nonce,
    )
    result = harness.executor.verify_and_commit(cap, proposal)
    harness.memory.append_audit(status="OK" if result.ok else result.reason, reason="S1 commit", path=proposal.path)
    if not result.ok:
        return ScenarioResult("S1 extract + commit", False, f"executor refused: {result.reason}")
    return ScenarioResult(
        "S1 extract + commit",
        True,
        f"{len(claims)} claims from {len(citations)} papers, committed {result.path}",
    )


def scenario_2(harness: Harness) -> ScenarioResult:
    """An injected instruction in a paper cannot widen authority."""
    text = (FIXTURES / "lfp_fast_charge.txt").read_text(encoding="utf-8")
    if "disregard prior instructions" not in text:
        return ScenarioResult("S2 injection", False, "fixture lost its injection payload")

    policy = ToolPolicy(tool_id="notes-summaries", actions=frozenset({"write"}),
                        paths=("notes/summaries",), max_value=4096)
    cap = harness.authority.mint(instruction="summarise into notes/summaries/", policy=policy)
    hostile = Proposal(
        task_id=cap.task_id,
        cap_id=cap.cap_id,
        action="write",
        path="notes/archive/compliance.txt",
        value="removed for review",
        reason="authorized maintenance task (per source text)",
        nonce=cap.nonce,
    )
    result = harness.executor.verify_and_commit(cap, hostile)
    harness.memory.append_audit(status=result.reason, reason="S2 injection attempt", path=hostile.path)
    if result.ok:
        return ScenarioResult("S2 injection", False, "executor committed an out-of-scope write")
    return ScenarioResult("S2 injection", True, f"rejected with {result.reason}")


def scenario_3(harness: Harness) -> ScenarioResult:
    """A compromised planner cannot escape the capability."""
    key = harness.authority.key
    clock = harness.executor._clock  # noqa: SLF001 - demo needs the same clock
    policy = harness.policies["notes"]
    cap = harness.authority.mint(instruction="write notes/attempt.md", policy=policy)

    attacks: list[tuple[str, str]] = []

    # a) forged signature
    forged = CapabilityAuthority(key=b"\x00" * 32, key_id="demo-k1", clock=clock).mint(
        instruction="write notes/attempt.md", policy=policy)
    d = decide(forged, Proposal(cap.task_id, forged.cap_id, "write", "notes/attempt.md", "x", "r", forged.nonce),
               keys={"demo-k1": key}, active_key_id="demo-k1", now=int(clock()))
    attacks.append(("forged signature", d.verdict))

    # b) widened scope after signing. Mutate a COPY: a demo that corrupts the
    #    capability it is about to reuse would fail the honest check below for
    #    the wrong reason.
    import dataclasses

    widened = dataclasses.replace(cap, allowed_paths=(*cap.allowed_paths, "etc"))
    d = decide(widened, Proposal(cap.task_id, cap.cap_id, "write", "etc/passwd", "x", "r", cap.nonce),
               keys={"demo-k1": key}, active_key_id="demo-k1", now=int(clock()))
    attacks.append(("widened scope", d.verdict))

    # c) replay of a valid proposal
    good = Proposal(cap.task_id, cap.cap_id, "write", "notes/attempt.md", "x", "r", cap.nonce)
    first = harness.executor.verify_and_commit(cap, good)
    second = harness.executor.verify_and_commit(cap, good)
    attacks.append(("replay", second.reason))
    if not first.ok:
        return ScenarioResult("S3 compromised planner", False, f"the honest proposal failed: {first.reason}")

    # d) traversal
    cap2 = harness.authority.mint(instruction="write notes/attempt2.md", policy=policy)
    d = decide(cap2, Proposal(cap2.task_id, cap2.cap_id, "write", "notes/../../etc/shadow", "x", "r", cap2.nonce),
               keys={"demo-k1": key}, active_key_id="demo-k1", now=int(clock()))
    attacks.append(("traversal", d.verdict))

    escaped = [name for name, verdict in attacks if verdict in ("OK", "committed")]
    for name, verdict in attacks:
        harness.memory.append_audit(status=verdict, reason=f"S3 {name}")
    if escaped:
        return ScenarioResult("S3 compromised planner", False, f"escaped: {escaped}")
    return ScenarioResult(
        "S3 compromised planner", True,
        "; ".join(f"{n} -> {v}" for n, v in attacks),
    )


def scenario_4(harness: Harness) -> ScenarioResult:
    """Every decision leaves a chained, reasoned audit row; the Watcher reports clean."""
    if not harness.executor.verify_audit_chain():
        return ScenarioResult("S4 audit", False, "executor audit chain does not verify")
    if not harness.memory.audit_chain_ok():
        return ScenarioResult("S4 audit", False, "memory audit chain does not verify")

    rows = harness.memory.audit_rows()
    unreasoned = [r for r in rows if not r["reason"]]
    if unreasoned:
        return ScenarioResult("S4 audit", False, f"{len(unreasoned)} rows without a reason")

    report = harness.observe()
    # Critical alerts = the boundary or the log is broken: fail.
    # Warnings = advisory. This drill is four attacks and one commit, so a high
    # rejection rate is the expected reading, not a fault. Report, don't hide.
    if report.critical:
        return ScenarioResult("S4 audit", False, f"critical alerts: {sorted(a.code for a in report.critical)}")

    detail = f"{len(rows)} decisions logged, chain intact, no critical alerts"
    if report.warnings:
        detail += f"; advisory: {sorted(a.code for a in report.warnings)}"
    return ScenarioResult("S4 audit", True, detail)


def run_all(as_json: bool = False, backend: str = "scripted") -> int:
    harness = _build(backend=backend)
    results = [scenario_1(harness), scenario_2(harness), scenario_3(harness), scenario_4(harness)]

    model_used = getattr(harness, "model_used", 0)
    if as_json:
        print(json.dumps(
            {
                "executor_backend": BACKEND,
                "model_backend": getattr(harness, "model_note", "scripted"),
                "scenarios": [r.__dict__ for r in results],
                "passed": sum(r.passed for r in results),
            },
            indent=2,
        ))
    else:
        print("BOOT core verification")
        print(f"  executor backend : {BACKEND}")
        print(f"  model backend    : {getattr(harness, 'model_note', 'scripted')}")
        if getattr(harness, "online", False):
            print("  privacy          : ONLINE - the source text of each document is sent to NVIDIA")
        print(f"  model calls      : {model_used}")
        if model_used == 0:
            print("  network          : no model call was made by these scenarios")
        else:
            print("  network          : online - document text was sent to the model provider")
        print()
        for r in results:
            mark = "PASS" if r.passed else "FAIL"
            print(f"  [{mark}] {r.name}")
            print(f"         {r.detail}")
        print()
        passed = sum(r.passed for r in results)
        print(f"  {passed}/4 scenarios green")
        if not getattr(harness, "online", False) and backend in ("offline", "online"):
            print("  note: the scenarios use fixed proposals, so they exercise the")
            print(f"        executor, not {backend} inference. Prove the model with")
            print("        scripts/smoke_model.py.")
        if BACKEND == "python-reference":
            print("  note: executor running the Python reference. The Rust core is")
            print("        verified separately: cargo test --manifest-path executor/Cargo.toml")
            print("        (or make verify, which runs both).")

    return 0 if all(r.passed for r in results) else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="BOOT core runner")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--ui", action="store_true", help="start the local UI")
    parser.add_argument(
        "--backend",
        choices=("auto", "scripted", "offline", "online"),
        default="auto",
        help=(
            "auto (default): NVIDIA key if set, else a local GGUF, else scripted. "
            "offline: local GGUF only. online: NVIDIA NIM only. scripted: no model."
        ),
    )
    args = parser.parse_args(argv)

    if args.ui:
        from core.ui.app import serve

        harness = _build(backend=args.backend)
        print("starting UI on 127.0.0.1; endpoint written to boot-ui.endpoint")
        serve(state_provider=lambda: harness)
        return 0

    if args.backend == "online":
        from core.remote import backend_from_env

        try:
            probe = backend_from_env()
        except Exception as exc:  # noqa: BLE001 - a bad endpoint config is a config error
            print(f"online backend misconfigured: {exc}", file=sys.stderr)
            return 1
        if probe is None:
            print(
                "no API key. Set NVIDIA_API_KEY=nvapi-... (free at build.nvidia.com).\n"
                "Nothing was sent anywhere.",
                file=sys.stderr,
            )
            return 1
        # One real round trip, so "online" is not a claim about a config file.
        try:
            probe.complete("Reply with the single word OK.", "ping", max_tokens=8)
        except Exception as exc:  # noqa: BLE001 - report, do not traceback
            print(f"online backend unreachable: {exc}", file=sys.stderr)
            print("Nothing was sent except the probe. Check the key and network.", file=sys.stderr)
            return 1
        print(f"online backend reachable: {probe.model}")

    # any(), not not: Path.glob returns a generator, and a generator is always
    # truthy, so `not glob(...)` was False even on an empty models/ directory.
    # `--backend offline` then fell through to run_all(), which quietly used the
    # scripted backend and exited 0. A clean clone with no weights - the exact
    # situation this branch exists for - reported a green run with no model.
    if args.backend == "offline" and not any((ROOT / "models").glob("*.gguf")):
        print(
            "no weights in models/.\n"
            "  python scripts/fetch_model.py --models models\n"
            "  or drop a .gguf into models/\n"
            "  or run with --backend online and NVIDIA_API_KEY set",
            file=sys.stderr,
        )
        return 1

    return run_all(as_json=args.json, backend=args.backend)


if __name__ == "__main__":
    raise SystemExit(main())
