"""Architectural invariants from AGENTS.md, enforced by inspection.

These are cheap, and they catch the failure mode the spec warns about: an agent
"helpfully" adding a network call to the Reader, or a key to the Planner, in a
diff that looks like a small convenience.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CORE = ROOT / "core"


def imports_of(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


NETWORK_MODULES = {"urllib", "urllib.request", "socket", "http.client", "requests", "httpx", "aiohttp", "subprocess"}


@pytest.mark.parametrize("module", ["reader.py", "planner.py", "memory.py", "watcher.py", "backends.py"])
def test_no_network_imports_outside_the_fetcher(module):
    found = imports_of(CORE / module)
    bad = {m for m in found if m in NETWORK_MODULES or m.split(".")[0] in NETWORK_MODULES}
    assert not bad, f"{module} must not import {bad}"


@pytest.mark.parametrize("module", ["reader.py", "planner.py", "backends.py", "memory.py"])
def test_model_facing_modules_cannot_mint_authority(module):
    found = imports_of(CORE / module)
    assert "core.authority" not in found, f"{module} must not be able to mint capabilities"


def test_urllib_is_confined_to_the_fetcher_and_the_online_model_backend():
    """The online backend is a deliberate, single-file exception.

    Two modules may reach the network, for two different reasons:
      fetcher.py - retrieval, gated by the egress allowlist
      remote.py  - the model provider, only when the operator sets a key
    Everything else, and in particular reader.py and planner.py, stays offline.
    Adding a third entry to this list should be a conversation, not a commit.
    """
    importers = sorted(
        path.name
        for path in CORE.rglob("*.py")
        if any("urllib" in i for i in imports_of(path))
    )
    assert importers == ["fetcher.py", "remote.py"], f"urllib imported by {importers}"


def test_no_bare_except_pass_anywhere():
    offenders = []
    for path in list(CORE.rglob("*.py")) + [ROOT / "schemas.py"] + list((ROOT / "executor").rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if re.search(r"except[^:]*:\s*\n\s*pass\b", source):
            offenders.append(str(path.relative_to(ROOT)))
    assert not offenders, f"silent failure in {offenders}"


def test_executor_is_the_only_committer():
    """Nothing but the harness may call verify_and_commit."""
    callers = []
    for path in CORE.rglob("*.py"):
        if "verify_and_commit(" in path.read_text(encoding="utf-8"):
            callers.append(path.name)
    assert sorted(callers) == ["harness.py"], callers


def test_only_the_harness_mints_authority():
    """Authority is minted in exactly one place: Harness.run_task."""
    callers = []
    for path in CORE.rglob("*.py"):
        if ".mint(" in path.read_text(encoding="utf-8"):
            callers.append(path.name)
    assert callers == ["harness.py"], callers

    # And it is minted at most once per task, with a policy from policies/.
    source = (CORE / "harness.py").read_text(encoding="utf-8")
    assert source.count(".mint(") == 1


def test_schemas_has_no_io():
    found = imports_of(ROOT / "schemas.py")
    for forbidden in ("urllib", "socket", "sqlite3", "subprocess", "fastapi", "pathlib"):
        assert forbidden not in found, f"schemas.py must stay pure, imports {forbidden}"


def test_executor_has_zero_third_party_dependencies():
    cargo = (ROOT / "executor" / "Cargo.toml").read_text(encoding="utf-8")
    deps = cargo.split("[dependencies]", 1)[1].split("[", 1)[0]
    real = [ln for ln in deps.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    assert not real, real


def test_reader_and_planner_never_see_a_key():
    """No key material, no signature code, no path to the minter."""
    for name in ("reader.py", "planner.py"):
        source = (CORE / name).read_text(encoding="utf-8")
        # Strip the docstring, which is allowed to *mention* what is forbidden.
        tree = ast.parse(source)
        docstring = ast.get_docstring(tree) or ""
        body = source.replace(docstring, "")
        assert "hmac" not in body, f"{name} must not touch HMAC"
        assert "core.authority" not in body, f"{name} must not import the minter"
        assert "CapabilityAuthority" not in body, name
        assert "key=" not in body, f"{name} must not receive key material"


def test_frozen_contracts_are_declared_frozen():
    source = (ROOT / "schemas.py").read_text(encoding="utf-8")
    assert "FROZEN" in source
    for cls in ("class Claim", "class Capability", "class Proposal"):
        assert cls in source


def test_agents_md_exists_and_states_the_invariant():
    text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    assert "Models propose" in text
    assert "No model in the enforcement path" in text


def test_pre_commit_hook_distinguishes_listening_from_connecting(tmp_path):
    """The hook must flag an HTTP client but allow a loopback socket bind.

    A guard that fires on `import socket` gets switched off by the first person
    it blocks for the wrong reason, so the discrimination is tested.
    """
    import subprocess

    repo = Path(__file__).resolve().parent.parent
    hook = repo / "scripts" / "pre-commit"
    assert hook.is_file()

    work = tmp_path / "repo"
    work.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=work, check=True)
    (work / "core").mkdir()
    subprocess.run(["git", "config", "user.email", "t@t"], cwd=work, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=work, check=True)

    def stage(filename: str, body: str) -> int:
        (work / "core" / filename).write_text(body)
        subprocess.run(["git", "add", "-A"], cwd=work, check=True)
        return subprocess.run(
            ["bash", str(hook)], cwd=work, capture_output=True, text=True
        ).returncode

    # An outbound HTTP client outside the fetcher is a violation.
    assert stage("bad.py", "import requests\nrequests.get('http://x')\n") == 1

    subprocess.run(["git", "rm", "-q", "--cached", "core/bad.py"], cwd=work, check=True)
    (work / "core" / "bad.py").unlink()

    # Binding a local socket to find a free port is not.
    assert stage("good.py", "import socket\ns = socket.socket()\ns.bind(('127.0.0.1', 0))\n") == 0
