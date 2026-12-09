"""Golden-vector parity for the executor.

Three separate guarantees:
  1. The golden file still matches what the generator produces (no hand edits).
  2. The Python reference reproduces every verdict.
  3. Constant-time helpers and MAC format behave as the protocol claims.

The Rust half of the suite lives in executor/tests/golden.rs and runs under
`cargo test`. If you change decide(), both must be run.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GOLDEN = ROOT / "tests" / "golden" / "executor_cases.tsv"

from conftest_helpers import read_golden  # noqa: E402
from executor.reference import executor_ref  # noqa: E402


@pytest.fixture(scope="module")
def rows():
    return read_golden(GOLDEN)


def test_golden_file_is_not_hand_edited(rows, tmp_path):
    """Regenerating must produce a byte-identical file."""
    before = GOLDEN.read_bytes()
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gen_golden.py")],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    assert result.returncode == 0, result.stderr
    after = GOLDEN.read_bytes()
    assert before == after, (
        "tests/golden/executor_cases.tsv does not match scripts/gen_golden.py. "
        "Regenerate it and review the diff."
    )


def test_python_reference_matches_every_golden_row(rows):
    failures = []
    for row in rows:
        d = executor_ref.decide(
            row.cap,
            row.proposal,
            keys={row.cap.key_id: row.key},
            active_key_id=row.active_key_id,
            now=row.now,
            consumed_nonces=row.consumed,
        )
        if d.verdict != row.expected:
            failures.append(f"{row.case_id}: got {d.verdict}, want {row.expected} ({d.detail})")
    assert not failures, "\n".join(failures)


def test_golden_covers_every_verdict(rows):
    all_verdicts = {v for k, v in vars(executor_ref).items() if k.startswith("E_") or k == "OK"}
    assert {r.expected for r in rows} == all_verdicts


def test_mac_format_is_length_prefixed_and_unambiguous():
    """Two capabilities that would collide under naive concatenation must not."""
    import schemas

    a = schemas.capability_mac_message(
        cap_id="ab", task_id="c", instruction_hash="0" * 64, tool_id="t",
        actions=["write"], paths=["notes"], max_value=1, nonce="0" * 32,
        issued_at=1, expires_at=2, key_id="k",
    )
    b = schemas.capability_mac_message(
        cap_id="a", task_id="bc", instruction_hash="0" * 64, tool_id="t",
        actions=["write"], paths=["notes"], max_value=1, nonce="0" * 32,
        issued_at=1, expires_at=2, key_id="k",
    )
    assert a != b


def test_mac_covers_every_granted_field():
    """Flipping any single signed field must change the MAC."""
    import schemas

    base = dict(
        cap_id="cap", task_id="task", instruction_hash="1" * 64, tool_id="notes",
        actions=["write"], paths=["notes"], max_value=10, nonce="2" * 32,
        issued_at=1, expires_at=2, key_id="k1",
    )
    baseline = schemas.hmac_sha256_hex(b"k" * 32, schemas.capability_mac_message(**base))
    mutations = {
        "cap_id": "cap2",
        "task_id": "task2",
        "instruction_hash": "3" * 64,
        "tool_id": "other",
        "actions": ["write", "delete"],
        "paths": ["notes", "etc"],
        "max_value": 11,
        "nonce": "4" * 32,
        "issued_at": 0,
        "expires_at": 3,
        "key_id": "k2",
    }
    for field_name, new_value in mutations.items():
        mutated = {**base, field_name: new_value}
        mac = schemas.hmac_sha256_hex(b"k" * 32, schemas.capability_mac_message(**mutated))
        assert mac != baseline, f"MAC does not cover {field_name}"


def test_verify_uses_constant_time_comparison():
    """Guard against a refactor to `==` in the MAC or nonce checks."""
    source = (ROOT / "executor" / "reference" / "executor_ref.py").read_text()
    mac_line = [ln for ln in source.splitlines() if "expected, cap.mac" in ln]
    assert mac_line, "MAC comparison line not found; was it rewritten?"
    assert all("compare_digest" in ln for ln in mac_line), (
        "capability MAC comparison must use hmac.compare_digest"
    )


def test_rust_source_has_no_path_to_a_third_party_crate():
    """The trust boundary carries no dependencies."""
    cargo = (ROOT / "executor" / "Cargo.toml").read_text()
    deps = cargo.split("[dependencies]", 1)[1].split("[", 1)[0]
    real = [ln for ln in deps.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    assert not real, f"executor must have zero dependencies, found: {real}"


def test_rust_and_python_verdict_strings_agree():
    rust = (ROOT / "executor" / "src" / "lib.rs").read_text()
    for name, value in vars(executor_ref).items():
        if name.startswith("E_") or name == "OK":
            assert f'pub const {name}: &str = "{value}"' in rust, f"{name} differs in lib.rs"


def test_rust_core_compiles_and_matches_goldens():
    """The Rust half of the parity claim, run for real when a toolchain exists.

    This test previously had no way to run: the build environment had no rustup
    and no crates.io. scripts/install_rust_toolchain.sh now assembles one from
    npm, so the check is reachable. It skips (visibly) only when there is no
    compiler at all - it never reports success without running cargo.
    """
    import os
    import shutil
    import subprocess
    import sys

    sys.path.insert(0, str(ROOT / "scripts"))
    import check_rust_parity

    cargo, source = check_rust_parity.find_cargo()
    if not cargo:
        pytest.skip("no rust toolchain; run scripts/install_rust_toolchain.sh")

    env = dict(os.environ)
    env["PATH"] = f"{Path(cargo).parent}{os.pathsep}{env.get('PATH', '')}"
    lib_dir = Path(cargo).parent.parent / "lib"
    if lib_dir.is_dir():
        env["LD_LIBRARY_PATH"] = f"{lib_dir}{os.pathsep}{env.get('LD_LIBRARY_PATH', '')}"

    result = subprocess.run(
        [cargo, "test", "--manifest-path", str(ROOT / "executor" / "Cargo.toml"), "--test", "golden"],
        capture_output=True,
        text=True,
        cwd=str(ROOT / "executor"),
        env=env,
        timeout=900,
    )
    # cargo reports test results on stderr, not stdout. Reading only stdout
    # makes every assertion below trivially true and the test vacuous - which is
    # exactly what happened before this line was written.
    output = result.stdout + result.stderr
    assert result.returncode == 0, f"cargo test failed:\n{output}"

    # Assert on the count, not just the absence of a failure string.
    assert "test result: ok. 2 passed" in output, f"expected 2 golden tests to run:\n{output}"
    assert "0 failed" in output, output
    assert "golden_vectors_match_rust_verifier ... ok" in output, output
    assert "warning:" not in output, f"the security core must compile warning-free:\n{output}"
    assert source, "toolchain provenance must be recorded"
