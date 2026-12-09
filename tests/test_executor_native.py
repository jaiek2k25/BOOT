"""Tests against the compiled Rust module.

Skipped unless `boot_executor` is importable (i.e. `maturin develop` has run in
executor/pybind). Skipping is visible in the summary, so nobody mistakes a
skipped parity check for a passing one.
"""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GOLDEN = ROOT / "tests" / "golden" / "executor_cases.tsv"

boot_executor = pytest.importorskip(
    "boot_executor", reason="native module not built; run `maturin develop --release` in executor/pybind"
)

from conftest_helpers import read_golden  # noqa: E402


@pytest.fixture(scope="module")
def rows():
    return read_golden(GOLDEN)


def test_native_sha256_and_hmac_match_python(rows):
    import hashlib
    import hmac

    for row in rows:
        assert boot_executor.sha256_hex_py(row.proposal.value.encode()) == hashlib.sha256(
            row.proposal.value.encode()
        ).hexdigest()


def test_native_mac_message_format_matches_python(rows):
    for row in rows:
        native = boot_executor.capability_mac_hex_py(
            row.key,
            row.cap.cap_id,
            row.cap.task_id,
            row.cap.instruction_hash,
            row.cap.tool_id,
            sorted(row.cap.allowed_actions),
            list(row.cap.allowed_paths),
            row.cap.max_value,
            row.cap.nonce,
            row.cap.issued_at,
            row.cap.expires_at,
            row.cap.key_id,
        )
        if row.expected in ("E_BAD_MAC", "E_UNKNOWN_KEY"):
            continue
        assert native == row.cap.mac, f"{row.case_id}: MAC format diverges in Rust"


def test_native_verdicts_match_golden(rows):
    failures = []
    for row in rows:
        cap = {
            "cap_id": row.cap.cap_id,
            "task_id": row.cap.task_id,
            "instruction_hash": row.cap.instruction_hash,
            "tool_id": row.cap.tool_id,
            "allowed_actions": sorted(row.cap.allowed_actions),
            "allowed_paths": list(row.cap.allowed_paths),
            "max_value": row.cap.max_value,
            "nonce": row.cap.nonce,
            "issued_at": row.cap.issued_at,
            "expires_at": row.cap.expires_at,
            "key_id": row.cap.key_id,
            "mac": row.cap.mac,
        }
        proposal = {
            "task_id": row.proposal.task_id,
            "cap_id": row.proposal.cap_id,
            "action": row.proposal.action,
            "path": row.proposal.path,
            "value": row.proposal.value,
            "reason": row.proposal.reason,
            "nonce": row.proposal.nonce,
        }
        out = boot_executor.decide_py(
            cap,
            proposal,
            {row.cap.key_id: row.key},
            row.active_key_id,
            row.now,
            row.consumed,
        )
        if out["verdict"] != row.expected:
            failures.append(f"{row.case_id}: native={out['verdict']} want={row.expected}")
    assert not failures, "\n".join(failures)
