#!/usr/bin/env python3
"""Preflight for the Rust half of the executor test suite.

The golden vectors and the Rust replay harness are both written and committed.
What has never happened is `cargo test` — this build environment has no Rust
toolchain and no route to one (static.rust-lang.org and crates.io are both
blocked). Rather than claim parity, this script reports exactly what is and is
not verified, and exits non-zero so CI cannot mistake "not run" for "passed".

    python scripts/check_rust_parity.py            # report + exit code
    python scripts/check_rust_parity.py --json     # machine-readable
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

GOLDEN = ROOT / "tests" / "golden" / "executor_cases.tsv"


def toolchain() -> dict[str, object]:
    cargo = shutil.which("cargo")
    rustc = shutil.which("rustc")
    version = ""
    if cargo:
        try:
            version = subprocess.run(
                [cargo, "--version"], capture_output=True, text=True, timeout=20
            ).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            version = "present but not runnable"
    return {"cargo": cargo, "rustc": rustc, "version": version}


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    as_json = "--json" in args
    tc = toolchain()

    from conftest_helpers import read_golden

    rows = read_golden(GOLDEN)

    report: dict[str, object] = {
        "toolchain": tc,
        "rust_available": bool(tc["cargo"]),
        "golden_cases": len(rows),
        "golden_file": str(GOLDEN.relative_to(ROOT)),
        "rust_harness": str((ROOT / "executor" / "tests" / "golden.rs").relative_to(ROOT)),
        "python_reference_verified": False,
        "rust_verified": False,
        "status": "",
        "how_to_run": [
            "cd executor && cargo test",
            "cd executor/pybind && maturin develop --release",
            "pytest tests/test_executor_native.py",
        ],
    }

    # Python half runs here, so the report describes this checkout rather than
    # repeating a claim.
    try:
        from executor.reference import executor_ref

        failures = []
        for row in rows:
            decision = executor_ref.decide(
                row.cap,
                row.proposal,
                keys={row.cap.key_id: row.key},
                active_key_id=row.active_key_id,
                now=row.now,
                consumed_nonces=row.consumed,
            )
            if decision.verdict != row.expected:
                failures.append(row.case_id)
        report["python_reference_verified"] = not failures
        if failures:
            report["python_failures"] = failures
    except Exception as exc:  # noqa: BLE001 - a broken reference is a reportable result
        report["python_error"] = str(exc)

    if not tc["cargo"]:
        report["status"] = "RUST VERIFICATION NOT RUN: no cargo on PATH"
        report["note"] = (
            "The Rust executor and its golden-vector harness are committed but have "
            "never been compiled. This environment cannot install a toolchain "
            "(static.rust-lang.org and crates.io are unreachable). Treat the Rust "
            "core as unverified until `cargo test` runs on a machine with Rust."
        )
    else:
        result = subprocess.run(
            ["cargo", "test", "--manifest-path", str(ROOT / "executor" / "Cargo.toml")],
            capture_output=True,
            text=True,
            cwd=str(ROOT / "executor"),
        )
        report["rust_verified"] = result.returncode == 0
        report["status"] = "rust tests passed" if result.returncode == 0 else "rust tests FAILED"
        report["rust_output"] = (result.stdout + result.stderr)[-4000:]

    if as_json:
        print(json.dumps(report, indent=2))
    else:
        print("BOOT executor parity report")
        print(f"  golden cases     : {report['golden_cases']}")
        verified = "VERIFIED" if report["python_reference_verified"] else "FAILED"
        print(f"  python reference : {verified}")
        print(f"  cargo            : {tc['version'] or 'not installed'}")
        rust_state = "VERIFIED" if report["rust_verified"] else "NOT VERIFIED"
        print(f"  rust core        : {rust_state}")
        print(f"  status           : {report['status']}")
        if not tc["cargo"]:
            print()
            print(f"  {report['note']}")

    return 0 if report["rust_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
