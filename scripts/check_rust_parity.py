#!/usr/bin/env python3
"""Executor parity report: Python reference vs Rust core.

Runs ``cargo test`` when a toolchain is available and reports, honestly, what was
and was not verified. Exits non-zero whenever the Rust half has not been proven,
so CI cannot mistake "not run" for "passed".

    python scripts/check_rust_parity.py            # report + exit code
    python scripts/check_rust_parity.py --json     # machine-readable

A toolchain can come from many places. If ``cargo`` is not on PATH this script
also looks at ``$BOOT_RUST_BIN`` and a few conventional locations, because the
reference build environment had no rustup and got its compiler from npm instead.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

GOLDEN = ROOT / "tests" / "golden" / "executor_cases.tsv"
EXECUTOR = ROOT / "executor"

#: Places a toolchain may live when rustup was not used.
CANDIDATE_BINS = ("/tmp/rust/bin", "/opt/rust/bin", str(Path.home() / ".cargo" / "bin"))


def find_cargo() -> tuple[str | None, str]:
    env = os.environ.get("BOOT_RUST_BIN")
    if env:
        candidate = Path(env) / "cargo"
        if candidate.is_file():
            return str(candidate), "BOOT_RUST_BIN"
    found = shutil.which("cargo")
    if found:
        return found, "PATH"
    for path in CANDIDATE_BINS:
        candidate = Path(path) / "cargo"
        if candidate.is_file():
            return str(candidate), f"convention:{path}"
    return None, "not found"


def toolchain() -> dict[str, object]:
    cargo, source = find_cargo()
    version = ""
    if cargo:
        try:
            version = subprocess.run(
                [cargo, "--version"], capture_output=True, text=True, timeout=30
            ).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            version = "present but not runnable"
    return {"cargo": cargo, "source": source, "version": version}


def python_half(rows) -> tuple[bool, list[str]]:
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
    return not failures, failures


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    as_json = "--json" in args

    from conftest_helpers import read_golden

    rows = read_golden(GOLDEN)
    tc = toolchain()

    report: dict[str, object] = {
        "golden_cases": len(rows),
        "golden_file": str(GOLDEN.relative_to(ROOT)),
        "rust_harness": str((EXECUTOR / "tests" / "golden.rs").relative_to(ROOT)),
        "toolchain": tc,
        "python_reference_verified": False,
        "rust_verified": False,
        "rust_warnings": 0,
        "status": "",
    }

    try:
        ok, failures = python_half(rows)
        report["python_reference_verified"] = ok
        if failures:
            report["python_failures"] = failures
    except Exception as exc:  # noqa: BLE001 - a broken reference is a reportable result
        report["python_error"] = str(exc)

    if not tc["cargo"]:
        report["status"] = "RUST VERIFICATION NOT RUN: no cargo found"
        report["note"] = (
            "Install a toolchain and re-run. Without it, the Rust executor is "
            "unverified no matter how green the Python suite is."
        )
    else:
        env = dict(os.environ)
        cargo_dir = Path(str(tc["cargo"])).parent
        env["PATH"] = f"{cargo_dir}{os.pathsep}{env.get('PATH', '')}"
        # npm-installed toolchains keep libLLVM/librustc_driver beside the
        # binaries. Add it if present so neither cargo nor its test binaries
        # fail to find a shared object; harmless when the hint is wrong.
        lib_dir = cargo_dir.parent / "lib"
        if lib_dir.is_dir():
            env["LD_LIBRARY_PATH"] = (
                f"{lib_dir}{os.pathsep}{env['LD_LIBRARY_PATH']}"
                if env.get("LD_LIBRARY_PATH")
                else str(lib_dir)
            )
        result = subprocess.run(
            [str(tc["cargo"]), "test", "--manifest-path", str(EXECUTOR / "Cargo.toml")],
            capture_output=True,
            text=True,
            cwd=str(EXECUTOR),
            env=env,
            timeout=900,
        )
        output = result.stdout + result.stderr
        report["rust_verified"] = result.returncode == 0
        report["rust_output"] = output[-6000:]
        report["rust_warnings"] = output.count("warning:")
        # Count the golden-vector tests actually executed, not just "passed".
        passed = [ln for ln in output.splitlines() if ln.startswith("test ") and "ok" in ln]
        report["rust_tests_passed"] = len(passed)
        report["status"] = "rust tests passed" if result.returncode == 0 else "rust tests FAILED"

    if as_json:
        print(json.dumps(report, indent=2))
    else:
        print("BOOT executor parity report")
        print(f"  golden cases     : {report['golden_cases']}")
        py = "VERIFIED" if report["python_reference_verified"] else "FAILED"
        print(f"  python reference : {py}")
        print(f"  cargo            : {tc['version'] or 'not installed'} ({tc['source']})")
        rust = "VERIFIED" if report["rust_verified"] else "NOT VERIFIED"
        print(f"  rust core        : {rust}")
        if report["rust_verified"]:
            print(f"  rust tests       : {report.get('rust_tests_passed', 0)} passed")
            print(f"  rust warnings    : {report['rust_warnings']}")
        print(f"  status           : {report['status']}")
        if not tc["cargo"]:
            print()
            print(f"  {report['note']}")

    return 0 if report["rust_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
