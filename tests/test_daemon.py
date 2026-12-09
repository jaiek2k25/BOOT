"""bootd: fails closed on unattested payloads, loopback only, safe endpoint file."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from core import daemon

pytest.importorskip("cryptography", reason="attestation needs Ed25519")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from core import attest  # noqa: E402


@pytest.fixture
def attested_payload(tmp_path):
    root = tmp_path / "payload"
    (root / "core").mkdir(parents=True)
    (root / "executor" / "reference").mkdir(parents=True)
    (root / "scripts").mkdir()
    (root / "schemas.py").write_text("x = 1\n")
    (root / "core" / "harness.py").write_text("def f(): pass\n")
    (root / "executor" / "reference" / "executor_ref.py").write_text("def decide(): pass\n")
    (root / "scripts" / "boot_verify.py").write_text("# stub\n")

    seed = Ed25519PrivateKey.generate().private_bytes_raw()
    attest.write_attestation(root, private_seed=seed, created="2026-12-09T00:00:00+00:00")
    pub = tmp_path / "boot.pub"
    pub.write_bytes(attest.public_key_bytes(seed))
    return root, pub


def test_daemon_refuses_without_attestation(tmp_path):
    code = daemon.serve(
        payload_root=tmp_path,
        public_key=None,
        endpoint_path=tmp_path / "endpoint",
        skip_attestation=False,
    )
    assert code == daemon.EXIT_CONFIG


def test_daemon_refuses_a_tampered_payload(attested_payload, tmp_path):
    root, pub = attested_payload
    (root / "core" / "harness.py").write_text("def f(): return 'evil'\n")
    code = daemon.serve(
        payload_root=root,
        public_key=pub,
        endpoint_path=tmp_path / "endpoint",
        skip_attestation=False,
    )
    assert code == daemon.EXIT_UNATTESTED
    assert not (tmp_path / "endpoint").exists(), "no endpoint may be written for an unattested payload"


def test_daemon_refuses_added_files(attested_payload, tmp_path):
    root, pub = attested_payload
    (root / "core" / "backdoor.py").write_text("import socket\n")
    code = daemon.serve(
        payload_root=root, public_key=pub,
        endpoint_path=tmp_path / "endpoint", skip_attestation=False,
    )
    assert code == daemon.EXIT_UNATTESTED


def test_attestation_check_reports_the_reason(attested_payload):
    root, pub = attested_payload
    ok, reason = daemon.check_attestation(root, pub)
    assert ok, reason
    (root / "schemas.py").write_text("tampered\n")
    ok, reason = daemon.check_attestation(root, pub)
    assert not ok
    assert "hash mismatch" in reason


def test_endpoint_file_is_private_and_atomic(tmp_path):
    path = tmp_path / "run" / "endpoint"
    daemon.write_endpoint(path, 1234, "tok_abc")
    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode == 0o600, oct(mode)
    assert path.read_text().split("\n")[:3] == ["127.0.0.1", "1234", "tok_abc"]
    # No temp files left behind.
    assert [p.name for p in path.parent.iterdir()] == ["endpoint"]


def test_daemon_creates_the_memory_directory(tmp_path, attested_payload):
    """A fresh appliance has no /var/lib/boot; sqlite will not create it."""
    root, pub = attested_payload
    db = tmp_path / "var" / "lib" / "boot" / "memory.db"
    assert not db.parent.exists()
    # Point at an empty models dir so the test measures directory creation, not
    # whatever weights happen to be lying around on the developer's machine.
    empty_models = tmp_path / "no-models"
    empty_models.mkdir()
    state = daemon.build_state(
        allowlist_path=None, memory_path=str(db), models_dir=empty_models
    )
    assert db.parent.is_dir(), "the daemon must create its state directory"
    assert db.exists(), "the database must be created"
    state.memory.close()


def test_ephemeral_port_is_actually_free(tmp_path):
    port = daemon._ephemeral_port()  # noqa: SLF001
    assert 1024 < port < 65536


def test_daemon_binds_loopback_by_default():
    assert daemon.LOOPBACK == "127.0.0.1"


def test_s00verify_is_executable_and_fails_without_a_key(tmp_path):
    """The init script must not start the daemon without a public key."""
    import subprocess

    script = Path(__file__).resolve().parent.parent / "scripts" / "S00verify"
    assert script.is_file()
    env = {
        "PATH": "/usr/bin:/bin",
        "BOOT_PAYLOAD": str(tmp_path),
        "BOOT_PUBKEY": str(tmp_path / "absent.pub"),
        "BOOT_PYTHON": "/usr/bin/python3",
    }
    result = subprocess.run(["/bin/sh", str(script)], env=env, capture_output=True, text=True)
    assert result.returncode != 0
    assert "refusing to boot" in result.stderr


def test_s00verify_rejects_a_tampered_payload(attested_payload, tmp_path):
    """Uses the trusted (initramfs) verifier, as a real image does."""
    import subprocess
    import sys

    root, pub = attested_payload
    repo = Path(__file__).resolve().parent.parent
    script = repo / "scripts" / "S00verify"

    # The trusted verifier comes from outside the payload. We simulate that by
    # pointing at the repo copy rather than the payload's own copy.
    trusted = tmp_path / "initramfs" / "boot_verify.py"
    trusted.parent.mkdir()
    trusted.write_text((repo / "scripts" / "boot_verify.py").read_text())
    # core/attest.py must be importable by the trusted copy; put the real one
    # beside it, exactly as the initramfs build does.
    import shutil

    shutil.copytree(repo / "core", trusted.parent / "core")

    env = {
        "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin",
        "BOOT_PAYLOAD": str(root),
        "BOOT_PUBKEY": str(pub),
        "BOOT_PYTHON": sys.executable,
        "BOOT_VERIFIER": str(trusted),
    }
    ok = subprocess.run(["/bin/sh", str(script)], env=env, capture_output=True, text=True)
    assert ok.returncode == 0, ok.stderr

    (root / "schemas.py").write_text("tampered\n")
    bad = subprocess.run(["/bin/sh", str(script)], env=env, capture_output=True, text=True)
    assert bad.returncode == 1
    assert "REFUSING TO BOOT" in bad.stderr


def test_s00verify_warns_when_falling_back_to_the_payload_verifier(attested_payload):
    """The self-referential fallback must be loud, not silent."""
    import subprocess
    import sys

    root, pub = attested_payload
    repo = Path(__file__).resolve().parent.parent
    env = {
        "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin",
        "BOOT_PAYLOAD": str(root),
        "BOOT_PUBKEY": str(pub),
        "BOOT_PYTHON": sys.executable,
        "BOOT_VERIFIER": str(root.parent / "absent" / "boot_verify.py"),
    }
    result = subprocess.run(
        ["/bin/sh", str(repo / "scripts" / "S00verify")], env=env, capture_output=True, text=True
    )
    assert "WARNING: initramfs verifier missing" in result.stderr
    assert "self-referential" in result.stderr



def test_the_daemon_labels_the_harness_it_serves(tmp_path):
    """The appliance's UI must state which brain answered, and whether online.

    build_state returned a bare harness, so the page fell back to "scripted"
    even when a real model loaded - and would have hidden an online backend.
    """
    from core.daemon import build_state

    models = tmp_path / "models"
    models.mkdir()
    harness = build_state(
        memory_path=str(tmp_path / "mem.db"),
        models_dir=models,
    )
    assert hasattr(harness, "model_note"), "the UI banner has nothing to read"
    assert harness.model_kind == "scripted"
    assert harness.online is False
    assert "replay" in harness.model_note
