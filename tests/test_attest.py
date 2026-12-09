"""Image attestation: signature over file hashes, verified before anything else.

The properties that matter, each tested as a separate attack:
  * a modified payload file fails
  * a modified manifest fails (signature covers the manifest, not just files)
  * an added, unlisted file fails
  * a deleted file fails
  * a manifest that excludes its own required paths fails
  * an attacker cannot re-sign with a different key
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from core import attest

pytest.importorskip("cryptography", reason="image attestation needs Ed25519")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402


def make_seed() -> bytes:
    return Ed25519PrivateKey.generate().private_bytes_raw()


@pytest.fixture
def payload(tmp_path):
    root = tmp_path / "payload"
    (root / "core").mkdir(parents=True)
    (root / "executor" / "reference").mkdir(parents=True)
    (root / "schemas.py").write_text("CLAIM = 1\n")
    (root / "core" / "harness.py").write_text("def run(): return 1\n")
    (root / "executor" / "reference" / "executor_ref.py").write_text("def decide(): pass\n")
    (root / "core" / "docs.md").write_text("# docs\n")
    return root


@pytest.fixture
def signed(payload):
    seed = make_seed()
    attest.write_attestation(payload, private_seed=seed, created="2026-12-09T00:00:00+00:00")
    return payload, attest.public_key_bytes(seed)


def test_intact_payload_verifies(signed):
    root, public = signed
    result = attest.verify_image(root, public_key=public)
    assert result.ok, result.reason
    assert result.files_checked == 4  # schemas, harness, ref, docs


def test_modified_file_fails(signed):
    root, public = signed
    (root / "core" / "harness.py").write_text("def run(): return 666  # backdoor\n")
    result = attest.verify_image(root, public_key=public)
    assert not result.ok
    assert "hash mismatch" in result.reason
    assert "core/harness.py" in result.reason


def test_modified_manifest_fails(signed):
    """The signature covers the manifest bytes, so editing a hash is useless."""
    root, public = signed
    path = root / attest.MANIFEST_NAME
    data = json.loads(path.read_bytes())
    data["files"]["core/harness.py"] = "0" * 64
    path.write_bytes(json.dumps(data, sort_keys=True, separators=(",", ":")).encode())
    result = attest.verify_image(root, public_key=public)
    assert not result.ok
    assert "signature is invalid" in result.reason


def test_added_unlisted_file_fails(signed):
    """An unsigned file inside the payload is how a backdoor ships."""
    root, public = signed
    (root / "core" / "exfil.py").write_text("import socket\n")
    result = attest.verify_image(root, public_key=public)
    assert not result.ok
    assert "unsigned files" in result.reason


def test_added_file_allowed_only_when_explicitly_permitted(signed):
    root, public = signed
    (root / "core" / "scratch.txt").write_text("dev only\n")
    assert attest.verify_image(root, public_key=public).ok is False
    assert attest.verify_image(root, public_key=public, extra_files_ok=True).ok is True


def test_deleted_file_fails(signed):
    root, public = signed
    (root / "core" / "docs.md").unlink()
    result = attest.verify_image(root, public_key=public)
    assert not result.ok
    assert "missing" in result.reason


def test_wrong_key_fails(signed):
    root, _ = signed
    attacker = attest.public_key_bytes(make_seed())
    result = attest.verify_image(root, public_key=attacker)
    assert not result.ok
    assert "signature is invalid" in result.reason


def test_attacker_cannot_resign_with_their_own_key(payload):
    """Compromise the payload, re-sign with a key you control: still rejected,
    because the appliance holds only the legitimate public key."""
    root, legitimate = signed = None, None
    seed = make_seed()
    attest.write_attestation(payload, private_seed=seed, created="2026-12-09T00:00:00+00:00")
    legitimate_public = attest.public_key_bytes(seed)

    # Now the attacker edits a file and re-signs everything with a fresh key.
    (payload / "core" / "harness.py").write_text("def run(): return 'evil'\n")
    attest.write_attestation(
        payload, private_seed=make_seed(), created="2026-12-09T00:00:00+00:00"
    )
    result = attest.verify_image(payload, public_key=legitimate_public)
    assert not result.ok, "re-signing with a foreign key must not be accepted"


def test_manifest_missing_required_paths_fails(payload):
    seed = make_seed()
    public = attest.public_key_bytes(seed)
    # Sign a tree that has no executor reference in it.
    (payload / "executor" / "reference" / "executor_ref.py").unlink()
    attest.write_attestation(payload, private_seed=seed, created="2026-12-09T00:00:00+00:00")
    result = attest.verify_image(payload, public_key=public)
    assert not result.ok
    assert "does not cover required paths" in result.reason


def test_manifest_path_traversal_is_rejected():
    manifest = attest.canonical_manifest({"../../etc/passwd": "a" * 64}, "x")
    with pytest.raises(attest.AttestationError, match="safe relative path"):
        attest.parse_manifest(manifest)


def test_manifest_rejects_non_hex_digest():
    with pytest.raises(attest.AttestationError, match="not hex"):
        attest.parse_manifest(
            attest.canonical_manifest({"a.py": "z" * 64}, "2026-12-09T00:00:00+00:00")
        )


def test_missing_attestation_material_fails_closed(tmp_path):
    root = tmp_path / "empty"
    root.mkdir()
    result = attest.verify_image(root, public_key=b"\x00" * 32)
    assert not result.ok
    assert "missing attestation material" in result.reason


def test_verify_returns_not_raises_and_require_raises(signed):
    root, public = signed
    ok = attest.verify_image(root, public_key=public)
    ok.require()  # does not raise

    (root / "schemas.py").write_text("tampered\n")
    bad = attest.verify_image(root, public_key=public)
    with pytest.raises(attest.AttestationError):
        bad.require()


def test_canonical_manifest_is_deterministic():
    files = {"b.py": "1" * 64, "a.py": "2" * 64}
    one = attest.canonical_manifest(files, "2026-12-09T00:00:00+00:00")
    two = attest.canonical_manifest(dict(reversed(list(files.items()))), "2026-12-09T00:00:00+00:00")
    assert one == two, "manifest bytes must not depend on dict ordering"


def test_signing_never_creates_a_key_implicitly(tmp_path):
    with pytest.raises(attest.AttestationError, match="never created automatically"):
        attest.load_or_create_signing_key(tmp_path / "nope.key")


def test_signing_key_must_be_32_bytes(tmp_path):
    bad = tmp_path / "short.key"
    bad.write_bytes(b"tooshort")
    with pytest.raises(attest.AttestationError, match="32-byte"):
        attest.load_or_create_signing_key(bad)


def test_bytecode_in_the_payload_is_rejected(signed):
    """A .pyc can shadow the source it was compiled from, and bytecode inside a
    read-only payload means something wrote there."""
    root, public = signed
    cache = root / "core" / "__pycache__"
    cache.mkdir()
    (cache / "harness.cpython-311.pyc").write_bytes(b"\x00\x01")
    result = attest.verify_image(root, public_key=public)
    assert not result.ok
    assert "bytecode present" in result.reason


def test_generated_files_do_not_change_the_tree_hash(signed):
    """Bytecode must not appear in the manifest, so signing and verifying agree."""
    root, _ = signed
    before = attest.hash_tree(root, exclude=(attest.MANIFEST_NAME, attest.SIG_NAME))
    cache = root / "core" / "__pycache__"
    cache.mkdir()
    (cache / "x.cpython-311.pyc").write_bytes(b"\x00")
    after = attest.hash_tree(root, exclude=(attest.MANIFEST_NAME, attest.SIG_NAME))
    assert before == after


def test_verification_is_idempotent(signed):
    """Verifying must not mutate the tree it verifies."""
    root, public = signed
    first = attest.verify_image(root, public_key=public)
    second = attest.verify_image(root, public_key=public)
    assert first.ok and second.ok
    assert first.files_checked == second.files_checked


def test_hash_tree_records_relative_posix_paths(signed):
    root, _ = signed
    tree = attest.hash_tree(root, exclude=(attest.MANIFEST_NAME, attest.SIG_NAME))
    assert all(not p.startswith("/") and "\\" not in p for p in tree)
    assert "core/harness.py" in tree


def test_sign_image_cli_end_to_end(payload, tmp_path):
    """The script the build calls, exercised as a subprocess would call it."""
    import subprocess
    import sys

    key = tmp_path / "boot.key"
    root = Path(__file__).resolve().parent.parent
    gen = subprocess.run(
        [sys.executable, str(root / "scripts" / "sign_image.py"), "--keygen", "--key", str(key)],
        capture_output=True, text=True,
    )
    assert gen.returncode == 0, gen.stderr
    assert oct(key.stat().st_mode)[-3:] == "600", "private seed must not be world-readable"

    signed = subprocess.run(
        [sys.executable, str(root / "scripts" / "sign_image.py"),
         "--root", str(payload), "--key", str(key),
         "--created", "2026-12-09T00:00:00+00:00"],
        capture_output=True, text=True,
    )
    assert signed.returncode == 0, signed.stderr

    checked = subprocess.run(
        [sys.executable, str(root / "scripts" / "sign_image.py"),
         "--root", str(payload), "--check", "--public-key", str(key.with_suffix(".pub"))],
        capture_output=True, text=True,
    )
    assert checked.returncode == 0, checked.stderr
    assert "OK:" in checked.stdout

    (payload / "core" / "harness.py").write_text("tampered\n")
    tampered = subprocess.run(
        [sys.executable, str(root / "scripts" / "sign_image.py"),
         "--root", str(payload), "--check", "--public-key", str(key.with_suffix(".pub"))],
        capture_output=True, text=True,
    )
    assert tampered.returncode == 1
    assert "hash mismatch" in tampered.stderr


def test_keygen_refuses_to_overwrite(tmp_path):
    import subprocess
    import sys

    key = tmp_path / "boot.key"
    key.write_bytes(b"existing")
    root = Path(__file__).resolve().parent.parent
    result = subprocess.run(
        [sys.executable, str(root / "scripts" / "sign_image.py"), "--keygen", "--key", str(key)],
        capture_output=True, text=True,
    )
    assert result.returncode != 0
    assert key.read_bytes() == b"existing", "an existing signing key must never be clobbered"


def test_seed_ending_in_whitespace_is_read_whole(tmp_path):
    """Regression: a raw 32-byte seed was read with .strip().

    About one seed in eight ends in 0x09-0x0d or 0x20, so .strip() truncated it
    to 31 bytes and the failure surfaced later as a wrong-size key. This picks
    each whitespace byte deliberately instead of waiting for luck.
    """
    import pytest as _pytest

    for tail in (0x20, 0x0A, 0x0D, 0x09, 0x00):
        seed = bytes(range(31)) + bytes([tail])
        path = tmp_path / f"seed-{tail:02x}.key"
        path.write_bytes(seed)
        assert attest.load_or_create_signing_key(path) == seed, f"tail 0x{tail:02x} was altered"

    # And a genuinely short key is still refused, with the size in the message.
    short = tmp_path / "short.key"
    short.write_bytes(b"\x00" * 31)
    with _pytest.raises(attest.AttestationError, match="got 31 bytes"):
        attest.load_or_create_signing_key(short)


def test_keygen_then_sign_survives_a_whitespace_heavy_seed(tmp_path, payload, monkeypatch):
    """End to end through the CLI, with a seed that used to break it."""
    import subprocess
    import sys

    key = tmp_path / "boot.key"
    key.write_bytes(bytes([0x20] * 32))
    root = Path(__file__).resolve().parent.parent
    result = subprocess.run(
        [sys.executable, str(root / "scripts" / "sign_image.py"),
         "--root", str(payload), "--key", str(key),
         "--created", "2026-12-09T00:00:00+00:00"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
