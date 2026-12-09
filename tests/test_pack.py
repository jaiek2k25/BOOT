"""Pack ingestion: validation rejects bad packs, hashes are recorded and stable."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PACK = ROOT / "packs" / "battery-materials"
sys.path.insert(0, str(ROOT / "scripts"))

import ingest_pack  # noqa: E402


def test_valid_pack_produces_a_manifest():
    manifest = ingest_pack.build_manifest(PACK)
    assert manifest["pack"] == "battery-materials"
    assert manifest["glossary"]["terms"] >= 20
    assert manifest["sources"]
    assert len(manifest["fingerprint"]) == 64


def test_every_source_tier_is_hashed():
    manifest = ingest_pack.build_manifest(PACK)
    for tier_id, info in manifest["sources"].items():
        assert len(info["sha256"]) == 64, tier_id
        assert info["tier"] in ("A", "B", "C")


def test_manifest_is_deterministic():
    assert ingest_pack.build_manifest(PACK) == ingest_pack.build_manifest(PACK)


def test_manifest_changes_when_a_source_changes(tmp_path):
    copy = tmp_path / "pack"
    copy.mkdir()
    (copy / "glossary.yaml").write_text((PACK / "glossary.yaml").read_text())
    sources = (PACK / "sources.yaml").read_text()
    (copy / "sources.yaml").write_text(sources)

    before = ingest_pack.build_manifest(copy)["fingerprint"]
    (copy / "sources.yaml").write_text(sources.replace("battery.example.org", "other.example.org"))
    after = ingest_pack.build_manifest(copy)["fingerprint"]
    assert before != after, "fingerprint must track source changes"


def make_pack(tmp_path, glossary: str, sources: str = None) -> Path:
    pack = tmp_path / "bad"
    pack.mkdir()
    (pack / "glossary.yaml").write_text(glossary)
    (pack / "sources.yaml").write_text(
        sources
        if sources is not None
        else (PACK / "sources.yaml").read_text()
    )
    return pack


@pytest.mark.parametrize(
    "glossary,reason",
    [
        ("pack: x\nversion: 1\n", "missing"),
        ("just a string", "mapping"),
        ("pack: x\nversion: 1\nlanguage: en\nterms: []\n", "non-empty"),
        (
            "pack: x\nversion: 1\nlanguage: en\nterms:\n  - term: a\n    definition: d\n"
            "  - term: a\n    definition: d2\n",
            "duplicate term",
        ),
        ("pack: x\nversion: 1\nlanguage: en\nterms:\n  - term: a\n", "missing"),
    ],
)
def test_invalid_glossary_is_rejected(tmp_path, glossary, reason):
    pack = make_pack(tmp_path, glossary)
    with pytest.raises(ingest_pack.PackError, match=reason):
        ingest_pack.build_manifest(pack)


def test_colliding_aliases_are_rejected(tmp_path):
    glossary = (
        "pack: x\nversion: 1\nlanguage: en\nterms:\n"
        "  - term: alpha\n    definition: d\n    aliases: [shared]\n"
        "  - term: beta\n    definition: d\n    aliases: [shared]\n"
    )
    pack = make_pack(tmp_path, glossary)
    with pytest.raises(ingest_pack.PackError, match="alias"):
        ingest_pack.build_manifest(pack)


def test_invalid_sources_are_rejected(tmp_path):
    bad_sources = "tiers:\n  - id: x\n    tier: Q\n    label: l\n    hosts: [a.example.org]\n"
    pack = make_pack(tmp_path, (PACK / "glossary.yaml").read_text(), bad_sources)
    with pytest.raises(ingest_pack.PackError, match="unknown tier"):
        ingest_pack.build_manifest(pack)


def test_host_with_scheme_is_rejected(tmp_path):
    bad = "tiers:\n  - id: x\n    tier: A\n    label: l\n    hosts: ['https://a.example.org']\n"
    pack = make_pack(tmp_path, (PACK / "glossary.yaml").read_text(), bad)
    with pytest.raises(ingest_pack.PackError, match="bare hostname"):
        ingest_pack.build_manifest(pack)


def test_cli_check_mode_detects_a_stale_manifest(tmp_path):
    copy = tmp_path / "pack"
    copy.mkdir()
    (copy / "glossary.yaml").write_text((PACK / "glossary.yaml").read_text())
    (copy / "sources.yaml").write_text((PACK / "sources.yaml").read_text())

    assert ingest_pack.main([str(copy)]) == 0
    assert ingest_pack.main([str(copy), "--check"]) == 0

    (copy / "sources.yaml").write_text(
        (copy / "sources.yaml").read_text().replace("battery.example.org", "changed.example.org")
    )
    assert ingest_pack.main([str(copy), "--check"]) == 3


def test_committed_manifest_is_current():
    """The manifest in the repo must match the pack, so a stale one cannot ship.

    No skip: the manifest is committed, so if it goes missing that is a failure,
    not an environment quirk.
    """
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "ingest_pack.py"), str(PACK), "--check"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


def test_manifest_has_no_absolute_paths():
    manifest = json.loads((PACK / "manifest.json").read_text()) if (PACK / "manifest.json").exists() else {}
    text = json.dumps(manifest)
    assert "/home/" not in text and "/tmp/" not in text
