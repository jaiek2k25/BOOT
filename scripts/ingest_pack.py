#!/usr/bin/env python3
"""Validate a pack and record source hashes.

Reads glossary.yaml and sources.yaml, validates them against the frozen shapes,
hashes each source *definition* (not fetched content - nothing is fetched here),
and writes a manifest. Idempotent: re-running produces the same manifest unless
the pack actually changed.

    python scripts/ingest_pack.py packs/battery-materials

Exit codes: 0 ok, 2 invalid pack, 3 manifest drift with --check.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.sources import load_sources  # noqa: E402
from schemas import SchemaError  # noqa: E402

MANIFEST = "manifest.json"


class PackError(RuntimeError):
    pass


def load_glossary(path: Path) -> dict:
    import yaml

    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PackError(f"{path}: not valid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise PackError(f"{path}: expected a mapping")
    for key in ("pack", "version", "language", "terms"):
        if key not in raw:
            raise PackError(f"{path}: missing {key!r}")
    if not isinstance(raw["terms"], list) or not raw["terms"]:
        raise PackError(f"{path}: 'terms' must be a non-empty list")

    names: set[str] = set()
    alias_owner: dict[str, str] = {}
    for entry in raw["terms"]:
        if not isinstance(entry, dict):
            raise PackError(f"{path}: term entry is not a mapping")
        for key in ("term", "definition"):
            if not entry.get(key):
                raise PackError(f"{path}: term entry missing {key!r}: {entry}")
        term = entry["term"].strip()
        if term in names:
            raise PackError(f"{path}: duplicate term {term!r}")
        names.add(term)
        aliases = entry.get("aliases", [])
        if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
            raise PackError(f"{path}: {term} aliases must be a list of strings")
        for alias in [term, *aliases]:
            key = alias.strip().lower()
            if alias_owner.get(key, term) != term:
                raise PackError(f"{path}: alias {alias!r} claimed by {alias_owner[key]!r} and {term!r}")
            alias_owner[key] = term
    return raw


def build_manifest(pack_dir: Path) -> dict:
    glossary_path = pack_dir / "glossary.yaml"
    sources_path = pack_dir / "sources.yaml"
    for p in (glossary_path, sources_path):
        if not p.is_file():
            raise PackError(f"missing {p}")

    glossary = load_glossary(glossary_path)
    try:
        sources = load_sources(sources_path)
    except SchemaError as exc:
        raise PackError(str(exc)) from exc
    if not sources:
        raise PackError(f"{sources_path}: no tiers")

    source_hashes = {}
    for tier in sources:
        material = json.dumps(
            {"id": tier.id, "tier": tier.tier, "hosts": sorted(tier.hosts)},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        source_hashes[tier.id] = {
            "tier": tier.tier,
            "sha256": hashlib.sha256(material).hexdigest(),
            "hosts": len(tier.hosts),
        }

    glossary_material = json.dumps(
        sorted((t["term"].lower(), t["definition"]) for t in glossary["terms"]),
        separators=(",", ":"),
    ).encode()

    return {
        "pack": glossary["pack"],
        "version": glossary["version"],
        "language": glossary["language"],
        "glossary": {
            "terms": len(glossary["terms"]),
            "sha256": hashlib.sha256(glossary_material).hexdigest(),
        },
        "sources": source_hashes,
        # Must cover the hash VALUES, not just the tier ids: a changed host set
        # has to move the fingerprint or the manifest cannot detect drift.
        "fingerprint": hashlib.sha256(
            json.dumps(
                [
                    glossary_material.hex(),
                    sorted((tid, info["sha256"]) for tid, info in source_hashes.items()),
                ],
                sort_keys=True,
            ).encode()
        ).hexdigest(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pack_dir", type=Path)
    parser.add_argument("--check", action="store_true", help="fail if the manifest is stale")
    args = parser.parse_args(argv)

    try:
        manifest = build_manifest(args.pack_dir)
    except PackError as exc:
        print(f"invalid pack: {exc}", file=sys.stderr)
        return 2

    out = args.pack_dir / MANIFEST
    rendered = json.dumps(manifest, indent=2, sort_keys=True) + "\n"

    if args.check:
        if not out.is_file():
            print(f"{out} does not exist; run without --check to create it", file=sys.stderr)
            return 3
        if out.read_text(encoding="utf-8") != rendered:
            print(f"{out} is stale; re-run ingest_pack.py and review the diff", file=sys.stderr)
            return 3
        print(f"{out} is current")
        return 0

    out.write_text(rendered, encoding="utf-8")
    print(f"wrote {out}")
    print(f"  terms: {manifest['glossary']['terms']}  sources: {len(manifest['sources'])}")
    print(f"  fingerprint: {manifest['fingerprint'][:16]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
