#!/usr/bin/env python3
"""Pin GGUF weights into models/MANIFEST.

    python scripts/pin_weights.py --models models --quant Q4_K_M          # dry run
    python scripts/pin_weights.py --models models --quant Q4_K_M --write  # apply

Dry run by default: the manifest is a trust artifact, and a tool that rewrites it
without being asked is how an accepted hash silently changes. Hashing is done on
the file present on this machine; a hash copied from anywhere else is worthless.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.models import ManifestError, build_manifest, find_weights, parse_manifest  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--models", type=Path, default=ROOT / "models")
    parser.add_argument("--quant", default="", help="informational, e.g. Q4_K_M")
    parser.add_argument("--params", default="", help="informational, e.g. 1.7B")
    parser.add_argument("--write", action="store_true", help="actually rewrite the manifest")
    args = parser.parse_args(argv)

    weights = find_weights(args.models)
    if not weights:
        print(f"no .gguf files in {args.models}; nothing to pin", file=sys.stderr)
        return 2

    try:
        text = build_manifest(args.models, quant_hint=args.quant)
    except ManifestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.params:
        # build_manifest does not know parameter counts; patch them in by name.
        text = text.replace(f"  quant={args.quant}", f"  params={args.params}  quant={args.quant}")

    manifest = args.models / "MANIFEST"
    if not args.write:
        print("--- would write models/MANIFEST ---")
        print(text)
        print("--- dry run; pass --write to apply ---")
        return 0

    if manifest.exists():
        try:
            existing = parse_manifest(manifest)
        except ManifestError:
            existing = []
        old = {e.filename: e.sha256 for e in existing}
        print(f"replacing {len(old)} existing entr{'y' if len(old) == 1 else 'ies'}")
        for name, digest in old.items():
            if name in {p.name for p in weights}:
                new = [p for p in weights if p.name == name][0]
                print(f"  {name}: rehashed from the file on disk (was {digest[:16]}...)")

    manifest.write_text(text, encoding="utf-8")
    print(f"wrote {manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
