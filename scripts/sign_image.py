#!/usr/bin/env python3
"""Sign a BOOT payload tree, or generate an offline signing key.

    # one time, on an offline machine:
    python scripts/sign_image.py --keygen --key ~/boot-signing.key

    # every build:
    python scripts/sign_image.py --root build/work/payload --key ~/boot-signing.key

    # check an existing tree:
    python scripts/sign_image.py --root build/work/payload --check \
        --public-key build/boot-signing.pub

The private key is never created automatically by a build. A build script that
invents a key produces an attestation nobody can verify, which is worse than no
attestation at all.
"""

from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import attest  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--keygen", action="store_true", help="generate a new Ed25519 keypair")
    parser.add_argument("--key", type=Path, help="32-byte private seed (raw)")
    parser.add_argument("--public-key", type=Path, help="32-byte public key (raw)")
    parser.add_argument("--root", type=Path, help="payload tree to sign or verify")
    parser.add_argument("--check", action="store_true", help="verify instead of sign")
    parser.add_argument("--created", default=None, help="ISO-8601 timestamp recorded in the manifest")
    parser.add_argument("--allow-extra-files", action="store_true",
                        help="permit files not covered by the manifest (dev only)")
    args = parser.parse_args(argv)

    if args.keygen:
        if not args.key:
            parser.error("--keygen requires --key <path> for the private seed")
        if args.key.exists():
            parser.error(f"{args.key} already exists; refusing to overwrite a signing key")
        Ed25519PrivateKey, _, _ = attest._crypto()  # noqa: SLF001
        from cryptography.hazmat.primitives import serialization

        private = Ed25519PrivateKey.generate()
        seed = private.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        args.key.write_bytes(seed)
        args.key.chmod(0o600)
        pub = attest.public_key_bytes(seed)
        pub_path = args.key.with_suffix(".pub")
        pub_path.write_bytes(pub)
        print(f"private seed: {args.key} (mode 0600)")
        print(f"public key  : {pub_path}")
        print("Move the private seed to offline media and delete it from this host.")
        return 0

    if not args.root:
        parser.error("--root is required")

    if args.check:
        if not args.public_key:
            parser.error("--check requires --public-key")
        public = args.public_key.read_bytes()
        result = attest.verify_image(
            args.root, public_key=public, extra_files_ok=args.allow_extra_files
        )
        if result.ok:
            print(f"OK: {result.files_checked} files attested, {result.version}")
            return 0
        print(f"FAILED: {result.reason}", file=sys.stderr)
        return 1

    if not args.key:
        parser.error("signing requires --key, or use --keygen to create one")
    seed = attest.load_or_create_signing_key(args.key)
    created = args.created or dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
    manifest_path, sig_path = attest.write_attestation(
        args.root, private_seed=seed, created=created
    )
    import json

    count = len(json.loads(manifest_path.read_bytes())["files"])
    print(f"signed {count} files")
    print(f"  manifest : {manifest_path}")
    print(f"  signature: {sig_path}")
    print(f"  created  : {created}")
    print(f"  public   : {attest.public_key_bytes(seed).hex()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
