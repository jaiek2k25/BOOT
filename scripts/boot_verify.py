#!/usr/bin/env python3
"""Boot-time image verification. This is what `/etc/init.d/S00verify` runs.

Contract with init: exit 0 means the payload is attested and the appliance may
start. Any other exit code, and init does not start the daemon. It must never
warn-and-continue: an unattested image is a refusal, not a degradation.

    python scripts/boot_verify.py --root /opt/boot --public-key /etc/boot/boot.pub

Inside a real image the public key lives in the initramfs, not on the payload it
is verifying. That separation is the whole point; a key stored next to the
payload it checks proves nothing.
"""

from __future__ import annotations

import sys

# Before any import of the payload's own modules. Verifying a tree must not
# write into it: on a writable payload, a __pycache__ written by this very
# process appears as an unsigned file and fails the next check.
sys.dont_write_bytecode = True

import argparse  # noqa: E402
from pathlib import Path  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import attest  # noqa: E402

EXIT_OK = 0
EXIT_UNATTESTED = 1
EXIT_MISSING = 2
EXIT_CONFIG = 3


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="verify the BOOT payload before boot")
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--allow-extra-files", action="store_true")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    def say(msg: str) -> None:
        if not args.quiet:
            print(f"boot_verify: {msg}", file=sys.stderr)

    if not args.root.is_dir():
        say(f"payload root {args.root} does not exist")
        return EXIT_MISSING
    if not args.public_key.is_file():
        say(f"public key {args.public_key} missing; refusing to boot an unverifiable image")
        return EXIT_CONFIG

    public = args.public_key.read_bytes()
    try:
        result = attest.verify_image(
            args.root, public_key=public, extra_files_ok=args.allow_extra_files
        )
    except attest.AttestationError as exc:
        say(f"attestation error: {exc}")
        return EXIT_CONFIG

    if not result.ok:
        say(f"REFUSING TO BOOT: {result.reason}")
        return EXIT_UNATTESTED

    say(f"ok: {result.files_checked} files attested ({result.version})")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
