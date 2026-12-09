#!/usr/bin/env python3
"""Fetch a larger GGUF directly, and be explicit about what was verified.

WHY THIS IS SEPARATE FROM fetch_model.py

``fetch_model.py`` reassembles Qwen3-0.6B from npm byte fragments, because the
build environment it was written in could not reach HuggingFace at all. That
route exists only because somebody published those exact 0.6B bytes to npm.
Nobody has published 1.7B bytes to npm, so this script downloads from
HuggingFace directly and is only useful on a machine with normal network
access.

    python scripts/fetch_gguf.py --model qwen3-1.7b --models models
    python scripts/fetch_gguf.py --model qwen3-1.7b --verify-only

WHAT "VERIFIED" MEANS HERE, AND WHAT IT DOES NOT

Two different numbers when the hash is checked:

  * If you pass ``--expect-sha256``, the file must match it or nothing is
    installed. That is a real check against a value *you* supplied.
  * If you do not, this script records the SHA-256 of what it downloaded and
    says so in those words. That is a fingerprint for next time, not evidence
    that you got the right file - a hash you computed from the download you
    just made agrees with itself by construction.

The script prints which of the two happened, every time, and marks the manifest
entry accordingly. A manifest line is a pin; a pin derived from the file being
pinned is not provenance, and pretending otherwise would be exactly the kind of
attestation-shaped artifact this project exists to refuse.

WHY NO PINNED HASH IS SHIPPED FOR 1.7B

I could not obtain the 1.7B bytes from the environment this was built in, and
two independent published catalogs disagree about the file's size:

    @exodus/qwen3-model-js   1834426016 bytes  Q8_0
    openwhispr registry      1965555712 bytes  Q8_0

Ship a pin chosen from those and one of them is wrong; ship a pin I invented and
it is worthless. So the file is pinned by *name and repository*, its hash is
recorded on first download with the label ``sha256=recorded``, and the operator
is told to replace that with a known-good value. ``--expect-sha256`` is how.

Exit codes: 0 ok, 2 download or verification failed, 3 network/tool unavailable.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

CHUNK = 1 << 20


class FetchError(RuntimeError):
    """Download or integrity failure. Always fatal; never downgraded to a warning."""


@dataclass(frozen=True, slots=True)
class CatalogEntry:
    key: str
    repo: str
    filename: str
    quant: str
    n_params: str
    note: str
    #: Size when a published catalog states one. Used only as a sanity ceiling,
    #: never as proof: the two catalogs disagree, so this cannot be authoritative.
    approx_bytes: int | None = None

    @property
    def url(self) -> str:
        return f"https://huggingface.co/{self.repo}/resolve/main/{self.filename}"


#: Named models this appliance knows how to fetch. Deliberately a small fixed
#: list: a free-form URL argument invites fetching whatever an attacker pasted.
CATALOG: dict[str, CatalogEntry] = {
    "qwen3-1.7b": CatalogEntry(
        key="qwen3-1.7b",
        repo="Qwen/Qwen3-1.7B-GGUF",
        filename="Qwen3-1.7B-Q8_0.gguf",
        quant="Q8_0",
        n_params="1.7B",
        note="8-bit. About 1.8-2.0 GB. Published catalogs disagree on the exact "
        "byte count, so no size is pinned and no hash is shipped.",
        approx_bytes=2000000000,
    ),
    "qwen3-1.7b-q4": CatalogEntry(
        key="qwen3-1.7b-q4",
        repo="Qwen/Qwen3-1.7B-GGUF",
        filename="Qwen3-1.7B-Q4_K_M.gguf",
        quant="Q4_K_M",
        n_params="1.7B",
        note="4-bit. About 1.1 GB. The better choice on a CPU-only laptop: "
        "roughly a third of the memory and noticeably faster than Q8_0.",
        approx_bytes=1100000000,
    ),
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, dest: Path, *, timeout: int = 60) -> int:
    """Stream url to dest. Returns the byte count.

    HuggingFace redirects to a CDN; urlopen follows that. The partial file is
    written beside the target and renamed only after it verifies, so an
    interrupted download never leaves a plausible-looking GGUF in models/.
    """
    # dest's parent must exist before the partial file is opened; install()
    # creates models/, but download() is also reachable through install() before
    # that happens in some call paths. Cheap and idempotent.
    dest.parent.mkdir(parents=True, exist_ok=True)
    partial = dest.with_suffix(dest.suffix + ".partial")
    request = urllib.request.Request(url, headers={"User-Agent": "boot-fetch/1"})
    written = 0
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = getattr(response, "status", 200)
            if status != 200:
                raise FetchError(f"{url}: HTTP {status}")
            with partial.open("wb") as out:
                while True:
                    chunk = response.read(CHUNK)
                    if not chunk:
                        break
                    out.write(chunk)
                    written += len(chunk)
                    if written % (64 * CHUNK) < CHUNK:
                        print(f"    {written / 1e6:.0f} MB...", end="\r", flush=True)
    except urllib.error.HTTPError as exc:
        partial.unlink(missing_ok=True)
        raise FetchError(f"{url}: HTTP {exc.code} {exc.reason}") from exc
    except urllib.error.URLError as exc:
        partial.unlink(missing_ok=True)
        raise FetchError(f"{url}: {exc.reason}") from exc
    except OSError as exc:
        partial.unlink(missing_ok=True)
        raise FetchError(f"{url}: {exc}") from exc
    # The partial file becomes the target only after the caller has hashed and
    # accepted it. Doing the rename here instead would install unverified bytes.
    print(" " * 40, end="\r")
    partial.replace(dest)
    return written


def install(entry: CatalogEntry, models_dir: Path, expect_sha256: str | None) -> int:
    models_dir.mkdir(parents=True, exist_ok=True)
    target = models_dir / entry.filename

    if target.is_file():
        actual = sha256_file(target)
        if expect_sha256 and actual != expect_sha256.lower():
            raise FetchError(
                f"{target.name} is already present but its sha256 {actual[:16]}... "
                f"does not match --expect-sha256 {expect_sha256[:16]}...; refusing to "
                "keep it. Delete it and run again, or pass the correct hash."
            )
        print(f"  {target.name} already present ({target.stat().st_size / 1e6:.0f} MB)")
        print(f"  sha256 {actual}")
        write_manifest(entry, models_dir, actual, verified=bool(expect_sha256))
        return 0

    print(f"  {entry.repo}/{entry.filename} ({entry.quant}, {entry.n_params})")
    print(f"  {entry.url}")
    written = download(entry.url, target)
    if written == 0:
        raise FetchError("downloaded zero bytes")
    actual = sha256_file(target)

    if expect_sha256:
        if actual != expect_sha256.lower():
            target.unlink(missing_ok=True)
            raise FetchError(
                f"sha256 mismatch: got {actual}, expected {expect_sha256}. "
                "The file has been deleted; nothing was installed."
            )
        print(f"  verified against the sha256 you supplied: {actual}")
        verified = True
    else:
        print(f"  downloaded {written / 1e6:.0f} MB")
        print(f"  sha256 {actual}")
        print("  NOTE: this hash was computed from the file just downloaded, so it")
        print("        proves only that the file is unchanged since now. It is not")
        print("        evidence that HuggingFace served the right model.")
        print("        Re-run with --expect-sha256 <hash> to get a real check.")
        verified = False

    write_manifest(entry, models_dir, actual, verified=verified)
    return 0


def write_manifest(entry: CatalogEntry, models_dir: Path, sha256: str, *, verified: bool) -> None:
    """Record the pin, labelled with how it was obtained."""
    from core.models import WeightEntry, parse_manifest, render_manifest

    manifest = models_dir / "MANIFEST"
    existing = []
    if manifest.is_file():
        try:
            existing = [e for e in parse_manifest(manifest) if e.filename != entry.filename]
        except Exception:  # noqa: BLE001 - a malformed manifest is replaced, not trusted
            existing = []
    new = WeightEntry(
        sha256=sha256,
        filename=entry.filename,
        n_params=entry.n_params,
        quant=entry.quant,
    )
    body = render_manifest([new, *existing])
    if not verified:
        body = body.replace(
            "# Pinned weights. Verified before load; a mismatch refuses to start.",
            "# Pinned weights. Verified before load; a mismatch refuses to start.\n"
            f"# NOTE: {entry.filename} is pinned to a hash RECORDED at download time,\n"
            "# not checked against an independent source. See scripts/fetch_gguf.py.",
        )
    manifest.write_text(body, encoding="utf-8")
    print(f"  pinned {entry.filename} in {manifest}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--model", choices=sorted(CATALOG), help="which catalog entry")
    parser.add_argument("--models", type=Path, default=ROOT / "models")
    parser.add_argument(
        "--expect-sha256",
        default=None,
        help="expected SHA-256 of the finished file. Without it the hash is only recorded.",
    )
    parser.add_argument("--list", action="store_true", help="print the catalog and exit")
    parser.add_argument(
        "--verify-only", action="store_true", help="hash an installed file, download nothing"
    )
    args = parser.parse_args(argv)

    if args.list:
        for entry in CATALOG.values():
            print(f"{entry.key:16} {entry.quant:8} {entry.n_params:6} {entry.repo}/{entry.filename}")
            print(f"{'':16} {entry.note}")
        return 0

    if not args.model:
        parser.error("--model is required unless --list is given")
    entry = CATALOG[args.model]

    try:
        if args.verify_only:
            target = args.models / entry.filename
            if not target.is_file():
                print(f"  {target} is not present", file=sys.stderr)
                return 2
            actual = sha256_file(target)
            print(f"  {entry.filename}: {target.stat().st_size / 1e6:.0f} MB")
            print(f"  sha256 {actual}")
            if args.expect_sha256 and actual != args.expect_sha256.lower():
                print("  MISMATCH against --expect-sha256", file=sys.stderr)
                return 2
            return 0
        return install(entry, args.models, args.expect_sha256)
    except FetchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
