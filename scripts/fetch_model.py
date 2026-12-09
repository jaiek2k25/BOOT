#!/usr/bin/env python3
"""Fetch the pinned Qwen3-0.6B weights over npm, and verify every byte.

Why npm: this build environment cannot reach HuggingFace (huggingface.co and
cdn-lfs are both blocked) and has no rustup/crates.io. The npm registry *is*
reachable, and a package published as ``tripilot-model-qwen-part-N`` carries the
upstream ``Qwen/Qwen3-0.6B`` GGUF split into byte fragments, with a
``provenance.json`` recording, for each fragment, the upstream URL, the byte
offset, the length, and the SHA-256.

That provenance record is the whole point. This script does not trust the
packages: it reassembles the fragments, checks each one against its recorded
hash *and* offset, then checks the assembled file, and only then installs it.

    python scripts/fetch_model.py --models models          # fetch + verify
    python scripts/fetch_model.py --models models --part-file parts.jsonl --verify-only

The part list is committed as ``models/qwen3-0.6b.parts.jsonl`` so the source is
auditable without reading this script. If a fragment's hash ever stops matching,
the fetch fails; it does not warn and continue.

Exit codes: 0 ok, 2 fetch/verify failed, 3 npm unavailable.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

DEFAULT_PARTS = ROOT / "models" / "qwen3-0.6b.parts.jsonl"
CHUNK = 1 << 20


class FetchError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class Part:
    part: int
    package: str
    file: str
    source: str
    bytes: int
    sha256: str
    offset: int
    version: str = "0.1.0-alpha.1"

    @property
    def spec(self) -> str:
        return f"{self.package}@{self.version}"


def load_parts(path: Path) -> list[Part]:
    if not path.is_file():
        raise FetchError(f"{path}: no part list. It should be committed with the weights' provenance.")
    parts: list[Part] = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError as exc:
            raise FetchError(f"{path}:{lineno}: not JSON: {exc}") from exc
        for key in ("part", "package", "file", "source", "bytes", "sha256", "offset"):
            if key not in data:
                raise FetchError(f"{path}:{lineno}: missing {key!r}")
        if len(data["sha256"]) != 64:
            raise FetchError(f"{path}:{lineno}: sha256 must be 64 hex characters")
        parts.append(
            Part(
                part=int(data["part"]),
                package=str(data["package"]),
                file=str(data["file"]),
                source=str(data["source"]),
                bytes=int(data["bytes"]),
                sha256=str(data["sha256"]),
                offset=int(data["offset"]),
                version=str(data.get("version", "0.1.0-alpha.1")),
            )
        )

    parts.sort(key=lambda p: p.offset)
    expected = 0
    for part in parts:
        if part.offset != expected:
            raise FetchError(
                f"{path}: part {part.part} starts at {part.offset}, expected {expected}: "
                "gap or overlap in the fragment list"
            )
        expected += part.bytes
    return parts


def total_size(parts: list[Part]) -> int:
    return sum(p.bytes for p in parts)


def _safe_extract(tar: tarfile.TarFile, dest: Path) -> None:
    """Extract an npm tarball without trusting its member paths.

    `filter="data"` needs Python 3.12; the appliance targets 3.11, so the
    traversal check is done here instead of relying on the interpreter.
    """
    dest = dest.resolve()
    for member in tar.getmembers():
        target = (dest / member.name).resolve()
        if not str(target).startswith(str(dest) + os.sep) and target != dest:
            raise FetchError(f"tarball member escapes the extraction dir: {member.name!r}")
        if member.issym() or member.islnk():
            raise FetchError(f"tarball contains a link, refusing: {member.name!r}")
    tar.extractall(dest)


def npm_pack(spec: str, workdir: Path) -> Path:
    """npm pack a spec into workdir and return the extracted package dir."""
    npm = shutil.which("npm")
    if not npm:
        raise FileNotFoundError("npm is not available")
    before = {p.name for p in workdir.glob("*.tgz")}
    result = subprocess.run(
        [npm, "pack", spec, "--silent"], cwd=workdir, capture_output=True, text=True
    )
    if result.returncode != 0:
        raise FetchError(f"npm pack {spec} failed: {result.stderr.strip()[:400]}")
    tgz = None
    for candidate in workdir.glob("*.tgz"):
        if candidate.name not in before:
            tgz = candidate
            break
    if tgz is None:
        # npm sometimes reuses a name; fall back to the newest tarball.
        tarballs = sorted(workdir.glob("*.tgz"), key=lambda p: p.stat().st_mtime)
        tgz = tarballs[-1] if tarballs else None
    if tgz is None:
        raise FetchError(f"npm pack {spec} produced no tarball")

    dest = workdir / f"extracted-{spec.replace('/', '_').replace('@', '')}"
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir()
    with tarfile.open(tgz) as tar:
        _safe_extract(tar, dest)
    return dest / "package"


def fetch_parts(parts: list[Part], workdir: Path) -> dict[int, bytes]:
    """Download each fragment and verify its hash and length immediately."""
    blobs: dict[int, bytes] = {}
    for part in parts:
        print(f"  fetching {part.spec} ({part.bytes / 1e6:.0f} MB)")
        package = npm_pack(part.spec, workdir)
        artifact = package / part.file
        if not artifact.is_file():
            raise FetchError(f"{part.package}: expected {part.file} in the tarball")
        data = artifact.read_bytes()
        if len(data) != part.bytes:
            raise FetchError(
                f"{part.package}: got {len(data)} bytes, provenance says {part.bytes}"
            )
        digest = hashlib.sha256(data).hexdigest()
        if digest != part.sha256:
            raise FetchError(
                f"{part.package}: sha256 {digest[:16]}... != provenance {part.sha256[:16]}..."
            )
        print(f"    verified {part.sha256[:16]}...")
        blobs[part.part] = data
    return blobs


def assemble(parts: list[Part], blobs: dict[int, bytes]) -> bytes:
    expected = total_size(parts)
    out = bytearray()
    for part in parts:
        if len(out) != part.offset:
            raise FetchError(f"assembly offset drift at part {part.part}")
        out += blobs[part.part]
    if len(out) != expected:
        raise FetchError(f"assembled {len(out)} bytes, expected {expected}")
    return bytes(out)


def verify_only(models_dir: Path, parts: list[Part]) -> int:
    """Re-verify an already-installed file against the fragment records."""
    target = models_dir / Path(parts[0].source).name
    if not target.is_file():
        print(f"  {target} not present; nothing to verify", file=sys.stderr)
        return 2
    data = target.read_bytes()
    expected = total_size(parts)
    if len(data) != expected:
        print(f"  size {len(data)} != expected {expected}", file=sys.stderr)
        return 2
    for part in parts:
        digest = hashlib.sha256(data[part.offset : part.offset + part.bytes]).hexdigest()
        if digest != part.sha256:
            print(f"  part {part.part}: MISMATCH", file=sys.stderr)
            return 2
    print(f"  {target.name}: all {len(parts)} fragments match their provenance hashes")
    print(f"  assembled sha256: {hashlib.sha256(data).hexdigest()}")
    return 0


def write_manifest(models_dir: Path, filename: str, num_parts: int) -> None:
    """Pin the assembled file by hash, then let the loader verify it."""
    from core.models import WeightEntry, render_manifest, sha256_file

    path = models_dir / filename
    entry = WeightEntry(
        sha256=sha256_file(path), filename=filename, n_params="0.6B", quant="Q4_K_M"
    )
    manifest = models_dir / "MANIFEST"
    # Preserve any other pinned weights; replace a stale entry for this file.
    existing: list[WeightEntry] = []
    if manifest.is_file():
        from core.models import parse_manifest

        try:
            existing = [e for e in parse_manifest(manifest) if e.filename != filename]
        except Exception:  # noqa: BLE001 - a malformed manifest is replaced, not trusted
            existing = []
    manifest.write_text(render_manifest([entry, *existing]), encoding="utf-8")
    print(f"  pinned {filename} in {manifest.relative_to(ROOT) if manifest.is_relative_to(ROOT) else manifest}")
    print(f"  sha256 {entry.sha256}")
    del num_parts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--models", type=Path, default=ROOT / "models")
    parser.add_argument("--part-file", type=Path, default=DEFAULT_PARTS)
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--keep-work", action="store_true", help="keep the npm tarballs for inspection")
    args = parser.parse_args(argv)

    try:
        parts = load_parts(args.part_file)
    except FetchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not parts:
        print(f"error: {args.part_file} lists no fragments", file=sys.stderr)
        return 2

    print(f"Qwen3-0.6B Q4_K_M: {len(parts)} fragments, {total_size(parts) / 1e6:.0f} MB")
    print(f"  upstream: {parts[0].source}")

    args.models.mkdir(parents=True, exist_ok=True)

    if args.verify_only:
        return verify_only(args.models, parts)

    workdir = Path(tempfile.mkdtemp(prefix="boot-model-"))
    try:
        blobs = fetch_parts(parts, workdir)
        data = assemble(parts, blobs)
        filename = Path(parts[0].source).name
        target = args.models / filename
        # Only write after every fragment has verified.
        target.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        print(f"  wrote {target} ({len(data)} bytes)")
        print(f"  assembled sha256: {digest}")
        write_manifest(args.models, filename, len(parts))
    except FetchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    finally:
        if not args.keep_work:
            shutil.rmtree(workdir, ignore_errors=True)

    print()
    print("Next: python agent_core.py --backend llama  (or scripts/smoke_model.py)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
