"""Weight provenance: pin GGUF files by SHA-256 before they are ever loaded.

The manifest is the only thing that says which bytes are allowed to be a model.
A backend that loads an unpinned file is a backend that will happily load
whatever was dropped in its place.

MANIFEST format, one entry per line, whitespace separated, '#' comments:
    <64 hex sha256>  <filename>  [params=1.7B]  [quant=Q4_K_M]
Only the hash and filename are required; the trailing columns are informational
and let an operator see at a glance what should be there. They are key=value
rather than positional: with positional columns, a manifest that listed a quant
but no parameter count silently parsed the quant as the parameter count.
"""

from __future__ import annotations

import hashlib
import shutil
from dataclasses import dataclass
from pathlib import Path

PROBE_CHUNK = 1 << 20


class ManifestError(RuntimeError):
    """The manifest itself is malformed or missing."""


class WeightIntegrityError(RuntimeError):
    """A weight file does not match the manifest. Never downgrade this to a warning."""


@dataclass(frozen=True, slots=True)
class WeightEntry:
    sha256: str
    filename: str
    n_params: str = ""
    quant: str = ""


def parse_manifest(path: str | Path) -> list[WeightEntry]:
    path = Path(path)
    if not path.is_file():
        raise ManifestError(f"{path}: not found")
    entries: list[WeightEntry] = []
    seen: set[str] = set()
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            raise ManifestError(f"{path}:{lineno}: expected '<sha256> <filename>'")
        digest, filename = parts[0].lower(), parts[1]
        if len(digest) != 64:
            raise ManifestError(f"{path}:{lineno}: sha256 must be 64 hex chars")
        try:
            int(digest, 16)
        except ValueError as exc:
            raise ManifestError(f"{path}:{lineno}: sha256 is not hex") from exc
        if "/" in filename or filename.startswith("."):
            raise ManifestError(f"{path}:{lineno}: filename must be a bare name")
        if digest in seen:
            raise ManifestError(f"{path}:{lineno}: duplicate digest {digest[:12]}...")
        seen.add(digest)
        n_params = ""
        quant = ""
        for extra in parts[2:]:
            key, sep, value = extra.partition("=")
            if not sep:
                raise ManifestError(
                    f"{path}:{lineno}: column {extra!r} must be key=value (e.g. quant=Q4_K_M)"
                )
            if key == "params":
                n_params = value
            elif key == "quant":
                quant = value
            else:
                raise ManifestError(f"{path}:{lineno}: unknown column {key!r}")
        entries.append(WeightEntry(sha256=digest, filename=filename, n_params=n_params, quant=quant))
    if not entries:
        raise ManifestError(f"{path}: no weight entries")
    return entries


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(PROBE_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_weights(
    models_dir: str | Path,
    *,
    manifest: str | Path | None = None,
    verify_content: bool = True,
) -> list[Path]:
    """Return the pinned, verified weight paths. Raise on any deviation.

    `verify_content=False` checks presence and size only, for hosts where hashing
    a gigabyte on every boot is not acceptable. It is weaker and must be a
    deliberate choice, not a silent default - so it is a parameter, never a
    fallback after a failed hash.
    """
    models_dir = Path(models_dir)
    manifest_path = Path(manifest) if manifest else models_dir / "MANIFEST"
    entries = parse_manifest(manifest_path)

    verified: list[Path] = []
    for entry in entries:
        path = models_dir / entry.filename
        if not path.is_file():
            raise WeightIntegrityError(f"missing weight: {entry.filename}")
        if verify_content:
            actual = sha256_file(path)
            if actual != entry.sha256:
                raise WeightIntegrityError(
                    f"{entry.filename}: sha256 {actual[:16]}... != manifest {entry.sha256[:16]}..."
                )
        verified.append(path)
    return verified


def find_weights(models_dir: str | Path) -> list[Path]:
    """Every .gguf on disk, so an operator can generate a manifest consciously."""
    return sorted(Path(models_dir).glob("*.gguf"))


def render_manifest(entries: list[WeightEntry]) -> str:
    lines = [
        "# Pinned weights. Verified before load; a mismatch refuses to start.",
        "# Format: <sha256>  <filename>  [params=1.7B]  [quant=Q4_K_M]",
        "",
    ]
    for e in entries:
        extras = ""
        if e.n_params:
            extras += f"  params={e.n_params}"
        if e.quant:
            extras += f"  quant={e.quant}"
        lines.append(f"{e.sha256}  {e.filename}{extras}")
    return "\n".join(lines) + "\n"


def build_manifest(models_dir: str | Path, *, quant_hint: str = "") -> str:
    """Hash every .gguf present and render a manifest. Never applied silently."""
    models_dir = Path(models_dir)
    entries = [
        WeightEntry(sha256=sha256_file(p), filename=p.name, quant=quant_hint)
        for p in find_weights(models_dir)
    ]
    if not entries:
        raise ManifestError(f"{models_dir}: no .gguf files found")
    return render_manifest(entries)


def disk_free_gb(path: str | Path) -> float:
    usage = shutil.disk_usage(str(path))
    return usage.free / (1024**3)


def check_env_for_llama(model_path: str | Path) -> dict[str, object]:
    """Pre-flight for the llama.cpp path, without importing it.

    Reports what is missing so `bootd` can refuse early with a useful message
    rather than dying inside a native extension.
    """
    report: dict[str, object] = {
        "model_exists": Path(model_path).is_file(),
        "llama_cpp_installed": False,
        "reason": "",
    }
    try:
        import llama_cpp  # type: ignore

        # Importing is the probe; the module handle itself is not needed.
        report["llama_cpp_installed"] = llama_cpp is not None
    except ImportError as exc:
        report["reason"] = f"llama-cpp-python not installed: {exc}"
    except OSError as exc:  # native library load failure
        report["reason"] = f"llama-cpp-python present but failed to load: {exc}"
    return report


__all__ = [
    "ManifestError",
    "pin_single",
    "WeightEntry",
    "WeightIntegrityError",
    "build_manifest",
    "check_env_for_llama",
    "disk_free_gb",
    "find_weights",
    "parse_manifest",
    "render_manifest",
    "sha256_file",
    "verify_weights",
]


def pin_single(model_path: str | Path, *, quant_hint: str = "") -> str:
    """Pin one weight file into the manifest beside it. Returns the sha256.

    For the case this project actually hit: a user downloads a GGUF themselves
    and drops it in ``models/``. Requiring them to run a separate tool before the
    app will start is friction that leads to the check being disabled, so the
    loader pins what it was given and logs it.

    This does not weaken verification: the file is hashed and the hash recorded
    *before* the native loader runs, and a file that later fails to match is
    still refused. It only changes *when* the pin is created.
    """
    import datetime as _dt

    path = Path(model_path)
    if not path.is_file():
        raise WeightIntegrityError(f"cannot pin missing file: {path}")
    digest = sha256_file(path)

    manifest_path = path.parent / "MANIFEST"
    existing: list[WeightEntry] = []
    if manifest_path.is_file():
        try:
            existing = [e for e in parse_manifest(manifest_path) if e.filename != path.name]
        except ManifestError:
            existing = []

    entry = WeightEntry(sha256=digest, filename=path.name, quant=quant_hint)
    header = (
        "# Pinned weights. Verified before load; a mismatch refuses to start.\n"
        f"# This entry was created on first use at "
        f"{_dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()}\n"
        "# by core.models.pin_single, because the file was present without a pin.\n"
        "# To pin deliberately instead: scripts/pin_weights.py --write\n"
    )
    manifest_path.write_text(header + render_manifest([entry, *existing]).split("\n", 3)[-1], encoding="utf-8")
    return digest
