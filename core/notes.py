"""Committed notes, on disk. Additive; verification is untouched.

WHAT THIS IS

The executor's verification (`decide()`) is the security core and this module
does not go near it. `Executor.verify_and_commit` decides alone, and this module
is only called after it has said yes, with the normalized path it returned.

WHAT IT FIXES

Until now a successful commit updated an in-memory dict and an audit row, and
nothing appeared on disk. `notes/findings.md` was "committed" and did not exist
- the scenarios passed, the docs did not claim otherwise, and a person looking
at their machine would find nothing. That is exactly the kind of thing a demo
exposes and a unit test does not. So: commit now means commit.

WHAT IT REFUSES

  * a path that is absolute, empty, or contains `..` / `.` segments
  * a path that resolves outside the executor root (checked after symlinks)
  * overwriting a file that changed since the executor last recorded it
    (that would destroy an edit made outside BOOT's knowledge)

A refusal raises NotesError. Callers record it; nothing is swallowed. On a
refusal the audit row already written by the executor says "committed", so the
caller must record the discrepancy too - see Harness.run_task.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

MAX_NOTE_BYTES = 1_000_000


class NotesError(RuntimeError):
    """The write could not be made safely. Always raised, never swallowed."""


def _safe_relative(normalized_path: str) -> Path:
    """The executor already normalized this. Re-check anyway: this module must
    be safe even if a caller passes it something hand-built."""
    if not normalized_path or not isinstance(normalized_path, str):
        raise NotesError("empty path")
    if normalized_path != normalized_path.strip():
        raise NotesError(f"path has surrounding whitespace: {normalized_path!r}")
    if normalized_path.startswith("/"):
        raise NotesError(f"refusing an absolute path: {normalized_path}")
    # Split on the raw string, not on Path.parts: pathlib quietly drops "." and
    # collapses "a//b", which is exactly the sloppiness this check must not have.
    segments = normalized_path.split("/")
    if any(segment in ("", ".", "..") for segment in segments):
        raise NotesError(f"refusing a path with empty, '.' or '..' segments: {normalized_path}")
    candidate = Path(normalized_path)
    if candidate.is_absolute():
        raise NotesError(f"refusing an absolute path: {normalized_path}")
    return candidate


def commit_note(
    root: str | Path,
    normalized_path: str,
    value: str,
    *,
    expected_prior: str | None = None,
) -> Path:
    """Write `value` to root/normalized_path atomically.

    `expected_prior` is the text the executor recorded from the previous commit,
    or None for a first write. If the file on disk disagrees, something outside
    BOOT changed it and we stop rather than clobber it.
    """
    if not isinstance(value, str):
        raise NotesError(f"value must be text, got {type(value).__name__}")
    encoded = value.encode("utf-8")
    if len(encoded) > MAX_NOTE_BYTES:
        raise NotesError(f"{len(encoded)} bytes exceeds the {MAX_NOTE_BYTES}-byte note limit")

    root_path = Path(root).resolve()
    relative = _safe_relative(normalized_path)
    target = (root_path / relative).resolve()

    # Resolve first, then compare: this is what catches a symlinked parent.
    if target != root_path and root_path not in target.parents:
        raise NotesError(f"{normalized_path} resolves outside {root_path}")

    if target.exists():
        current = target.read_text(encoding="utf-8")
        if expected_prior is None:
            raise NotesError(
                f"{normalized_path} already exists and the executor has no record of it; "
                "refusing to overwrite an unknown file"
            )
        if current != expected_prior:
            raise NotesError(
                f"{normalized_path} changed on disk since the last commit; refusing to overwrite"
            )

    target.parent.mkdir(parents=True, exist_ok=True)
    # Temp file in the same directory, fsync, then rename: a reader never sees a
    # half-written note.
    handle, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".boot-", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, target)
    except Exception:
        # Cleanup must not mask the real error. A missing temp file here means
        # the rename already happened, or mkstemp never created one: both are
        # fine, and neither is worth replacing the exception being raised.
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return target


__all__ = ["MAX_NOTE_BYTES", "NotesError", "commit_note"]
