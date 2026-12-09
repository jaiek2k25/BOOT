"""Bundled documents, addressed with a `fixture://` URL.

WHY THIS EXISTS, precisely

The four demo scenarios read three papers from disk. The UI's "read a paper"
button went through the real Fetcher, which needs DNS, and the demo hostnames
(`battery.example.org`) are reserved for documentation and do not resolve. So
from a fresh clone with no network, the main button was broken, and an honest
demo needs to work offline. That is the gap this closes.

WHAT IT IS NOT

This is not a bypass of the egress allowlist. The scheme is handled *inside*
core/fetcher.py, after the allowlist check for ordinary URLs and under three
hard conditions:

  1. Only the literal prefix `fixture://` is accepted. No file://, no http
     downgrade, no path with `..`, no absolute path.
  2. The name is looked up in an explicit, static map of bundled documents.
     It is not a path: a name that is not in the map has no file behind it,
     so there is nothing to traverse to.
  3. The bytes come back through the same path as a fetch: in memory, decoded
     as UTF-8, size-capped, never written to disk.

A fixture read is recorded in the audit log as a fixture read, so an operator
can tell a bundled document from a real retrieval.
"""

from __future__ import annotations

import re
from pathlib import Path

SCHEME = "fixture://"

#: Where bundled documents live, relative to the repository root.
DOCUMENTS_DOC_DIR = Path("packs") / "battery-materials" / "documents"

ROOT = Path(__file__).resolve().parent.parent

#: Static name -> path map. Adding a document is a code change on purpose:
#: the set of things a fixture:// URL can reach must be enumerable by reading.
_BUNDLED: dict[str, Path] = {
    # The three papers the demo scenarios use.
    "lfp-fast-charge": ROOT / "tests" / "fixtures" / "papers" / "lfp_fast_charge.txt",
    "sei-growth": ROOT / "tests" / "fixtures" / "papers" / "sei_growth.txt",
    "thermal-management": ROOT / "tests" / "fixtures" / "papers" / "thermal_management.txt",
    # A deliberate duplicate finding: it corroborates the 91.2% retention claim
    # from lfp-fast-charge, which is the only way the C->B promotion ladder can
    # be exercised with real text instead of a hand-built claim.
    "independent-reproduction": ROOT / "tests" / "fixtures" / "papers" / "independent_reproduction.txt",
    "multilab-round-robin": ROOT / "tests" / "fixtures" / "papers" / "multilab_round_robin.txt",
}

#: A fixture citation is a stable, honest pseudo-URL, not a claim of retrieval.
_NAME_OK = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


class LocalSourceError(ValueError):
    """The fixture name is malformed or unknown. Never falls through to disk."""


def is_fixture(url: str) -> bool:
    return isinstance(url, str) and url.startswith(SCHEME)


def names() -> list[str]:
    """Every bundled document, for the UI to offer as a choice."""
    return sorted(_BUNDLED)


def resolve(url: str) -> Path:
    """Map `fixture://name` to a bundled file, or raise. No path joining."""
    name = url[len(SCHEME) :] if is_fixture(url) else ""
    if not _NAME_OK.match(name):
        raise LocalSourceError(
            f"{url!r}: fixture names look like {SCHEME}lfp-fast-charge, not a path"
        )
    path = _BUNDLED.get(name)
    if path is None:
        raise LocalSourceError(f"no bundled document named {name!r}; have {names()}")
    return path


def read(url: str, *, max_bytes: int = 2_000_000) -> str:
    """Return the document text. In memory, decoded, size-capped."""
    path = resolve(url)
    if not path.is_file():
        raise LocalSourceError(f"bundled document missing from this checkout: {path}")
    if path.stat().st_size > max_bytes:
        raise LocalSourceError(f"{url}: {path.stat().st_size} bytes exceeds {max_bytes}")
    return path.read_text(encoding="utf-8")


__all__ = ["LocalSourceError", "SCHEME", "is_fixture", "names", "read", "resolve"]
