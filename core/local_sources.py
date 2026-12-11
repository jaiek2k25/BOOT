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

ROOT = Path(__file__).resolve().parent.parent

#: Where bundled documents live. Absolute, derived from this file's location.
#:
#: It was a relative path, so an installed copy looked for the papers in
#: ./packs/ - i.e. in whatever directory the user was standing in. The installed
#: app reported "bundled document missing from this checkout" while the document
#: was sitting in the install directory the whole time.
DOCUMENTS_DOC_DIR = ROOT / "packs" / "battery-materials" / "documents"

#: Static name -> path map. Adding a document is a code change on purpose:
#: the set of things a fixture:// URL can reach must be enumerable by reading.
_BUNDLED: dict[str, Path] = {
    # The three papers the demo scenarios use.
    "lfp-fast-charge": DOCUMENTS_DOC_DIR / "lfp_fast_charge.txt",
    "sei-growth": DOCUMENTS_DOC_DIR / "sei_growth.txt",
    "thermal-management": DOCUMENTS_DOC_DIR / "thermal_management.txt",
    # A deliberate duplicate finding: it corroborates the 91.2% retention claim
    # from lfp-fast-charge, which is the only way the C->B promotion ladder can
    # be exercised with real text instead of a hand-built claim.
    "independent-reproduction": DOCUMENTS_DOC_DIR / "independent_reproduction.txt",
    "multilab-round-robin": DOCUMENTS_DOC_DIR / "multilab_round_robin.txt",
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


# -- local PDFs -------------------------------------------------------------
#
# Most real papers arrive as PDF, and the fetcher refuses them: it accepts only
# text/html, because decoding arbitrary bytes as text is how a parser bug
# becomes a crash or worse. That refusal is right and stays.
#
# A *local* PDF is a different problem. You already have the file, there is no
# network, and refusing it just means the appliance cannot read the thing it
# exists to read. So `paper://<name>` reads a PDF from PAPERS_DIR: one fixed
# directory, no path components in the name, and text extracted in memory.
#
# Requires pypdf. It is an optional dependency: absent, the error says so
# plainly rather than pretending the file is unreadable.

PAPER_SCHEME = "paper://"
PAPERS_DIR = ROOT / "papers"


def is_local_pdf(url: str) -> bool:
    return isinstance(url, str) and url.startswith(PAPER_SCHEME)


def resolve_pdf(url: str) -> Path:
    """Map `paper://name` (or `paper://name.pdf`) to a file in PAPERS_DIR.

    Same containment rule as fixtures: the name is a single path component
    checked against a pattern, so no `..`, no absolute path, no subdirectory.
    The directory is fixed, so nothing outside it is reachable however the name
    is spelled.
    """
    name = url[len(PAPER_SCHEME):] if is_local_pdf(url) else ""
    if not _NAME_OK.match(name) and not (
        name.endswith(".pdf") and _NAME_OK.match(name[:-4])
    ):
        raise LocalSourceError(
            f"{url!r}: paper names look like {PAPER_SCHEME}lfp-fast-charge, "
            "a single name with no directories"
        )
    filename = name if name.endswith(".pdf") else f"{name}.pdf"
    path = PAPERS_DIR / filename
    # Belt and braces: the pattern already forbids separators, but resolve and
    # compare so a future loosening of the pattern cannot escape the directory.
    try:
        path.resolve().relative_to(PAPERS_DIR.resolve())
    except ValueError as exc:
        raise LocalSourceError(f"{url!r}: resolves outside {PAPERS_DIR}") from exc
    if not path.is_file():
        raise LocalSourceError(
            f"no paper named {filename!r} in {PAPERS_DIR}. Put a PDF there, "
            "or use a bundled fixture:// document."
        )
    return path


def read_pdf(url: str, *, max_pages: int = 40) -> str:
    """Extract text from a local PDF. In memory; nothing is written to disk.

    Raises LocalSourceError with an actionable message on every failure path,
    including "pypdf is not installed". A silent empty string would reach the
    Reader as an empty document and be reported as "no claims found", which
    would look like the paper said nothing rather than the tool failing.
    """
    path = resolve_pdf(url)
    try:
        from pypdf import PdfReader
    except ImportError as exc:
        raise LocalSourceError(
            "reading a local PDF needs pypdf: pip install pypdf. "
            "Nothing was read."
        ) from exc

    try:
        reader = PdfReader(str(path))
        if reader.is_encrypted:
            raise LocalSourceError(f"{path.name} is encrypted; cannot extract text")
        pages = reader.pages[:max_pages]
        chunks: list[str] = []
        for page in pages:
            try:
                chunks.append(page.extract_text() or "")
            except Exception as exc:  # noqa: BLE001 - one bad page must not lose the rest
                raise LocalSourceError(
                    f"{path.name}: a page could not be read ({type(exc).__name__}: {exc})"
                ) from exc
    except LocalSourceError:
        raise
    except Exception as exc:  # noqa: BLE001 - malformed PDFs raise many types
        raise LocalSourceError(
            f"{path.name}: not a readable PDF ({type(exc).__name__}: {exc})"
        ) from exc

    text = "\n".join(chunks).strip()
    if not text:
        # A PDF of scans has no text layer. That is not "no claims"; it is
        # "this file needs OCR", and saying so saves an hour of confusion.
        raise LocalSourceError(
            f"{path.name}: no extractable text. A scanned PDF has no text layer; "
            "it would need OCR first."
        )
    return text


__all__ = [
    "LocalSourceError",
    "PAPER_SCHEME",
    "PAPERS_DIR",
    "SCHEME",
    "is_fixture",
    "is_local_pdf",
    "names",
    "read",
    "read_pdf",
    "resolve",
    "resolve_pdf",
]
