"""Fetcher: egress allowlist, in-memory, nothing persisted.

Rules enforced here (see AGENTS.md):
  * HTTPS only.
  * Host must appear in an allowlist derived from packs/*/sources.yaml.
  * 5s timeout, 2MB cap, text/* content types only.
  * Raw bytes are returned to the caller and never written to disk. No temp
    files, no caches, no logging of body content.

Bundled documents use a `fixture://` URL and are served by core/local_sources.py
without a socket. That is a separate, enumerable namespace, checked before the
allowlist because it is not a URL at all: see the docstring on FIxture in
core/local_sources.py for why it cannot be used to reach anything else.

`fetch()` is the only function that opens a socket (via the opener's `open`
call). tests/test_fetcher.py parses this file's AST and asserts no filesystem
writes and no `tempfile`/`open(` builtin use, so "just for debugging" never
survives a review. That test is deliberately syntactic: comments and docstrings
cannot satisfy it.
"""

from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

MAX_BYTES = 2 * 1024 * 1024
TIMEOUT_SECONDS = 5
ALLOWED_SCHEMES = ("https",)
DEFAULT_PORTS = (443,)


class FetchError(RuntimeError):
    """Fetch refused or failed. Never swallowed."""


class NotAllowed(FetchError):
    """URL is outside the egress allowlist."""


@dataclass(frozen=True, slots=True)
class Allowlist:
    hosts: frozenset[str]

    @classmethod
    def from_source_tiers(cls, tiers) -> "Allowlist":
        hosts: set[str] = set()
        for tier in tiers:
            for host in tier.hosts:
                hosts.add(host.lower())
        return cls(frozenset(hosts))

    def permits(self, url: str) -> tuple[bool, str]:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ALLOWED_SCHEMES:
            return False, f"scheme {parts.scheme!r} not allowed"
        if parts.username or parts.password:
            return False, "credentials in URL are not allowed"
        if not parts.hostname:
            return False, "no hostname"
        try:
            port = parts.port
        except ValueError:
            return False, "malformed port"
        if port is not None and port not in DEFAULT_PORTS:
            return False, f"port {port} not allowed"
        host = parts.hostname.lower()
        if host not in self.hosts:
            return False, f"host {host!r} not in allowlist"
        return True, "allowed"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is a new host and therefore a new authorization decision."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        raise NotAllowed(f"redirect to {newurl!r} refused; re-run with the new URL")


class _CappedReader:
    """Reads a stream to EOF but never past `cap`, and never spins.

    A read that returns None or b"" means EOF. Some HTTP/1.1 servers and most
    test doubles will happily return an empty read without closing, so treating
    "no bytes yet" as "keep going" would loop until the cap for no reason.
    """

    def __init__(self, stream, cap: int, chunk_size: int = 64 * 1024) -> None:
        self._stream = stream
        self._cap = cap
        self._chunk = chunk_size

    def read(self) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = self._stream.read(self._chunk)
            if not chunk:
                break
            total += len(chunk)
            if total > self._cap:
                raise FetchError(f"response exceeds {self._cap} bytes")
            chunks.append(chunk)
        return b"".join(chunks)


def fetch(url: str, allowlist: Allowlist, *, timeout: float = TIMEOUT_SECONDS, max_bytes: int = MAX_BYTES) -> str:
    """Return page text in memory. Raises FetchError/NotAllowed on any problem."""
    from core import local_sources

    if local_sources.is_local_pdf(url):
        # A PDF you already have. No network, no allowlist question - but it
        # goes through this same function so callers have one entry point and
        # one exception type, exactly like a fixture.
        try:
            return local_sources.read_pdf(url)
        except local_sources.LocalSourceError as exc:
            raise FetchError(str(exc)) from exc

    if local_sources.is_fixture(url):
        # Not a network fetch: a named, bundled document. Handled here so
        # callers have one entry point and one exception type, and so the
        # allowlist is genuinely not involved (a fixture has no host).
        try:
            return local_sources.read(url, max_bytes=max_bytes)
        except local_sources.LocalSourceError as exc:
            raise FetchError(str(exc)) from exc

    ok, why = allowlist.permits(url)
    if not ok:
        raise NotAllowed(f"{url}: {why}")

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "BOOT/1.0 (+offline research appliance)", "Accept": "text/html,text/plain"},
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            ctype = (response.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if not (ctype.startswith("text/") or ctype in ("application/xhtml+xml", "application/json")):
                raise FetchError(f"refusing content-type {ctype!r}")
            declared = response.headers.get("Content-Length")
            if declared is not None and declared.isdigit() and int(declared) > max_bytes:
                raise FetchError(f"declared length {declared} exceeds {max_bytes}")
            raw = _CappedReader(response, max_bytes).read()
    except urllib.error.HTTPError as exc:
        raise FetchError(f"HTTP {exc.code} for {url}") from exc
    except urllib.error.URLError as exc:
        raise FetchError(f"network error for {url}: {exc.reason}") from exc
    except TimeoutError as exc:
        raise FetchError(f"timeout after {timeout}s for {url}") from exc

    charset = "utf-8"
    try:
        return raw.decode(charset, errors="strict")
    except UnicodeDecodeError as exc:
        raise FetchError(f"{url}: body is not valid {charset}") from exc


__all__ = ["Allowlist", "FetchError", "MAX_BYTES", "NotAllowed", "fetch"]
