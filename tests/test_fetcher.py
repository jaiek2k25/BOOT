"""Fetcher: allowlist, scheme, size cap, no disk writes."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from core.fetcher import Allowlist, FetchError, NotAllowed
from core.sources import load_sources

ROOT = Path(__file__).resolve().parent.parent
FETCHER = ROOT / "core" / "fetcher.py"


@pytest.fixture
def allow(allowlist):
    return allowlist


def test_allowlisted_host_passes(allow):
    ok, why = allow.permits("https://battery.example.org/papers/x")
    assert ok, why


def test_non_allowlisted_host_is_refused(allow):
    ok, why = allow.permits("https://evil.example.com/x")
    assert not ok
    assert "not in allowlist" in why


def test_scheme_is_https_only(allow):
    for url in ("http://battery.example.org/x", "ftp://battery.example.org/x", "file:///etc/passwd"):
        ok, why = allow.permits(url)
        assert not ok, url
        assert "scheme" in why, url


def test_non_default_port_is_refused(allow):
    ok, why = allow.permits("https://battery.example.org:8443/x")
    assert not ok
    assert "port" in why


def test_credentials_in_url_are_refused(allow):
    ok, why = allow.permits("https://user:pass@battery.example.org/x")
    assert not ok
    assert "credentials" in why


def test_subdomain_of_allowed_host_is_not_implicitly_allowed(allow):
    # www.nature.com is allowlisted; evil.www.nature.com must not be.
    ok, _ = allow.permits("https://evil.www.nature.com/x")
    assert not ok


def test_fetch_raises_before_opening_a_socket_for_bad_host(allow):
    with pytest.raises(NotAllowed):
        from core.fetcher import fetch

        fetch("https://evil.example.com/x", allow)


def test_allowlist_comes_only_from_sources_yaml(allowlist):
    tiers = load_sources(ROOT / "packs" / "battery-materials" / "sources.yaml")
    derived = Allowlist.from_source_tiers(tiers)
    assert derived.hosts == allowlist.hosts
    assert "battery.example.org" in derived.hosts
    # Hosts are bare names: a scheme or path here would silently widen egress.
    for host in derived.hosts:
        assert "/" not in host and ":" not in host


def test_cap_and_timeout_have_conservative_defaults():
    from core.fetcher import MAX_BYTES, TIMEOUT_SECONDS

    assert MAX_BYTES <= 2 * 1024 * 1024
    assert TIMEOUT_SECONDS <= 5


def test_fetcher_never_touches_disk():
    """Syntactic guard, AST-based so comments and docstrings cannot satisfy it."""
    import ast

    tree = ast.parse(FETCHER.read_text(encoding="utf-8"))

    forbidden_modules = {"tempfile", "shutil", "pathlib", "os"}
    forbidden_calls = {"open"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in forbidden_modules, alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in forbidden_modules, node.module
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in forbidden_calls, f"builtin {node.func.id}() called"
        elif isinstance(node, ast.Attribute) and node.attr in ("write", "writelines", "write_bytes"):
            raise AssertionError(f".{node.attr}() used in the fetcher")


def test_fetch_refuses_oversized_declared_length(monkeypatch, allow):
    """A huge Content-Length must be refused before the body is read."""
    from core import fetcher

    class FakeHeaders(dict):
        def get(self, k, d=None):
            return super().get(k, d)

    class FakeResponse:
        headers = FakeHeaders({"Content-Type": "text/plain", "Content-Length": str(fetcher.MAX_BYTES + 1)})

        def read(self, n=-1):
            raise AssertionError("body must not be read when Content-Length is over cap")

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class FakeOpener:
        def open(self, request, timeout=None):
            return FakeResponse()

    monkeypatch.setattr(fetcher.urllib.request, "build_opener", lambda *a, **k: FakeOpener())
    with pytest.raises(FetchError, match="declared length"):
        fetcher.fetch("https://battery.example.org/x", allow)


def test_fetch_caps_streaming_body(monkeypatch, allow):
    from core import fetcher

    class FakeResponse:
        headers = {"Content-Type": "text/plain"}  # no Content-Length: streaming

        def read(self, n=-1):
            return b"a" * 64 * 1024

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class FakeOpener:
        def open(self, request, timeout=None):
            return FakeResponse()

    monkeypatch.setattr(fetcher.urllib.request, "build_opener", lambda *a, **k: FakeOpener())
    with pytest.raises(FetchError, match="exceeds"):
        fetcher.fetch("https://battery.example.org/x", allow)


def test_fetch_rejects_non_text_content_type(monkeypatch, allow):
    from core import fetcher

    class FakeResponse:
        headers = {"Content-Type": "application/octet-stream"}

        def read(self, n=-1):
            raise AssertionError("must not read a binary body")

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class FakeOpener:
        def open(self, request, timeout=None):
            return FakeResponse()

    monkeypatch.setattr(fetcher.urllib.request, "build_opener", lambda *a, **k: FakeOpener())
    with pytest.raises(FetchError, match="content-type"):
        fetcher.fetch("https://battery.example.org/x", allow)


def test_fetch_returns_text_in_memory(monkeypatch, allow):
    from core import fetcher

    class FakeResponse:
        headers = {"Content-Type": "text/html; charset=utf-8", "Content-Length": "5"}

        def __init__(self):
            self._sent = False

        def read(self, n=-1):
            # A correct stream yields its bytes once, then EOF.
            if self._sent:
                return b""
            self._sent = True
            return b"hello"

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class FakeOpener:
        def open(self, request, timeout=None):
            return FakeResponse()

    monkeypatch.setattr(fetcher.urllib.request, "build_opener", lambda *a, **k: FakeOpener())
    assert fetcher.fetch("https://battery.example.org/x", allow) == "hello"


def test_redirects_are_refused(allow):
    from core.fetcher import _NoRedirect

    with pytest.raises(NotAllowed):
        _NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://evil.example.com/x")
