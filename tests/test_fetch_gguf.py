"""The 1.7B fetch path, driven against a local HTTP server.

No test here reaches HuggingFace. What is tested is the part that is ours:
verify before install, refuse a mismatch, delete on failure, and label a hash
that was merely recorded as recorded.
"""

import hashlib
import http.server
import importlib.util
import socketserver
import sys
import threading
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "fetch_gguf.py"
PAYLOAD = b"GGUF" + bytes(range(256)) * 1200
GOOD = hashlib.sha256(PAYLOAD).hexdigest()


@pytest.fixture(scope="module")
def fetch_gguf():
    spec = importlib.util.spec_from_file_location("fetch_gguf_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def served(tmp_path):
    """A local HTTP server serving PAYLOAD, and a CatalogEntry pointed at it."""
    (tmp_path / "Qwen3-1.7B-Q4_K_M.gguf").write_bytes(PAYLOAD)
    handler = lambda *a, **k: http.server.SimpleHTTPRequestHandler(*a, directory=str(tmp_path), **k)
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield {"url_base": f"http://127.0.0.1:{port}/", "dir": tmp_path}
    httpd.shutdown()
    httpd.server_close()


def _entry(fetch_gguf, url):
    return fetch_gguf.CatalogEntry(
        key="test",
        repo="Qwen/Qwen3-1.7B-GGUF",
        filename="Qwen3-1.7B-Q4_K_M.gguf",
        quant="Q4_K_M",
        n_params="1.7B",
        note="",
    )


def _install_via(fetch_gguf, monkeypatch, entry, url, models, expect):
    """Call install() with download() redirected to the local server.

    Redirecting download() rather than the URL keeps the hashing, refusal and
    manifest logic - the parts that are ours - fully exercised.
    """
    real = fetch_gguf.download

    def redirected(_url, dest, timeout=60):
        return real(url, dest, timeout=timeout)

    monkeypatch.setattr(fetch_gguf, "download", redirected)
    return fetch_gguf.install(entry, models, expect)


def test_a_correct_hash_installs_the_file(fetch_gguf, served, monkeypatch, tmp_path):
    models = tmp_path / "models"
    entry = _entry(fetch_gguf, served["url_base"])
    url = served["url_base"] + entry.filename
    rc = _install_via(fetch_gguf, monkeypatch, entry, url, models, GOOD)
    assert rc == 0
    installed = models / entry.filename
    assert installed.is_file()
    assert installed.stat().st_size == len(PAYLOAD)
    assert GOOD in (models / "MANIFEST").read_text()


def test_a_wrong_hash_installs_nothing_and_leaves_no_debris(fetch_gguf, served, monkeypatch, tmp_path):
    models = tmp_path / "models"
    entry = _entry(fetch_gguf, served["url_base"])
    url = served["url_base"] + entry.filename
    with pytest.raises(fetch_gguf.FetchError, match="sha256 mismatch"):
        _install_via(fetch_gguf, monkeypatch, entry, url, models, "0" * 64)
    assert not (models / entry.filename).exists(), "a rejected download must not be installed"
    assert not list(models.glob("*.partial")), "a rejected download must not leave a partial"
    assert not (models / "MANIFEST").exists(), "nothing verified means nothing pinned"


def test_without_a_hash_the_manifest_says_the_hash_was_only_recorded(
    fetch_gguf, served, monkeypatch, tmp_path, capsys
):
    """A hash computed from the download it describes is not provenance.

    It is worth recording - it catches a changed file next time - but it must
    never be presented as a check against an independent source.
    """
    models = tmp_path / "models"
    entry = _entry(fetch_gguf, served["url_base"])
    url = served["url_base"] + entry.filename
    assert _install_via(fetch_gguf, monkeypatch, entry, url, models, None) == 0

    manifest = (models / "MANIFEST").read_text()
    assert "RECORDED" in manifest
    assert "not checked against an independent source" in manifest
    out = capsys.readouterr().out
    assert "proves only that the file is unchanged since now" in out


def test_an_existing_file_that_fails_the_expected_hash_is_refused(
    fetch_gguf, tmp_path
):
    """Re-running must not bless a file that is already wrong."""
    models = tmp_path / "models"
    models.mkdir()
    entry = _entry(fetch_gguf, "http://unused/")
    (models / entry.filename).write_bytes(b"not the model")
    with pytest.raises(fetch_gguf.FetchError, match="already present"):
        fetch_gguf.install(entry, models, GOOD)


def test_the_catalog_names_only_huggingface_repos(fetch_gguf):
    """A free-form URL would let an attacker choose what gets downloaded."""
    assert fetch_gguf.CATALOG, "the catalog must not be empty"
    for entry in fetch_gguf.CATALOG.values():
        assert entry.url.startswith("https://huggingface.co/")
        assert entry.filename.endswith(".gguf")
        assert "/" not in entry.filename
        assert "1.7B" in entry.filename or "1.7B" == entry.n_params


def test_nothing_in_the_catalog_claims_a_verified_hash(fetch_gguf):
    """No 1.7B hash is shipped, because none could be obtained to check.

    This test exists so that a future contributor does not quietly add one to
    the catalog and make the manifest look attested when it is not.
    """
    for entry in fetch_gguf.CATALOG.values():
        assert not hasattr(entry, "sha256"), (
            f"{entry.key} carries a sha256 in the catalog; that hash was not "
            "verified from this build environment and must not be presented as one"
        )
