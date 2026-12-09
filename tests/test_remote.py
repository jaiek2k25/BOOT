"""Online backend and mode selection.

Two things are being pinned here, and they are different kinds of claim:

  1. Behaviour. Request shape, key handling, error mapping. Ordinary tests.
  2. A promise that changed shape. "The Reader never touches the network" used
     to be enforced by a blanket import ban. It still is, for the reader and
     for the offline path; the online path routes through core/remote.py, and
     these tests assert that the ban still holds everywhere it used to and
     that the exception is confined to exactly one module.

No test here needs a key or a network. The transport is injected, and the
stdlib urllib path is exercised only through a fake.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from core.backends import ModelError
from core.remote import (
    NVIDIA_BASE_URL,
    NvidiaBackend,
    backend_from_env,
    redact,
)

ROOT = Path(__file__).resolve().parent.parent
CORE = ROOT / "core"
FAKE_KEY = "nvapi-THISISNOTAREALKEY000000000000000"


def ok_body(content: str) -> bytes:
    return json.dumps({"choices": [{"message": {"content": content}}]}).encode()


class Recorder:
    """Stands in for the HTTP transport and records what was sent."""

    def __init__(self, body: bytes = b"", raises: Exception | None = None) -> None:
        self.body = body
        self.raises = raises
        self.calls: list[dict] = []

    def __call__(self, url, headers, body, timeout):
        self.calls.append({"url": url, "headers": headers, "body": body, "timeout": timeout})
        if self.raises is not None:
            raise self.raises
        return self.body


# -- request shape -------------------------------------------------------


def test_request_is_openai_compatible_and_pins_temperature_zero():
    transport = Recorder(ok_body("[]"))
    backend = NvidiaBackend(api_key=FAKE_KEY, transport=transport)
    assert backend.complete("SYS", "USER", max_tokens=321) == "[]"

    call = transport.calls[0]
    assert call["url"] == f"{NVIDIA_BASE_URL}/chat/completions"
    sent = json.loads(call["body"])
    assert sent["model"] == backend.model
    assert sent["temperature"] == 0.0
    assert sent["max_tokens"] == 321
    assert sent["stream"] is False
    assert sent["messages"] == [
        {"role": "system", "content": "SYS"},
        {"role": "user", "content": "USER"},
    ]
    assert call["headers"]["Authorization"] == f"Bearer {FAKE_KEY}"


def test_default_model_is_overridable_by_argument():
    transport = Recorder(ok_body("[]"))
    backend = NvidiaBackend(api_key=FAKE_KEY, model="vendor/model-x", transport=transport)
    backend.complete("s", "u")
    assert json.loads(transport.calls[0]["body"])["model"] == "vendor/model-x"


# -- fail-closed behaviour ----------------------------------------------


@pytest.mark.parametrize("key", ["", "   ", None])
def test_missing_key_is_a_model_error_not_a_crash(key):
    with pytest.raises(ModelError, match="no API key"):
        NvidiaBackend(api_key=key or "")


def test_non_https_endpoint_is_refused():
    with pytest.raises(ModelError, match="non-HTTPS"):
        NvidiaBackend(api_key=FAKE_KEY, base_url="http://integrate.api.nvidia.com/v1")


def test_plain_http_is_allowed_only_on_loopback_for_a_self_hosted_nim():
    transport = Recorder(ok_body("[]"))
    backend = NvidiaBackend(api_key="local", base_url="http://127.0.0.1:8000/v1", transport=transport)
    backend.complete("s", "u")
    assert transport.calls[0]["url"] == "http://127.0.0.1:8000/v1/chat/completions"


def test_transport_failure_becomes_model_error_without_leaking_the_key():
    boom = ModelError(f"model endpoint returned HTTP 401: bad key {FAKE_KEY}")
    transport = Recorder(raises=boom)
    backend = NvidiaBackend(api_key=FAKE_KEY, transport=transport)
    with pytest.raises(ModelError) as caught:
        backend.complete("s", "u")
    assert FAKE_KEY not in str(caught.value)
    assert "[redacted]" in str(caught.value)


def test_socket_level_failure_becomes_model_error():
    transport = Recorder(raises=OSError("connection reset"))
    backend = NvidiaBackend(api_key=FAKE_KEY, transport=transport)
    with pytest.raises(ModelError, match="network failure"):
        backend.complete("s", "u")


@pytest.mark.parametrize(
    "body, match",
    [
        (b"not json at all", "not JSON"),
        (json.dumps({"error": "unauthorised"}).encode(), "unexpected shape"),
        (json.dumps({"choices": []}).encode(), "unexpected shape"),
        (json.dumps({"choices": [{"message": {"content": 42}}]}).encode(), "non-text"),
    ],
)
def test_bad_bodies_are_model_errors(body, match):
    backend = NvidiaBackend(api_key=FAKE_KEY, transport=Recorder(body))
    with pytest.raises(ModelError, match=match):
        backend.complete("s", "u")


def test_repr_and_describe_never_contain_the_key():
    backend = NvidiaBackend(api_key=FAKE_KEY, transport=Recorder(ok_body("[]")))
    assert FAKE_KEY not in repr(backend)
    assert FAKE_KEY not in backend.describe()
    assert "ONLINE" in backend.describe()


def test_redact_removes_pattern_and_literal():
    out = redact(f"key={FAKE_KEY} other=nvapi-SECONDKEY9999", FAKE_KEY)
    assert "nvapi-" not in out
    assert out.count("[redacted]") == 2


# -- environment plumbing ------------------------------------------------


def test_no_key_in_environment_means_none_not_an_error():
    assert backend_from_env({}) is None
    assert backend_from_env({"NVIDIA_API_KEY": "  "}) is None


def test_key_in_environment_builds_a_backend_and_honours_overrides():
    backend = backend_from_env(
        {
            "NVIDIA_API_KEY": FAKE_KEY,
            "NVIDIA_MODEL": "vendor/custom",
            "NVIDIA_BASE_URL": "https://nim.internal.example/v1",
        }
    )
    assert backend is not None
    assert backend.model == "vendor/custom"
    assert "nim.internal.example" in repr(backend)


# -- mode selection ------------------------------------------------------


def test_auto_prefers_online_when_a_key_is_present(tmp_path):
    from core.runtime import select_backends

    sel = select_backends(tmp_path, mode="auto", environ={"NVIDIA_API_KEY": FAKE_KEY})
    assert sel.kind == "nvidia"
    assert sel.is_online
    assert "ONLINE" in sel.note


def test_auto_falls_back_to_scripted_with_neither_key_nor_weights(tmp_path):
    from core.runtime import select_backends

    sel = select_backends(tmp_path, mode="auto", environ={})
    assert sel.kind == "scripted"
    assert not sel.is_online
    assert "replay" in sel.note


def test_explicit_online_without_a_key_fails_loudly_instead_of_degrading(tmp_path):
    from core.runtime import select_backends

    with pytest.raises(SystemExit, match="NVIDIA_API_KEY"):
        select_backends(tmp_path, mode="online", environ={})


def test_scripted_mode_ignores_an_available_key(tmp_path):
    from core.runtime import select_backends

    sel = select_backends(tmp_path, mode="scripted", environ={"NVIDIA_API_KEY": FAKE_KEY})
    assert sel.kind == "scripted"


def test_unknown_mode_is_rejected(tmp_path):
    from core.runtime import select_backends

    with pytest.raises(ValueError, match="unknown mode"):
        select_backends(tmp_path, mode="cloud", environ={})


def test_multiple_weights_is_an_error_not_a_menu(tmp_path):
    from core.runtime import select_backends

    (tmp_path / "a.gguf").write_bytes(b"a")
    (tmp_path / "b.gguf").write_bytes(b"b")
    with pytest.raises(SystemExit, match="more than one weight"):
        select_backends(tmp_path, mode="auto", environ={})


# -- the invariant that changed shape ------------------------------------


NETWORK_IMPORTS = {"urllib", "urllib.request", "socket", "http.client", "requests", "httpx", "aiohttp"}


def _imports(path: Path) -> set[str]:
    import ast

    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


@pytest.mark.parametrize("module", ["reader.py", "planner.py", "memory.py", "watcher.py", "backends.py"])
def test_model_facing_modules_still_import_no_network(module):
    found = _imports(CORE / module)
    bad = {m for m in found if m in NETWORK_IMPORTS or m.split(".")[0] in NETWORK_IMPORTS}
    assert not bad, f"{module} must not import {bad}"


def test_only_three_modules_can_touch_a_socket():
    """Exactly three, and each for a stated reason:

    fetcher.py  - retrieval, under the egress allowlist
    remote.py   - the online model backend (new; this is the trade being made)
    ui/app.py   - binds a loopback port for the browser helper, never connects
    """
    importers = sorted(
        path.name
        for path in CORE.rglob("*.py")
        if any(i.split(".")[0] in NETWORK_IMPORTS for i in _imports(path))
    )
    assert importers == ["app.py", "fetcher.py", "remote.py"], importers


def test_the_ui_socket_is_a_bind_not_a_connection():
    """The UI asks the OS for a free port. It must never dial out."""
    source = (CORE / "ui" / "app.py").read_text(encoding="utf-8")
    assert ".bind(" in source
    assert ".connect(" not in source
    assert "urlopen" not in source


def test_remote_module_is_the_only_place_a_model_request_is_built():
    """A URL literal for a model endpoint must not exist anywhere else."""
    offenders = []
    for path in list(CORE.rglob("*.py")) + [ROOT / "agent_core.py"]:
        if path.name == "remote.py":
            continue
        source = path.read_text(encoding="utf-8")
        if re.search(r"chat/completions", source) or "integrate.api.nvidia.com" in source:
            offenders.append(path.name)
    assert not offenders, offenders


# -- the CLI must not claim "online" without a round trip ----------------


def test_explicit_online_with_no_key_exits_before_running_scenarios(tmp_path, monkeypatch):
    """`--backend online` with no key must not print 4/4 green.

    It used to: the scenarios use fixed proposals and never call a model, so a
    green run said nothing about the online path. That is a misleading claim
    about which brain answered, which is the one thing this repo refuses to do.
    """
    import agent_core

    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
    assert agent_core.main(["--backend", "online"]) == 1


def test_explicit_online_with_an_unreachable_provider_exits_nonzero(monkeypatch, capsys):
    """A configured-but-broken online backend is a config error, not a pass."""
    import agent_core
    from core import remote

    monkeypatch.setenv("NVIDIA_API_KEY", FAKE_KEY)

    def refuse(url, headers, body, timeout):
        raise ModelError("model endpoint returned HTTP 401: invalid credentials")

    monkeypatch.setattr(remote, "_urlopen_transport", refuse)
    assert agent_core.main(["--backend", "online"]) == 1
    err = capsys.readouterr().err
    assert "unreachable" in err
    assert FAKE_KEY not in err


def test_offline_with_the_real_tree_and_no_gguf_is_never_a_silent_pass(monkeypatch, capsys):
    """`--backend offline` either uses weights or exits non-zero.

    If a GGUF happens to be present this environment cannot test the exit path,
    so the test asserts what is always true: the outcome is consistent with
    what is on disk, and the message points at the fetch script.
    """
    import agent_core

    weights_present = any((agent_core.ROOT / "models").glob("*.gguf"))
    code = agent_core.main(["--backend", "offline"])
    captured = capsys.readouterr()
    if weights_present:
        assert code in (0, 1)
        assert "llama.cpp" in (captured.out + captured.err)
    else:
        assert code == 1
        assert "no weights" in captured.err
        assert "fetch_model.py" in captured.err


def test_offline_mode_exits_non_zero_when_models_holds_no_gguf(tmp_path, monkeypatch, capsys):
    """The bug a clean clone exposed.

    `not (ROOT / "models").glob("*.gguf")` is False even when models/ is empty,
    because a generator is always truthy. So --backend offline fell through to
    the scripted backend and exited 0 - a green run with no model at all, in
    the one situation the no-weights path exists for.

    The real tree is replaced with an empty directory so this asserts the
    behaviour rather than whatever happens to be on the developer's disk.
    """
    import agent_core

    monkeypatch.setattr(agent_core, "ROOT", tmp_path)
    (tmp_path / "models").mkdir()

    def must_not_run(**_kwargs):
        raise AssertionError("offline mode ran the scenarios with no weights")

    monkeypatch.setattr(agent_core, "run_all", must_not_run)

    assert agent_core.main(["--backend", "offline"]) == 1
    err = capsys.readouterr().err
    assert "no weights" in err
    assert "fetch_model.py" in err
