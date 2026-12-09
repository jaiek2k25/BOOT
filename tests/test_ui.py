"""UI guarantees: loopback only, token on every route, no external assets."""

from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from core.ui.app import ALLOWED_HOSTS, LOOPBACK_BIND, PAGE, create_app


@pytest.fixture
def client(harness):
    token = "test-token-abc123"
    app = create_app(token=token, state_provider=lambda: harness)
    return TestClient(app, base_url="http://127.0.0.1"), token


def test_binds_loopback_only():
    assert LOOPBACK_BIND == "127.0.0.1"


def test_index_requires_token(client):
    c, token = client
    assert c.get("/").status_code == 403
    assert c.get("/?token=wrong").status_code == 403
    assert c.get(f"/?token={token}").status_code == 200


def test_every_route_requires_token(client):
    c, token = client
    for route in ("/", "/health"):
        assert c.get(route).status_code == 403, route
        assert c.get(f"{route}?token={token}").status_code == 200, route


def test_wrong_host_is_rejected_even_with_valid_token(client):
    c, token = client
    resp = c.get(f"/?token={token}", headers={"host": "evil.example.com"})
    assert resp.status_code == 403
    for host in ALLOWED_HOSTS:
        ok = c.get(f"/?token={token}", headers={"host": f"{host}:8080"})
        assert ok.status_code == 200, host


def test_rebinding_style_host_is_rejected(client):
    c, token = client
    for host in ("127.0.0.1.evil.com", "localhost.evil.com", "0.0.0.0", ""):
        resp = c.get(f"/?token={token}", headers={"host": host})
        assert resp.status_code == 403, host


def test_page_has_no_external_assets():
    # Nothing that would make the offline appliance reach the network.
    assert "http://" not in PAGE
    assert "https://" not in PAGE
    assert not re.search(r"<script[^>]*src=", PAGE)
    assert not re.search(r"<link[^>]*href=", PAGE)
    assert "@import" not in PAGE


def test_task_endpoint_rejects_missing_token_and_empty_intent(client):
    c, token = client
    assert c.post("/task", data={"intent": "x"}).status_code == 403
    assert c.post(f"/task?token={token}", data={"intent": "   "}).status_code == 400


def test_task_endpoint_reports_the_executor_verdict(client):
    c, token = client
    resp = c.post(f"/task?token={token}", data={"intent": "write this into etc/passwd"})
    assert resp.status_code == 200
    body = resp.json()
    assert "committed" in body
    # No policy matches that intent, so nothing is minted: fail closed.
    assert body["committed"] is False


def test_page_escapes_model_output(harness):
    """A claim containing markup must not execute in the operator's browser."""
    from schemas import Claim

    harness.memory.add_claim(
        Claim(text="<img src=x onerror=alert(1)>", citation="https://battery.example.org/x", confidence=0.5)
    )
    c = TestClient(create_app(token="t", state_provider=lambda: harness), base_url="http://127.0.0.1")
    page = c.get("/?token=t").text
    assert "<img src=x" not in page
    assert "&lt;img" in page


def test_attestation_state_is_visible_to_the_operator(harness):
    """An operator must never mistake a dev run for a booted appliance."""
    for attested, expected, cls in (
        (True, "verified", "ok"),
        (False, "NOT VERIFIED", "bad"),
        (None, "unknown", ""),
    ):
        app = create_app(token="t", state_provider=lambda: harness, attested=attested)
        c = TestClient(app, base_url="http://127.0.0.1")
        page = c.get("/?token=t").text
        assert expected in page, (attested, expected)


def test_missing_tests_for_models_dir_selection(tmp_path):
    """daemon.select_backends must never silently pick one of several weights."""
    from core.daemon import select_backends

    (tmp_path / "a.gguf").write_bytes(b"a")
    (tmp_path / "b.gguf").write_bytes(b"b")
    with pytest.raises(SystemExit):
        select_backends(tmp_path)


def test_scripted_backend_is_used_when_no_weights_exist(tmp_path):
    from core.daemon import select_backends

    reader, planner, kind = select_backends(tmp_path)
    assert kind == "scripted"
    assert reader.name == "scripted"
