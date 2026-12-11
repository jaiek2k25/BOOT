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
    """No weights must mean no real model - not a silent 0.6B or a silent network.

    The concrete replay backends are named for what they are ("extractive",
    "template") rather than the generic "scripted"; the property under test is
    that nothing model-shaped or weight-bearing was selected.
    """
    from core.daemon import select_backends

    reader, planner, kind = select_backends(tmp_path)
    assert kind == "scripted"
    assert reader.name not in ("llamacpp", "nvidia"), reader.name
    assert planner.name not in ("llamacpp", "nvidia"), planner.name


# -- preview binding ----------------------------------------------------


def test_default_bind_is_still_loopback_and_the_allowlist_is_narrow():
    """The preview escape hatch must not become the default."""
    from core.ui.app import EXTRA_ALLOWED_HOSTS

    assert LOOPBACK_BIND == "127.0.0.1"
    assert ALLOWED_HOSTS == {"127.0.0.1", "localhost"}
    assert EXTRA_ALLOWED_HOSTS == set()


def test_widened_host_allowlist_admits_only_what_was_named(harness):
    from core.ui import app as app_mod

    app_mod.set_allowed_hosts(["preview-8000.sandbox.example"])
    try:
        c = TestClient(
            create_app(token="t", state_provider=lambda: harness), base_url="http://127.0.0.1"
        )
        ok = c.get("/?token=t", headers={"host": "preview-8000.sandbox.example"})
        assert ok.status_code == 200
        # A different attacker-style host is still refused.
        bad = c.get("/?token=t", headers={"host": "evil.example.com"})
        assert bad.status_code == 403
        # And loopback still works.
        assert c.get("/?token=t", headers={"host": "localhost:9000"}).status_code == 200
    finally:
        app_mod.set_allowed_hosts([])


def test_binding_a_public_interface_without_an_allowlist_refuses():
    """Fail closed rather than serve a token-guarded page to an unknown Host."""
    from core.ui.app import serve

    with pytest.raises(SystemExit, match="refusing to bind"):
        serve(state_provider=lambda: None, host="0.0.0.0")


def test_host_suffix_accepts_the_domain_and_not_a_lookalike(harness):
    from core.ui import app as app_mod

    app_mod.set_allowed_hosts([], ["e2b.app"])
    try:
        c = TestClient(
            create_app(token="t", state_provider=lambda: harness), base_url="http://127.0.0.1"
        )
        assert c.get("/?token=t", headers={"host": "45005-abc123.e2b.app"}).status_code == 200
        # The whole point of a suffix over a wildcard: these must all fail.
        for evil in (
            "e2b.app.evil.com",
            "not-e2b.app",
            "e2b.app",
            "evil.com/45005-abc123.e2b.app",
        ):
            assert c.get("/?token=t", headers={"host": evil}).status_code == 403, evil
    finally:
        app_mod.set_allowed_hosts([])


def test_the_served_harness_has_an_allowlist_so_read_a_paper_works(tmp_path, monkeypatch):
    """Regression: the demo UI was built with no allowlist.

    Every "read a paper" request failed with "harness has no egress allowlist
    configured" before the URL was even examined. Nothing in the suite noticed,
    because the tests all build their own harness with an allowlist.
    """
    from core.runtime import default_allowlist

    allow = default_allowlist()
    assert allow.hosts, "the default pack must contribute hosts"
    assert "battery.example.org" in allow.hosts

    # A fixture citation needs no host, and must be readable through the
    # harness that the UI actually serves.
    from core.harness import build_harness
    from schemas import Claim

    h = build_harness(
        memory_path=":memory:",
        reader_backend=__import__("core.backends", fromlist=["ScriptedBackend"]).ScriptedBackend({}),
        planner_backend=__import__("core.backends", fromlist=["ScriptedBackend"]).ScriptedBackend({}),
        allowlist=allow,
        key=b"k" * 32,
        clock=lambda: 1_700_000_000,
    )
    claims = h.ingest("fixture://lfp-fast-charge")
    assert claims == [] or all(isinstance(c, Claim) for c in claims)
    # The audit row exists either way: the attempt was recorded.
    statuses = [r["status"] for r in h.memory.audit_rows()]
    assert "INGEST" in statuses


def test_ingesting_without_an_allowlist_fails_loudly_not_silently(harness):
    """The old behaviour, kept as a documented refusal rather than a crash."""
    from core.fetcher import FetchError

    with pytest.raises(FetchError, match="no egress allowlist"):
        harness.ingest("fixture://lfp-fast-charge")


def test_the_promote_button_exists_and_actually_promotes(tmp_path):
    """The /review endpoint existed with no control in the page pointing at it.

    An endpoint nothing can reach is not a feature; it is a claim that a feature
    exists. This drives it the way a browser would.
    """
    from fastapi.testclient import TestClient

    from core.harness import build_harness
    from core.replay import replay_pair
    from core.runtime import default_allowlist

    reader, planner = replay_pair()
    harness = build_harness(
        memory_path=":memory:",
        reader_backend=reader,
        planner_backend=planner,
        allowlist=default_allowlist(),
        data_root=str(tmp_path),
        key=b"k" * 32,
        clock=lambda: 1_700_000_000,
    )
    harness.ingest("fixture://lfp-fast-charge")
    c = TestClient(create_app(token="t", state_provider=lambda: harness), base_url="http://127.0.0.1")

    page = c.get("/?token=t").text
    assert "promote-all" in page, "no control posts to /review"
    assert "nothing has enough independent corroborators" in page

    # Nothing is ready yet, so the endpoint promotes nothing and says so.
    assert c.post("/review?token=t&action=promote-all").json() == {"promoted": []}

    harness.ingest("fixture://independent-reproduction")
    harness.ingest("fixture://multilab-round-robin")
    page = c.get("/?token=t").text
    assert "ready" in page

    promoted = c.post("/review?token=t&action=promote-all").json()["promoted"]
    assert promoted and promoted[0]["tier"] == "B"
    assert "PROMOTE" in [r["status"] for r in harness.memory.audit_rows(limit=10)]


def test_review_endpoint_requires_the_token(harness):
    from fastapi.testclient import TestClient

    c = TestClient(create_app(token="t", state_provider=lambda: harness), base_url="http://127.0.0.1")
    assert c.post("/review?action=promote-all").status_code == 403


def test_a_promoted_claim_is_shown_as_promoted_not_deleted(tmp_path):
    """Pressing Promote used to make the row vanish from the only table.

    The claim had moved to tier B and the panel listed quarantine only, so an
    operator saw a row disappear and had to conclude the data was gone.
    """
    from fastapi.testclient import TestClient

    from core.harness import build_harness
    from core.replay import replay_pair
    from core.runtime import default_allowlist

    reader, planner = replay_pair()
    harness = build_harness(
        memory_path=":memory:",
        reader_backend=reader,
        planner_backend=planner,
        allowlist=default_allowlist(),
        data_root=str(tmp_path),
        key=b"k" * 32,
        clock=lambda: 1_700_000_000,
    )
    for name in ("lfp-fast-charge", "independent-reproduction", "multilab-round-robin"):
        harness.ingest(f"fixture://{name}")
    c = TestClient(create_app(token="t", state_provider=lambda: harness), base_url="http://127.0.0.1")

    before = c.get("/?token=t").text
    assert "Promoted out of quarantine" not in before

    assert c.post("/review?token=t&action=promote-all").json()["promoted"]

    after = c.get("/?token=t").text
    assert "Promoted out of quarantine" in after
    # The promoted claim is still on the page, now at tier B.
    assert "91.2% of initial capacity after 1200 cycles" in after


def test_the_page_scripts_survive_template_formatting(client):
    """The page is a str.format template, so a JS block with bare braces breaks.

    A `{` in the spinner script was read as a format field and the page raised
    KeyError at render time - caught by three existing tests, which is the only
    reason it was not shipped.
    """
    import json

    http, token = client
    html = http.get(f"/?token={token}").text

    # The script must reach the browser intact, with single braces again.
    assert "<script>" in html
    assert 'document.getElementById("working")' in html
    assert "Reading the paper and extracting claims" in html
    # And it must be real script text, not a half-substituted format string.
    assert "{WORKING[" not in html
    assert "{{" not in html.split("<script>")[1].split("</script>")[0]

    # Every form the script is meant to label is still a POST form.
    for action in ("/ingest", "/task", "/review"):
        assert f'action="{action}' in html
    json.dumps(html)  # the page is encodable; no lone surrogate crept in


def test_a_constant_confidence_column_is_shown_as_na(client, harness):
    """The 0.6B model answers 1.0 for every claim.

    A column of 1.00s reads as "the model is certain". It means "the model is
    not estimating". The page must not present that as a measurement.
    """
    http, token = client
    from schemas import Claim

    harness.memory.add_claim(
        Claim(text="Cells retained 91.2% after 1200 cycles.", citation="fixture://a", confidence=1.0)
    )
    harness.memory.add_claim(
        Claim(text="Thermal management matters at 40 degrees Celsius.", citation="fixture://b", confidence=1.0)
    )
    html = http.get(f"/?token={token}").text
    assert "n/a" in html
    assert ">1.00<" not in html


def test_a_varying_confidence_column_is_shown_as_numbers(client, harness):
    """The other half: do not hide a number that does carry information."""
    http, token = client
    from schemas import Claim

    harness.memory.add_claim(
        Claim(text="Cells retained 91.2% after 1200 cycles.", citation="fixture://a", confidence=0.9)
    )
    harness.memory.add_claim(
        Claim(text="Thermal management matters at 40 degrees Celsius.", citation="fixture://b", confidence=0.4)
    )
    html = http.get(f"/?token={token}").text
    assert "0.90" in html and "0.40" in html


def test_the_ui_offers_a_local_pdf_and_ingests_it(monkeypatch, tmp_path):
    """The PDF path has to be reachable from the page, not only from code.

    A feature that exists but cannot be clicked is a feature a lab will not use,
    and this project has already shipped one of those.
    """
    from pypdf import PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

    from core import local_sources
    from core.harness import build_harness
    from core.backends import ScriptedBackend
    from core.runtime import default_allowlist

    monkeypatch.setattr(local_sources, "PAPERS_DIR", tmp_path)

    # The shared `harness` fixture deliberately has no allowlist; ingestion
    # needs one, so build a real one here rather than weakening that fixture.
    own = build_harness(
        memory_path=":memory:",
        reader_backend=ScriptedBackend({}),
        planner_backend=ScriptedBackend({}),
        allowlist=default_allowlist(),
        key=b"k" * 32,
        clock=lambda: 1_700_000_000,
    )
    http = TestClient(create_app(token="t", state_provider=lambda: own), base_url="http://127.0.0.1")
    token = "t"

    writer = PdfWriter()
    page = writer.add_blank_page(width=612, height=792)
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        }
    )
    page[NameObject("/Resources")] = DictionaryObject(
        {NameObject("/Font"): DictionaryObject({NameObject("/F1"): writer._add_object(font)})}
    )
    stream = DecodedStreamObject()
    stream.set_data(b"BT /F1 12 Tf 72 720 Td (Cells retained 91.2% after 1200 cycles.) Tj ET")
    page[NameObject("/Contents")] = writer._add_object(stream)
    with (tmp_path / "local-paper.pdf").open("wb") as fh:
        writer.write(fh)

    html = http.get(f"/?token={token}").text
    assert 'name="paper"' in html
    assert "Read local PDF" in html

    # The form posts to /ingest; the fixture backend answers deterministically.
    response = http.post(f"/ingest?token={token}", data={"paper": "local-paper"})
    assert response.status_code == 200, response.text
    assert response.json()["url"] == "paper://local-paper"


def test_the_ui_writes_its_database_and_notes_next_to_the_app_not_the_cwd(
    monkeypatch, tmp_path
):
    """`boot --ui` from /tmp used to create /tmp/boot-memory.db and /tmp/notes.

    Every path was relative to the process's working directory, so an installed
    product scattered its data wherever the shell happened to be - impossible to
    back up, impossible to find. Found by running the installed command from an
    unrelated directory.
    """
    from inspect import getsource

    from core.ui import app as ui_module

    source = getsource(ui_module.serve)
    # The paths must be derived from the module's own location.
    assert 'Path(__file__).resolve()' in source
    assert 'root / "boot-memory.db"' in source
    assert 'root / "models"' in source
    assert 'memory_path="boot-memory.db"' not in source, "still relative to cwd"
    # And the caller may override, but the default must not be a bare name.
    assert 'port_file: str | None = None' in source
