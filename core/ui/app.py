"""Local UI. 127.0.0.1 only, token on every route, no external assets.

Threat model: another process or a web page on the same machine.
  * Bind 127.0.0.1 with a random port; the port and token are written to a
    file readable by the owner only, for the local browser helper to pick up.
  * Require ?token= on every route, including static-ish ones. Comparison is
    constant-time.
  * Require Host to be a loopback name. This kills DNS-rebinding: an attacker's
    domain resolving to 127.0.0.1 arrives with the wrong Host header.
  * No CDN, no fonts.googleapis, no remote scripts. The page is one inline
    document; a test asserts no `http://` or `https://` appears in the HTML.
"""

from __future__ import annotations

import hmac
import html
import secrets

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
LOOPBACK_BIND = "127.0.0.1"


class UIAuthError(RuntimeError):
    pass


def _host_ok(request: Request) -> bool:
    host = request.headers.get("host", "")
    if not host:
        return False
    # Strip the port. IPv6 literals are rejected outright: this UI is IPv4 loopback.
    name = host.rsplit(":", 1)[0] if not host.startswith("[") else host
    return name in ALLOWED_HOSTS


def _token_ok(request: Request, token: str) -> bool:
    supplied = request.query_params.get("token", "")
    if not supplied:
        return False
    return hmac.compare_digest(supplied, token)


PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BOOT</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; margin: 2rem; max-width: 60rem; }}
  h1 {{ font-size: 1.1rem; letter-spacing: .08em; text-transform: uppercase; }}
  fieldset {{ border: 1px solid #888; margin: 1rem 0; padding: 1rem; }}
  legend {{ padding: 0 .4rem; }}
  textarea {{ width: 100%; min-height: 5rem; font-family: inherit; }}
  table {{ border-collapse: collapse; width: 100%; font-size: .85rem; }}
  td, th {{ text-align: left; padding: .25rem .5rem; border-bottom: 1px solid #4444; }}
  .ok {{ color: #1a7f37; }} .bad {{ color: #b42318; }}
  footer {{ margin-top: 2rem; font-size: .75rem; opacity: .7; }}
</style>
</head>
<body>
<h1>BOOT &mdash; offline research appliance</h1>
<p>Backend: <strong>{backend}</strong> &middot; Egress: allowlist only &middot; Binds 127.0.0.1</p>
<p class="{attest_class}">Image attestation: <strong>{attest_text}</strong></p>

<fieldset>
  <legend>Intent</legend>
  <form method="post" action="/task?token={token}">
    <textarea name="intent" placeholder="Summarise the LFP fast-charge findings into notes/"></textarea>
    <div><button type="submit">Propose</button></div>
  </form>
</fieldset>

<fieldset>
  <legend>Recent verdicts (last 8 decisions)</legend>
  {proposals}
</fieldset>

<fieldset>
  <legend>Review queue (quarantine, tier C)</legend>
  {queue}
</fieldset>

<fieldset>
  <legend>Audit (append-only)</legend>
  {audit}
</fieldset>

<footer>Every decision above was made by the executor, not the model. Rejections are shown, not hidden.</footer>
</body>
</html>
"""


def _cell(value) -> str:
    # NULL renders as an em dash, never the literal string "None".
    if value is None or value == "":
        return "<td>&mdash;</td>"
    return f"<td>{html.escape(str(value))}</td>"


def _rows(rows: list[dict], columns: list[str], cls=None) -> str:
    if not rows:
        return "<p><em>empty</em></p>"
    head = "".join(f"<th>{html.escape(c)}</th>" for c in columns)
    body = []
    for row in rows:
        cls_attr = ""
        if cls is not None:
            value = cls(row)
            if value:
                cls_attr = f' class="{value}"'
        cells = "".join(_cell(row.get(c)) for c in columns)
        body.append(f"<tr{cls_attr}>{cells}</tr>")
    return f"<table><tr>{head}</tr>{''.join(body)}</table>"


def free_port(host: str = LOOPBACK_BIND) -> int:
    """Ask the OS for an unused port on loopback."""
    from socket import AF_INET, SOCK_STREAM, socket

    with socket(AF_INET, SOCK_STREAM) as probe:
        probe.bind((host, 0))
        return probe.getsockname()[1]


def create_app(*, token: str, state_provider, attested: bool | None = None) -> FastAPI:
    """Build the app. `state_provider` returns the live Harness, late-bound so
    the UI never owns the keys or the model."""
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def guard(request: Request):
        if not _host_ok(request):
            return PlainTextResponse("bad host", status_code=403)
        if not _token_ok(request, token):
            return PlainTextResponse("bad token", status_code=403)
        return None

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request):
        denied = guard(request)
        if denied:
            return denied
        harness = state_provider()
        from executor import BACKEND

        # Verdicts only: the executor's own strings, which is what an operator
        # needs to see. Full history is in the audit table below.
        proposals_rows = [
            {
                "status": r["status"],
                "path": r["path"] or "",
                "reason": r["reason"],
            }
            for r in harness.memory.audit_rows(limit=20)
            if r["status"] not in ("INGEST", "PROMOTE")
        ][:8]
        audit_rows = harness.memory.audit_rows(limit=50)
        if attested is True:
            attest_text = "verified (Ed25519, payload manifest)"
            attest_class = "ok"
        elif attested is False:
            attest_text = "NOT VERIFIED &mdash; development build, do not trust this audit log"
            attest_class = "bad"
        else:
            attest_text = "unknown"
            attest_class = ""

        page = PAGE.format(
            backend=html.escape(BACKEND),
            attest_text=attest_text,
            attest_class=attest_class,
            token=html.escape(token),
            proposals=_rows(
                proposals_rows,
                ["status", "path", "reason"],
                cls=lambda r: "ok" if r["status"] == "OK" else "bad",
            ),
            queue=_rows(
                harness.memory.review_queue(),
                ["id", "text", "citation", "tier", "ready"],
            ),
            audit=_rows(audit_rows, ["ts", "status", "path", "reason"]),
        )
        return HTMLResponse(page)

    @app.post("/task")
    async def run_task(request: Request):
        denied = guard(request)
        if denied:
            return denied
        form = await request.form()
        intent = str(form.get("intent", "")).strip()
        if not intent:
            return PlainTextResponse("intent required", status_code=400)
        harness = state_provider()
        outcome = harness.run_task(intent)
        return JSONResponse(
            {
                "intent": intent,
                "committed": outcome.committed,
                "verdict": outcome.reason,
                "path": outcome.result.path if outcome.result else None,
                "capability": outcome.capability.cap_id if outcome.capability else None,
            }
        )

    @app.get("/health")
    def health(request: Request):
        denied = guard(request)
        if denied:
            return denied
        return {"ok": True}

    return app


def serve(state_provider=None, port_file: str = "boot-ui.endpoint") -> int:
    """Start the UI on a random loopback port. Returns the port.

    Development entry point. The appliance uses core.daemon, which adds
    attestation; the endpoint file is written by the shared, atomic writer so the
    two paths cannot drift.
    """
    import uvicorn

    from core import endpoint as endpoint_file

    if state_provider is None:
        from core.backends import ScriptedBackend
        from core.harness import build_harness

        harness = build_harness(
            memory_path="boot-memory.db",
            reader_backend=ScriptedBackend({}),
            planner_backend=ScriptedBackend({}),
        )
        state_provider = lambda: harness  # noqa: E731

    port = free_port()
    token = secrets.token_urlsafe(32)
    endpoint_file.write(port_file, port, token)
    app = create_app(token=token, state_provider=state_provider)
    try:
        uvicorn.run(app, host=LOOPBACK_BIND, port=port, log_level="warning")
    finally:
        endpoint_file.remove(port_file)
    return port


if __name__ == "__main__":
    serve()
