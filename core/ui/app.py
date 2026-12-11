"""Local UI. 127.0.0.1 only, token on every route, no external assets.

Threat model: another process or a web page on the same machine.
  * Bind 127.0.0.1 by default, with a random port; the port and token are
    written to a file readable by the owner only, for the local browser helper
    to pick up.
  * `--host 0.0.0.0` exists for exactly one situation: previewing the UI inside
    a container or remote sandbox where the browser is not on this machine. It
    is never implicit, the token is still required, and the Host allowlist
    widens to admit the preview host and nothing else.
  * Require ?token= on every route, including static-ish ones. Comparison is
    constant-time.
  * Require Host to be a loopback name. This kills DNS-rebinding: an attacker's
    domain resolving to 127.0.0.1 arrives with the wrong Host header.
  * No CDN, no fonts.googleapis, no remote scripts. The page is one inline
    document; a test asserts no `http://` or `https://` appears in the HTML.
  * Every POST that changes state is a form post with the token in the query.
    There is no CORS, no JSON preflight route, and no credentials in a cookie.

What the page shows, and why:
  * which brain is running, and whether it is ONLINE. An operator must never
    have to guess whether the document they are reading just left the machine.
  * claims with their tier and corroboration count, so a promotion is a
    decision someone can see rather than a number that changed.
  * the audit log with its chain verdict, so tampering is visible.
  * rejections, in full. A UI that shows only successes hides exactly the
    signal this product exists to produce.
"""

from __future__ import annotations

import hmac
import html
import re
import secrets
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
LOOPBACK_BIND = "127.0.0.1"

#: Set by `--host`, read by the Host guard. Declared here so a test can assert
#: the default is the narrow one.
EXTRA_ALLOWED_HOSTS: set[str] = set()
#: Hostname suffixes to accept, e.g. ".e2b.app" for a preview container where the
#: hostname embeds a port that is not known until the server binds. A suffix is
#: still a bounded allowlist: "e2b.app.evil.com" does not end with ".e2b.app".
EXTRA_ALLOWED_SUFFIXES: set[str] = set()


def set_allowed_hosts(hosts, suffixes=()) -> None:
    """Widen the Host allowlist. Called only by `serve()` with explicit input."""
    EXTRA_ALLOWED_HOSTS.clear()
    EXTRA_ALLOWED_HOSTS.update(h.strip().lower() for h in hosts if h and h.strip())
    EXTRA_ALLOWED_SUFFIXES.clear()
    for suffix in suffixes:
        cleaned = (suffix or "").strip().lower()
        if not cleaned:
            continue
        if not cleaned.startswith("."):
            cleaned = "." + cleaned
        EXTRA_ALLOWED_SUFFIXES.add(cleaned)

#: Verdicts the executor emits for a real commit attempt, as opposed to
#: bookkeeping rows (INGEST / PROMOTE / NO_POLICY / NO_PROPOSAL).
_COMMIT_VERDICTS = {"OK"}


class UIAuthError(RuntimeError):
    pass


#: A Host header is a hostname, optionally with a port. Anything else - a path,
#: a userinfo section, whitespace, brackets - is malformed and refused before
#: any matching happens. Without this, "evil.com/x.e2b.app" ends with ".e2b.app"
#: and passes a suffix test.
_HOST_SHAPE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.\-]*[A-Za-z0-9])?(:[0-9]{1,5})?$")


def _host_ok(request: Request) -> bool:
    host = request.headers.get("host", "")
    if not host or not _HOST_SHAPE.match(host):
        return False
    # Strip the port. IPv6 literals are rejected outright: this UI is IPv4 loopback.
    name = (host.rsplit(":", 1)[0] if not host.startswith("[") else host).lower()
    if name in ALLOWED_HOSTS or name in EXTRA_ALLOWED_HOSTS:
        return True
    return any(name.endswith(suffix) and name != suffix.lstrip(".") for suffix in EXTRA_ALLOWED_SUFFIXES)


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
  :root {{ color-scheme: light dark; --ok: #1a7f37; --bad: #b42318; --warn: #9a6700; }}
  body {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; margin: 2rem auto; max-width: 68rem; padding: 0 1rem; line-height: 1.5; }}
  h1 {{ font-size: 1.1rem; letter-spacing: .08em; text-transform: uppercase; margin-bottom: .25rem; }}
  h2 {{ font-size: .85rem; letter-spacing: .06em; text-transform: uppercase; opacity: .8; }}
  fieldset {{ border: 1px solid #8884; margin: 1.25rem 0; padding: 1rem 1.25rem; }}
  legend {{ padding: 0 .4rem; font-weight: 600; }}
  textarea {{ width: 100%; min-height: 4.5rem; font-family: inherit; box-sizing: border-box; }}
  input[type=url] {{ width: 100%; font-family: inherit; box-sizing: border-box; }}
  button {{ font-family: inherit; padding: .3rem .9rem; cursor: pointer; }}
  table {{ border-collapse: collapse; width: 100%; font-size: .82rem; }}
  td, th {{ text-align: left; padding: .3rem .5rem; border-bottom: 1px solid #8884; vertical-align: top; }}
  th {{ font-weight: 600; opacity: .75; white-space: nowrap; }}
  .ok {{ color: var(--ok); }} .bad {{ color: var(--bad); }} .warn {{ color: var(--warn); }}
  .banner {{ padding: .6rem .9rem; border-left: 4px solid currentColor; margin: 1rem 0; }}
  .banner.online {{ color: var(--warn); }}
  .banner.offline {{ color: var(--ok); }}
  .tag {{ display: inline-block; border: 1px solid currentColor; border-radius: 3px; padding: 0 .3rem; font-size: .75rem; }}
  .muted {{ opacity: .7; }}
  .row {{ display: flex; gap: 2rem; flex-wrap: wrap; }}
  .row > div {{ flex: 1 1 18rem; }}
  code {{ font-size: .8rem; }}
  footer {{ margin-top: 2.5rem; font-size: .75rem; opacity: .7; }}
  /* A read or a proposal takes 20-40 s on CPU with the real model. Without
     this the page simply sits there and looks hung. */
  [aria-busy="true"] {{ opacity: .55; pointer-events: none; }}
  form button:disabled {{ cursor: progress; }}
  #working {{ position: fixed; right: 1rem; bottom: 1rem; background: #111; color: #fff;
             padding: .6rem 1rem; border-radius: 4px; font-size: .8rem;
             display: none; box-shadow: 0 2px 12px #0006; }}
  #working.on {{ display: block; }}
</style>
</head>
<body>
<h1>BOOT &mdash; research appliance</h1>

<div class="banner {privacy_class}">
  <strong>Model: {model_note}</strong><br>
  <span class="muted">{privacy_text}</span>
</div>

<p class="muted">
  Executor: <strong>{backend}</strong> &middot;
  Egress: allowlist only &middot;
  Audit chain: <span class="{chain_class}">{chain_text}</span> &middot;
  Image: <span class="{attest_class}">{attest_text}</span>
</p>

<div id="working" role="status" aria-live="polite"></div>

<div class="row">
  <div>
    <fieldset>
      <legend>Read a paper</legend>
      <form method="post" action="/ingest?token={token}">
        <label class="muted" for="bundled">Bundled with this checkout (works offline)</label>
        <select id="bundled" name="fixture" style="width:100%;font-family:inherit;margin:.3rem 0">
          {fixture_options}
        </select>
        <button type="submit">Read bundled paper &rarr; extract claims</button>
      </form>
      <hr style="border:none;border-top:1px solid #8884;margin:1rem 0">
      <form method="post" action="/ingest?token={token}">
        <label class="muted" for="paper">A PDF in papers/ on this machine</label>
        <input id="paper" type="text" name="paper" placeholder="lfp-fast-charge"
               style="width:100%;font-family:inherit;box-sizing:border-box">
        <div class="muted" style="margin:.4rem 0">
          Looks in <code>papers/</code> for that name. Text is extracted in memory;
          the file is not copied, and nothing is sent anywhere.
        </div>
        <button type="submit">Read local PDF &rarr; extract claims</button>
      </form>
      <hr style="border:none;border-top:1px solid #8884;margin:1rem 0">
      <form method="post" action="/ingest?token={token}">
        <label class="muted" for="url">Fetch from the open web (needs network + allowlisted host)</label>
        <input id="url" type="url" name="url" placeholder="paste a source URL from the pack allowlist">
        <div class="muted" style="margin:.4rem 0">
          Only hosts on the pack's source allowlist are fetched. Text is read in
          memory and never written to disk; only claims are stored.
        </div>
        <button type="submit">Fetch &amp; extract claims</button>
      </form>
    </fieldset>
  </div>
  <div>
    <fieldset>
      <legend>Ask for a note</legend>
      <form method="post" action="/task?token={token}">
        <textarea name="intent" placeholder="Write the LFP fast-charge findings into notes/"></textarea>
        <button type="submit">Propose &rarr; executor decides</button>
      </form>
    </fieldset>
  </div>
</div>

<fieldset>
  <legend>Claims ({claim_count})</legend>
  <p class="muted">
    Everything enters at tier C, quarantined. A claim moves up only when an
    independent source corroborates it &mdash; {corroboration} corroborators required.
    The model never promotes anything; it cannot reach this table.
  </p>
  <form method="post" action="/review?token={token}&amp;action=promote-all" style="margin:.6rem 0">
    <button type="submit"{promote_disabled}>Promote every corroborated claim</button>
    <span class="muted">{promote_hint}</span>
  </form>
  {claims}
  {promoted}
</fieldset>

<script>
// Say what is happening, and say it once. A model call is the only slow thing
// here; the executor is instant, so the wording differs by form.
const WORKING = {{
  "/ingest": "Reading the paper and extracting claims\u2026",
  "/task": "Model is proposing; the executor will decide\u2026",
  "/review": "Promoting corroborated claims\u2026",
}};
const badge = document.getElementById("working");
for (const form of document.querySelectorAll("form[method=post]")) {{
  form.addEventListener("submit", () => {{
    const action = form.getAttribute("action") || "";
    const key = Object.keys(WORKING).find((k) => action.startsWith(k));
    badge.textContent = key ? WORKING[key] : "Working\u2026";
    badge.classList.add("on");
    form.setAttribute("aria-busy", "true");
    const button = form.querySelector("button");
    if (button) {{ button.disabled = true; button.dataset.was = button.textContent; button.textContent = "working\u2026"; }}
  }});
}}
</script>

<fieldset>
  <legend>Recent decisions (last 10)</legend>
  <p class="muted">Every row is the executor's verdict, including refusals.</p>
  {proposals}
</fieldset>

<fieldset>
  <legend>Audit log (append-only, newest first)</legend>
  {audit}
</fieldset>

<footer>
  Every decision above was made by the executor, not the model. Rejections are
  shown, not hidden. This page loads no external resources.
</footer>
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


def _privacy(harness) -> tuple[str, str, str]:
    """(class, headline, detail) for the model banner."""
    online = bool(getattr(harness, "online", False))
    note = getattr(harness, "model_note", "scripted")
    if online:
        return (
            "online",
            note,
            "Source text from every document you read is sent to the model provider. "
            "Keys and the write path never leave this machine; the documents do.",
        )
    if getattr(harness, "model_kind", "scripted") == "scripted":
        return (
            "offline",
            note,
            "No model weights and no key: this is a deterministic replay. Nothing leaves "
            "this machine, including your source text.",
        )
    return (
        "offline",
        note,
        "Local weights, no network. Nothing leaves this machine, including your source text.",
    )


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

        def verdict_class(row: dict) -> str:
            return "ok" if row["status"] in _COMMIT_VERDICTS else "bad"

        # Verdicts only: the executor's own strings, which is what an operator
        # needs to see. Full history is in the audit table below.
        proposals_rows = [
            {"status": r["status"], "path": r["path"] or "", "reason": r["reason"]}
            for r in harness.memory.audit_rows(limit=30)
            if r["status"] not in ("INGEST", "PROMOTE")
        ][:10]

        queue = harness.memory.review_queue()
        # Quarantine only. A promoted claim leaves this view, and before this the
        # row simply vanished when an operator pressed Promote - which reads as
        # data loss rather than progress. Show the whole ladder so a promotion is
        # visibly a move, not a disappearance.
        # A model that answers 1.0 for every claim is not estimating anything.
        # Showing "1.00" in a column reads as certainty; "n/a" is the truth.
        confidences = {round(float(c["confidence"]), 3) for c in queue}
        flat_confidence = len(queue) > 1 and len(confidences) == 1

        claim_rows = [
            {
                "id": c["id"],
                "tier": c["tier"],
                "confidence": "n/a" if flat_confidence else f"{c['confidence']:.2f}",
                "claim": c["text"],
                "source": c["citation"],
                "corroborators": len(c["corroborators"]),
                "status": "ready to promote" if c["ready"] else "needs corroboration",
            }
            for c in queue
        ]
        promoted_rows = [
            {
                "id": sc.id,
                "tier": sc.claim.tier,
                "source": sc.claim.citation,
                "claim": sc.claim.text,
            }
            for tier in ("A", "B")
            for sc in harness.memory.tier(tier)
        ]
        promoted_rows.reverse()

        chain_ok = harness.memory.audit_chain_ok()
        if attested is True:
            attest_text, attest_class = "verified (Ed25519)", "ok"
        elif attested is False:
            attest_text, attest_class = "NOT VERIFIED &mdash; development build", "bad"
        else:
            attest_text, attest_class = "unknown", ""

        from core import local_sources
        from core.memory import CORROBORATION_REQUIRED

        fixture_options = "".join(
            f'<option value="{html.escape(n)}">{html.escape(n)}</option>'
            for n in local_sources.names()
        )

        page = PAGE.format(
            backend=html.escape(BACKEND),
            model_note=html.escape(getattr(harness, "model_note", "scripted")),
            privacy_class=_privacy(harness)[0],
            privacy_text=html.escape(_privacy(harness)[2]),
            chain_class="ok" if chain_ok else "bad",
            chain_text="intact" if chain_ok else "BROKEN &mdash; do not trust this log",
            attest_text=attest_text,
            attest_class=attest_class,
            token=html.escape(token),
            corroboration=CORROBORATION_REQUIRED,
            fixture_options=fixture_options,
            promote_disabled="" if any(c["ready"] for c in queue) else " disabled",
            promote_hint=(
                f"{sum(1 for c in queue if c['ready'])} ready"
                if any(c["ready"] for c in queue)
                else "nothing has enough independent corroborators yet"
            ),
            claim_count=len(queue),
            claims=_rows(claim_rows, ["id", "tier", "confidence", "claim", "source", "corroborators", "status"]),
            promoted=(
                "<h3 class=\"muted\">Promoted out of quarantine</h3>"
                + _rows(promoted_rows, ["id", "tier", "claim", "source"], cls=lambda r: "ok")
                if promoted_rows
                else ""
            ),
            proposals=_rows(proposals_rows, ["status", "path", "reason"], cls=verdict_class),
            audit=_rows(harness.memory.audit_rows(limit=40), ["ts", "status", "path", "reason", "seq_hash"]),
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

    @app.post("/ingest")
    async def ingest(request: Request):
        denied = guard(request)
        if denied:
            return denied
        form = await request.form()
        url = str(form.get("url", "")).strip()
        fixture = str(form.get("fixture", "")).strip()
        paper = str(form.get("paper", "")).strip()
        if fixture:
            # A name, not a URL: core.local_sources maps it to a bundled file.
            from core.local_sources import SCHEME

            url = f"{SCHEME}{fixture}"
        elif paper:
            # A PDF already in papers/. Same containment rules as a fixture.
            from core.local_sources import PAPER_SCHEME

            url = f"{PAPER_SCHEME}{paper}"
        if not url:
            return PlainTextResponse("url or fixture required", status_code=400)
        harness = state_provider()
        from core.fetcher import FetchError

        try:
            claims = harness.ingest(url)
        except FetchError as exc:
            # Refused by the allowlist or the transport. Reported, not hidden.
            return JSONResponse({"url": url, "error": str(exc), "claims": []}, status_code=400)
        return JSONResponse(
            {
                "url": url,
                "claims": [
                    {"text": c.text, "citation": c.citation, "confidence": c.confidence, "tier": c.tier}
                    for c in claims
                ],
            }
        )

    @app.post("/review")
    def review(request: Request, action: str = "", claim_id: int = 0):
        denied = guard(request)
        if denied:
            return denied
        harness = state_provider()
        if action == "promote-all":
            return JSONResponse({"promoted": harness.review_and_promote()})
        if action != "promote":
            return PlainTextResponse("unknown action", status_code=400)
        try:
            new_tier = harness.memory.promote(claim_id)
        except Exception as exc:  # noqa: BLE001 - the reason is the product here
            return JSONResponse({"id": claim_id, "error": str(exc)}, status_code=409)
        harness.memory.append_audit(
            status="PROMOTE", reason=f"claim {claim_id} -> {new_tier} (operator review)"
        )
        return JSONResponse({"id": claim_id, "tier": new_tier})

    @app.get("/health")
    def health(request: Request):
        denied = guard(request)
        if denied:
            return denied
        return {"ok": True}

    return app


def serve(
    state_provider=None,
    port_file: str | None = None,
    *,
    mode: str = "auto",
    host: str = LOOPBACK_BIND,
    extra_hosts=None,
    extra_host_suffixes=None,
) -> int:
    """Start the UI on a random loopback port. Returns the port.

    Development entry point. The appliance uses core.daemon, which adds
    attestation; the endpoint file is written by the shared, atomic writer so the
    two paths cannot drift.
    """
    import uvicorn

    from core import endpoint as endpoint_file
    from core.harness import build_harness
    from core.runtime import default_allowlist, select_backends

    # Resolve every on-disk path against the install directory, not the
    # directory the user happened to be standing in. `boot --ui` from /tmp used
    # to create /tmp/boot-memory.db and /tmp/notes - data scattered wherever the
    # shell was, impossible to back up and impossible to find again.
    root = Path(__file__).resolve().parent.parent.parent
    if port_file is None:
        port_file = str(root / "boot-ui.endpoint")

    if state_provider is None:
        selection = select_backends(root / "models", mode=mode)
        # Without an allowlist the "read a paper" path raises before it even
        # looks at the URL. The UI is useless without one, and the pack's
        # source tiers are the natural default.
        allowlist = default_allowlist()
        harness = build_harness(
            memory_path=str(root / "boot-memory.db"),
            data_root=str(root),
            reader_backend=selection.reader,
            planner_backend=selection.planner,
            allowlist=allowlist,
        )
        harness.model_note = selection.note
        harness.model_kind = selection.kind
        harness.online = selection.is_online
        state_provider = lambda: harness  # noqa: E731

    if host != LOOPBACK_BIND and not extra_hosts and not extra_host_suffixes:
        raise SystemExit(
            f"refusing to bind {host} without an explicit Host allowlist.\n"
            "  This is the DNS-rebinding guard: pass --allow-host <name> (or\n"
            "  --allow-host-suffix <domain>) for each name the browser will use,\n"
            "  or leave --host at 127.0.0.1."
        )
    set_allowed_hosts(extra_hosts or [], extra_host_suffixes or [])

    port = free_port(host)
    token = secrets.token_urlsafe(32)
    endpoint_file.write(port_file, port, token, host=LOOPBACK_BIND if host == LOOPBACK_BIND else host)
    app = create_app(token=token, state_provider=state_provider)
    try:
        uvicorn.run(app, host=host, port=port, log_level="warning")
    finally:
        endpoint_file.remove(port_file)
    return port


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="BOOT local UI")
    parser.add_argument(
        "--mode",
        choices=("auto", "scripted", "offline", "online"),
        default="auto",
        help="which brain to serve with (see agent_core.py --help)",
    )
    parser.add_argument("--endpoint", default="boot-ui.endpoint")
    parser.add_argument(
        "--host",
        default=LOOPBACK_BIND,
        help="interface to bind. 0.0.0.0 requires --allow-host (preview containers only)",
    )
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        help="extra Host header to accept; repeatable. Only with --host.",
    )
    parser.add_argument(
        "--allow-host-suffix",
        action="append",
        default=[],
        help="accept any Host ending in this domain, e.g. e2b.app; repeatable.",
    )
    args = parser.parse_args()
    serve(
        port_file=args.endpoint,
        mode=args.mode,
        host=args.host,
        extra_hosts=args.allow_host,
        extra_host_suffixes=args.allow_host_suffix,
    )
