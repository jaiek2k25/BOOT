"""bootd: the appliance's only long-running process.

A supervisor, not a second brain. Its whole job:
  1. refuse to start if the payload is not attested
  2. pick a random loopback port and a fresh token
  3. write the endpoint file 0600 for the local helper
  4. run the UI, and exit (letting init respawn it) if it dies
  5. never expose a shell, never bind a non-loopback address

Deliberately absent: privilege dropping via setuid, cgroup limits, and watchdog
integration. Those belong to the image (init, systemd, or a supervisor), not to
Python running as an unprivileged user. Doing them here would be theatre.
"""

from __future__ import annotations

import argparse
import logging
import secrets
import signal
import sys
from pathlib import Path

log = logging.getLogger("bootd")

LOOPBACK = "127.0.0.1"

EXIT_OK = 0
EXIT_UNATTESTED = 10
EXIT_CONFIG = 11


def _ephemeral_port() -> int:
    """Ask the OS for an unused loopback port."""
    from core.ui.app import free_port

    return free_port(LOOPBACK)


def write_endpoint(path: Path, port: int, token: str) -> None:
    """Write host/port/token for the local helper. Mode 0600, always.

    Thin alias for the shared writer in core.endpoint, kept because tests and
    callers reference this name.
    """
    from core import endpoint as endpoint_file

    endpoint_file.write(path, port, token, host=LOOPBACK)


def check_attestation(payload_root: Path, public_key_path: Path) -> tuple[bool, str]:
    from core import attest

    if not public_key_path.is_file():
        return False, f"public key missing: {public_key_path}"
    try:
        result = attest.verify_image(payload_root, public_key=public_key_path.read_bytes())
    except attest.AttestationError as exc:
        return False, str(exc)
    return result.ok, result.reason


#: The install root, derived from this file rather than the working directory.
#: `boot` must work when started from anywhere, so no default path may be relative.
ROOT = Path(__file__).resolve().parent.parent


def select_selection(models_dir: Path | None = None):
    """The full Selection, so callers keep the label as well as the backends."""
    from core.runtime import select_backends as resolve

    selection = resolve(models_dir or ROOT / "models", mode="auto")
    if selection.kind == "scripted":
        log.warning("serving with the scripted backend: %s", selection.note)
    else:
        log.info("model backend: %s", selection.note)
    return selection


def select_backends(models_dir: Path | None = None):
    """Pick the model backend honestly and say which one on the way out.

    Thin tuple-returning view for callers that only want the backends. Delegates
    to core.runtime so the daemon, the CLI and the UI cannot disagree about
    which brain is running. There is no silent fallback: a broken weight or a
    key that is set but unusable is an error the operator sees.
    """
    selection = select_selection(models_dir)
    return selection.reader, selection.planner, selection.kind


def build_state(
    allowlist_path: Path | None = None,
    memory_path: str = "boot-memory.db",
    models_dir: Path | None = None,
):
    """Construct the harness the UI will serve."""
    from core.backends import ModelError
    from core.fetcher import Allowlist
    from core.harness import build_harness
    from core.sources import load_sources

    # The memory database lives on the encrypted volume. On a fresh appliance its
    # directory does not exist yet, and sqlite refuses to create it: without this
    # the daemon dies on first boot with "unable to open database file".
    memory_parent = Path(memory_path).parent
    if str(memory_path) != ":memory:" and not memory_parent.exists():
        memory_parent.mkdir(parents=True, exist_ok=True)
        log.info("created memory directory %s", memory_parent)

    if allowlist_path is not None:
        allow = Allowlist.from_source_tiers(load_sources(allowlist_path))
    else:
        allow = None

    selection = select_selection(models_dir)
    log.info("reader/planner backend: %s (%s)", selection.kind, selection.note)
    try:
        harness = build_harness(
            memory_path=memory_path,
            reader_backend=selection.reader,
            planner_backend=selection.planner,
            allowlist=allow,
        )
        # The UI banner reads these. Without them the appliance would tell an
        # operator "scripted" while a real model answered, or worse, hide that
        # documents were leaving the machine.
        harness.model_note = selection.note
        harness.model_kind = selection.kind
        harness.online = selection.is_online
        return harness
    except ModelError as exc:  # pragma: no cover - build_harness does not raise this today
        log.error("could not build harness: %s", exc)
        raise


def serve(
    *,
    payload_root: Path,
    public_key: Path | None,
    endpoint_path: Path,
    allowlist_path: Path | None = None,
    memory_path: str = "boot-memory.db",
    models_dir: Path | None = None,
    skip_attestation: bool = False,
    host: str = LOOPBACK,
) -> int:
    from core.ui.app import create_app

    if not skip_attestation:
        if public_key is None:
            log.error("no public key configured; refusing to start")
            return EXIT_CONFIG
        ok, reason = check_attestation(payload_root, public_key)
        if not ok:
            log.error("REFUSING TO START: %s", reason)
            return EXIT_UNATTESTED
        log.info("payload attested")
    attested = not skip_attestation

    harness = build_state(allowlist_path, memory_path, models_dir)
    port = _ephemeral_port()
    token = secrets.token_urlsafe(32)
    write_endpoint(endpoint_path, port, token)
    log.info("endpoint file %s (0600), port %d", endpoint_path, port)

    app = create_app(
        token=token,
        state_provider=lambda: harness,
        attested=attested,
    )

    import uvicorn

    config = uvicorn.Config(app, host=host, port=port, log_level="warning", access_log=False)
    server = uvicorn.Server(config)

    def _stop(signum, frame):  # noqa: ARG001
        log.info("signal %d received, shutting down", signum)
        server.should_exit = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    try:
        server.run()
    finally:
        from core import endpoint as endpoint_file

        if endpoint_file.remove(endpoint_path):
            log.info("removed endpoint file %s", endpoint_path)
        else:
            log.info("endpoint file %s already absent at shutdown", endpoint_path)
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="BOOT daemon")
    parser.add_argument("--payload-root", type=Path, default=Path("/opt/boot"))
    parser.add_argument("--public-key", type=Path, default=None)
    parser.add_argument("--endpoint", type=Path, default=Path("/run/boot/endpoint"))
    parser.add_argument("--allowlist", type=Path, default=None)
    parser.add_argument("--memory", default="/var/lib/boot/memory.db")
    parser.add_argument("--models", type=Path, default=None,
                        help="directory holding the pinned GGUF (default: models/)")
    parser.add_argument("--log-level", default="info")
    # Only for the development harness. The real appliance never passes this.
    parser.add_argument("--skip-attestation", action="store_true",
                        help="DEV ONLY: start without verifying the payload")
    parser.add_argument("--host", default=LOOPBACK,
                        help="bind address; the appliance uses 127.0.0.1")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=args.log_level.upper(),
        format="bootd: %(levelname)s %(message)s",
        stream=sys.stderr,
    )
    if args.skip_attestation:
        log.warning("attestation SKIPPED: this build is for development only")
    if args.host != LOOPBACK:
        log.warning("binding %s, not loopback: this is not a production configuration", args.host)

    return serve(
        payload_root=args.payload_root,
        public_key=args.public_key,
        endpoint_path=args.endpoint,
        allowlist_path=args.allowlist,
        memory_path=args.memory,
        models_dir=args.models,
        skip_attestation=args.skip_attestation,
        host=args.host,
    )


if __name__ == "__main__":
    raise SystemExit(main())
