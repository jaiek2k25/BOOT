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
import os
import secrets
import signal
import socket
import sys
import time
from pathlib import Path

log = logging.getLogger("bootd")

LOOPBACK = "127.0.0.1"

EXIT_OK = 0
EXIT_UNATTESTED = 10
EXIT_CONFIG = 11


def _ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind((LOOPBACK, 0))
        return probe.getsockname()[1]


def write_endpoint(path: Path, port: int, token: str) -> None:
    """Write host/port/token for the local helper. Mode 0600, always."""
    path.parent.mkdir(parents=True, exist_ok=True)
    # Write via a temp file in the same directory, then rename, so a reader never
    # sees a half-written token.
    tmp = path.with_suffix(path.suffix + f".{os.getpid()}.tmp")
    tmp.write_text(f"{LOOPBACK}\n{port}\n{token}\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def check_attestation(payload_root: Path, public_key_path: Path) -> tuple[bool, str]:
    from core import attest

    if not public_key_path.is_file():
        return False, f"public key missing: {public_key_path}"
    try:
        result = attest.verify_image(payload_root, public_key=public_key_path.read_bytes())
    except attest.AttestationError as exc:
        return False, str(exc)
    return result.ok, result.reason


def select_backends(models_dir: Path | None = None):
    """Pick the model backend honestly: real weights if pinned and loadable,
    otherwise the scripted one, and say which on the way out.

    There is no silent fallback to the real model when weights are missing, and
    no silent fallback to scripted when weights are present but fail to load -
    a broken weight is an error the operator must see, not something to route
    around.
    """
    from core.backends import LlamaCppBackend, ModelError, ScriptedBackend
    from core.models import ManifestError, WeightIntegrityError, find_weights

    models_dir = models_dir or Path("models")
    weights = find_weights(models_dir)
    if not weights:
        log.warning("no weights in %s: serving with the scripted backend", models_dir)
        return ScriptedBackend({}), ScriptedBackend({}), "scripted"

    # Exactly one weight is expected for V1. More than one is ambiguous, not a
    # menu: picking one silently is how the wrong model ships.
    if len(weights) > 1:
        log.error("multiple weights found in %s: %s", models_dir, [p.name for p in weights])
        raise SystemExit(EXIT_CONFIG)

    try:
        backend = LlamaCppBackend(str(weights[0]))
    except (ModelError, WeightIntegrityError, ManifestError) as exc:
        log.error("refusing to start with an unusable weight: %s", exc)
        raise SystemExit(EXIT_CONFIG) from exc

    log.info("model backend: llama.cpp (%s)", weights[0].name)
    return backend, backend, "llamacpp"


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

    reader_backend, planner_backend, kind = select_backends(models_dir)
    log.info("reader/planner backend: %s", kind)
    try:
        return build_harness(
            memory_path=memory_path,
            reader_backend=reader_backend,
            planner_backend=planner_backend,
            allowlist=allow,
        )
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
        try:
            endpoint_path.unlink()
        except FileNotFoundError:
            # Already removed, or never written. Expected on a clean shutdown
            # path; recorded rather than swallowed.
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
