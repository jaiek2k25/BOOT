"""The endpoint file: how a local browser helper finds the UI.

One implementation, used by both `bootd` and the standalone `serve()` path. It was
duplicated in two places before, which is how the two drifted apart: one wrote
the file directly, the other atomically, and only one set 0600.

The file holds a host, a port, and a bearer token, so it is written 0600 through
a same-directory temp file and an atomic rename. A reader never sees a partially
written token, and a failure mid-write never leaves a truncated one behind.
"""

from __future__ import annotations

import os
from pathlib import Path, PurePath

LOOPBACK = "127.0.0.1"
DEFAULT_MODE = 0o600


class EndpointError(RuntimeError):
    """The endpoint file could not be written safely."""


def render(port: int, token: str, host: str = LOOPBACK) -> str:
    if not isinstance(port, int) or isinstance(port, bool) or not (0 < port < 65536):
        raise EndpointError(f"port {port!r} is not a valid TCP port")
    if not token or any(c in token for c in "\r\n"):
        raise EndpointError("token must be non-empty and must not contain newlines")
    if "\n" in host:
        raise EndpointError("host must not contain newlines")
    return f"{host}\n{port}\n{token}\n"


def write(path: str | Path, port: int, token: str, *, host: str = LOOPBACK) -> None:
    """Atomically write the endpoint file with mode 0600."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = render(port, token, host)

    # Same directory, so the rename stays within one filesystem and is atomic.
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, DEFAULT_MODE)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
        except Exception:
            # fdopen took ownership of fd; close is handled by the context manager.
            raise
        os.replace(tmp, path)
        # Explicit chmod: umask on some systems strips the mode given to open().
        os.chmod(path, DEFAULT_MODE)
    except OSError as exc:
        raise EndpointError(f"could not write {path}: {exc}") from exc
    finally:
        if tmp.exists():
            tmp.unlink()


def read(path: str | Path) -> tuple[str, int, str]:
    """Parse an endpoint file into (host, port, token)."""
    text = PurePath(path).read_text() if hasattr(PurePath(path), "read_text") else Path(path).read_text()
    lines = text.splitlines()
    if len(lines) < 3:
        raise EndpointError(f"{path}: expected 3 lines, found {len(lines)}")
    host, port_s, token = lines[0], lines[1], lines[2]
    try:
        port = int(port_s)
    except ValueError as exc:
        raise EndpointError(f"{path}: port {port_s!r} is not an integer") from exc
    return host, port, token


def remove(path: str | Path) -> bool:
    """Delete the endpoint file. Returns whether it existed."""
    try:
        Path(path).unlink()
        return True
    except FileNotFoundError:
        return False


__all__ = ["DEFAULT_MODE", "EndpointError", "LOOPBACK", "read", "remove", "render", "write"]
