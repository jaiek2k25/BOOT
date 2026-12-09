"""Online model backend: NVIDIA NIM, reached over HTTPS.

This module is the ONE place in the codebase, besides core/fetcher.py, that is
allowed to open a network connection. That is a deliberate, tested exception
to the "no network near the model" rule, and it is worth being precise about
what changed and what did not:

  * Reader and Planner still hold no sockets, no keys, no URLs. They call
    `backend.complete(system, user)`. Offline that backend is a local GGUF;
    online it is this file. The reader/planner modules are unchanged and their
    no-network import test still passes.
  * The egress allowlist still governs retrieval: the fetcher decides which
    documents may be read. This module only carries text to a model.
  * No write path is affected. The Executor still commits, still verifies, and
    still never sees a model. Chat text can never mint authority.

The honest cost, which the UI states out loud: in online mode the source text
of the documents being read is sent to NVIDIA. Offline mode sends nothing.
That is the trade, and the operator picks it explicitly.

Guarantees this file keeps regardless of mode:
  * The API key never appears in a log line or an exception message.
  * A non-HTTPS base URL is refused, except plain HTTP on loopback, which is
    what a self-hosted NIM container serves and what never leaves the machine.
  * Every failure is a ModelError: callers degrade to "no output", never to a
    looser contract.
"""

from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.request
from typing import Callable
from urllib.parse import urlsplit

from core.backends import ModelError

log = logging.getLogger("boot.remote")

NVIDIA_BASE_URL = "https://integrate.api.nvidia.com/v1"
NVIDIA_DEFAULT_MODEL = "meta/llama-3.3-70b-instruct"
API_KEY_ENV = "NVIDIA_API_KEY"
MODEL_ENV = "NVIDIA_MODEL"
BASE_URL_ENV = "NVIDIA_BASE_URL"

DEFAULT_TIMEOUT_SECONDS = 120

# NVIDIA keys are shaped like nvapi-<random>. Redaction is pattern-based as well
# as value-based, so a key pasted into a URL or an error body is still caught.
_KEY_PATTERN = re.compile(r"nvapi-[A-Za-z0-9_\-]{4,}")

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def redact(text: str, *secrets: str) -> str:
    """Remove anything that looks like a credential from text bound for a log."""
    out = str(text)
    for secret in secrets:
        if secret:
            out = out.replace(secret, "[redacted]")
    return _KEY_PATTERN.sub("[redacted]", out)


def _check_url(url: str) -> str:
    """Refuse anything that would put the key on the wire in the clear."""
    parts = urlsplit(url)
    if parts.scheme == "https":
        return url
    if parts.scheme == "http" and (parts.hostname or "") in LOOPBACK_HOSTS:
        # A self-hosted NIM container on this machine. No flag needed: the host
        # is the condition, not the caller's good intentions.
        return url
    raise ModelError(f"refusing a non-HTTPS model endpoint: {parts.scheme}://{parts.hostname}")


def _urlopen_transport(url: str, headers: dict[str, str], body: bytes, timeout: int) -> bytes:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - scheme checked
            return response.read()
    except urllib.error.HTTPError as exc:
        # Read a bounded slice of the body: enough to diagnose, little enough
        # that a huge error page cannot flood the log.
        try:
            detail = exc.read(2048).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001 - diagnostics must never mask the error
            detail = ""
        raise ModelError(f"model endpoint returned HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise ModelError(f"could not reach the model endpoint: {exc.reason}") from exc
    except TimeoutError as exc:
        raise ModelError(f"model endpoint timed out after {timeout}s") from exc


class NvidiaBackend:
    """Chat completion against an OpenAI-compatible NIM endpoint.

    `transport` exists so the request shape can be tested without a key or a
    network. It is the only injection point; there is no env var that swaps the
    transport, because an env var that redirects model traffic is a backdoor.
    """

    name = "nvidia"

    def __init__(
        self,
        *,
        api_key: str,
        model: str = NVIDIA_DEFAULT_MODEL,
        base_url: str = NVIDIA_BASE_URL,
        timeout: int = DEFAULT_TIMEOUT_SECONDS,
        transport: Callable[[str, dict[str, str], bytes, int], bytes] | None = None,
    ) -> None:
        if not api_key or not api_key.strip():
            raise ModelError(
                f"no API key. Set {API_KEY_ENV}=nvapi-... (build.nvidia.com gives them out free)"
            )
        self._key = api_key.strip()
        self.model = model
        self._url = _check_url(base_url.rstrip("/") + "/chat/completions")
        self._timeout = timeout
        self._transport = transport or _urlopen_transport

    # -- labelling -------------------------------------------------------

    def describe(self) -> str:
        return f"nvidia ({self.model}) - ONLINE, source text leaves this machine"

    def __repr__(self) -> str:  # never render the key
        return f"NvidiaBackend(model={self.model!r}, url={self._url!r})"

    # -- the Backend protocol --------------------------------------------

    def complete(self, system: str, user: str, *, max_tokens: int = 1024) -> str:
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0.0,
            "max_tokens": max_tokens,
            "stream": False,
        }
        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._key}",
            "Accept": "application/json",
        }

        try:
            raw = self._transport(self._url, headers, body, self._timeout)
        except ModelError as exc:
            raise ModelError(redact(str(exc), self._key)) from None
        except OSError as exc:  # a socket-level failure that escaped the transport
            raise ModelError(redact(f"network failure: {exc}", self._key)) from None

        try:
            parsed = json.loads(raw.decode("utf-8", "replace"))
        except (json.JSONDecodeError, AttributeError) as exc:
            raise ModelError("model endpoint returned a body that is not JSON") from exc

        try:
            content = parsed["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ModelError("model endpoint returned an unexpected shape") from exc
        if not isinstance(content, str):
            raise ModelError(f"model endpoint returned non-text content: {type(content).__name__}")
        return content


def backend_from_env(
    environ=None,
    *,
    transport: Callable[[str, dict[str, str], bytes, int], bytes] | None = None,
) -> NvidiaBackend | None:
    """Build the online backend from the environment, or None if no key is set.

    Absent key is not an error here: it means "this machine is offline", which
    is the normal case. A *present but unusable* key is an error, and says so.
    """
    import os

    env = os.environ if environ is None else environ
    key = env.get(API_KEY_ENV, "").strip()
    if not key:
        return None
    return NvidiaBackend(
        api_key=key,
        model=env.get(MODEL_ENV, NVIDIA_DEFAULT_MODEL).strip() or NVIDIA_DEFAULT_MODEL,
        base_url=env.get(BASE_URL_ENV, NVIDIA_BASE_URL).strip() or NVIDIA_BASE_URL,
        transport=transport,
    )


__all__ = [
    "API_KEY_ENV",
    "BASE_URL_ENV",
    "MODEL_ENV",
    "NVIDIA_BASE_URL",
    "NVIDIA_DEFAULT_MODEL",
    "NvidiaBackend",
    "backend_from_env",
    "redact",
]
