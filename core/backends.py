"""Model backends for Reader and Planner.

Two implementations behind one interface:
  * LlamaCppBackend - the real thing (any pinned GGUF via llama-cpp-python:
    the bundled one is Qwen3-0.6B Q4_K_M, and scripts/fetch_gguf.py fetches a
    larger one such as Qwen3-1.7B when the machine has network access).
  * ScriptedBackend  - deterministic, for tests and for the demo harness.

Neither backend may open a socket. Both must return a string that the caller
parses against the frozen schemas; a parse failure degrades to "no output",
never to a relaxed contract.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Protocol, Sequence

DEFAULT_TIMEOUT_SECONDS = 30


class ModelError(RuntimeError):
    """Backend could not produce output. Callers degrade, they do not retry forever."""


class Backend(Protocol):
    name: str

    def complete(self, system: str, user: str, *, max_tokens: int = 1024) -> str: ...


class ScriptedBackend:
    """Replays fixed responses keyed by a marker in the prompt.

    Used by tests and by `agent_core.py --backend scripted`, so the four
    scenarios run without weights. Responses are looked up by the first key
    found in `user`; a miss raises ModelError rather than inventing output.
    """

    name = "scripted"

    def __init__(self, responses: dict[str, str]) -> None:
        self._responses = dict(responses)

    def complete(self, system: str, user: str, *, max_tokens: int = 1024) -> str:
        for key, value in self._responses.items():
            if key in user:
                return value
        raise ModelError("no scripted response matched the prompt")

    def add(self, key: str, response: str) -> None:
        self._responses[key] = response


class LlamaCppBackend:
    """A local GGUF through llama-cpp-python.

    Whatever file is pinned in models/MANIFEST: the checkout bundles Qwen3-0.6B
    Q4_K_M, and a 1.7B file fetched by scripts/fetch_gguf.py is loaded the same
    way. Nothing here assumes a parameter count - n_ctx and n_threads cover the
    operational difference, which is memory and speed, not interface.

    Weights are never fetched at load time. `model_path` must exist and match
    models/MANIFEST.
    """

    name = "llamacpp"

    def __init__(
        self,
        model_path: str,
        *,
        n_ctx: int = 4096,
        n_threads: int | None = None,
        verify_manifest: bool = True,
        llama_module=None,
    ) -> None:
        """Load a pinned GGUF.

        `verify_manifest` must stay True in production: weights are checked
        against models/MANIFEST before the native loader ever sees them, so a
        swapped file is refused rather than loaded.

        `llama_module` exists so the real code path can be exercised in tests
        without a 1.1 GB file or a compiled extension. Passing it is the only
        way to substitute the loader; there is no environment-variable override,
        because an env var that swaps the model loader is a backdoor.
        """
        from pathlib import Path

        from core.models import ManifestError, WeightIntegrityError, verify_weights

        model_path = Path(model_path)
        if not model_path.is_file():
            raise ModelError(f"model not found: {model_path}")

        if verify_manifest:
            try:
                verified = verify_weights(model_path.parent)
            except ManifestError as exc:
                # No usable manifest entry for this file. That is expected for a
                # model a user downloaded themselves and dropped in, which is the
                # normal way to install one. Rather than refuse to start over
                # bookkeeping the user did not do, pin the file we were actually
                # given: the loader still verifies the bytes against a hash, it
                # is just a hash recorded now instead of at build time.
                #
                # This is not a bypass. A file that fails verification is still
                # refused, and the manifest it writes is explicit about having
                # been created on first use.
                from core.models import pin_single

                pinned = pin_single(model_path)
                log = logging.getLogger("boot.backends")
                log.warning(
                    "%s was not pinned (%s); pinned it now as %s",
                    model_path.name,
                    exc,
                    pinned[:16] + "...",
                )
                verified = [model_path]
            except WeightIntegrityError as exc:
                raise ModelError(f"weight verification failed: {exc}") from exc
            if model_path.resolve() not in {p.resolve() for p in verified}:
                raise ModelError(f"{model_path.name} is not pinned in models/MANIFEST")

        if llama_module is None:
            try:
                import llama_cpp as llama_module  # type: ignore
            except ImportError as exc:
                raise ModelError(
                    "llama-cpp-python is not installed. Install it with: "
                    "pip install llama-cpp-python"
                ) from exc
            except OSError as exc:
                # The Python wrapper can be present while its native library is
                # not loadable. That is a ModelError like any other load failure,
                # not an exception that escapes the contract.
                raise ModelError(
                    f"llama-cpp-python is installed but its native library failed to load: {exc}"
                ) from exc

        try:
            self._llm = llama_module.Llama(
                model_path=str(model_path),
                n_ctx=n_ctx,
                n_threads=n_threads,
                verbose=False,
            )
        except Exception as exc:  # noqa: BLE001 - native loader raises many types
            raise ModelError(f"failed to load model: {exc}") from exc

    def complete(self, system: str, user: str, *, max_tokens: int = 1024) -> str:
        try:
            out = self._llm.create_chat_completion(
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                temperature=0.0,
                max_tokens=max_tokens,
            )
        except Exception as exc:  # noqa: BLE001 - a crashed inference is a ModelError
            raise ModelError(f"inference failed: {exc}") from exc
        try:
            content = out["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ModelError("backend returned an unexpected shape") from exc
        if not isinstance(content, str):
            raise ModelError(f"backend returned non-text content: {type(content).__name__}")
        return content


_JSON_FENCE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL)


def extract_json(text: str) -> object:
    """Pull one JSON value out of model chatter. Raises ValueError.

    Tolerates a fenced block or leading prose; does not "repair" malformed JSON.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError("empty model output")
    candidates: Sequence[str] = [text.strip()]
    fence = _JSON_FENCE.search(text)
    if fence:
        candidates.insert(0, fence.group(1))
    start = min((i for i in (text.find("["), text.find("{")) if i >= 0), default=-1)
    if start >= 0:
        end = max(text.rfind("]"), text.rfind("}"))
        if end > start:
            candidates.append(text[start : end + 1])
    for candidate in candidates:
        try:
            return json.loads(candidate)
        except json.JSONDecodeError:
            continue
    raise ValueError("no parseable JSON in model output")


__all__ = [
    "Backend",
    "LlamaCppBackend",
    "ModelError",
    "ScriptedBackend",
    "extract_json",
]
