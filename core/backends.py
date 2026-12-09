"""Model backends for Reader and Planner.

Two implementations behind one interface:
  * LlamaCppBackend - the real thing (Qwen3-1.7B Q4 via llama-cpp-python).
  * ScriptedBackend  - deterministic, for tests and for the demo harness.

Neither backend may open a socket. Both must return a string that the caller
parses against the frozen schemas; a parse failure degrades to "no output",
never to a relaxed contract.
"""

from __future__ import annotations

import json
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
    """Qwen3-1.7B Q4 through llama-cpp-python, loaded from a local GGUF.

    Weights are never fetched. `model_path` must exist and match models/MANIFEST.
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

        from core.models import WeightIntegrityError, verify_weights

        model_path = Path(model_path)
        if not model_path.is_file():
            raise ModelError(f"model not found: {model_path}")

        if verify_manifest:
            try:
                verified = verify_weights(model_path.parent)
            except (WeightIntegrityError, Exception) as exc:
                raise ModelError(f"weight verification failed: {exc}") from exc
            if model_path.resolve() not in {p.resolve() for p in verified}:
                raise ModelError(f"{model_path.name} is not pinned in models/MANIFEST")

        if llama_module is None:
            try:
                import llama_cpp as llama_module  # type: ignore
            except ImportError as exc:
                raise ModelError("llama-cpp-python is not installed") from exc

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
