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

    def __init__(self, model_path: str, *, n_ctx: int = 4096, n_threads: int | None = None) -> None:
        from pathlib import Path

        if not Path(model_path).is_file():
            raise ModelError(f"model not found: {model_path}")
        try:
            from llama_cpp import Llama  # type: ignore
        except ImportError as exc:  # pragma: no cover
            raise ModelError("llama-cpp-python is not installed") from exc
        self._llm = Llama(
            model_path=model_path,
            n_ctx=n_ctx,
            n_threads=n_threads,
            verbose=False,
        )

    def complete(self, system: str, user: str, *, max_tokens: int = 1024) -> str:
        out = self._llm.create_chat_completion(
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            temperature=0.0,
            max_tokens=max_tokens,
        )
        try:
            return out["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:  # pragma: no cover
            raise ModelError("backend returned an unexpected shape") from exc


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
