"""Which brain is running, decided in exactly one place.

Three modes, and the difference matters enough to be a first-class concept
rather than a fallback chain buried in two entry points:

  scripted  deterministic replays. No weights, no network, no key. Tests and
            a laptop with nothing installed. It is a replay, and every caller
            labels it as one.
  offline   a local GGUF through llama-cpp-python. Nothing leaves the machine.
            Slower and smaller, which is the actual price of privacy.
  online    NVIDIA NIM over HTTPS. Much better answers, sourced documents go
            to a third party. Opt-in, never silently chosen.

`auto` resolves in the order online -> offline -> scripted only when the user
asked for auto (the demo script does). A missing key is not an error; a present
key that cannot be used is, because that is a configuration mistake the operator
should see rather than have quietly routed around.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from core.backends import ModelError

log = logging.getLogger("boot.runtime")

MODES = ("auto", "scripted", "offline", "online")

#: The pack the UI and the demo use for egress and glossary. One constant, so
#: nothing can quietly read a different pack's allowlist.
DEFAULT_PACK = "packs/battery-materials"


def default_allowlist(root=None):
    """The egress allowlist for the default pack. Raises if the pack is absent."""
    from pathlib import Path

    from core.fetcher import Allowlist
    from core.sources import load_sources

    base = Path(root) if root is not None else Path(__file__).resolve().parent.parent
    path = base / DEFAULT_PACK / "sources.yaml"
    if not path.is_file():
        raise FileNotFoundError(f"pack sources not found: {path}")
    return Allowlist.from_source_tiers(load_sources(path))

#: Modes that put text on the network. Used by the UI banner and the tests.
ONLINE_MODES = {"online"}


@dataclass(frozen=True)
class Selection:
    reader: object
    planner: object
    kind: str
    note: str

    @property
    def is_online(self) -> bool:
        return self.kind == "nvidia"


def _offline(models_dir):
    from pathlib import Path

    from core.backends import LlamaCppBackend
    from core.models import ManifestError, WeightIntegrityError, find_weights

    models_dir = Path(models_dir or "models")
    weights = find_weights(models_dir)
    if not weights:
        # None, not a 2-tuple: the caller must not mistake "found nothing" for
        # "found a backend".
        return None
    if len(weights) > 1:
        # Not a menu. Picking one silently is how the wrong model ships.
        raise SystemExit(
            f"more than one weight in {models_dir}: {', '.join(p.name for p in weights)}. "
            "Leave exactly one, or pass --models."
        )
    try:
        backend = LlamaCppBackend(str(weights[0]))
    except (ModelError, WeightIntegrityError, ManifestError) as exc:
        raise SystemExit(f"refusing to start with an unusable weight: {exc}") from exc
    return backend, weights[0].name


def _online(environ):
    from core.remote import backend_from_env

    backend = backend_from_env(environ)
    if backend is None:
        return None
    return backend


def select_backends(models_dir="models", *, mode: str = "auto", environ=None) -> Selection:
    """Resolve a mode to a pair of backends plus an honest label."""
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}; expected one of {', '.join(MODES)}")

    if mode == "scripted":
        # Not a dictionary of canned strings: the UI passes arbitrary prompts,
        # so a fixed-response backend would answer nothing. These are rule-based
        # stand-ins that keep the whole pipeline exercisable without a model.
        from core.replay import replay_pair

        reader, planner = replay_pair()
        return Selection(
            reader,
            planner,
            "scripted",
            "deterministic replay: extractive reader + template planner (no model, no network)",
        )

    if mode in ("auto", "online"):
        online = _online(environ)
        if online is not None:
            return Selection(online, online, "nvidia", online.describe())
        if mode == "online":
            from core.remote import API_KEY_ENV

            raise SystemExit(
                f"--backend online needs {API_KEY_ENV} set to an nvapi-... key "
                "(free at build.nvidia.com). Nothing was sent anywhere."
            )

    pair = _offline(models_dir)
    if pair is not None:
        backend, name = pair
        return Selection(backend, backend, "llamacpp", f"llama.cpp offline ({name})")

    from core.replay import replay_pair

    reader, planner = replay_pair(confidence=0.6)
    return Selection(
        reader,
        planner,
        "scripted",
        "deterministic replay: extractive reader + template planner (no model, no network)",
    )


__all__ = ["DEFAULT_PACK", "MODES", "ONLINE_MODES", "Selection", "default_allowlist", "select_backends"]
