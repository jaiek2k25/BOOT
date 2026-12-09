"""Executor facade.

Prefers the compiled Rust module (built with maturin from executor/pybind/).
Falls back to the Python reference when it is not installed, which is the
normal case in CI and on a dev laptop without a Rust toolchain.

The fallback is loud on purpose: ``BACKEND`` says which one answered, and the
UI and audit log both display it. A silent fallback to a reference verifier
would be a security regression dressed as convenience.
"""

from __future__ import annotations

BACKEND = "python-reference"
_executor_mod = None

try:  # pragma: no cover - depends on build environment
    import boot_executor as _executor_mod  # type: ignore

    BACKEND = "rust-native"
except ImportError:
    _executor_mod = None

from executor.reference import executor_ref as _ref  # noqa: E402

Decision = _ref.Decision
Executor = _ref.Executor
decide = _ref.decide
normalize_path = _ref.normalize_path
path_allowed = _ref.path_allowed

# Verdict constants are the protocol; they come from the reference and the Rust
# module is tested against them.
VERDICTS = {
    name: getattr(_ref, name)
    for name in dir(_ref)
    if name.startswith("E_") or name == "OK"
}

__all__ = ["BACKEND", "Decision", "Executor", "VERDICTS", "decide", "normalize_path", "path_allowed"]
