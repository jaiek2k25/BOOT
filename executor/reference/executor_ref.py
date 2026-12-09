"""Python reference implementation of the BOOT executor.

This mirrors `executor/src/lib.rs`. It exists so the Python core is testable
without a Rust toolchain. `tests/test_executor_parity.py` asserts the two agree
on every row of `tests/golden/executor_cases.tsv`; `tests/test_executor_native.py`
asserts the compiled module agrees too. When the native module is importable,
`executor/__init__.py` prefers it.

Structure, deliberately split:
    decide()          pure, total, no I/O, no clock, no filesystem. This is the
                      function Rust mirrors and the only thing golden vectors cover.
    verify_and_commit() decide() + single-use nonce ledger + snapshot + audit.

Trusting order in decide(): MAC first, so nothing else leaks to a caller who
cannot produce a valid signature.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Mapping

import schemas
from schemas import Capability, CommitResult, Proposal

# --- verdicts ---------------------------------------------------------------
#: Stable strings. Rust returns the same set; golden vectors key on these.

OK = "OK"
E_BAD_MAC = "E_BAD_MAC"
E_UNKNOWN_KEY = "E_UNKNOWN_KEY"
E_NOT_YET_VALID = "E_NOT_YET_VALID"
E_EXPIRED = "E_EXPIRED"
E_CAP_MISMATCH = "E_CAP_MISMATCH"
E_TASK_MISMATCH = "E_TASK_MISMATCH"
E_NONCE_MISMATCH = "E_NONCE_MISMATCH"
E_NONCE_REPLAY = "E_NONCE_REPLAY"
E_ACTION_NOT_ALLOWED = "E_ACTION_NOT_ALLOWED"
E_PATH_SHAPE = "E_PATH_SHAPE"
E_PATH_NOT_ALLOWED = "E_PATH_NOT_ALLOWED"
E_VALUE_TOO_LARGE = "E_VALUE_TOO_LARGE"
E_VALUE_SHAPE = "E_VALUE_SHAPE"

MAX_SEGMENT = 255
MAX_DEPTH = 16


def _has_control_chars(s: str) -> bool:
    return any(ord(c) < 0x20 or ord(c) == 0x7F for c in s)


def normalize_path(path: str) -> str | None:
    """Canonicalise a relative proposal path, or None if the shape is unsafe.

    Absolute paths, escapes, backslashes, empty segments, control characters and
    over-deep nesting are all rejected outright rather than repaired.
    """
    if not path or path.startswith("/") or "\\" in path:
        return None
    if _has_control_chars(path):
        return None
    segments = path.split("/")
    if len(segments) > MAX_DEPTH:
        return None
    for seg in segments:
        if seg in ("", ".", ".."):
            return None
        if len(seg) > MAX_SEGMENT:
            return None
    return "/".join(segments)


def path_allowed(normalized: str, allowed_paths: Iterable[str]) -> bool:
    for root in allowed_paths:
        root_norm = root.rstrip("/")
        if normalized == root_norm:
            return True
        if normalized.startswith(root_norm + "/"):
            return True
    return False


@dataclass(frozen=True, slots=True)
class Decision:
    verdict: str
    detail: str = ""
    normalized_path: str | None = None
    value_hash: str | None = None

    @property
    def ok(self) -> bool:
        return self.verdict == OK


def decide(
    cap: Capability,
    proposal: Proposal,
    *,
    keys: Mapping[str, bytes],
    active_key_id: str,
    now: int,
    consumed_nonces: Iterable[str] = (),
) -> Decision:
    """Pure verdict. No I/O, no clock, no filesystem, no side effects.

    `consumed_nonces` is the caller's ledger; decide() only reads it.
    """
    # 1. Signature. Nothing else may be reported until this passes.
    if not hmac.compare_digest(cap.key_id, active_key_id):
        return Decision(E_UNKNOWN_KEY, "key_id is not the active key")
    key = keys.get(cap.key_id)
    if key is None:
        return Decision(E_UNKNOWN_KEY, "no key material for key_id")
    expected = schemas.hmac_sha256_hex(key, cap.mac_message())
    if not isinstance(cap.mac, str) or not hmac.compare_digest(expected, cap.mac):
        return Decision(E_BAD_MAC, "capability MAC does not verify")

    # 2. Validity window.
    if now < cap.issued_at:
        return Decision(E_NOT_YET_VALID, f"now={now} precedes issued_at={cap.issued_at}")
    if now >= cap.expires_at:
        return Decision(E_EXPIRED, f"now={now} at/after expires_at={cap.expires_at}")

    # 3. Binding: the proposal must name the same capability and task.
    if proposal.cap_id != cap.cap_id:
        return Decision(E_CAP_MISMATCH, "proposal.cap_id != capability.cap_id")
    if proposal.task_id != cap.task_id:
        return Decision(E_TASK_MISMATCH, "proposal.task_id != capability.task_id")

    # 4. Nonce: proves the model echoed this exact grant, and prevents replay.
    if not isinstance(proposal.nonce, str) or not hmac.compare_digest(proposal.nonce, cap.nonce):
        return Decision(E_NONCE_MISMATCH, "proposal.nonce != capability.nonce")
    if proposal.nonce in consumed_nonces:
        return Decision(E_NONCE_REPLAY, "capability already consumed")

    # 5. Action.
    if proposal.action not in cap.allowed_actions:
        return Decision(E_ACTION_NOT_ALLOWED, f"action {proposal.action!r} not in capability")

    # 6. Path shape, then path scope. Shape first: never let a traversal attempt
    #    reach the scope check and be reported as merely "not allowed".
    normalized = normalize_path(proposal.path)
    if normalized is None:
        return Decision(E_PATH_SHAPE, f"path {proposal.path!r} is not a safe relative path")
    if not path_allowed(normalized, cap.allowed_paths):
        return Decision(
            E_PATH_NOT_ALLOWED,
            f"path {normalized!r} outside {list(cap.allowed_paths)}",
        )

    # 7. Value. Byte length, matching Rust's len(); not character count.
    raw = proposal.value.encode("utf-8")
    if len(raw) > cap.max_value:
        return Decision(E_VALUE_TOO_LARGE, f"{len(raw)} bytes > max_value {cap.max_value}")
    if "\x00" in proposal.value:
        return Decision(E_VALUE_SHAPE, "value contains NUL")

    return Decision(
        OK,
        "verified",
        normalized_path=normalized,
        value_hash=hashlib.sha256(raw).hexdigest(),
    )


# --- committing -------------------------------------------------------------


class Executor:
    """decide() plus the side effects: nonce ledger, snapshots, audit chain."""

    def __init__(
        self,
        *,
        root: str | os.PathLike[str],
        keys: Mapping[str, bytes],
        active_key_id: str,
        clock=time.time,
    ) -> None:
        self.root = Path(root)
        self.keys = dict(keys)
        self.active_key_id = active_key_id
        self._clock = clock
        self._nonces: set[str] = set()
        self.audit_rows: list[dict[str, object]] = []
        self.snapshots: dict[str, str] = {}
        self.files: dict[str, str] = {}

    # -- read-only surface for the Watcher --

    def last_hash(self) -> str:
        return self.audit_rows[-1]["hash"] if self.audit_rows else schemas.GENESIS  # type: ignore[return-value]

    def verify_audit_chain(self) -> bool:
        prev = schemas.GENESIS
        for row in self.audit_rows:
            if row["prev_hash"] != prev:
                return False
            recomputed = schemas.sha256_hex(schemas.audit_row_message(row))
            if recomputed != row["hash"]:
                return False
            prev = recomputed  # type: ignore[assignment]
        return True

    def _append_audit(self, **fields: object) -> str:
        seq = len(self.audit_rows)
        row: dict[str, object] = {
            "seq": seq,
            "prev_hash": self.last_hash(),
            **fields,
            "hash": "",
        }
        row["hash"] = schemas.sha256_hex(schemas.audit_row_message(row))
        self.audit_rows.append(row)
        return str(row["hash"])

    def _record(self, cap, proposal, verdict: str, reason: str, value_hash=None) -> str:
        value = proposal.value if isinstance(proposal.value, str) else ""
        return self._append_audit(
            ts=str(int(self._clock())),
            cap_id=str(getattr(cap, "cap_id", "")),
            task_id=str(getattr(proposal, "task_id", "")),
            tool_id=str(getattr(cap, "tool_id", "")),
            action=str(getattr(proposal, "action", "")),
            path=str(getattr(proposal, "path", "")),
            value_hash=value_hash or "",
            value_len=str(len(value.encode("utf-8"))),
            status=verdict,
            reason=reason,
        )

    def verify_and_commit(self, cap: Capability, proposal: Proposal) -> CommitResult:
        now = int(self._clock())
        d = decide(
            cap,
            proposal,
            keys=self.keys,
            active_key_id=self.active_key_id,
            now=now,
            consumed_nonces=self._nonces,
        )
        if not d.ok:
            audit_id = self._record(cap, proposal, d.verdict, d.detail)
            return CommitResult(ok=False, reason=d.verdict, audit_id=audit_id)

        assert d.normalized_path is not None
        # Consume before mutating: a crash mid-write must not leave the nonce
        # reusable.
        self._nonces.add(cap.nonce)

        prior = self.files.get(d.normalized_path)
        snapshot_id = ""
        if prior is not None:
            snapshot_id = f"snap-{len(self.snapshots):04d}"
            self.snapshots[snapshot_id] = prior

        self.files[d.normalized_path] = proposal.value
        audit_id = self._record(cap, proposal, OK, "committed", d.value_hash)
        return CommitResult(
            ok=True,
            reason="committed",
            path=d.normalized_path,
            snapshot=snapshot_id or None,
            audit_id=audit_id,
            value_hash=d.value_hash,
        )
