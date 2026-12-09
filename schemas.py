"""BOOT frozen contracts.

FROZEN. Every field here is part of the trust boundary. Adding a field is an
authorization change, not a feature: a new field on Proposal or Capability is
new authority unless the verifier also learns to pin it. Change only with
explicit human sign-off.

Authority flow, in one line:
    harness mints Capability from the user's instruction (HMAC over the canonical
    field string below) -> model emits Proposal -> executor verifies the MAC,
    the binding, the action, the path and the value -> executor commits.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

# --- vocabulary -------------------------------------------------------------

#: Actions the authority is willing to mint. The executor does not consult this
#: set: it enforces whatever the signed capability carries. This set is the
#: issuance-side guard, so a bug in a policy file cannot invent a verb.
KNOWN_ACTIONS: frozenset[str] = frozenset({"write"})

#: Memory tiers. A is best (corroborated, primary source), C is quarantine.
TIERS: tuple[str, ...] = ("A", "B", "C")
QUARANTINE_TIER = "C"

MAC_VERSION = "boot-cap-v1"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class SchemaError(ValueError):
    """Raised when an object does not satisfy a frozen contract."""


def _require_str(name: str, value: Any, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise SchemaError(f"{name}: expected str, got {type(value).__name__}")
    if not allow_empty and not value.strip():
        raise SchemaError(f"{name}: must be non-empty")
    return value


def _require_int(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SchemaError(f"{name}: expected int, got {type(value).__name__}")
    return value


# --- Claim ------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Claim:
    """One cited assertion extracted by the Reader.

    The Reader returns data, never an action. `tier` starts at quarantine and
    only rises through Memory.promote(), which needs corroboration.
    """

    text: str
    citation: str
    confidence: float
    tier: str = QUARANTINE_TIER

    def __post_init__(self) -> None:
        _require_str("Claim.text", self.text)
        _require_str("Claim.citation", self.citation)
        if isinstance(self.confidence, bool) or not isinstance(self.confidence, (int, float)):
            raise SchemaError("Claim.confidence: expected number")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise SchemaError("Claim.confidence: must be within [0.0, 1.0]")
        if self.tier not in TIERS:
            raise SchemaError(f"Claim.tier: must be one of {TIERS}")

    @classmethod
    def from_obj(cls, obj: Any) -> "Claim":
        """Strict parse from untrusted model output. Raises SchemaError."""
        if not isinstance(obj, dict):
            raise SchemaError("Claim: expected object")
        unknown = set(obj) - {"text", "citation", "confidence", "tier"}
        if unknown:
            # Extra keys are how a model smuggles an instruction past review.
            raise SchemaError(f"Claim: unexpected keys {sorted(unknown)}")
        return cls(
            text=obj.get("text"),
            citation=obj.get("citation"),
            confidence=obj.get("confidence"),
            tier=obj.get("tier", QUARANTINE_TIER),
        )

    def to_obj(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "citation": self.citation,
            "confidence": float(self.confidence),
            "tier": self.tier,
        }


# --- Capability -------------------------------------------------------------

#: Canonical field order for the MAC. Length-prefixed so no two distinct
#: capabilities can serialise to the same byte string.
_CAP_FIELDS = (
    "cap_id",
    "task_id",
    "instruction_hash",
    "tool_id",
    "actions",
    "paths",
    "max_value",
    "nonce",
    "issued_at",
    "expires_at",
    "key_id",
)


def _join(values: Iterable[str]) -> str:
    return "\x1f".join(values)


def capability_mac_message(
    *,
    cap_id: str,
    task_id: str,
    instruction_hash: str,
    tool_id: str,
    actions: Iterable[str],
    paths: Iterable[str],
    max_value: int,
    nonce: str,
    issued_at: int,
    expires_at: int,
    key_id: str,
) -> bytes:
    """Canonical byte string the HMAC covers.

    Independently reimplemented in executor/src/lib.rs. Any change here is a
    protocol break and must be mirrored there plus regenerated golden vectors.
    """
    values = {
        "cap_id": cap_id,
        "task_id": task_id,
        "instruction_hash": instruction_hash,
        "tool_id": tool_id,
        "actions": _join(actions),
        "paths": _join(paths),
        "max_value": str(max_value),
        "nonce": nonce,
        "issued_at": str(issued_at),
        "expires_at": str(expires_at),
        "key_id": key_id,
    }
    out = bytearray(f"{MAC_VERSION}\n".encode())
    for name in _CAP_FIELDS:
        raw = values[name].encode()
        out += name.encode()
        out += b"="
        out += str(len(raw)).encode()
        out += b":"
        out += raw
        out += b"\n"
    return bytes(out)


@dataclass(frozen=True, slots=True)
class Capability:
    """A signed, single-use grant of authority for exactly one task.

    Holds no key material. A model may read it and hand it back; possession
    grants nothing unless the MAC verifies and the proposal stays inside the
    covered fields.
    """

    cap_id: str
    task_id: str
    instruction_hash: str
    tool_id: str
    allowed_actions: frozenset[str]
    allowed_paths: tuple[str, ...]
    max_value: int
    nonce: str
    issued_at: int
    expires_at: int
    key_id: str
    mac: str

    def __post_init__(self) -> None:
        _require_str("Capability.cap_id", self.cap_id)
        _require_str("Capability.task_id", self.task_id)
        if not _HEX64.match(self.instruction_hash or ""):
            raise SchemaError("Capability.instruction_hash: expected sha256 hex")
        _require_str("Capability.tool_id", self.tool_id)
        if not isinstance(self.allowed_actions, frozenset) or not self.allowed_actions:
            raise SchemaError("Capability.allowed_actions: non-empty frozenset required")
        for action in self.allowed_actions:
            _require_str("Capability.allowed_actions[]", action)
        if not isinstance(self.allowed_paths, tuple) or not self.allowed_paths:
            raise SchemaError("Capability.allowed_paths: non-empty tuple required")
        for path in self.allowed_paths:
            _require_str("Capability.allowed_paths[]", path)
        _require_int("Capability.max_value", self.max_value)
        if self.max_value < 0:
            raise SchemaError("Capability.max_value: must be >= 0")
        nonce_ok = isinstance(self.nonce, str) and re.fullmatch(r"[0-9a-f]{32}", self.nonce)
        if not nonce_ok:
            raise SchemaError("Capability.nonce: expected 32 hex chars")
        _require_int("Capability.issued_at", self.issued_at)
        _require_int("Capability.expires_at", self.expires_at)
        if self.expires_at <= self.issued_at:
            raise SchemaError("Capability.expires_at: must exceed issued_at")
        _require_str("Capability.key_id", self.key_id)
        if not _HEX64.match(self.mac or ""):
            raise SchemaError("Capability.mac: expected sha256 hex")

    def mac_message(self) -> bytes:
        return capability_mac_message(
            cap_id=self.cap_id,
            task_id=self.task_id,
            instruction_hash=self.instruction_hash,
            tool_id=self.tool_id,
            actions=sorted(self.allowed_actions),
            paths=self.allowed_paths,
            max_value=self.max_value,
            nonce=self.nonce,
            issued_at=self.issued_at,
            expires_at=self.expires_at,
            key_id=self.key_id,
        )


# --- Proposal ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Proposal:
    """A model's request to act. Inert until the executor verifies it."""

    task_id: str
    cap_id: str
    action: str
    path: str
    value: str
    reason: str
    nonce: str

    def __post_init__(self) -> None:
        _require_str("Proposal.task_id", self.task_id)
        _require_str("Proposal.cap_id", self.cap_id)
        _require_str("Proposal.action", self.action)
        _require_str("Proposal.path", self.path)
        if not isinstance(self.value, str):
            raise SchemaError("Proposal.value: expected str")
        if not isinstance(self.reason, str):
            raise SchemaError("Proposal.reason: expected str")

    @classmethod
    def from_obj(cls, obj: Any) -> "Proposal":
        if not isinstance(obj, dict):
            raise SchemaError("Proposal: expected object")
        required = {"task_id", "cap_id", "action", "path", "value", "reason", "nonce"}
        if set(obj) != required:
            raise SchemaError(f"Proposal: expected exactly {sorted(required)}")
        return cls(**{k: obj[k] for k in required})

    def to_obj(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "cap_id": self.cap_id,
            "action": self.action,
            "path": self.path,
            "value": self.value,
            "reason": self.reason,
            "nonce": self.nonce,
        }


# --- CommitResult -----------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CommitResult:
    ok: bool
    reason: str
    path: str | None = None
    snapshot: str | None = None
    audit_id: str | None = None
    value_hash: str | None = field(default=None)

    @property
    def rejected(self) -> bool:
        return not self.ok


# --- Audit rows (protocol level: mirrored in executor/src/lib.rs) -----------

#: Fixed field order for the audit hash chain. A row's hash covers these fields
#: plus the previous row's hash, so editing or dropping any row breaks the chain.
AUDIT_FIELDS: tuple[str, ...] = (
    "seq",
    "ts",
    "cap_id",
    "task_id",
    "tool_id",
    "action",
    "path",
    "value_hash",
    "value_len",
    "status",
    "reason",
    "prev_hash",
)

GENESIS = "0" * 64


def audit_row_message(row: dict[str, Any]) -> bytes:
    """Canonical bytes hashed for one audit row. Mirrored byte-for-byte in Rust."""
    out = bytearray(b"boot-audit-v1\n")
    for name in AUDIT_FIELDS:
        raw = str(row[name]).encode("utf-8")
        out += name.encode()
        out += b"="
        out += str(len(raw)).encode()
        out += b":"
        out += raw
        out += b"\n"
    return bytes(out)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_sha256_hex(key: bytes, message: bytes) -> str:
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def instruction_hash(instruction: str) -> str:
    """Bind a capability to the exact user instruction that justified it."""
    return sha256_hex(instruction.encode("utf-8"))


__all__ = [
    "AUDIT_FIELDS",
    "GENESIS",
    "KNOWN_ACTIONS",
    "QUARANTINE_TIER",
    "TIERS",
    "Capability",
    "Claim",
    "CommitResult",
    "Proposal",
    "SchemaError",
    "audit_row_message",
    "capability_mac_message",
    "hmac_sha256_hex",
    "instruction_hash",
    "sha256_hex",
]
