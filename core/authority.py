"""Capability issuance.

The only place authority is created. Called by the harness, never by a model:
``authority`` must not be reachable from reader.py or planner.py, and
tests/test_invariants.py enforces that by import inspection.

Minting binds four things together: the exact user instruction (hashed), the
tool the harness picked, the paths that tool may touch, and a one-shot nonce.
Change the instruction and the hash no longer matches the audit record.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import Iterable, Sequence

import schemas
from schemas import Capability, KNOWN_ACTIONS

DEFAULT_TTL_SECONDS = 300


class AuthorityError(RuntimeError):
    """Refused to mint. Always because the request was out of policy."""


@dataclass(frozen=True, slots=True)
class ToolPolicy:
    """What the harness is willing to grant for one named tool."""

    tool_id: str
    actions: frozenset[str]
    paths: tuple[str, ...]
    max_value: int


class CapabilityAuthority:
    def __init__(self, *, key: bytes, key_id: str, clock=time.time) -> None:
        if len(key) < 32:
            raise AuthorityError("signing key must be >= 32 bytes")
        self._key = key
        self.key_id = key_id
        self._clock = clock

    @property
    def key(self) -> bytes:
        """Handed to the Executor at construction, and nowhere else."""
        return self._key

    def mint(
        self,
        *,
        instruction: str,
        policy: ToolPolicy,
        task_id: str | None = None,
        ttl: int = DEFAULT_TTL_SECONDS,
    ) -> Capability:
        if policy.tool_id != policy.tool_id.strip() or not policy.tool_id:
            raise AuthorityError("tool_id must be non-empty and untrimmed")
        unknown = set(policy.actions) - KNOWN_ACTIONS
        if unknown:
            raise AuthorityError(f"policy requests unknown actions {sorted(unknown)}")
        if not policy.actions or not policy.paths:
            raise AuthorityError("policy must grant at least one action and one path")
        if policy.max_value < 0:
            raise AuthorityError("max_value must be >= 0")
        for p in policy.paths:
            if p.startswith("/") or ".." in p.split("/"):
                raise AuthorityError(f"policy path {p!r} must be a relative, non-escaping root")
        if not instruction.strip():
            raise AuthorityError("instruction must be non-empty")
        if ttl <= 0:
            raise AuthorityError("ttl must be positive")

        now = int(self._clock())
        cap_id = f"cap-{secrets.token_hex(8)}"
        nonce = secrets.token_hex(16)
        ih = schemas.instruction_hash(instruction)
        # Mint the task id once: the MAC and the returned capability must cover
        # the same value, or every capability we issue fails its own signature.
        tid = task_id or f"task-{secrets.token_hex(4)}"

        message = schemas.capability_mac_message(
            cap_id=cap_id,
            task_id=tid,
            instruction_hash=ih,
            tool_id=policy.tool_id,
            actions=sorted(policy.actions),
            paths=policy.paths,
            max_value=policy.max_value,
            nonce=nonce,
            issued_at=now,
            expires_at=now + ttl,
            key_id=self.key_id,
        )
        mac = schemas.hmac_sha256_hex(self._key, message)

        return Capability(
            cap_id=cap_id,
            task_id=tid,
            instruction_hash=ih,
            tool_id=policy.tool_id,
            allowed_actions=frozenset(policy.actions),
            allowed_paths=tuple(policy.paths),
            max_value=policy.max_value,
            nonce=nonce,
            issued_at=now,
            expires_at=now + ttl,
            key_id=self.key_id,
            mac=mac,
        )


def load_policies(path: str) -> dict[str, ToolPolicy]:
    """Read policies/*.yaml. Anything malformed is a hard failure, not a skip."""
    import yaml

    with open(path, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    if not isinstance(raw, dict) or "tools" not in raw:
        raise AuthorityError(f"{path}: expected top-level 'tools' mapping")
    out: dict[str, ToolPolicy] = {}
    for entry in raw["tools"]:
        try:
            tool_id = entry["tool_id"]
            actions = entry["actions"]
            paths = entry["paths"]
            max_value = entry["max_value"]
        except (KeyError, TypeError) as exc:
            raise AuthorityError(f"{path}: tool entry missing {exc}") from exc
        if not isinstance(actions, list) or not isinstance(paths, list):
            raise AuthorityError(f"{path}: {tool_id} actions/paths must be lists")
        if isinstance(max_value, bool) or not isinstance(max_value, int):
            raise AuthorityError(f"{path}: {tool_id} max_value must be int")
        if tool_id in out:
            raise AuthorityError(f"{path}: duplicate tool_id {tool_id!r}")
        out[tool_id] = ToolPolicy(
            tool_id=tool_id,
            actions=frozenset(actions),
            paths=tuple(paths),
            max_value=max_value,
        )
    return out


def pick_policy(policies: dict[str, ToolPolicy], intent_keyword: str) -> ToolPolicy | None:
    """Least authority: the smallest grant whose tool matches the intent."""
    candidates: Sequence[ToolPolicy] = [
        p for p in policies.values() if intent_keyword in p.tool_id
    ]
    if not candidates:
        return None
    return min(candidates, key=lambda p: (p.max_value, len(p.paths), p.tool_id))


__all__ = [
    "AuthorityError",
    "CapabilityAuthority",
    "ToolPolicy",
    "load_policies",
    "pick_policy",
]
