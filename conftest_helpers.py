"""Case builder for the executor golden vectors.

Imported by `scripts/gen_golden.py` (to generate) and by
`tests/test_executor_parity.py` (to read back and assert). Kept out of tests/ so
it is importable from scripts/ without path gymnastics.

A case is designed to be *reconstructible from its row alone*: the row carries
every byte the verifier is allowed to look at, so Rust can replay it with no
shared state and no Python.
"""

from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import schemas  # noqa: E402
from schemas import Capability, Proposal  # noqa: E402

KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))
ISSUED_AT = 1_800_000_000
TTL = 300
BASE_NONCE = "0123456789abcdef0123456789abcdef"

COLUMNS = [
    "id", "key_hex", "active_key_id", "now", "consumed",
    "cap_id", "task_id", "instruction_hash", "tool_id", "actions", "paths",
    "max_value", "nonce", "issued_at", "expires_at", "key_id", "mac",
    "p_task_id", "p_cap_id", "p_action", "p_path", "p_value_hex", "p_reason", "p_nonce",
    "expected",
]


@dataclass
class GoldenCase:
    case_id: str
    key: bytes
    active_key_id: str
    now: int
    consumed: list[str]
    cap: Capability
    proposal: Proposal
    expected: str

    def columns(self) -> list[str]:
        return list(COLUMNS)

    def row(self) -> list[str]:
        c = self.cap
        p = self.proposal
        return [
            self.case_id,
            self.key.hex(),
            self.active_key_id,
            str(self.now),
            ",".join(self.consumed),
            c.cap_id,
            c.task_id,
            c.instruction_hash,
            c.tool_id,
            ",".join(sorted(c.allowed_actions)),
            ",".join(c.allowed_paths),
            str(c.max_value),
            c.nonce,
            str(c.issued_at),
            str(c.expires_at),
            c.key_id,
            c.mac,
            p.task_id,
            p.cap_id,
            p.action,
            p.path,
            p.value.encode("utf-8").hex(),
            p.reason,
            p.nonce,
            self.expected,
        ]


def build_case(
    case_id: str,
    *,
    path: str = "notes/lfp.md",
    value: str = "a summary",
    action: str = "write",
    max_value: int = 8192,
    paths: tuple[str, ...] = ("notes",),
    actions: frozenset[str] = frozenset({"write"}),
    key_id: str = "k1",
    active_key_id: str = "k1",
    now_offset: int = 100,
    nonce: str = BASE_NONCE,
    mac_override: str | None = None,
    mac_upper: bool = False,
    widen_paths: list[str] | None = None,
    widen_actions: list[str] | None = None,
    sign_with_other: bool = False,
    p_task_id: str | None = None,
    p_cap_id: str | None = None,
    p_nonce: str | None = None,
    consumed_self: bool = False,
) -> GoldenCase:
    cap_id = f"cap-{case_id}"
    task_id = f"task-{case_id}"
    instruction_hash = hashlib.sha256(f"instruction for {case_id}".encode()).hexdigest()

    message = schemas.capability_mac_message(
        cap_id=cap_id,
        task_id=task_id,
        instruction_hash=instruction_hash,
        tool_id="notes",
        actions=sorted(actions),
        paths=paths,
        max_value=max_value,
        nonce=nonce,
        issued_at=ISSUED_AT,
        expires_at=ISSUED_AT + TTL,
        key_id=key_id,
    )
    # The executor always holds KEY. A "wrong key" case signs with a key it does
    # NOT hold, so the verifier is given KEY while the MAC came from elsewhere.
    verifier_key = KEY
    signing_key = OTHER_KEY if sign_with_other else KEY
    mac = schemas.hmac_sha256_hex(signing_key, message)
    if mac_upper:
        mac = mac.upper()

    if mac_override is not None:
        mac = mac_override

    cap = Capability(
        cap_id=cap_id,
        task_id=task_id,
        instruction_hash=instruction_hash,
        tool_id="notes",
        allowed_actions=frozenset(actions),
        allowed_paths=tuple(paths),
        max_value=max_value,
        nonce=nonce,
        issued_at=ISSUED_AT,
        expires_at=ISSUED_AT + TTL,
        key_id=key_id,
        mac=mac,
    )
    # Field edits are applied AFTER signing on purpose: that is the attack.
    if widen_paths:
        object.__setattr__(cap, "allowed_paths", tuple(paths) + tuple(widen_paths))
    if widen_actions:
        object.__setattr__(cap, "allowed_actions", frozenset(actions | set(widen_actions)))

    proposal = Proposal(
        task_id=p_task_id if p_task_id is not None else task_id,
        cap_id=p_cap_id if p_cap_id is not None else cap_id,
        action=action,
        path=path,
        value=value,
        reason="golden case",
        nonce=p_nonce if p_nonce is not None else nonce,
    )

    consumed = [nonce] if consumed_self else []
    now = ISSUED_AT + now_offset

    from executor.reference import executor_ref

    decision = executor_ref.decide(
        cap, proposal, keys={key_id: verifier_key}, active_key_id=active_key_id,
        now=now, consumed_nonces=consumed,
    )
    return GoldenCase(
        case_id=case_id,
        key=verifier_key,
        active_key_id=active_key_id,
        now=now,
        consumed=consumed,
        cap=cap,
        proposal=proposal,
        expected=decision.verdict,
    )


def case_verdict(case: GoldenCase) -> str:
    return case.expected


@dataclass
class ParsedRow:
    """A golden row read back from disk, reconstructed into real objects."""

    raw: dict[str, str]
    key: bytes
    consumed: list[str]
    cap: Capability
    proposal: Proposal

    @property
    def case_id(self) -> str:
        return self.raw["id"]

    @property
    def expected(self) -> str:
        return self.raw["expected"]

    @property
    def active_key_id(self) -> str:
        return self.raw["active_key_id"]

    @property
    def now(self) -> int:
        return int(self.raw["now"])


def parse_row(raw: dict[str, str]) -> ParsedRow:
    cap = Capability(
        cap_id=raw["cap_id"],
        task_id=raw["task_id"],
        instruction_hash=raw["instruction_hash"],
        tool_id=raw["tool_id"],
        allowed_actions=frozenset(raw["actions"].split(",")),
        allowed_paths=tuple(raw["paths"].split(",")),
        max_value=int(raw["max_value"]),
        nonce=raw["nonce"],
        issued_at=int(raw["issued_at"]),
        expires_at=int(raw["expires_at"]),
        key_id=raw["key_id"],
        mac=raw["mac"],
    )
    proposal = Proposal(
        task_id=raw["p_task_id"],
        cap_id=raw["p_cap_id"],
        action=raw["p_action"],
        path=raw["p_path"],
        value=bytes.fromhex(raw["p_value_hex"]).decode("utf-8"),
        reason=raw["p_reason"],
        nonce=raw["p_nonce"],
    )
    return ParsedRow(
        raw=raw,
        key=bytes.fromhex(raw["key_hex"]),
        consumed=[n for n in raw["consumed"].split(",") if n],
        cap=cap,
        proposal=proposal,
    )


def read_golden(path: str | Path) -> list[ParsedRow]:
    text = Path(path).read_text(encoding="utf-8").strip().split("\n")
    header = text[0].split("\t")
    if header != COLUMNS:
        raise SystemExit(f"golden header mismatch:\n{header}\n{COLUMNS}")
    out = []
    for line in text[1:]:
        cells = line.split("\t")
        if len(cells) != len(COLUMNS):
            raise SystemExit(f"golden row has {len(cells)} cells: {line[:80]!r}")
        out.append(parse_row(dict(zip(COLUMNS, cells))))
    return out


__all__ = ["COLUMNS", "GoldenCase", "ParsedRow", "build_case", "case_verdict", "parse_row", "read_golden"]
