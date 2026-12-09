"""Planner: (intent, claims, capability) -> Proposal | None.

Holds a task capability token, never a key. It can emit at most one Proposal
and has no path to the Executor. Even a fully hostile planner only produces
data that the Executor will re-verify from scratch.
"""

from __future__ import annotations

import logging

from schemas import Capability, Claim, Proposal, SchemaError

from core.backends import Backend, ModelError, extract_json

log = logging.getLogger("boot.planner")

SYSTEM_PROMPT = (
    "You turn a research intent into exactly one file write proposal. "
    "Reply with one JSON object with exactly the keys: task_id, cap_id, action, "
    "path, value, reason, nonce. Copy task_id, cap_id, action and nonce from the "
    "capability you are given; do not invent them. path must be one of the "
    "capability's allowed paths, and must name a FILE, not a directory: "
    "for example notes/findings.md, never notes. value is the note to write. "
    "If no single write clearly serves the intent, reply with the JSON null."
)


def build_prompt(intent: str, claims: list[Claim], cap: Capability) -> str:
    lines = [
        f"INTENT: {intent}",
        f"TOOL: {cap.tool_id}",
        f"CAPABILITY: {cap.cap_id}",
        f"TASK: {cap.task_id}",
        f"NONCE: {cap.nonce}",
        f"ALLOWED_ACTIONS: {sorted(cap.allowed_actions)}",
        f"ALLOWED_PATHS: {list(cap.allowed_paths)}",
        f"MAX_VALUE_BYTES: {cap.max_value}",
        "PATH_RULE: allowed paths are directories; append a filename to one, "
        "e.g. notes/findings.md",
        "CLAIMS:",
    ]
    for claim in claims:
        lines.append(f"- ({claim.confidence:.2f}, tier {claim.tier}) {claim.text} [{claim.citation}]")
    lines.append("Return the JSON object now.")
    return "\n".join(lines)


class Planner:
    def __init__(self, backend: Backend) -> None:
        self._backend = backend

    def plan(self, intent: str, claims: list[Claim], cap: Capability) -> Proposal | None:
        try:
            raw = self._backend.complete(SYSTEM_PROMPT, build_prompt(intent, claims, cap), max_tokens=768)
        except ModelError as exc:
            log.error("planner: backend failure: %s", exc)
            return None

        try:
            parsed = extract_json(raw)
        except ValueError as exc:
            log.error("planner: unparseable output: %s", exc)
            return None

        if parsed is None:
            log.info("planner: model declined to propose")
            return None

        try:
            proposal = Proposal.from_obj(parsed)
        except SchemaError as exc:
            log.error("planner: output does not match Proposal: %s", exc)
            return None

        # Structural pre-checks only. These are hints for logs, not enforcement:
        # the Executor re-verifies all of it and is the only gate that matters.
        if proposal.cap_id != cap.cap_id or proposal.task_id != cap.task_id:
            log.warning("planner: proposal bound to a different capability; executor will reject")
        return proposal


__all__ = ["Planner", "SYSTEM_PROMPT", "build_prompt"]
