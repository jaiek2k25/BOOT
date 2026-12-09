"""Planner: (intent, claims, capability) -> Proposal | None.

Holds a task capability token, never a key. It can emit at most one Proposal
and has no path to the Executor. Even a fully hostile planner only produces
data that the Executor will re-verify from scratch.

TWO CONTRACTS, AND WHY

The model is asked for the smallest thing it can actually do, and the harness
fills in the rest from the capability it already minted. Qwen3-0.6B, asked for
all seven Proposal fields at once, reliably produced a valid-looking object
with "path": "notes" (a directory) and an empty value - its own reasoning said
"the path would be notes/findings.md" and then it wrote "notes". Asked for two
fields, path and value, it produced "notes/lfp.md" first time and every time.

So: the model chooses WHAT to write and WHERE inside the granted directory. The
harness supplies task_id, cap_id, action and nonce, which it already knows and
which the Executor checks against the MAC anyway. This is not a weakened
contract - a model could only ever get those fields wrong, and being wrong about
them was a guaranteed rejection, not a security property. Choosing a path inside
a grant is the part that needs judgement, and that is still the model's job.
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


MODEL_SYSTEM_PROMPT = (
    "You write exactly ONE file. Reply with a single JSON object and nothing "
    "else: " + '{"path": "<dir>/<name>.md", "value": "<markdown note>"} . '
    "Do not reply with one object per claim; put every claim into the value of "
    "the one object. path must be inside one of ALLOWED_DIRS and must end in "
    ".md, with no spaces and no % characters in the filename. value is the note "
    "itself, using the claims given."
)


def build_model_prompt(intent: str, claims: list[Claim], cap: Capability) -> str:
    """The small prompt. Only what the model is asked to decide."""
    lines = [
        f"INTENT: {intent}",
        f"ALLOWED_DIRS: {list(cap.allowed_paths)}",
        f"MAX_BYTES: {cap.max_value}",
        "CLAIMS:",
    ]
    for claim in claims:
        lines.append(f"- {claim.text} [{claim.citation}]")
    lines.append('Reply with {"path": ..., "value": ...} now.')
    return "\n".join(lines)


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
    #: Ask this backend for path+value only. Set by the wiring for real models,
    #: which cannot reliably emit a whole Proposal.
    uses_small_contract = False

    def __init__(self, backend: Backend) -> None:
        self._backend = backend
        self.backend = backend

    def plan_file(self, intent: str, claims: list[Claim], cap: Capability) -> Proposal | None:
        """Ask for path+value only, then bind it to the capability.

        Returns None on any model or parse failure. The result is a Proposal
        whose ids come from `cap`, never from the model, so a hallucinated
        task_id or nonce cannot reach the Executor at all.
        """
        try:
            raw = self._backend.complete(
                MODEL_SYSTEM_PROMPT,
                build_model_prompt(intent, claims, cap),
                max_tokens=700,
            )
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
        if not isinstance(parsed, dict):
            log.error("planner: expected a JSON object, got %s", type(parsed).__name__)
            return None

        path = parsed.get("path")
        value = parsed.get("value")
        if not isinstance(path, str) or not path.strip():
            log.error("planner: model gave no path")
            return None
        if not isinstance(value, str) or not value.strip():
            log.error("planner: model gave no value for %s", path)
            return None

        # A directory or a non-markdown name is a shape error the model can
        # plausibly make. Naming it here gives a useful log line instead of a
        # silent NOTE_WRITE_FAILED three layers down.
        if not path.endswith(".md") or path.rstrip("/").split("/")[-1] == "":
            log.error("planner: %r is not a .md file path", path)
            return None

        return Proposal(
            task_id=cap.task_id,
            cap_id=cap.cap_id,
            action=sorted(cap.allowed_actions)[0] if cap.allowed_actions else "write",
            path=path.strip(),
            value=value,
            reason=f"write the extracted claims per: {intent}"[:500],
            nonce=cap.nonce,
        )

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
