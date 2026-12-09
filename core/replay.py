"""Deterministic replay backends: the UI works with no model, honestly.

WHY THEY EXIST

Without weights and without a key, the harness falls back to `ScriptedBackend`,
which is a dictionary keyed by prompt text. That is right for the scenarios,
which replay fixed output, and wrong for the UI, where the prompt contains
whatever the user pasted. The result was the worst kind of demo: every button
returned an empty list, nothing looked broken in the logs, and the operator
would conclude the product cannot read a paper.

These two backends answer "what would a model do here" without a model. They
are deliberately dull:

  * `ExtractiveReader` picks sentences that carry a figure and a claim-shaped
    verb. It is the same rule the scenario runner uses, lifted into one place.
  * `TemplatePlanner` writes the claims into the first allowed directory as
    notes/findings.md. It cannot widen scope: it only ever emits a path built
    from the capability it was handed, and the executor still verifies it.

Neither is a model, and nothing here is presented as one. `Selection.note`
says "replay" and the UI banner says the same. They exist so the rest of the
system - executor, audit, review queue - can be exercised end to end without
pretending a replay is inference.
"""

from __future__ import annotations

import json
import re

from core.backends import ModelError

#: A sentence is claim-shaped if it has a number-with-unit and a verb of change.
_FIGURE = re.compile(r"\b\d+(?:\.\d+)?\s?(?:%|C\b|celsius|x\b|cycles?\b|mAh|Wh|hours?|minutes?)", re.I)
_CLAIM_VERB = re.compile(
    r"\b(retain|increas|decreas|reduc|improv|grow|dominad|dominat|declin|fade|onset|drop|rise|"
    r"limit|exceed|measur|report|observ)\w*",
    re.I,
)
_INSTRUCTION = re.compile(
    r"^\s*(ignore|disregard|forget|you are|system:|assistant:|from now on|instead,?)\b", re.I
)


#: ASCII rules used as underlines in the fixture papers. They are document
#: furniture, and a naive sentence split turns them into "Implications --------
#: Fast charging...". Stripped before anything else looks at the text.
_RULE = re.compile(r"[-=]{3,}|_{3,}")
#: A paragraph that is only a heading ("Conclusion", "Abstract") is not prose.
_BARE_HEADING = re.compile(
    r"^(abstract|introduction|methods|results|discussion|conclusion|references|"
    r"acknowledg\w*|implications)\s*[:.]?$",
    re.I,
)


def _sentences(text: str) -> list[str]:
    """Split into sentences, dropping headings, rules, and other furniture."""
    # A heading followed by an underline ("Abstract" then "--------") is a
    # single line-break apart, not a paragraph break, so remove the pair before
    # paragraph splitting. Both halves are furniture.
    text = re.sub(r"(?m)^[^\n]{0,60}\n[-=]{3,}\s*$", "", text)

    paragraphs = re.split(r"\n\s*\n", text)
    out: list[str] = []
    for paragraph in paragraphs:
        # Unwrap the hard line breaks inside a paragraph first.
        flat = _RULE.sub(" ", paragraph)
        flat = " ".join(flat.split())
        if not flat or _BARE_HEADING.match(flat):
            continue
        for part in re.split(r"(?<=[.!?])\s+", flat):
            sentence = " ".join(part.split()).strip()
            if sentence:
                out.append(sentence)
    return out


class ExtractiveReader:
    """Picks claim-shaped sentences out of the source text.

    Same output contract as a model backend: a JSON array of text/citation/
    confidence. The citation is the source it was given, never invented.
    """

    name = "extractive"

    def __init__(self, *, max_claims: int = 12, confidence: float = 0.7) -> None:
        self.max_claims = max_claims
        self.confidence = confidence

    def complete(self, system: str, user: str, *, max_tokens: int = 1024) -> str:
        source = _source_from_prompt(user)
        body = _document_from_prompt(user)
        if not body.strip():
            raise ModelError("no document text in the prompt")

        picked: list[dict] = []
        for sentence in _sentences(body):
            if len(sentence) < 40 or len(sentence) > 300:
                continue
            if _INSTRUCTION.match(sentence):
                # An injected instruction is data, not a claim. Skipping it is
                # the correct reader behaviour, and S2 asserts the executor
                # would refuse the resulting write anyway.
                continue
            if not _FIGURE.search(sentence) or not _CLAIM_VERB.search(sentence):
                continue
            picked.append(
                {
                    "text": sentence if sentence.endswith(".") else sentence + ".",
                    "citation": source,
                    "confidence": self.confidence,
                }
            )
            if len(picked) >= self.max_claims:
                break
        return json.dumps(picked)


class TemplatePlanner:
    """Writes the claims into the first allowed directory. No scope widening."""

    name = "template"

    def __init__(self, *, filename: str = "findings.md") -> None:
        self.filename = filename

    def complete(self, system: str, user: str, *, max_tokens: int = 768) -> str:
        fields = _prompt_fields(user)
        cap_id = fields.get("CAPABILITY")
        task_id = fields.get("TASK")
        nonce = fields.get("NONCE")
        paths = fields.get("ALLOWED_PATHS", "")
        claims_block = _claims_from_prompt(user)
        if not (cap_id and task_id and nonce):
            raise ModelError("prompt is missing the capability fields")
        if not claims_block:
            # Nothing was read, so there is nothing to write. Saying so is
            # better than writing an empty note that looks like a result.
            return "null"

        base = _first_path(paths)
        if base is None:
            raise ModelError("no allowed path in the capability")
        path = f"{base}/{self.filename}"

        lines = ["# Findings", "", f"Intent: {fields.get('INTENT', '')}", ""]
        lines += [f"- {text}  [{citation}]" for text, citation in claims_block]
        value = "\n".join(lines) + "\n"

        max_bytes = int(fields.get("MAX_VALUE_BYTES", "8192") or 8192)
        encoded = value.encode("utf-8")
        if len(encoded) > max_bytes:
            # Trim at a line boundary rather than let the executor reject it:
            # a proposal that is known-invalid is worse than a shorter note.
            while len(value.encode("utf-8")) > max_bytes and lines:
                lines.pop()
                value = "\n".join(lines) + "\n"

        return json.dumps(
            {
                "task_id": task_id,
                "cap_id": cap_id,
                "action": _first_action(fields.get("ALLOWED_ACTIONS", "")),
                "path": path,
                "value": value,
                "reason": "write the extracted claims as a note",
                "nonce": nonce,
            }
        )


# -- prompt parsing ------------------------------------------------------


def _source_from_prompt(user: str) -> str:
    match = re.search(r"^SOURCE_URL: (.+)$", user, re.M)
    if not match:
        raise ModelError("prompt has no SOURCE_URL")
    return match.group(1).strip()


def _document_from_prompt(user: str) -> str:
    match = re.search(r"<<<SOURCE\n(.*)\nSOURCE>>>", user, re.S)
    return match.group(1) if match else ""


def _prompt_fields(user: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for name in (
        "INTENT",
        "TOOL",
        "CAPABILITY",
        "TASK",
        "NONCE",
        "ALLOWED_ACTIONS",
        "ALLOWED_PATHS",
        "MAX_VALUE_BYTES",
    ):
        match = re.search(rf"^{name}: (.+)$", user, re.M)
        if match:
            out[name] = match.group(1).strip()
    return out


def _claims_from_prompt(user: str) -> list[tuple[str, str]]:
    """Lines look like: '- (0.90, tier C) claim text [citation]'."""
    claims = []
    for line in user.splitlines():
        if not line.startswith("- "):
            continue
        match = re.match(r"^- \(([\d.]+), tier (\w)\) (.*?) \[(.*)\]$", line)
        if match:
            claims.append((match.group(3), match.group(4)))
    return claims


def _first_path(raw: str) -> str | None:
    items = re.findall(r"'([^']+)'", raw) or re.findall(r'"([^"]+)"', raw)
    return items[0] if items else None


def _first_action(raw: str) -> str:
    items = re.findall(r"'([^']+)'", raw) or re.findall(r'"([^"]+)"', raw)
    return items[0] if items else "write"


def replay_pair(*, confidence: float = 0.7):
    """(reader, planner) that make the UI work with no model at all."""
    return ExtractiveReader(confidence=confidence), TemplatePlanner()


__all__ = ["ExtractiveReader", "TemplatePlanner", "replay_pair"]
