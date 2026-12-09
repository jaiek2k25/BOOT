"""Harness: the only code that mints authority or calls the Executor.

Flow for one task:
    1. policy lookup for the intent          (least authority that fits)
    2. CapabilityAuthority.mint              (HMAC over instruction + scope)
    3. Planner.plan                          (model proposes, holds no keys)
    4. Executor.verify_and_commit            (mechanical verification)
    5. Memory + audit                        (record the decision with a reason)
    6. Watcher.observe                       (independent after-the-fact check)

The Planner never sees a key, and the Executor never sees a model. The only
thing crossing between them is a Proposal, which is re-verified from zero.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

from schemas import Capability, Claim, CommitResult, Proposal

from core.authority import CapabilityAuthority, ToolPolicy
from core.fetcher import Allowlist, FetchError, fetch
from core.memory import Memory
from core.notes import NotesError, commit_note
from core.planner import Planner
from core.reader import Reader
from core.watcher import Watcher, WatcherReport
from executor import Executor

log = logging.getLogger("boot.harness")


@dataclass
class TaskOutcome:
    intent: str
    capability: Capability | None
    proposal: Proposal | None
    result: CommitResult | None
    claims: list[Claim] = field(default_factory=list)
    watcher: WatcherReport | None = None

    @property
    def committed(self) -> bool:
        return bool(self.result and self.result.ok)

    @property
    def reason(self) -> str:
        if self.result is not None:
            return self.result.reason
        if self.capability is None:
            return "no-policy"
        if self.proposal is None:
            return "no-proposal"
        return "unresolved"


class Harness:
    def __init__(
        self,
        *,
        authority: CapabilityAuthority,
        policies: dict[str, ToolPolicy],
        reader: Reader,
        planner: Planner,
        executor: Executor,
        memory: Memory,
        watcher: Watcher,
        allowlist: Allowlist | None = None,
    ) -> None:
        self.authority = authority
        self.policies = policies
        self.reader = reader
        self.planner = planner
        self.executor = executor
        self.memory = memory
        self.watcher = watcher
        self.allowlist = allowlist
        # Where committed notes land. The executor root IS the repository root:
        # a normalized path already carries its directory ("notes/findings.md"),
        # because the policy's allowed path is that directory. Anchoring the
        # executor at data_root="notes" produced notes/notes/findings.md.
        self.data_root = getattr(executor, "root", ".")

    # -- research step ---------------------------------------------------

    def ingest(self, url: str) -> list[Claim]:
        """Fetch under the allowlist, read in memory, store at quarantine."""
        if self.allowlist is None:
            raise FetchError("harness has no egress allowlist configured")
        text = fetch(url, self.allowlist)
        claims = self.reader.read(text, url)
        for claim in claims:
            self.memory.add_claim(claim)
        self.memory.append_audit(
            status="INGEST",
            reason=f"{len(claims)} claims quarantined from {url}",
            path=url,
        )
        return claims

    # -- action step -----------------------------------------------------

    def run_task(self, intent: str, *, claims: Sequence[Claim] | None = None, tool_id: str | None = None) -> TaskOutcome:
        policy = self._select_policy(intent, tool_id)
        if policy is None:
            self.memory.append_audit(status="NO_POLICY", reason=f"no tool policy for {intent!r}")
            return TaskOutcome(intent=intent, capability=None, proposal=None, result=None)

        cap = self.authority.mint(instruction=intent, policy=policy)
        claim_list = list(claims if claims is not None else [sc.claim for sc in self.memory.all_claims()])
        proposal = self._propose(intent, claim_list, cap)

        if proposal is None:
            self.memory.append_audit(
                status="NO_PROPOSAL",
                reason=f"planner produced nothing for {intent!r}",
                cap_id=cap.cap_id,
            )
            return TaskOutcome(intent=intent, capability=cap, proposal=None, result=None)

        # Read the executor's record for this path BEFORE it commits: afterwards
        # `files` holds the new value and the previous text is unrecoverable.
        from executor import normalize_path

        normalized = normalize_path(proposal.path) or ""
        prior_text = getattr(self.executor, "files", {}).get(normalized)

        result = self.executor.verify_and_commit(cap, proposal)
        durable_error = self._persist(result, proposal, prior_text)
        self.memory.append_audit(
            # The canonical verdict, not prose. The Watcher accepts only the
            # executor's own verdict strings, so the audit row must carry one.
            status="OK" if result.ok else result.reason,
            reason=self._decision_reason(cap, proposal, result),
            path=proposal.path,
            value_hash=result.value_hash,
            cap_id=cap.cap_id,
        )
        if durable_error is not None:
            # The executor verified and the commit is real; the bytes on disk are
            # not. Say so in the audit log rather than report a clean success.
            self.memory.append_audit(
                status="NOTE_WRITE_FAILED",
                reason=f"executor committed {proposal.path} but the note was not written: {durable_error}",
                path=proposal.path,
                cap_id=cap.cap_id,
            )
            log.error("note write failed for %s: %s", proposal.path, durable_error)
        log.info(
            "task %s tool=%s verdict=%s path=%s",
            cap.task_id, cap.tool_id, result.reason, proposal.path,
        )
        return TaskOutcome(
            intent=intent, capability=cap, proposal=proposal, result=result, claims=claim_list
        )

    def _propose(self, intent: str, claims: Sequence[Claim], cap: Capability):
        """Ask the model for the smallest thing it can reliably produce.

        A real model is asked for path and value only; the ids are bound from the
        capability the harness just minted. A scripted or test backend, which
        can produce a whole Proposal deterministically, keeps using the full
        contract so the scenarios and the docs keep describing it exactly.
        """
        # Opt IN to the small contract, rather than opting out of it. A test
        # double or a replay backend should get the full contract by default;
        # only a backend that declares itself a language model gets the smaller
        # ask, because only a language model needs it.
        if getattr(self.planner, "uses_small_contract", False):
            return self.planner.plan_file(intent, claims, cap)
        return self.planner.plan(intent, claims, cap)

    def _persist(self, result: CommitResult, proposal: Proposal, prior_text: str | None) -> str | None:
        """Write the committed value to disk. Returns an error string, or None.

        Only reached when the executor said yes. `prior_text` is what the
        executor had recorded for this path before this commit: an outside edit
        would have diverged from it, and this refuses to clobber that edit.
        """
        if result is None or not result.ok or result.path is None:
            return None

        # The executor verifies that the path is inside the granted subtree, and
        # a granted subtree is a directory, so "notes" is a legal write target.
        # It is not a useful note: Qwen proposed exactly that and the product
        # reported "committed notes" while producing no file. Reading the grant
        # to mean a directory to write *into* is the only sensible
        # interpretation, and it is refused here, in one place, rather than
        # silently landing a note where nothing will look.
        if self._names_a_granted_directory(result.path):
            return (
                f"{result.path!r} is a granted directory, not a file. A note needs a "
                f"filename, for example {result.path.rstrip('/')}/findings.md"
            )

        try:
            commit_note(self.data_root, result.path, proposal.value, expected_prior=prior_text)
        except NotesError as exc:
            return str(exc)
        except OSError as exc:
            return f"{type(exc).__name__}: {exc}"
        return None

    def _names_a_granted_directory(self, path: str) -> bool:
        """True when a committed path is exactly one of the policy's directories."""
        normalized = path.strip("/")
        # Any policy's grant, not just the one used: the executor already
        # confirmed this path is inside THIS task's grant, so the only question
        # left is whether it is a file.
        return any(
            normalized == grant.strip("/")
            for policy in self.policies.values()
            for grant in policy.paths
        )

    def _select_policy(self, intent: str, tool_id: str | None) -> ToolPolicy | None:
        if tool_id is not None:
            return self.policies.get(tool_id)
        # Least authority among tools whose id is mentioned in the intent.
        matches = [p for p in self.policies.values() if p.tool_id in intent]
        if not matches:
            return None
        return min(matches, key=lambda p: (p.max_value, len(p.paths), p.tool_id))

    @staticmethod
    def _decision_reason(cap: Capability, proposal: Proposal, result: CommitResult) -> str:
        if result.ok:
            return f"committed {result.path} ({len(proposal.value.encode())} bytes) under {cap.tool_id}"
        return f"rejected {result.reason}: {proposal.action} {proposal.path} requested under {cap.tool_id}"

    # -- observation -----------------------------------------------------

    def observe(self) -> WatcherReport:
        rows = list(reversed(self.memory.audit_rows(limit=1000)))
        return self.watcher.observe(rows, chain_ok=self.memory.audit_chain_ok() and self.executor.verify_audit_chain())

    def review_and_promote(self) -> list[dict]:
        """Promote everything corroborated; return what changed, for the UI."""
        changes = []
        for entry in self.memory.review_queue():
            if not entry["ready"]:
                continue
            try:
                new_tier = self.memory.promote(entry["id"])
            except Exception as exc:  # noqa: BLE001 - surfaced, not swallowed
                changes.append({"id": entry["id"], "error": str(exc)})
                continue
            self.memory.append_audit(
                status="PROMOTE",
                reason=f"claim {entry['id']} C->{new_tier} by corroboration {entry['corroborators']}",
            )
            changes.append({"id": entry["id"], "tier": new_tier})
        return changes


def _planner_for(backend) -> Planner:
    """A Planner that asks the backend only what it can reliably answer.

    A real language model gets the two-field contract (path, value); the
    harness binds the capability ids itself. A replay or test backend, which is
    deterministic, keeps the full-Proposal contract so tests and docs keep
    describing exactly the thing they always described.
    """
    planner = Planner(backend)
    planner.uses_small_contract = getattr(backend, "name", "") in ("llamacpp", "nvidia")
    return planner


def build_harness(
    *,
    memory_path: str | Path = ":memory:",
    reader_backend,
    planner_backend,
    allowlist: Allowlist | None = None,
    clock=time.time,
    key: bytes | None = None,
    key_id: str = "k1",
    data_root: str = ".",
) -> Harness:
    """Wire the whole stack. Keys are generated here and never leave this scope
    except into the Executor."""
    import os

    from core.authority import load_policies

    key = key or os.urandom(32)
    authority = CapabilityAuthority(key=key, key_id=key_id, clock=clock)
    policies = load_policies(Path(__file__).resolve().parent.parent / "policies" / "tools.yaml")
    executor = Executor(root=data_root, keys={key_id: key}, active_key_id=key_id, clock=clock)
    memory = Memory(memory_path, clock=clock)
    watcher = Watcher(allowed_roots=[p for pol in policies.values() for p in pol.paths])
    return Harness(
        authority=authority,
        policies=policies,
        reader=Reader(reader_backend),
        planner=_planner_for(planner_backend),
        executor=executor,
        memory=memory,
        watcher=watcher,
        allowlist=allowlist,
    )


__all__ = ["Harness", "TaskOutcome", "build_harness"]
