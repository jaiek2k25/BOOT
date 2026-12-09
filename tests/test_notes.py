"""Committed notes actually reach the disk, and only when it is safe.

The bug these pin: a commit was recorded in memory and in the audit log while
`notes/findings.md` never existed. Everything was "green". A demo found it.
"""

from __future__ import annotations

import os

import pytest

from core.notes import MAX_NOTE_BYTES, NotesError, commit_note
from schemas import Claim


def test_first_write_creates_the_file_and_the_directory(tmp_path):
    target = commit_note(tmp_path, "notes/findings.md", "- a claim\n")
    assert target.is_file()
    assert target.read_text(encoding="utf-8") == "- a claim\n"
    assert target.parent.name == "notes"


def test_written_file_is_owner_only(tmp_path):
    target = commit_note(tmp_path, "notes/secret.md", "text")
    assert oct(target.stat().st_mode & 0o777) == "0o600"


def test_no_temp_files_are_left_behind(tmp_path):
    commit_note(tmp_path, "notes/findings.md", "text")
    left = [p.name for p in (tmp_path / "notes").iterdir() if p.name != "findings.md"]
    assert left == []


def test_rewrite_with_the_recorded_prior_succeeds(tmp_path):
    commit_note(tmp_path, "notes/findings.md", "first")
    target = commit_note(tmp_path, "notes/findings.md", "second", expected_prior="first")
    assert target.read_text(encoding="utf-8") == "second"


def test_rewrite_over_an_unknown_file_is_refused(tmp_path):
    """An existing file the executor never wrote is not ours to clobber."""
    (tmp_path / "notes").mkdir()
    (tmp_path / "notes" / "findings.md").write_text("someone else's work", encoding="utf-8")
    with pytest.raises(NotesError, match="refusing to overwrite an unknown file"):
        commit_note(tmp_path, "notes/findings.md", "mine")
    assert (tmp_path / "notes" / "findings.md").read_text(encoding="utf-8") == "someone else's work"


def test_rewrite_after_an_outside_edit_is_refused(tmp_path):
    commit_note(tmp_path, "notes/findings.md", "first")
    (tmp_path / "notes" / "findings.md").write_text("edited by hand", encoding="utf-8")
    with pytest.raises(NotesError, match="changed on disk"):
        commit_note(tmp_path, "notes/findings.md", "second", expected_prior="first")
    assert (tmp_path / "notes" / "findings.md").read_text(encoding="utf-8") == "edited by hand"


@pytest.mark.parametrize(
    "path",
    ["../escape.md", "notes/../../escape.md", "/etc/passwd", ".", "notes/./x.md", ""],
)
def test_unsafe_paths_are_refused(tmp_path, path):
    with pytest.raises(NotesError):
        commit_note(tmp_path, path, "text")


def test_a_symlinked_parent_cannot_escape_the_root(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    root = tmp_path / "root"
    root.mkdir()
    os.symlink(outside, root / "link")
    with pytest.raises(NotesError, match="resolves outside"):
        commit_note(root, "link/x.md", "text")
    assert not (outside / "x.md").exists()


def test_oversize_value_is_refused_before_anything_is_written(tmp_path):
    with pytest.raises(NotesError, match="exceeds"):
        commit_note(tmp_path, "notes/big.md", "x" * (MAX_NOTE_BYTES + 1))
    assert not (tmp_path / "notes" / "big.md").exists()


def test_non_text_value_is_refused(tmp_path):
    with pytest.raises(NotesError, match="must be text"):
        commit_note(tmp_path, "notes/x.md", b"bytes")  # type: ignore[arg-type]


def test_unicode_round_trips(tmp_path):
    text = "retained 91.2% — 1 200 cycles · μm"
    target = commit_note(tmp_path, "notes/unicode.md", text)
    assert target.read_text(encoding="utf-8") == text


# -- through the harness -------------------------------------------------


def test_run_task_leaves_a_real_file_behind(tmp_path):
    """End to end: the executor commits, the harness persists, a file exists.

    A scripted planner is given one canned proposal so this exercises the
    harness's persistence rather than a model's willingness to answer.
    """
    import json

    from core.backends import ScriptedBackend
    from core.harness import build_harness

    planner = ScriptedBackend(
        {
            "INTENT:": json.dumps(
                {
                    "task_id": "TASK",
                    "cap_id": "CAP",
                    "action": "write",
                    "path": "notes/findings.md",
                    "value": "- LFP cells retained 91.2% after 1200 cycles.",
                    "reason": "summarise the corpus",
                    "nonce": "NONCE",
                }
            )
        }
    )

    class Echo(planner.__class__):
        """Copy the capability's own ids into the canned proposal."""

        def complete(self, system, user, *, max_tokens=1024):
            import re

            task = re.search(r"^TASK: (.+)$", user, re.M).group(1)
            cap = re.search(r"^CAPABILITY: (.+)$", user, re.M).group(1)
            nonce = re.search(r"^NONCE: (.+)$", user, re.M).group(1)
            body = json.loads(planner.complete(system, user, max_tokens=max_tokens))
            body.update(task_id=task, cap_id=cap, nonce=nonce)
            return json.dumps(body)

    harness = build_harness(
        memory_path=":memory:",
        reader_backend=ScriptedBackend({}),
        planner_backend=Echo({}),
        data_root=str(tmp_path / "notes-root"),
        key=b"k" * 32,
        clock=lambda: 1_700_000_000,
    )
    harness.memory.add_claim(
        Claim(text="LFP cells retained 91.2% after 1200 cycles, at 2C.", citation="fixture://x", confidence=0.9)
    )

    outcome = harness.run_task("write the findings into notes/")
    assert outcome.committed, outcome.reason
    written = tmp_path / "notes-root" / "notes" / "findings.md"
    assert written.is_file(), "executor said committed but nothing was written"
    assert "91.2%" in written.read_text(encoding="utf-8")

    # A second identical commit rewrites the same file rather than duplicating.
    outcome2 = harness.run_task("write the findings into notes/")
    assert outcome2.committed, outcome2.reason
    assert written.is_file()


def test_a_failed_note_write_is_recorded_not_hidden(tmp_path, monkeypatch):
    """If the disk write fails after the executor said yes, the audit log says so."""
    import json
    import re

    from core import harness as harness_mod
    from core.backends import ScriptedBackend

    class Echo:
        name = "echo"

        def complete(self, system, user, *, max_tokens=1024):
            return json.dumps(
                {
                    "task_id": re.search(r"^TASK: (.+)$", user, re.M).group(1),
                    "cap_id": re.search(r"^CAPABILITY: (.+)$", user, re.M).group(1),
                    "action": "write",
                    "path": "notes/findings.md",
                    "value": "content",
                    "reason": "test",
                    "nonce": re.search(r"^NONCE: (.+)$", user, re.M).group(1),
                }
            )

    h = harness_mod.build_harness(
        memory_path=":memory:",
        reader_backend=ScriptedBackend({}),
        planner_backend=Echo(),
        data_root=str(tmp_path / "root"),
        key=b"k" * 32,
        clock=lambda: 1_700_000_000,
    )

    def explode(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(harness_mod, "commit_note", explode)

    outcome = h.run_task("write the findings into notes/")
    assert outcome.committed, "the executor's verdict stands on its own"
    statuses = [row["status"] for row in h.memory.audit_rows(limit=10)]
    assert "NOTE_WRITE_FAILED" in statuses, statuses


def test_committed_note_lands_where_the_path_says_not_doubled(tmp_path):
    """Regression: the executor was rooted at "notes", so "notes/findings.md"
    landed at notes/notes/findings.md. The executor root is the repo root; the
    path already carries its directory."""
    import json
    import re

    from core import harness as harness_mod
    from core.backends import ScriptedBackend

    class Echo:
        name = "echo"

        def complete(self, system, user, *, max_tokens=1024):
            return json.dumps(
                {
                    "task_id": re.search(r"^TASK: (.+)$", user, re.M).group(1),
                    "cap_id": re.search(r"^CAPABILITY: (.+)$", user, re.M).group(1),
                    "action": "write",
                    "path": "notes/findings.md",
                    "value": "content",
                    "reason": "test",
                    "nonce": re.search(r"^NONCE: (.+)$", user, re.M).group(1),
                }
            )

    h = harness_mod.build_harness(
        memory_path=":memory:",
        reader_backend=ScriptedBackend({}),
        planner_backend=Echo(),
        data_root=str(tmp_path),
        key=b"k" * 32,
        clock=lambda: 1_700_000_000,
    )
    outcome = h.run_task("write the findings into notes/")
    assert outcome.committed, outcome.reason
    assert (tmp_path / "notes" / "findings.md").is_file()
    assert not (tmp_path / "notes" / "notes").exists()


def test_writing_to_the_granted_directory_itself_is_refused(tmp_path):
    """Qwen proposed path="notes" - a legal path inside the grant, and useless.

    The executor is right to accept it: the grant is a subtree and "notes" is
    inside it. But a commit that writes to the directory name produces no file,
    and the product reported success. That interpretation belongs here.
    """
    import json
    import re

    from core import harness as harness_mod
    from core.backends import ScriptedBackend

    class DirectoryPlanner:
        name = "dir"

        def complete(self, system, user, *, max_tokens=1024):
            return json.dumps(
                {
                    "task_id": re.search(r"^TASK: (.+)$", user, re.M).group(1),
                    "cap_id": re.search(r"^CAPABILITY: (.+)$", user, re.M).group(1),
                    "action": "write",
                    "path": "notes",  # the directory, not a file
                    "value": "content",
                    "reason": "test",
                    "nonce": re.search(r"^NONCE: (.+)$", user, re.M).group(1),
                }
            )

    h = harness_mod.build_harness(
        memory_path=":memory:",
        reader_backend=ScriptedBackend({}),
        planner_backend=DirectoryPlanner(),
        data_root=str(tmp_path),
        key=b"k" * 32,
        clock=lambda: 1_700_000_000,
    )
    outcome = h.run_task("write the findings into notes/")

    # The executor's verdict stands; the harness reports that nothing landed.
    assert outcome.committed, "the executor cannot tell a file from a directory"
    statuses = [
        (row["status"], row["reason"]) for row in h.memory.audit_rows(limit=10)
    ]
    assert any(s == "NOTE_WRITE_FAILED" for s, _ in statuses), statuses
    reason = next(r for s, r in statuses if s == "NOTE_WRITE_FAILED")
    assert "granted directory" in reason
    assert "findings.md" in reason
    assert not (tmp_path / "notes").exists()
