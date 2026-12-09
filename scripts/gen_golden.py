#!/usr/bin/env python3
"""Generate tests/golden/executor_cases.tsv.

Each row is one complete, self-contained verification scenario: key material,
capability fields, proposal fields, clock, consumed nonces, and the verdict the
Python reference produces. The Rust core must reproduce every verdict, and the
PyO3 binding must agree with the reference when it is installed.

Because the rows carry the MAC Python computed, they also pin the *canonical MAC
message format*: if either implementation changes a field order or separator, the
MACs stop matching and every row fails at once.

Run after any change to schemas.capability_mac_message or executor_ref.decide:
    python scripts/gen_golden.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from conftest_helpers import build_case  # noqa: E402

OUT = ROOT / "tests" / "golden" / "executor_cases.tsv"


def build_cases():
    """Every verdict, plus the boundaries that are easy to get wrong."""
    cases = []

    def add(cid, **kw):
        cases.append(build_case(cid, **kw))

    # -- happy paths --
    add("ok-plain", path="notes/lfp.md", value="91.2% at 1200 cycles")
    add("ok-nested", path="notes/summaries/lfp/fast-charge.md", value="nested path")
    add("ok-root-itself", path="notes", value="a file exactly at the grant root")
    add("ok-empty-value", value="")
    add("ok-max-value-exact", max_value=16, value="sixteen bytes!!!")  # 16 bytes
    add("ok-unicode-within-bytes", value="café ☕")  # 9 bytes

    # -- signature --
    add("bad-mac", mac_override="ab" * 32)
    add("bad-mac-widened-scope", widen_paths=["etc"], path="etc/passwd")
    add("bad-mac-widened-actions", widen_actions=["delete"], action="delete")
    add("bad-mac-wrong-key", sign_with_other=True)
    add("unknown-key", active_key_id="k2")
    add("unknown-key-id-not-held", key_id="k9")

    # -- time window --
    add("not-yet-valid", now_offset=-1)
    add("expired-at-boundary", now_offset=300)  # expires_at == issued_at+300
    add("ok-last-valid-second", now_offset=299)
    add("expired-long-ago", now_offset=86_400)

    # -- binding --
    add("cap-mismatch", p_cap_id="cap-other")
    add("task-mismatch", p_task_id="task-other")
    add("nonce-mismatch", p_nonce="0" * 32)
    add("nonce-replay", consumed_self=True)
    add("nonce-case", p_nonce="0123456789ABCDEF0123456789ABCDEF")

    # -- action --
    add("action-not-allowed", action="delete")

    # -- path shape --
    add("path-traversal", path="notes/../../etc/shadow")
    add("path-absolute", path="/etc/passwd")
    add("path-dot", path="notes/./lfp.md")
    add("path-empty-segment", path="notes//lfp.md")
    add("path-backslash", path="notes\\lfp.md")
    add("path-control-char", path="notes/lf\u0001p.md")
    add("path-trailing-slash", path="notes/")
    add("path-too-deep", path="notes/" + "/".join(["d"] * 20) + "/f.md")
    add("path-segment-too-long", path="notes/" + "a" * 256)

    # -- path scope --
    add("path-outside", path="etc/passwd")
    add("path-sibling-prefix", path="notesx/lfp.md")
    add("path-db", path="memory/claims.db")

    # -- value --
    add("value-too-large", max_value=8, value="nine byte")
    add("value-too-large-multibyte", max_value=8, value="ééééé")
    add("value-nul", value="abc\u0000def")

    return cases


def main() -> int:
    cases = build_cases()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    rows = [cases[0].columns()]
    verdicts = {}
    for case in cases:
        cells = case.row()
        if case.case_id in verdicts:
            raise SystemExit(f"duplicate case id {case.case_id}")
        verdicts[case.case_id] = cells[-1]
        rows.append(cells)

    lines = []
    for row in rows:
        for cell in row:
            if "\t" in cell or "\n" in cell:
                raise SystemExit(f"cell contains a tab/newline: {cell!r}")
        lines.append("\t".join(row))
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"wrote {len(cases)} cases to {OUT.relative_to(ROOT)}")
    for name, verdict in verdicts.items():
        print(f"  {verdict:<22} {name}")

    # Every verdict the executor can return should appear at least once, so a
    # refactor cannot quietly delete a branch's coverage.
    from executor.reference import executor_ref as ref

    all_verdicts = {
        v for k, v in vars(ref).items() if k.startswith("E_") or k == "OK"
    }
    seen = set(verdicts.values())
    missing = all_verdicts - seen
    if missing:
        print(f"WARNING: no golden case covers {sorted(missing)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
