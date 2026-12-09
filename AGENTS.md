# AGENTS.md — read this file at the start of every session

## INVARIANT (never violate)

Authority is minted by the harness from the user's instruction.
Models propose. The Executor commits. No model in the enforcement path.

## NON-NEGOTIABLES

- `executor/` is the security core. Do not change verification, HMAC, nonce, or
  path/action/value validation logic without an explicit human instruction in the
  current session. Scaffolding and the PyO3 binding only.
- `schemas.py` is frozen. Do not add, rename, or reorder fields without explicit
  human sign-off recorded in the commit message.
- Reader has no tools, no keys, no network beyond the egress allowlist.
- Never write raw fetched content to disk.
- Never add a network call to Reader or Planner.
- Tests before implementation. Run `pytest` (and `cargo test` when a toolchain is
  present) before proposing any commit.
- Do not modify tests to make them pass. Report the failure instead.
- No `except: pass`. Log and return explicit errors.

## REPO MAP

- `schemas.py`     frozen contracts (Claim, Capability, Proposal, CommitResult)
- `core/`          Python orchestration: harness, fetcher, reader, planner, memory, watcher, ui
- `executor/`      security core
  - `src/lib.rs`           zero-dependency Rust verifier/committer (authoritative)
  - `reference/`           Python mirror of `src/lib.rs`, used when the native
                           module is not built. Must stay verdict-identical.
  - `pybind/`              PyO3 binding + maturin config
- `packs/`         domain data (glossary, source tiers, evals, adapter slot)
- `policies/`      tool capabilities the harness is allowed to mint
- `tests/`         regression suite — the four scenarios must stay green
- `scripts/`       build/ingest/hook tooling

## PARITY RULE

`executor/src/lib.rs` and `executor/reference/executor_ref.py` must return the
same verdict for every row of `tests/golden/executor_cases.tsv`. If you change
one, change the other and regenerate the golden file:

```
python scripts/gen_golden.py && pytest tests/test_executor_parity.py -q
cargo test --manifest-path executor/Cargo.toml
```

## PROTECTED PATHS

`executor/` and `schemas.py` are rejected by the pre-commit hook unless
`ALLOW_CORE=1` is set deliberately by a human.
