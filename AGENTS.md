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
- Reader has no tools, no keys, and no network code of its own. The *backend* it
  is handed may reach a model provider; that backend is core/remote.py and it is
  the single allowed exception. See "ONLINE MODE" below.
- Never write raw fetched content to disk.
- Never add a network call to Reader or Planner. If a new backend needs the
  network it goes in core/remote.py and nowhere else, and the invariant test in
  tests/test_invariants.py must be updated deliberately, not loosened.
- Tests before implementation. Run `pytest` (and `cargo test` when a toolchain is
  present) before proposing any commit.
- Do not modify tests to make them pass. Report the failure instead.
- No `except: pass`. Log and return explicit errors.

## ONLINE MODE (the documented exception)

`--mode online` sends the source text of documents being read to NVIDIA NIM.
This is a real, accepted trade-off, not an oversight. The rules that keep it
contained:

- `core/remote.py` is the only new module allowed to open a socket. Retrieval is
  still governed only by the egress allowlist in `core/fetcher.py`.
- The Executor, the capability MAC, the nonce ledger and the path checks are
  untouched by it. Model output cannot mint authority online any more than
  offline.
- The API key is never logged, never put in an exception message, and never in a
  URL. `core.remote.redact` is applied to every error path.
- `--mode auto` may *select* online when a key is present, and says so. It must
  never silently succeed by sending a document somewhere the operator did not
  ask for. `--mode offline` never opens a socket.
- The UI banner states ONLINE vs offline on every page. Do not remove it.

## REPO MAP

- `schemas.py`     frozen contracts (Claim, Capability, Proposal, CommitResult)
- `core/`          Python orchestration: harness, fetcher, reader, planner, memory, watcher, ui
- `executor/`      security core
  - `src/lib.rs`           zero-dependency Rust verifier/committer (authoritative)
  - `reference/`           Python mirror of `src/lib.rs`, used when the native
                           module is not built. Must stay verdict-identical.
  - `pybind/`              PyO3 binding + maturin config
- `packs/`         domain data (glossary, source tiers, evals, adapter slot)
- `core/remote.py` online model backend (NVIDIA NIM), the only socket besides the fetcher
- `core/runtime.py` the one place that decides offline / online / replay
- `core/replay.py` deterministic reader+planner, so the demo works with no model
- `core/notes.py` committed notes reach the disk, atomically
- `core/local_sources.py` bundled `fixture://` papers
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
