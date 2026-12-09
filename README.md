# BOOT

**Bounded, Offline, Observable Trust** — a signed, immutable live USB that boots a
locally-run, provenance-bound research agent. Authority is minted from the user's
instruction. Models propose. The executor commits.

---

## Status

V1 core is built and green. **Read the gaps before calling this shippable.**

| Area | State |
| :--- | :--- |
| Contracts (`schemas.py`) | Frozen, tested |
| Executor — Rust (`executor/src/lib.rs`) | **Written, not compiled.** No Rust toolchain in the build environment |
| Executor — Python reference | Green against 37 golden vectors |
| Golden parity (Python ↔ Rust) | Harness complete; **Rust half has never run** |
| Fetcher | Green (allowlist, scheme, port, size cap, redirects, no disk) |
| Reader / Planner | Green with scripted backend; **llama.cpp path never executed** (no weights) |
| Memory | Green: quarantine, corroboration ladder, append-only audit |
| UI | Green: loopback, token, Host check, no external assets |
| Pack (battery-materials) | 25 glossary terms, 4 source tiers, 15 domain evals |
| Image (`scripts/build_image.sh`) | Scaffold only; **does not produce a bootable image** |

`121 passed, 1 skipped` — the skip is the native-module parity test, which needs
`maturin`.

---

## Verify it yourself

```bash
python3 -m venv .venv && .venv/bin/pip install fastapi uvicorn python-multipart pyyaml httpx pytest

.venv/bin/python agent_core.py      # the four scenarios, 4/4
.venv/bin/python -m pytest          # core suite + domain evals
```

`agent_core.py` labels its own backend on every run (`scripted`, `python-reference`).
It never pretends a replay is a model.

### Building the Rust core

```bash
cd executor && cargo test                    # unit tests + golden vectors
cd pybind && maturin develop --release       # then: from executor import BACKEND -> "rust-native"
cd ../.. && pytest tests/test_executor_native.py
```

---

## Architecture

```
intent ──► Harness ──► CapabilityAuthority.mint ──► Capability (HMAC)
              │                                         │
              ▼                                         ▼
           Planner ──── Proposal ────────────────────► Executor
        (no keys, no network)                    (verify MAC, window,
              │                                  binding, nonce, action,
              ▼                                  path shape, path scope,
           Reader ◄── Fetcher                        value)
        (no tools)    (egress allowlist)               │
              │                                        ▼
              └──────────────► Memory ◄───────── commit + audit
                                 │
                             Watcher (nothing shared with the agent)
```

Fourteen verdicts, all exercised by the golden vectors:

`OK` `E_BAD_MAC` `E_UNKNOWN_KEY` `E_NOT_YET_VALID` `E_EXPIRED` `E_CAP_MISMATCH`
`E_TASK_MISMATCH` `E_NONCE_MISMATCH` `E_NONCE_REPLAY` `E_ACTION_NOT_ALLOWED`
`E_PATH_SHAPE` `E_PATH_NOT_ALLOWED` `E_VALUE_TOO_LARGE` `E_VALUE_SHAPE`

### Why the executor is trustworthy

- The MAC covers every granted field, length-prefixed and canonicalised. Edit
  `allowed_paths` after signing and you get `E_BAD_MAC`, not a wider grant.
- Signature is checked **first**, so an unsigned caller learns nothing else.
- Nonce is consumed before the write, so a crash cannot leave it reusable.
- Value limits are **byte** counts, matching Rust's `len()` — a 4097-character
  string of 2-byte characters exceeds an 8192-byte cap even though it is only
  4097 "characters".
- Path is normalised and shape-checked before scope, so traversal is reported as
  `E_PATH_SHAPE` rather than being mistaken for a scope miss.
- Zero third-party crates inside the boundary; SHA-256 and HMAC are in-file.

### Scope is a subtree grant

Granting `notes` permits `notes/archive/x`. That is an **issuance** decision made
in `policies/tools.yaml`, not verifier behaviour to rely on. Narrow the policy
when a task needs one directory — `tests/test_scenarios.py` asserts this
explicitly so nobody discovers it in production.

---

## Layout

```
AGENTS.md              session rules for any agent working here
schemas.py             frozen contracts
agent_core.py          single-file runner: the four scenarios
core/
  harness.py           the only place authority is minted or the executor called
  authority.py         capability issuance
  fetcher.py           egress allowlist, in-memory only
  reader.py            text -> Claim, no tools, no keys, no network
  planner.py           intent -> Proposal, no keys, no network
  memory.py            SQLite + optional sqlite-vec, quarantine + ladder
  watcher.py           independent observation
  ui/app.py            FastAPI on 127.0.0.1
executor/
  src/lib.rs           THE authority (Rust, zero deps)
  reference/           Python mirror, verdict-identical
  pybind/              PyO3 binding + maturin config
packs/battery-materials/
policies/tools.yaml    least-authority tool grants
tests/                 121 tests, including the four scenarios
tests/golden/          37 verification cases pinning Python == Rust
scripts/               gen_golden, ingest_pack, build_image, pre-commit
```

## Guardrails

`.git/hooks/pre-commit` (install: `cp scripts/pre-commit .git/hooks/`):

1. Refuses changes to `executor/` or `schemas.py` unless `ALLOW_CORE=1`.
2. Fails if a test diff removes more assertions than it adds.
3. Refuses `except: pass` and network imports outside the fetcher.

`tests/test_invariants.py` enforces the same rules structurally: only
`harness.py` mints, only `harness.py` commits, only `fetcher.py` imports
`urllib`, and `schemas.py` imports nothing that can do I/O.

---

## Known gaps

**Blocking V1:**

1. `executor/src/lib.rs` has never been compiled. Run `cargo test` first — the
   golden suite is written and waiting.
2. No weight has been loaded. The `LlamaCppBackend` path is written but untested.
3. `scripts/build_image.sh` is a scaffold. `bootd` and the initramfs signature
   check do not exist, so the image will not boot. The script says so and exits
   non-zero rather than emitting a plausible-looking artefact.
4. `models/MANIFEST` is an empty template. The build refuses to run without it.

**Deliberate omissions (V1 scope):** second pack, second language, Migration Kit,
consumer tier, TEE, unikernel.

**Not yet measured:** hours saved on search and citation verification. That is a
week-9 lab activity, and no amount of green tests substitutes for it.
