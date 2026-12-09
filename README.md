# BOOT

**Bounded, Offline, Observable Trust** — a signed, immutable live USB that boots a
locally-run, provenance-bound research agent. Authority is minted from the user's
instruction. Models propose. The executor commits.

---

## Status

`191 passed, 1 skipped`

**Both halves of the executor are now verified.** 37 golden vectors agree
between the Rust core and the Python reference, and `cargo test` runs them.

| Area | State |
| :--- | :--- |
| Contracts (`schemas.py`) | Frozen, tested |
| Executor — Rust (`executor/src/lib.rs`) | **Verified.** `cargo test` 12/12, zero warnings, debug + release |
| Executor — Python reference | Green against 37 golden vectors, all 14 verdicts |
| Golden parity Python ↔ Rust | **Verified.** 37/37 vectors agree |
| Fetcher | Green: allowlist, scheme, port, size cap, redirects, no disk |
| Reader / Planner | **Verified with real weights.** Qwen3-0.6B Q4_K_M returns schema-valid cited claims |
| Weight provenance | Green: manifest pinning, hash verification, refuses unpinned/tampered weights |
| Memory | Green: quarantine, corroboration ladder, database-enforced append-only audit |
| UI | Green: loopback, token, Host check, no external assets, attestation state shown |
| **Image attestation** | **Green: Ed25519 signature over payload, fails closed on tamper/add/delete** |
| **bootd daemon** | **Green: refuses unattested payloads, loopback, 0600 token file** |
| **Image build** | **Works: signed payload + verified manifest. No kernel/initramfs (operator's)** |
| Pack (battery-materials) | 25 glossary terms, 4 source tiers, 15 domain evals |

### How the Rust half got verified

This environment has no rustup, and `static.rust-lang.org` and `crates.io` are
both unreachable. npm *is* reachable, and the `@rustbin` project publishes the
upstream toolchain components as npm tarballs. `scripts/install_rust_toolchain.sh`
assembles rustc, cargo and the standard library from those:

```bash
./scripts/install_rust_toolchain.sh          # -> /tmp/rust
export PATH=/tmp/rust/bin:$PATH
make verify                                  # both halves, one exit code
```

Result: `cargo test` 12/12, **zero warnings**, clean in debug and release. All 37
golden vectors agree between Rust and Python.

I checked this harness can actually fail: inserting a one-character off-by-one in
the expiry comparison (`>=` to `>`) makes it fail immediately with
`expired-at-boundary: rust=OK expected=E_EXPIRED`. A test that cannot fail is
worse than no test.

`scripts/check_rust_parity.py` still exits non-zero whenever the Rust half has
not run, so CI cannot mistake *not run* for *passed*.

**Still unbuilt: the PyO3 binding.** It needs `pyo3` from crates.io, which is
unreachable. The executor core is deliberately dependency-free, which is why it
could be verified here and the binding could not.

---

## Using it: install the model

The weights are not in the repo (397 MB, and this repo's snapshot cap is ~128 MB).
You have two equivalent options.

**Option A — let the repo fetch and verify them.** One command, ~30 s, every
fragment checked against its published SHA-256:

```bash
python scripts/fetch_model.py --models models
```

**Option B — download the GGUF yourself and drop it in `models/`.** This is the
flow most people will use, and it works with no extra step:

```bash
# e.g. Qwen3-0.6B-Q4_K_M.gguf, ~397 MB, from any mirror you trust
cp ~/Downloads/Qwen3-0.6B-Q4_K_M.gguf models/
python scripts/smoke_model.py        # hashes it, loads it, runs a real read
```

On first use an unpinned file is pinned automatically and the manifest entry says
so. Verification is unchanged: if the bytes ever change, the loader refuses. To
pin deliberately instead, run `scripts/pin_weights.py --write`.

The expected file is pinned by hash in `models/MANIFEST`:

```
ac2d97712095a558e31573f62f466a3f9d93990898b0ec79d7c974c1780d524a  Qwen3-0.6B-Q4_K_M.gguf
```

If your download's hash differs, it is a different file. That is the check
working, not a bug — do not edit the manifest to make it pass.

Requires `pip install llama-cpp-python` (a large source build; give it 10-20 min,
or use a prebuilt wheel).

**Verified end to end** on a clean clone: dropped the GGUF in, ran
`scripts/smoke_model.py`, and Qwen3-0.6B returned two cited claims from the LFP
paper, both schema-valid with the correct source URL.

## Verify it yourself

```bash
python3 -m venv .venv
.venv/bin/pip install fastapi uvicorn python-multipart pyyaml httpx pytest cryptography

.venv/bin/python agent_core.py                    # four scenarios, 4/4
.venv/bin/python agent_core.py --backend llama    # same four, real GGUF
.venv/bin/python -m pytest                        # 209 tests, 1 skipped

./scripts/build_image.sh --keys-dir build/keys    # signed payload
.venv/bin/python scripts/boot_verify.py --root build/payload --public-key build/boot.pub
```

`agent_core.py` labels its own backend on every run: `model backend: scripted`
or `model backend: llama.cpp (<file>)`. It never pretends a replay is a model.
The executor line is separate (`python-reference` vs the compiled Rust core).

### Run the daemon

```bash
.venv/bin/python -m core.daemon \
    --payload-root build/payload --public-key build/boot.pub \
    --endpoint /tmp/boot/endpoint --memory /tmp/boot/mem.db

cat /tmp/boot/endpoint     # 127.0.0.1 / <port> / <token>, mode 0600
curl "http://127.0.0.1:<port>/?token=<token>"
```

Tamper with any file in `build/payload` and the daemon exits 10 without writing
an endpoint file.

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

### Attestation at boot

```
init ──► S00verify ──► boot_verify.py ──► verify_image()
           │                (from initramfs, NOT the payload)
           └── non-zero ──► do not start bootd, ever
```

Two different integrity mechanisms, deliberately not merged:

| | Covers | Key type | Why |
| :--- | :--- | :--- | :--- |
| Capability HMAC | one grant, one task | symmetric | both ends on the appliance |
| Image Ed25519 | the payload tree | asymmetric | signing key is offline; a compromised appliance cannot re-sign itself |

Using an HMAC for the image would be a real flaw: the appliance would hold the
key needed to forge its own boot.

### Why the executor is trustworthy

- MAC covers every granted field, length-prefixed. Edit `allowed_paths` after
  signing and you get `E_BAD_MAC`, not a wider grant.
- Signature checked **first**, so an unsigned caller learns nothing else.
- Nonce consumed before the write, so a crash cannot leave it reusable.
- Value limits are **byte** counts, matching Rust's `len()`.
- Path normalised and shape-checked before scope, so traversal is
  `E_PATH_SHAPE`, not a scope miss.
- Zero third-party crates inside the boundary; SHA-256 and HMAC are in-file.

### Scope is a subtree grant

Granting `notes` permits `notes/archive/x`. That is an **issuance** decision in
`policies/tools.yaml`, not verifier behaviour. Narrow the policy when a task needs
one directory — `tests/test_scenarios.py` asserts this explicitly.

---

## Layout

```
AGENTS.md              session rules for any agent working here
schemas.py             frozen contracts
agent_core.py          single-file runner: the four scenarios
core/
  harness.py           the only place authority is minted or the executor called
  authority.py         capability issuance
  attest.py            Ed25519 image signing and verification
  daemon.py            bootd: attest, then serve on loopback
  models.py            weight manifest pinning and hash verification
  fetcher.py           egress allowlist, in-memory only
  reader.py            text -> Claim, no tools, no keys, no network
  planner.py           intent -> Proposal, no keys, no network
  memory.py            SQLite + optional sqlite-vec, quarantine + ladder
  watcher.py           independent observation
  ui/app.py            FastAPI on 127.0.0.1
executor/
  src/lib.rs           THE authority (Rust, zero deps, uncompiled here)
  reference/           Python mirror, verdict-identical
  pybind/              PyO3 binding + maturin config
  tests/golden.rs      replays the golden vectors through Rust
packs/battery-materials/
policies/tools.yaml    least-authority tool grants
tests/                 191 tests including the four scenarios
tests/golden/          37 verification cases pinning Python == Rust
scripts/               gen_golden, ingest_pack, sign_image, boot_verify,
                       S00verify, build_image, pin_weights, check_rust_parity,
                       pre-commit
```

## Guardrails

`.git/hooks/pre-commit` (`cp scripts/pre-commit .git/hooks/`):

1. Refuses changes to `executor/` or `schemas.py` unless `ALLOW_CORE=1`.
2. Fails if a test diff removes more assertions than it adds.
3. Refuses `except: pass` and network imports outside the fetcher.

`tests/test_invariants.py` enforces the same structurally: only `harness.py`
mints, only `harness.py` commits, only `fetcher.py` imports `urllib`, and
`schemas.py` imports nothing that can do I/O.

## Known gaps

**Blocking V1:**

1. **PyO3 binding never compiled.** Needs `pyo3` from crates.io. The executor
   core itself is verified; only the marshalling layer that exposes it to Python
   is unbuilt.
2. **Model quality is unmeasured at scale.** Qwen3-0.6B does satisfy the Claim
   contract on the fixtures, but 0.6B is small. It reported confidence 1.0 on
   every claim, which is not a calibrated number and will need prompt work before
   the confidence field is worth anything. The plan's 1.7B target was not
   reachable from this environment; the 0.6B is what could be verified here.
3. **No kernel or initramfs.** `build_image.sh` produces an attested *payload*.
   The boot chain (`S00verify` from initramfs, read-only mount, no shell) is
   documented in `build/README-INSTALL.md` and is the operator's to assemble.
4. **No lab measurement.** Hours saved on search and citation verification is a
   week-9 activity, and no amount of green tests substitutes for it.

**Deliberate omissions (V1 scope):** second pack, second language, Migration Kit,
consumer tier, TEE, unikernel.
