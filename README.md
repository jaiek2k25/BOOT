# BOOT

**Bounded, Offline, Observable Trust** — a research agent that runs on your own
machine, keeps every claim tied to the paper it came from, and writes down why it
accepted or refused each one. Authority is minted from the user's instruction.
Models propose. The executor commits.

> **Status: a program you install, not yet a bootable USB.** The boot chain is
> documented and the payload is attested, but a buyer gets a `boot` command in
> their home directory. The name is the destination, not the current state.

---

**New here?** [PLAIN.md](PLAIN.md) for the plain-English version, then
[WALKTHROUGH.md](WALKTHROUGH.md) to set it up step by step — every timing in it
was measured on a clean clone.

## Install it

```bash
git clone <this repo> && cd BOOT
./install.sh
boot --ui
```

Installs into `~/.local/share/boot`, creates a `boot` command, and runs the
product's own self-check before declaring success. No root, no system files,
no background service. Uninstall with `rm -rf ~/.local/share/boot ~/.local/bin/boot`.

`--no-model` skips the 397 MB download; `--prefix DIR` installs elsewhere.
Step-by-step with measured timings: [WALKTHROUGH.md](WALKTHROUGH.md).

## Or try it in one command without installing

```bash
git clone <this repo> && cd BOOT
./scripts/demo.sh
```

That is the whole demo. It creates `.venv`, installs five small packages, works
out which brain it has, prints that choice, runs the four scenarios, and then
serves the UI and prints a URL with its token. **No model download, no API key,
no network required.** With neither weights nor a key it uses a deterministic
replay (an extractive reader and a template planner) so the executor, the audit
chain, and the review queue are all still real.

```bash
./scripts/demo.sh --check            # scenarios only, then exit
./scripts/demo.sh --mode offline     # require the local GGUF
./scripts/demo.sh --mode online      # require NVIDIA_API_KEY
./scripts/demo.sh --preview          # bind 0.0.0.0 for a remote browser
                                     # (container/sandbox only; still token-gated)
./scripts/demo.sh --fetch-model      # add the 397 MB offline weights (verified)
```

GitHub's release-asset upload endpoint is not reachable from the environment this
repo is developed in, so the weights are not published as a release asset. They
are obtainable two ways that both verify every byte: `--fetch-model` above, or a
manual download dropped into `models/`. Neither is required for the demo.

In the UI: pick a bundled paper, press **Read**, then type an intent and press
**Propose**. A file appears at `notes/findings.md` with the cited claims in it.
That last part is new — commits used to update memory and the audit log while
writing nothing to disk.

## Two ways to run the model

The same four scenarios run against either brain. The difference is a flag and a
real trade-off, which the UI states on every page.

| | `--mode offline` | `--mode online` |
| :--- | :--- | :--- |
| What runs | Qwen3-0.6B Q4_K_M via llama-cpp-python | `meta/llama-3.3-70b-instruct` via NVIDIA NIM |
| Needs | 397 MB GGUF in `models/` | `NVIDIA_API_KEY` (free at build.nvidia.com) |
| Speed | a few seconds per read on CPU | ~1 s per read |
| Quality | small; uncalibrated confidence | much better at extraction |
| **Privacy** | **nothing leaves the machine** | **the source text of each document is sent to NVIDIA** |
| Cost | free | free tier, ~40 requests/min |

```bash
python scripts/fetch_model.py --models models   # offline: fetch + verify weights
# or: ./scripts/demo.sh --fetch-model
export NVIDIA_API_KEY=nvapi-...                 # online
./scripts/demo.sh --mode auto                   # online if keyed, else offline
```

`--mode auto` (the default) prefers online when a key is present, then local
weights, then replay. It never silently *picks* a network path: `--mode online`
with no key exits, and `--mode offline` with no weights exits.

`--mode online` probes the provider with one real round trip before running the
scenarios. That matters: the scenarios use fixed proposals, so they exercise the
executor and would pass with any backend at all. Reporting 4/4 green as proof of
a model would be the exact kind of claim this project refuses to make.

### What online mode does and does not change

Online mode is the only place in this codebase, besides the fetcher, that opens
a socket, and it lives in one file (`core/remote.py`) so that stays auditable:

* **Reader and Planner still import no network code.** `tests/test_invariants.py`
  asserts exactly two modules may import `urllib`: `fetcher.py` and `remote.py`.
* **The egress allowlist still governs retrieval.** A model endpoint is not a
  license to fetch anything; the allowlist is untouched.
* **The write path is untouched.** The Executor still verifies every field from
  scratch and is still the only thing that commits. Model output cannot mint
  authority, online or offline.
* **The API key never reaches a log line or an exception message.** Redaction is
  value-based and pattern-based (`nvapi-…`), and tested.
* **Non-HTTPS endpoints are refused**, except plain HTTP on loopback, which is
  what a self-hosted NIM container serves and what never leaves the host.

The honest cost: in online mode the text of the documents you read is sent to a
third party. That is why it is opt-in, labelled in the UI banner, and never the
silent fallback.

---

## Reading papers with no network

The demo hostnames (`battery.example.org`) are reserved documentation names and
do not resolve, so a fresh clone cannot fetch them. Three papers are therefore
bundled and addressed as `fixture://lfp-fast-charge`, `fixture://sei-growth`,
`fixture://thermal-management`.

A `fixture://` URL is not a filesystem path and not a URL bypass: the name is
looked up in a static map of three files, `..` and `/` are rejected, and the
bytes never touch disk on the way in. Real fetches over HTTPS, under the
allowlist, still work when a host resolves — that is what the second form in the
UI does.


---

## Status

`300 passed, 1 skipped`

**Both halves of the executor are now verified.** 37 golden vectors agree
between the Rust core and the Python reference, and `cargo test` runs them.

| Area | State |
| :--- | :--- |
| Contracts (`schemas.py`) | Frozen, tested |
| Executor — Rust (`executor/src/lib.rs`) | **Verified.** `cargo test` 12/12, zero warnings, debug + release |
| Executor — Python reference | Green against 37 golden vectors, all 14 verdicts |
| Golden parity Python ↔ Rust | **Verified.** 37/37 vectors agree |
| Fetcher | Green: allowlist, scheme, port, size cap, redirects, no disk |
| Reader / Planner | **Verified with real weights.** Qwen3-0.6B Q4_K_M returns schema-valid cited claims. Online mode (NVIDIA NIM) is implemented and unit-tested with an injected transport; the live call needs a key |
| Weight provenance | Green: manifest pinning, hash verification, refuses unpinned/tampered weights |
| Memory | Green: quarantine, corroboration ladder, database-enforced append-only audit |
| UI | Green: loopback, token, Host check, no external assets, attestation state shown; claims, audit chain, and review are live |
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

**Reading a PDF you already have.** Most papers arrive as PDF. The network
fetcher refuses `application/pdf` on purpose — decoding arbitrary bytes from a
host as text is how a parser bug becomes a crash — but a file on your own disk is
a different question.

```bash
pip install pypdf                # or: pip install -e '.[pdf]'
cp ~/Downloads/paper.pdf papers/lfp-v2.pdf
python agent_core.py --ui        # "A PDF in papers/" box, or:
#   paper://lfp-v2  is the URL form
```

The name resolves to a single file inside `papers/`; `paper://../etc/passwd` is
rejected. Text is extracted in memory and the PDF is not copied. A scan with no
text layer is refused with "no extractable text ... would need OCR first" rather
than returned as an empty paper, because "no claims found" and "this tool cannot
read this file" must not look the same.

**Option C — a larger model: Qwen3-1.7B.** The bundled 0.6B is what fits in a
clone. A 1.7B is noticeably better at following instructions, and needs about
1.1 GB (Q4_K_M) or 1.8 GB (Q8_0) of disk and roughly 2-3 GB of RAM.

```bash
python scripts/fetch_gguf.py --list                 # what is fetchable
python scripts/fetch_gguf.py --model qwen3-1.7b-q4  # ~1.1 GB, Q4_K_M
python scripts/smoke_model.py                       # load it, run a real read
```

This downloads from HuggingFace, so it needs ordinary network access — the same
access the 0.6B fetcher was written to avoid needing.

**Read what it says about the hash.** Without `--expect-sha256` the script
records the SHA-256 of the file it just downloaded and labels the manifest entry
`RECORDED`. That is a fingerprint for detecting later change, **not** evidence
that HuggingFace served the right model — a hash computed from the download
agrees with itself by construction. To get a real check, supply a hash you got
from somewhere else:

```bash
python scripts/fetch_gguf.py --model qwen3-1.7b-q4 --expect-sha256 <64 hex>
```

No 1.7B hash is pinned in this repo, because none could be obtained and
independently checked where it was built. Two published catalogs disagree about
the file's size, so shipping either number would have been a guess dressed up as
a pin. Recorded is recorded, and it says so.

Only one `.gguf` may sit in `models/` at a time; the loader refuses to pick
between them, because picking silently is how the wrong model ships.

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
  remote.py            online model backend (the only new socket besides the fetcher)
  runtime.py           one place that decides offline / online / replay
  replay.py            deterministic reader+planner so the UI works with no model
  notes.py             commits reach the disk, atomically, refusing to clobber
  local_sources.py     fixture:// papers bundled with the checkout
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
