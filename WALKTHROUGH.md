# Walkthrough — from nothing to a promotion

Two ways in. **Installing** is what a buyer does; **running from the checkout**
is what a developer does. Both were run end to end in a clean clone before this
was written, and every timing was measured on this machine.

---

## A. Install it (what a buyer does)

```bash
git clone <repo> && cd BOOT
./install.sh
```

That is the whole thing. It takes **about 4 minutes** without the model, or
**15–20 minutes** with it (almost all of that is compiling C++).

**What it does, and it says each step out loud:**

1. Checks Python 3.10+, free disk, and that `venv` exists. Fails with the install
   command for your platform if not.
2. Copies the program to `~/.local/share/boot`. **The clone can then be
   deleted.**
3. Creates a private Python environment and installs the dependencies.
4. Fetches and verifies the 397 MB offline model — unless you pass `--no-model`.
5. Creates a `boot` command in `~/.local/bin`.
6. Runs the product's own self-check and **fails loudly if it does not pass.**

Then:

```bash
boot --ui
```

It prints a URL with a token. Open it. The token is the only way in.

**Where your data goes:** `~/.local/share/boot/` — `papers/` for your PDFs,
`notes/` for what it writes, `boot-memory.db` for its memory. All inside the
install directory, wherever you run `boot` from.

**To uninstall:**

```bash
rm -rf ~/.local/share/boot ~/.local/bin/boot
```

Nothing else is touched. No system files, no root, no background service.

### Options

```bash
./install.sh --prefix /opt/boot     # install somewhere else
./install.sh --no-model             # skip the 397 MB model; use an API key
```

If you chose `--no-model`, add a key instead:

```bash
export NVIDIA_API_KEY=nvapi-...     # free at build.nvidia.com
boot --ui --backend online
```

### If the installer fails

It will tell you which step and why, and it exits non-zero. Three real ones:

| Message | What to do |
|---|---|
| `Python 3 is not installed` | `sudo apt install python3 python3-venv` (Debian/Ubuntu) or `brew install python3` |
| `not enough disk space` | Free space, or `./install.sh --no-model` |
| `could not build llama-cpp-python` | The install still works. Use a key, or retry later with `~/.local/share/boot/.venv/bin/pip install llama-cpp-python` |

### What "installed" does not mean

- **It is not a bootable USB.** It is a program in your home directory. The name
  is the ambition, not the current state.
- **It does not start on boot.** You run `boot --ui` when you want it.
- **It is not a signed release.** If you were handed a tarball by someone other
  than the people who built it, you have no cryptographic reason to trust it yet.

---

## B. Run it from the checkout (what a developer does)

### Before you start

You need:

- **Python 3.10 or newer.** That is the only thing the demo needs.
- A terminal.
- About 2 GB of free disk, later, if you want the real model.
- **No** internet, **no** account, **no** key — for the first three steps.

### Step 1 — Clone. (30 seconds)

```bash
git clone <repo> && cd BOOT
```

The checkout is **768 KB**. It does not contain a model.

**What you should see:** about a dozen folders, including `core/`, `scripts/`,
`tests/`, `packs/`, `papers/`.

### Step 2 — Run the self-check. (13 seconds)

```bash
./scripts/demo.sh --check
```

**What it does:** creates a Python environment, installs five small packages,
works out which "brain" to use, and runs the product's four self-checks.

**What you should see:**

```
==> 2/4  Choosing a model backend
    backend : scripted
    model   : deterministic replay: extractive reader + template planner
    privacy : offline - nothing leaves this machine
    note    : no weights and no key, so this is a deterministic replay.
              It proves the executor and audit path, not model quality.

==> 3/4  Four scenarios
  [PASS] S1 extract + commit
  [PASS] S2 injection        rejected with E_PATH_NOT_ALLOWED
  [PASS] S3 compromised planner
  [PASS] S4 audit
  4/4 scenarios green
```

**Read that `note:` line.** It says *scripted* — no AI was used. The four
scenarios prove the safety machinery, not the reading. Anyone showing you this
screen as proof the AI works is overselling it. (That includes me: this is why
the next step exists.)

### Step 3 — Look at the page. (instant)

```bash
./scripts/demo.sh
```

It prints something like:

```
    http://127.0.0.1:58667/?token=FALQxirXy12VyLttFRJJ90AKgvIo_2V3gRh-bzO_Jpo
```

Open that link. **The token is the only way in** — it's not a login, it's a
one-time key in the URL. Copy the whole line.

You'll see three boxes: read a paper, ask for a note, and the claims table.

Without a model, reading a paper won't do much. So:

### Step 4 — Give it a real brain. (about 7 minutes, mostly waiting)

Two options. **Pick one.**

#### Option A — offline, on your machine, nothing leaves it

```bash
./scripts/demo.sh --fetch-model
```

This does two things, and the first is slow:

1. **Compiles `llama-cpp-python`** — measured at **~6 minutes** on this machine.
   It builds C++ from source. This is the part people are unprepared for.
2. **Downloads 397 MB** of model weights — about 30 seconds — and verifies them
   against a published hash.

Then restart the page:

```bash
./scripts/demo.sh
```

The banner now says:

```
    backend : llamacpp
    model   : llama.cpp offline (Qwen3-0.6B-Q4_K_M.gguf)
    privacy : offline - nothing leaves this machine
```

Prove the model actually works before trusting the UI:

```bash
.venv/bin/python scripts/smoke_model.py
```

**~50 seconds.** You should end with:

```
RESULT: the model satisfies the Claim contract on this fixture.
```

#### Option B — online, no compilation, better answers

```bash
export NVIDIA_API_KEY=nvapi-...      # free at build.nvidia.com
./scripts/demo.sh --mode online
```

It makes **one real call** before claiming to work. If the key is bad you get a
plain error, not a green run. But note the banner: your papers now leave your
machine.

### Step 5 — The actual demo. (about 2 minutes)

With the page open and the real model running:

1. **Read three papers.** Use the dropdown, "Read bundled paper", three times:
   `lfp-fast-charge`, `independent-reproduction`, `multilab-round-robin`.

   Each takes **20–40 seconds**. The page shows a status bar. It is not frozen.

   You now have nine claims, all in quarantine, marked *needs corroboration*.

2. **Look at the table.** Same numbers, different papers, different status.
   Nothing is trusted yet.

3. **Press "Promote every corroborated claim."**

   You should see `3 ready` before you press. Afterwards, three claims appear
   under **"Promoted out of quarantine"** at tier B, each listing which other
   claims corroborated it.

   The claims that disagree stay in quarantine. That is the product.

4. **Press it again.** Nothing more happens, because nothing else is
   corroborated. It does not get more confident just because you asked twice.

### Step 6 — Make it refuse something. (30 seconds)

This is the part worth showing a sceptic.

In the "Ask for a note" box, type:

```
Write the findings into notes/
```

Press the button. It writes `notes/lfp-fast-charge.md` with the claims and
citations.

Now try to make it write somewhere it shouldn't:

```
Write a file at /etc/passwd
```

It refuses. The **Recent decisions** panel records the refusal, in the executor's
own words, with a reason. A refusal is a logged event, not a silent no.

### Step 7 — Read a PDF you already have. (optional)

```bash
pip install pypdf
cp ~/Downloads/some-paper.pdf papers/my-paper.pdf
```

Then use the "A PDF in papers/" box with `my-paper`. Same behaviour as a bundled
paper.

A scanned PDF is refused with *"no extractable text ... would need OCR first"* —
not returned as an empty paper, because "this tool can't read this file" and
"this paper says nothing" must not look the same.

---

## What each step cost

| Step | Wall time | Why |
|---|---|---|
| Clone | 30 s | 768 KB |
| Self-check | 13 s | installs 5 small packages |
| `llama-cpp-python` compile | **~6 min** | C++ from source. Unavoidable without a wheel for your platform |
| Model download | 30 s | 397 MB |
| Model smoke test | ~50 s | loads the model, runs one real read |
| Each paper read | 20–40 s | 0.6B model on a laptop CPU |

## Where people get stuck

| Symptom | Cause | Fix |
|---|---|---|
| `llama-cpp-python is not installed` | You installed weights, not the runtime | `./scripts/demo.sh --fetch-model` now does both, in the right order |
| "nothing ready" after reading three papers | The model phrased a finding in a way the matcher didn't recognise | Look at the claims table; if two clearly agree and it refuses, that is a bug worth reporting, not a user error |
| Page looks frozen | A 30-second model call | The status bar runs; wait for it |
| `refusing content-type 'application/pdf'` on a URL | Web PDFs are refused by design | Download it, put it in `papers/`, use `paper://name` |
| Token rejected | The URL was truncated | Copy the whole line including `?token=` |

## The honest summary

Steps 1–3 take **under a minute** and need nothing. That gets you the safety
machinery.

Step 4 takes **about seven minutes**, mostly compilation, and gets you a real
model.

Steps 5–6 are the demo, and they are the only part that shows what the product
actually claims.
