# BOOT in plain words

Plain English, no jargon. What it does, what it costs you, and what it does not
do. Read this first; the other docs are detail.

---

## What it is

A small machine that reads scientific papers and writes down what they claim,
with a citation for every sentence.

The point is not that it reads papers. The point is that **it will not write
something it cannot stand behind**, and every refusal is logged with a reason.

Reading a paper is the easy part. Not being fooled by a paper is the hard part.

## How it works, in five steps

1. **You give it a paper.** A file already on the machine, or a URL from an
   allowlist you configured. Nothing else can be fetched.

2. **It extracts claims.** Sentences that assert something measurable — "cells
   retained 91.2% of capacity after 1200 cycles" — each with the source
   attached. Not summaries, not opinions. Claims.

3. **Every claim starts in quarantine.** Tier C. It is stored, but nothing acts
   on it.

4. **A claim only moves up when a second paper agrees.** Not a similar-sounding
   paper: a paper reporting the *same number*. If one paper says 91.2% and
   another says 96.8%, that is a disagreement, and BOOT refuses to treat them
   as support. Two independent corroborators move a claim from C to B.

5. **It writes a note — or refuses to.** The model proposes a file and its
   contents. A separate, small piece of code called the executor checks that
   proposal against a signed permission slip: is this path allowed, is this the
   task I was asked to do, has this permission already been used. The model's
   opinion does not count. Only the executor's verdict does, and the verdict is
   written into the audit log either way.

The model proposes. The executor decides. That is the whole design.

## The two ways to run it

**Offline (default).** A small language model, about 400 MB, runs on your
machine. Nothing leaves it — not the papers, not the claims, not the text. Works
on a plane, on an air-gapped lab machine, with no key and no account.

**Online.** You paste a free NVIDIA API key into an environment variable and the
same work is done by a much larger model over the network. Better at reading
messy prose. The trade is real: **your papers leave your machine**, and the
cost per read depends on NVIDIA's free tier limits.

Pick one. The offline path is the one the safety tests are written against, and
the online path is confined to one file so you can see exactly what it sends.

## What you will notice when you run it

- **The first read takes about 40 seconds** with the offline model on a laptop
  CPU, then roughly 20–30 seconds per call. The page tells you it is working.
  This is a 400 MB model, not a data centre.
- **It will say no a lot.** That is the product. An empty "ready to promote"
  list means it found nothing it could corroborate — not that it broke.
- **The numbers are the whole game.** Ask it about two papers that agree on a
  number and it promotes. Ask about two that disagree and it refuses, even when
  the sentences read almost identically.

## Consequences, stated honestly

| Choice | What it costs you |
|---|---|
| A small offline model (0.6B) | It is weaker at prose than a large one. It sometimes needs the question broken into smaller pieces, which is why it is asked for a filename and a note rather than a whole permission object. A 1.7B can be fetched with `scripts/fetch_gguf.py`; it is better at instructions and costs about 1.1 GB and 2-3 GB of RAM. |
| Claims, not summaries | You get sentences with citations, not a readable literature review. Writing that synthesis is still your job. |
| Two corroborators required | Slow to fill up. One good paper alone promotes nothing; that is deliberate. |
| Numbers must match to within half a percent | Papers reporting 91.2% and 91.3% corroborate: that is the same measurement rounded differently. 91.2% and 92% do not. The tolerance is deliberately narrow, because this rule decides when to *refuse*. |
| The model is not trusted | It cannot promote a claim, cannot widen its own permissions, cannot write outside the directory it was given. Everything it proposes is re-checked. |
| Online mode exists | It weakens "nothing leaves your machine". It is off unless you set a key, it is one file, the UI says so in a banner, and the key is never logged or written to disk. |

## What it does not do

- It does not know chemistry. It matches numbers and words; it cannot tell you
  whether a paper's method was sound.
- **Web PDFs are still refused** — the fetcher only accepts `text/*`, because
  decoding arbitrary bytes from the network as text is how a parser bug becomes
  a crash. A PDF **you already have** works: put it in `papers/` and read it as
  `paper://name` (`pip install pypdf`). A scanned PDF with no text layer is
  refused by name rather than read as an empty paper.
- A 1.7B model is one download away, but this checkout bundles the 0.6B, and no
  one has yet measured whether the 1.7B actually promotes more claims. Bigger is
  probably better here; that is a guess, not a result.
- It has not been used in a real lab yet. There is no measurement of how much
  time it saves, because that has not been measured.
- The offline model has not been calibrated: it reports the same confidence for
  everything. Treat confidence as unset.
- It runs the Python executor by default. A Rust executor exists and passes its
  tests, but it is not wired into the running product.
- It is not a bootable image yet. "BOOT" is the name of the idea — a machine
  that boots into this and nothing else. Today it is a program you start.

## The one thing worth checking yourself

Run it, give it three papers that should agree, and see if it promotes anything.
Then change one number in one paper and run it again. If it still promotes, the
product is wrong and I want to know. It should refuse.

That single test says more than the test suite does.
