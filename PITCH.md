# The pitch, plainly

Written for someone who does not want to read code. Every number here was
checked against the running product; where something is unmeasured it says so.

---

## One line

**A research assistant that refuses to make things up, and can prove it
afterwards.**

## What happens when you use it

You give it three papers. It pulls out the factual claims — "cells retained
91.2% of capacity after 1200 cycles" — and records each one with the paper it
came from.

Then it does the thing that matters: **it will not take one paper's word for
anything.** Every claim sits in a holding pen. A claim only gets promoted when a
*different* paper reports the same number. Each promotion and each refusal is
written into a log that cannot be quietly edited.

If a claim never gets promoted, you see that too: nobody has reproduced it.

## Why a lab would pay

In a regulated lab, "the AI said so" is worth nothing. A quality manager cannot
sign off on a summary they cannot trace.

Today that work is a person, a browser, forty tabs, and a spreadsheet. Slow — and
when someone asks "where did this number come from?" six months later, the answer
is a search through their own email.

We sell **the audit trail, not the summarising.** Summarising is nearly free now.
Being able to defend a decision to an auditor is not.

## Why it is hard to copy

Not the AI — anyone can call an AI. Three other things:

1. **The refusals are the feature.** A competitor building "AI reads your papers"
   will optimise for sounding confident. We optimise for being wrong out loud.
2. **The log resists editing.** Each entry is chained to the one before it.
   Alter one and the chain visibly breaks.
3. **It runs on a laptop with no internet.** Unpublished results never leave the
   building. Pharma will not upload pre-publication data to someone else's server.

## Where the product actually is

**It works.** Verified in this checkout: a real PDF goes in, cited claims come
out, a second paper corroborates one, it is promoted, and the log records why.
325 automated checks pass. One command to run it.

**It is not a company yet.** The gaps, ordered by how much they should worry a
reader:

| Gap | What it means |
|---|---|
| **No lab has used it** | Zero hours saved have been measured. That is the only number that matters and it does not exist yet. |
| **Not a bootable USB** | The name promises a machine that starts as this and nothing else. Today it is a program. Weeks of work. |
| **The model is the small one** | Reads well, lightweight. A larger model is one download away on a normal internet connection, which the build environment did not have. Untested. |
| **Confidence is unset** | It used to claim 100% certainty about everything; it now reports "unknown" rather than lying. Honest, but not yet a working feature. |
| **One domain only** | Battery materials. A second field is real work, not a config change. |

## What would prove it

Not trust. **One lab, two weeks, one real question they currently answer by
hand.** Then measure exactly two things:

1. Hours saved.
2. **How often it refused something the human would have accepted.**

If the second number is zero, the product is pointless and it is better to learn
that in week two than in year two.

## The one-line version

Everyone is racing to make AI sound more certain. This makes it show its work,
admit when two papers disagree, and leave a paper trail you can hand to an
auditor.

In a regulated industry, that is the whole product.
