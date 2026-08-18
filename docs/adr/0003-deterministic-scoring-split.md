# 0003 — Arithmetic never goes to the model

- **Status:** accepted
- **Date:** 2026-08-18
- **Milestone:** M4 (the rule dates from M1; this is where it was written down)

## Context

Every number in this system could plausibly be produced by a language model.
Modern models do arithmetic well enough to be tempting, and the alternative —
`scoring/risk.py`, `scoring/effort.py`, `correlate/cpe.py`, all pure and all
unit-tested — is a few hundred lines of code somebody has to maintain, against
a prompt somebody could write in an afternoon.

The decision to keep them apart was taken at M1 and has shaped everything
since: it is why `score_calculator` exists, why the analyst's reply has no
numeric field, why the planner returns an ordering rather than a schedule, and
why the correlator's model consultations cannot reach the ranking. It is
recorded now because M4 is the milestone where a model got close enough to the
numbers that the rule had to be enforced in four separate places rather than
merely followed.

## Options considered

**The model computes.** Give it CVSS, EPSS, KEV membership, the exposure tier
and the business tier, and ask for a priority score. Simplest possible
implementation, and infinitely flexible — a new factor is a sentence in a
prompt.

**The model computes, and the code checks.** Ask for the number, recompute it,
disagree loudly. Keeps the flexibility, adds a safety net.

**The code computes, and the model explains.** What was built. Pure functions
produce every figure; the model turns figures into sentences and argues about
what they mean.

## Decision

The code computes.

Three reasons, in the order they actually mattered.

**A model's arithmetic cannot be regression-tested.** This project's central
claim is that it ranks by real risk rather than by CVSS maximum, and the
evidence for that claim is an eval suite that fails when the ranking moves. A
ranking whose numbers come from a model moves for reasons unrelated to the
change under review — a prompt edit, a model version, a different day. The
suite would then be measuring the model's variance, and a gate that fires at
random is a gate people learn to re-run until it passes.

**The properties that make the ranking defensible are structural.** Raising
exposure never lowers risk. KEV membership never lowers risk. Neither is a
special case in the code: they are true because the composite is a product of
non-negative factors, each monotone in its input, and they are asserted as
invariants over generated inputs rather than over three hand-picked examples.
A model cannot offer a guarantee of that shape. It can only offer a large
number of examples where it happened to hold.

**Wrong numbers here are invisible.** A hallucinated advisory claim is caught
by the citation validator, and a hallucinated remediation reads oddly to
anyone who knows the product. A composite risk of 71.4 that should have been
17.4 reads exactly like a composite risk. It reorders the week, nobody
notices, and the only symptom is that the wrong thing gets patched first.

The middle option — compute and check — was rejected because it is the same
amount of code as computing, plus a model call, plus a policy for what to do
when the two disagree. If the check is authoritative, the model call was
decoration; if it is not, the check was.

## Where the rule is enforced

M4 added four places where a model is near a number and cannot touch it. All
four remove the capability rather than asking for restraint, which is the same
move `Finding` makes with citations.

| Place | How |
|---|---|
| `tools/score_calculator.py` | Returns figures already computed and already broken into their factors. There is no argument that asks the model for a number, and nothing it returns needs adding up. |
| `agents/analyst.py` | `BusinessAssessment` takes `composite_risk`, `effort_hours` and the rest from the tool's return value. The reply schema has three prose fields and no numeric one — a model in a bad mood produces a worse sentence, not a wrong figure. |
| `agents/planner.py` | The model returns an *ordering*. Dates come from `window_occurrences` over the inventory's cron expressions, packing is arithmetic over the effort estimates, and an order that is not a permutation of the work is discarded whole. |
| `agents/correlator.py` | The model is asked to read version strings the parser refused — and its reading annotates the escalation queue rather than producing a finding. Version ordering is arithmetic. |

That last one is the least obvious and the most important. The tempting design
lets a model settle an ambiguous comparison and creates a `CorrelatedFinding`
from the answer. It is tempting because the queue is genuinely useful work
sitting undone: a live run over the committed inventory declines 152
comparisons across 18 hosts. But a hallucinated version comparison adds a host
to the ranking, or — worse, because it is invisible — leaves one off, which is
precisely the failure the parser refuses to risk. So the pair stays unresolved
and now carries a reading a human can check in seconds instead of a version
string they have to go and research.

## Consequences

**Good.**

- Two runs of the same commit over the same snapshot produce byte-identical
  rankings. That is what makes the regression gate mean anything.
- `scoring/` is gated at 100% coverage and the whole package at 89%. Coverage
  is a meaningful number here precisely because the interesting logic is code.
- Every row in the output shows the factors that produced it, so a reader can
  disagree with the ranking rather than merely distrust it.
- When the ranking is wrong, it is wrong the same way every time, which is the
  only kind of wrong that gets fixed.

**Bad, and accepted.**

- **A new factor is a code change, a config field, a test and a baseline
  update** — not a sentence in a prompt. Adding "is this on the internet-facing
  path of a regulated payment flow" would take an afternoon rather than a
  minute.
- **The model cannot exercise judgement on borderline arithmetic**, and
  sometimes it should. An effort estimate of 2 hours for a change that is
  obviously a fortnight is exactly the kind of thing a model would catch. The
  answer here is the critic, which is asked for plausibility rather than for a
  number — but it can only object, not correct.
- **The escalation queue stays a queue.** 152 declined comparisons on a live
  run are 152 pieces of work a human still has to do. The consultations make
  that work faster; they do not remove it.

## What was given up

Flexibility, and quite a lot of it. A model-scored system could take a new
signal — a threat intelligence feed, an asset criticality survey, an analyst's
note — and weigh it the same afternoon it arrived. This one needs a schema, a
pure function, tests, and a considered decision about where the factor sits in
the product.

That is the right trade for a system whose output is "spend your week on this",
and it would be the wrong trade for an exploratory tool. It is worth being
explicit that it is a trade rather than a principle: the reason it comes out
this way is the priority contract, and the priority contract puts correctness
first and flexibility nowhere.

## Notes

The composite and its invariants are in `src/bulwark/scoring/risk.py`. The
version parser's refusal behaviour is in `src/bulwark/correlate/cpe.py`. Why
the model gets one call per item rather than one per run is
[0002](0002-per-cve-calls-vs-batched-context.md).
