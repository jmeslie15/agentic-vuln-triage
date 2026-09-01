# 0005 — The ranking currency is loss removed per engineer-hour

- **Status:** accepted
- **Date:** 2026-08-31
- **Milestone:** M6

## Context

Through M5 the ranking was `scoring/risk.py`'s composite: a product of
normalised CVSS, exploitation probability, reachability, business weight and a
compliance multiplier. It is a good ordering and it answers a specific
question — *which of these is worst*.

That is not the question an analyst asks on a Monday. They ask *what should we
patch this week*, which is a question about allocating a fixed number of
engineer-hours, and the two questions have different answers whenever the worst
item is also the slowest to fix.

The estate makes this concrete. Under composite risk the top of the ranking is
four Cisco vulnerabilities on the edge firewall, each nine engineer-hours, and
Log4Shell on the payments hosts sits seventh at two hours. A team that worked
the list top-down would spend its whole week on the firewall.

## Options considered

**Keep composite risk.** Correct, tested, and already the basis of every eval
case. Says nothing about cost.

**Rank by risk divided by effort.** Cheap to implement — both figures already
exist. But composite risk is a unitless ordering heuristic scaled to a nominal
0–100, so dividing it by hours produces a quantity with no meaning at all; two
such ratios can be compared but neither can be explained to the person whose
week it allocates.

**Rank by expected annual loss removed per engineer-hour.** What was built. The
numerator is money, the denominator is hours, and the ratio is a rate somebody
outside security can reason about.

**Rank per team rather than globally.** Considered because engineer-hours are
not fungible — payments cannot absorb network-engineering's window. Rejected as
*the* ranking and adopted as a second view; see below.

## Decision

The ranking currency is `Δ(expected_annual_loss) / effort_hours`, computed in
`scoring/financial.py` and applied at exactly one place: the sort key in
`agents/planner.py::_work_items`.

Composite risk survives, in two roles. It still selects which pairs are worth
spending model calls on — that decision is about severity, not about cost — and
it remains the documented tie-break when two items return the same value per
hour. Nothing about `risk.py` changed.

Three consequences worth stating.

**The money model must not overclaim, or the ranking is worse than the one it
replaced.** A unitless heuristic invites no scrutiny; a dollar figure invites a
great deal, and rightly. `docs/business-model.md` states the limits, cites every
constant, and publishes a measured sensitivity analysis — including the finding
that the KEV probability floor saturates the exploitation term across this
estate's entire researched head, so EPSS variation carries no information at the
top of the ranking. That is a real limitation of the current model, recorded
rather than smoothed over, and it is what [[M8a]] exists to fix.

**The headline figure cannot be a sum of the per-item figures, in either
dimension.** Four of the top items share one host, and adding their losses prices
the same outage four times; `portfolio_loss()` aggregates per host and then sums
hosts. Effort has the mirror-image problem — loss is per host and effort is per
*unit of work*, so one package upgrade landing on three hosts is three loss
estimates and one effort figure, and summing the estimates' hours charges that
work three times.

Both were live in intermediate versions of this brief, and both produced the
same symptom: an opening line disagreeing with the team table directly beneath
it, by a factor of four on the money and by 67 against 53.5 engineer-hours.
Neither was visible from a green test suite — the first was found by rendering a
brief and reading it, the second by re-reading the aggregation after the first.
Both now have regression tests, and `portfolio_loss()` takes effort as an
explicit argument rather than deriving it, so the footgun is gone rather than
merely disarmed.

**A global ranking is not by itself actionable in a multi-team estate.** Seven
teams own this inventory's hosts and their hours are not transferable, so the
brief carries the global ordering *and* a per-team split of the same work. The
ordering answers "where does the next hour go"; the split is what makes it
something one person can hand out. Both come from one de-duplicated aggregation
so they cannot disagree.

## Consequences

- `WorkItem` gains `loss_removed_usd` and `risk_reduction_per_engineer_hour`.
  The effort behind both is the same `estimate_effort` call the schedule uses,
  so the hours in the ranking, the schedule and the dollars are one figure.
- Changing `effort_hours` on one item provably moves it, asserted by
  `test_changing_effort_alone_moves_an_item_past_another`.
- The brief's work section re-sorts on the ratio rather than following the
  plan's order. Those are deliberately different: the plan sequences work the
  way maintenance windows will take it, and unscheduled work keeps its ranked
  position rather than sinking to the bottom, because "we could not fit this"
  is not "this matters least".
- Every eval case asserting ordering had to choose between `full_ranking` and
  the new `value_ranking`. Both are in the contract, and the distinction is the
  argument of this milestone.
