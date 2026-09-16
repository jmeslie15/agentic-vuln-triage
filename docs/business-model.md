# The business model

**This is an ordering heuristic, not an actuarial estimate.**

It exists to put the right work first. It does not predict a loss, it is not
an insurance calculation, and no figure it produces should appear in a budget,
a board paper or a regulatory filing. Every constant below is an assumption
with a source and a stated weakness, and a reader who disagrees with any one of
them can change it in `src/bulwark/config.py` and see exactly what moves —
[the sensitivity note](#sensitivity-what-actually-moves-the-ranking) measures
that for every input.

That framing is not modesty. The rest of this system earns its credibility from
arithmetic that is deterministic, tested and auditable, and a dollar figure
claiming more precision than it has would spend that credibility rather than
add to it. A reviewer who catches one unearned number is right to discount
everything else.

## The model

```
expected_annual_loss = P(exploit over a year)
                     x P(attacker reaches the host)     # network reachability
                     x P(the vulnerable code runs here) # code reachability
                     x impact_usd

impact_usd = downtime_hours x revenue_dependency_usd_per_hour
           + data_exposure_cost

risk_reduction_per_engineer_hour = loss_removed / effort_hours
```

The last line drives the ranking. Composite risk answers *which of these is
worst*; this answers *where does the next engineer-hour go*, and they give
different answers whenever the worst item is also the slowest to fix.

Implemented in `src/bulwark/scoring/financial.py`: pure, total, deterministic,
no I/O, no clock, no model. The analyst reaches it only through
`tools/score_calculator.py`, and its reply schema has no field a number could
occupy — see [No model computes any of this](#no-model-computes-any-of-this).

## Every constant, and where it comes from

### Inputs borrowed rather than redefined

`P(exploit)` and the network term are the same figures the composite risk uses —
`exploitation_probability()` and `exposure_multipliers`. Declaring either again
here would let the money model and the risk ranking drift apart while both
looked correct.

The **code** term is `code_reachability_multipliers`, added at M6c, and it is a
separate factor rather than a blend with the network one. They answer different
questions — can an attacker reach the machine, and does the flawed code run on
it — and a single blended figure would be a number nobody could take apart.
`LossEstimate` reports both, and the verdict behind the second, as three fields.

| Verdict | Multiplier | Reasoning |
|---|---|---|
| `symbol_referenced` | 1.0 | The advisory's own symbol is referenced in the tree. Not discounted. |
| `imported` | 0.9 | Imported, symbol not named. Barely discounted: import-level analysis cannot see dynamic dispatch. |
| `declared` | 0.25 | In the manifest, no import found. Substantially discounted, nowhere near zero. |
| `absent` | 0.1 | No repository deployed to this host declares it. Lowest, still not zero. |
| `undetermined` | 1.0 | Not knowing is not evidence of safety. |

**Development scope caps it.** A package the manifest places in development
groups alone prices at no more than `development_scope_code_reachability_ceiling`
— 0.1, the `absent` value, because code that does not ship is as absent from the
host as code no repository declares — provided the line saying so was located
and only test code uses it. The verdict is kept as read: tests import their own
tooling, so such a package is routinely `imported`, and `LossEstimate` carries
`code_reachability_development_only` beside the verdict so that `imported` at
0.1 is a figure a reader can follow. It rests on the deployment installing the
runtime group alone, and the reason printed beside it says so.

`undetermined` at 1.0 is the load-bearing choice and
[ADR 0006](adr/0006-code-reachability-as-a-second-factor.md) argues it at
length: any discount for an unassessed item makes breaking the parser the
cheapest way to clear the board, and it is what keeps an inventory carrying no
repositories priced exactly as it was before this existed.

**What the code term cannot see.** Import-level analysis misses dynamic
imports, reflection, plugin entry points and framework-invoked calls, so
`declared` means *no import was found* and never *this code cannot run*. The
caveat is carried in code as `IMPORT_ANALYSIS_CAVEAT` and printed wherever a
verdict deprioritizes work.

### The one conversion

| Constant | Value | Source and reasoning |
|---|---|---|
| `epss_forecast_window_days` | 30 | EPSS is published by FIRST as a **30-day** forecast. The loss model is annual. Multiplying a thirty-day probability by an impact and labelling the result "expected annual loss" is a false label, not a rounding error, so the probability is converted first: `1 - (1 - p) ** (365/30)`. |

The conversion treats each window as an independent trial. Exploitation
attempts cluster, so the true annual figure is **lower** than this — the
approximation is generous. It is acceptable because it is monotone: it changes
what the number means, not which item comes first. The sensitivity table below
confirms it reorders nothing.

### Impact

| Constant | Value | Source and reasoning |
|---|---|---|
| `downtime_hours_by_severity` | critical 8, high 4, medium 2, low 0.5 | Hours of **outage if exploited** — incident duration, not remediation effort. The two are independent: a fifteen-minute patch can still cost a day of outage once somebody has used the flaw. Magnitudes are order-of-magnitude estimates from published incident-response duration reporting; the shape is that a more severe compromise takes longer to notice, scope and contain. |
| `cvss_severity_bands` | 9.0 / 7.0 / 4.0 / 0.0 | FIRST's published CVSS v3.1 bands, as inclusive lower bounds. Held as data rather than as `if` statements so the bands and the hours keyed against them cannot drift apart. |
| `revenue_dependency_usd_per_hour` | per host, from the inventory | Committed data, not a constant. `None` means nobody has attributed a figure, which is **different from zero** and is reported as such everywhere it appears. |
| `breach_cost_per_record_usd` | pci 180, hipaa 410 | Figures of this order are published annually in IBM's *Cost of a Data Breach* report, whose industry breakdown consistently puts healthcare highest. These are industry averages and should be replaced with an organisation's own figure before anyone acts on the amounts. |
| `records_at_risk_by_business_tier` | critical 5,000, important 1,000, standard 100 | **The weakest input in the model.** The inventory records no data volumes, so this is an assumption standing in for a measurement. See below. |

**`sox` carries no per-record cost, deliberately.** Sarbanes-Oxley governs the
integrity of financial reporting, not the disclosure of personal data; pricing
it per record would be a category error. A SOX-scoped host still carries
`compliance_scope_multiplier` in the risk ranking, which is where its audit and
deadline pressure belongs.

**Overlapping regimes take the most expensive, not the sum.** A record
disclosed once is disclosed once. Adding PCI and HIPAA would charge the
business twice for a single breach.

### The weakest input, stated plainly

`records_at_risk_by_business_tier` is an assumption, not a measurement, and it
is the number to attack first if you want to attack this model.

The quantity is deliberately *records reachable through a single compromised
host*, **not** records the organisation holds. Those differ by orders of
magnitude and the second reading is wrong twice over: it charges every host in
a regulated estate for the entire customer database, and it prices every
incident as a total breach.

That is not a stylistic preference — it is measurable. Under the "whole
database" reading (×10) the data-exposure term reaches roughly ten times the
downtime term, and the ranking degenerates into *is this host in a regulated
scope*: the term stops discriminating between regulated hosts because it
swamps everything else about them. Under the current reading the two impact
terms are the same order of magnitude — for the estate's edge firewall,
$960,000 of downtime against $900,000 of record exposure — and both inform the
result.

The sensitivity table below shows the consequence, and it is not the obvious
one: **this input is most influential near its current value**, not at the
extremes. Removing it or shrinking it tenfold each reorder four of nine items;
raising it tenfold reorders only two, because a term that dominates uniformly
has stopped carrying information.

### What remediation removes

| Constant | Value | Source and reasoning |
|---|---|---|
| `remediation_loss_reduction` | patch 0.95, config 0.80, upgrade 0.95, no fix 0.50 | The `Δ` in risk reduction per engineer-hour. Not 1.0, because remediation is not uniformly complete: a vendor patch closes the flaw, a configuration change usually reduces exposure without eliminating the defect, and a compensating control is the weakest of the four. Setting all four to 1.0 recovers the naive model in which any fix is a complete one. |
| `minimum_effort_hours` | 0.25 | Divisor guard only. No configured remediation costs zero hours; the guard exists because an infinite ratio would sort to the top of the ranking by arithmetic accident, and a divide-by-zero must never be resolved in favour of the ranked item. The **reported** effort is always the real figure, never the floored one. |

### Aggregation

The headline figure is **not** a sum of the per-item figures. Four of this
estate's top items land on the same edge firewall, and adding their individual
losses prices the same outage four times. `portfolio_loss()` aggregates per
host — `1 - Π(1 - pᵢ)` against that host's impact taken once — and then sums
hosts, because losing two different hosts really is two losses.

Effort has the mirror-image problem and the opposite fix. Loss is per *host*;
effort is per *unit of work*. One package upgrade landing on three hosts is
three loss estimates and one effort figure, so summing the estimates' hours
charges that work three times. `portfolio_loss()` therefore takes
`effort_hours` as an explicit argument from the caller, which knows the real
total, rather than deriving it from the estimates.

The per-item ratio is untouched by any of this. Ordering asks what the next
hour is worth, which is a question about one item; the headline asks what the
week buys, which is a question about a set. Answering the second with a sum of
the first is a defect intermediate versions of this brief actually shipped —
twice, once in each dimension, each time producing an opening line that
disagreed with the team table directly beneath it.
`test_the_headline_and_the_team_split_agree` and
`test_the_headline_hours_match_the_team_split` exist to stop either recurring.

## Sensitivity: what actually moves the ranking

Measured, not asserted. Each row changes one input and re-derives the ranking
through the real code path — `planner.build_work_items`, the same function the
graph calls — over the committed inventory and the pinned `2026-08-01`
snapshot. *Moved* counts positions that changed; *displacement* is the total
distance items travelled.

| Input changed | Items moved | Displacement | Leader changes |
|---|---:|---:|---|
| `kev_exploitation_probability_floor` 0.9 → 0.5 | **6 of 9** | **7** | **yes** |
| data-exposure term removed entirely | 4 of 9 | 6 | no |
| `records_at_risk_by_business_tier` ×0.1 | 4 of 9 | 6 | no |
| `downtime_hours_by_severity` doubled | 3 of 9 | 4 | no |
| `records_at_risk_by_business_tier` ×10 | 2 of 9 | 2 | no |
| `downtime_hours_by_severity` halved | 2 of 9 | 2 | no |
| `remediation_loss_reduction` all → 1.0 | 0 | 0 | no |
| annualisation removed (window → 365d) | 0 | 0 | no |
| `exposure_multipliers["airgapped"]` 0.01 → 0.1 | 0 | 0 | no |
| `breach_cost_per_record_usd["hipaa"]` 410 → 200 | 0 | 0 | no |

### Where the model is most fragile

**The KEV floor, by a clear margin, and for an uncomfortable reason.** Every
item in this run's researched head is on CISA's catalogue, so
`exploitation_probability` is floored to 0.9 for all of them — and after
annualisation 0.9 and 1.0 are both indistinguishable from certainty. The
exploitation term is therefore ~1.0 across the entire head, and **the EPSS
variation between these items carries no information at the top of the
ranking**. Lowering the floor to 0.5 lets that variation back in, which is why
six of nine items move and the leader changes.

That is a real limitation rather than a tuning opportunity. The floor is
correct in principle — observed exploitation should dominate a forecast — but
in an estate whose worst items are all KEV-listed it flattens the very
distinction the ranking then has to make on other grounds. The right fix is a
calibrated exploitation probability rather than a floor, which is what
[[M8a]] exists for. **Calibration is mandatory precisely because of this
multiplication** — an uncalibrated probability makes every dollar downstream
meaningless.

**The data-exposure term is load-bearing, and it is most influential near its
current value.** Removing it entirely, or shrinking it tenfold, reorders four
of nine items. Raising it tenfold reorders only two — because at that scale it
*dominates* uniformly across every regulated host and stops discriminating
between them, which is the degenerate case described above: the ranking
collapses into *is this host in a regulated scope*.

That shape is worth reading carefully. The assumption matters most exactly
where it currently sits, so "it did not move much when I doubled it" would be
the wrong reassurance to take from this table. `records_at_risk_by_business_tier`
is the first number to replace with a measured one.

**Downtime hours move things modestly** — two to three of nine — and in the
expected direction.

### What is robust

- **The annualisation reorders nothing, structurally.** It is monotone, so it
  cannot reorder anything, anywhere. The zero in that row is a check on the
  implementation rather than a fact about this estate.
- **The loss-reduction fractions reorder nothing *here*,** because every item
  in the head is either `patch_available` or `version_upgrade` and both carry
  0.95 — a uniform scalar, which cancels out of an ordering. An estate with a
  `no_fix_available` item near the top would not be so forgiving.
- **The air-gapped multiplier reorders nothing in the head** for the plain
  reason that no air-gapped item is in it. It is doing its work further down,
  which is exactly where the "what we are not doing" section reads it from.
- **The HIPAA per-record cost reorders nothing,** because this estate's
  top-ranked regulated hosts are PCI rather than HIPAA.

Three of those four are facts about *this* estate rather than properties of the
model. A flatter estate, or one whose severe items were not uniformly
KEV-listed, would redistribute this table.

## No model computes any of this

Three independent mechanisms, because one guarding this property is one
refactor away from none.

1. **There is nowhere to put a number.** `BusinessAssessment` copies every
   numeric field from `ScoreExplanation`, and the analyst's reply schema has
   three fields, all prose. A model supplying `expected_annual_loss_usd` in its
   JSON has it discarded, asserted by
   `test_no_reply_field_reaches_a_computed_figure`.
2. **Money in prose is refused, not corrected.** `_money_leak` drops any
   sentence stating a sum — or a scaled quantity like a record count, which is
   just as computed. It is refused rather than compared against the real
   figure, because comparing would make the guarantee depend on the model
   copying correctly, which is the dependency this layer exists to remove.
3. **The figures reach the brief through a traced tool call.** The span records
   which pair was priced, what came back and when. That is the difference
   between "the analyst says the loss is $1.8M" and "the loss is $1.8M and here
   is the call that produced it".

## What this model does not do

- It does not estimate the probability that *this* organisation is targeted.
  EPSS describes the internet, not you.
- It does not price reputational damage, regulatory fines, or the cost of the
  remediation going wrong.
- It does not compound across a year: an item is priced as one incident.
- It does not know what data a host holds. It assumes, by tier, and says so.
- It does not distinguish a host nobody has costed from a host that costs
  nothing — it *reports* the difference rather than modelling it. The brief
  names the hosts a total leaves out, and deliberately does **not** call that
  total a floor: see below.
- It does not claim the headline is a bound in either direction. Two effects
  pull opposite ways and neither is quantified. Hosts with no attributed
  revenue contribute nothing, which understates; and where several
  vulnerabilities share a host, the aggregation multiplies the probability
  that *any* of them is exploited by the impact of the **worst** of them,
  which overstates slightly whenever the one that fires is not the worst. The
  maximum is taken deliberately — it is the conservative reading and it
  degrades safely if the impacts ever diverge further — but it means "this
  figure is a floor" is a sentence this model has not earned, and the brief
  does not say it.
