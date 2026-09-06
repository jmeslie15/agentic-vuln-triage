# 0006 — Code reachability is a second multiplicative factor, and the unknown case is 1.0

- **Status:** accepted
- **Date:** 2026-09-06
- **Milestone:** M6c

## Context

Through M6b the inventory was a list of hosts and the software installed on
them. That is enough to say a vulnerable version is present, and it is not
enough to say the vulnerable code runs. Most published vulnerabilities in a real
estate are in code that never executes: a library pulled in transitively by a
test-only tool, a package in the lockfile that no module imports, a function the
advisory names that nothing in the tree calls.

M6c gives the system the dependency graph and an import-level reading of the
source tree, which produces a verdict per CVE-to-repository pair on a five-rung
ladder: `ABSENT`, `DECLARED`, `IMPORTED`, `SYMBOL_REFERENCED`, `UNDETERMINED`.

Two questions follow, and this record answers both.

## Decision 1 — where the verdict enters the arithmetic

**Code reachability multiplies the expected loss in `scoring/financial.py`. It
is not a term in `scoring/risk.py`'s composite risk score.**

`expected_annual_loss = P(exploit) × P(attacker reaches the host) × P(the
vulnerable code runs here) × impact`

### Options considered

**A. A sixth factor in the composite risk score.** Cheap: `risk.py` already
multiplies five factors and a sixth would need one line. Rejected because the
composite risk answers *how bad is this vulnerability here*, which is a question
about the flaw and the host. Whether a particular repository imports a package
is a question about a third thing — the code — and folding it into a score
already documented as "severity, exploitability, exposure and business context"
would change what that number means without changing what it is called. It would
also apply the verdict to `rank()`, which the correlator uses before any tree has
been read, so the same finding would score differently depending on when it was
asked.

**B. Blended into the existing reachability multiplier.** Rejected outright, and
the reason is written into `scoring/exposure.py`. Two distinct quantities sharing
one name in a ranking is the defect class this project has paid for twice — M6
shipped one business framing reused across every owning team, M6b shipped a page
and a Markdown brief counting different nouns under one word. Both were invisible
to a green suite. The first change this milestone made was to rename
`reachability_multiplier` to `network_reachability_multiplier`, before anything
was added.

**C. Chosen: a separate factor in the loss model.** The loss model is where the
system already reasons about what would actually happen, and it already carries
one probability-shaped factor for the network. Code reachability is the same
shape of claim about a different mechanism, so it multiplies beside it and is
reported beside it: `LossEstimate` carries `network_reachability`,
`code_reachability` and `code_reachability_verdict` as three separate fields, so
a reader can see which one moved the number.

The two are kept in one module, `scoring/exposure.py`, as adjacent functions.
That is deliberate: a future conflation of them then shows up in the diff instead
of three modules away.

### Consequence

`portfolio_loss` folds code reachability into each pair's probability rather than
hoisting it beside the impact, because it is a **per-pair** quantity. The network
term is a property of the host and identical for every finding on it, so it
factors out; two CVEs on one host can have different code verdicts. Hoisting it
would apply one CVE's verdict to all of them, which is the M6b defect in a new
place.

## Decision 2 — `UNDETERMINED` is 1.0

**A verdict that could not be reached scores at the maximum multiplier, the same
value as `SYMBOL_REFERENCED`.**

Not knowing is not evidence of safety. The alternatives all fail the same way:

- **A middling default (say 0.5)** would make every unassessed finding cheaper
  than an assessed one. An estate with no repositories in its inventory would
  price its entire workload at half, and nothing in the output would say why.
- **Discounting an unreadable tree** creates an incentive with the wrong sign:
  the cheapest way to clear the board becomes breaking the parser. A repository
  in an ecosystem with no parser, a file with a syntax error, and a missing
  checkout would each make work disappear.

1.0 means an inventory carrying no repositories produces byte-identical output to
the build before this milestone, which is an acceptance criterion and a test.
`ABSENT` is 0.1 rather than 0.0 for the related reason that the repository
coverage of an inventory is itself partial: a package can be installed on a host
without any repository declaring it.

The multipliers, and the reasoning for each, are in `config.py`:

| Verdict | Multiplier | Why |
|---|---|---|
| `symbol_referenced` | 1.0 | As close to "the vulnerable code runs" as import-level analysis reaches. Not discounted. |
| `imported` | 0.9 | Barely discounted: the symbol may be reached by a route this parser does not follow. |
| `declared` | 0.25 | No import found. Substantially discounted, nowhere near zero. |
| `absent` | 0.1 | No repository declares it. Lowest, still not zero. |
| `undetermined` | 1.0 | Not knowing must never be cheaper than knowing the worst. |

## What this analysis cannot see, and why that governs the wording

Import-level reachability misses dynamic dispatch, `importlib` and other runtime
imports, reflection, plugin entry points wired by packaging metadata,
template- and configuration-driven calls, and anything a framework invokes on
your behalf.

`DECLARED` therefore means **no import was found**, never **this code cannot
run**. Every place a verdict is used to deprioritize work carries
`IMPORT_ANALYSIS_CAVEAT` alongside it, defined once in
`reachability/verdict.py` rather than written out at each call site — a caveat
that drifts away from the claim it qualifies is how a hedged statement becomes an
overstated one. A verdict that overstates itself is worse than no verdict,
because it deprioritizes real work with a confident sentence.

For the same reason, no model produces a verdict. The import graph is parsed with
`ast` from the standard library and a test asserts that nothing under
`reachability/` imports a model backend at all. This is the same split as
`docs/adr/0003-deterministic-scoring-split.md`: the model explains a verdict to a
reader, it never decides one.

## Evidence is not separable from the verdict

`ReachabilityEvidence` requires a repo-relative path and a line number, and there
is no constructor that yields a positive verdict without one — proven by a test
that tries. `ABSENT` and `DECLARED` cite the manifest: the line declaring the
package, or the header of the dependency table that was searched. "It is not
there" is unfalsifiable without saying where you looked.

The eval harness re-reads the cited file and checks the line independently, on
the same pattern as `citations_resolve` and `citations_on_subject`. A validator
and the thing it validates share a code path, so they can agree with each other
while both are wrong.

## Status of the ecosystem limit

Python only. Not because the problem is Python-shaped, but because four
half-parsed ecosystems produce four sets of wrong answers with no way to tell
which. A repository in an ecosystem with no parser is reported unassessed **by
name**, in the brief's gaps, at a multiplier of 1.0. Silence there would be the
failure mode this project treats as most dangerous: fewer findings reads as a
healthier estate.

Adding an ecosystem means adding a parser that produces `Component`, not changing
what a `Component` is. No field is named for a Python concept, no version string
is assumed to be PEP 440, and `ecosystem` is always carried explicitly rather
than inferred.
