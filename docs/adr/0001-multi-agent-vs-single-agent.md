# 0001 — Multi-agent graph rather than a single agent with tools

- **Status:** accepted
- **Date:** 2026-08-18
- **Milestone:** M4
- **Supersedes:** nothing. M2's single researcher agent is now one node in the graph.

## Context

Through M3 this system was one agent with two tools. It retrieved advisory text,
cited it, and abstained when the corpus held nothing — and it did that well
enough that all twenty evaluation cases passed. The question this milestone had
to answer is whether adding five more agents buys anything, or whether it buys
an architecture diagram.

That question deserves a hostile framing, because the honest default answer is
*no*. A single agent with good tools is the right design far more often than
the literature suggests, and multi-agent systems fail in ways single agents do
not: the coordination overhead is real, every hand-off is a place for state to
be dropped, a failure five nodes deep is much harder to attribute than a bad
tool call, and the whole thing is slower. A portfolio project that reaches for
six agents because six agents look impressive has made the project worse and
advertised the fact.

So the bar was: name work that a single agent demonstrably cannot do well, and
show that separating it is what makes it possible.

## Options considered

**One agent, more tools.** Give the M2 researcher a `score_calculator`, an
`inventory_query`, a scheduling tool and a self-review step, and let it loop.
Fewest moving parts, one context, one place to debug.

**One agent per *phase*, sequenced.** What was built: supervisor, correlator,
researcher, analyst, planner, critic. Each has one job, one prompt, one output
schema, and one validator.

**One agent per *item*, fanned out.** A full agent per CVE-to-asset pair, each
running the whole pipeline for its item. Maximum attribution, and absurd cost —
279 pairs on the committed fixture.

## Decision

One agent per phase.

The argument that decided it is not about capability. It is about **what can be
validated**, and it comes from something M3 caught rather than from a
principle.

M3's eval harness found the single agent's runner presenting an abstention as
a ranked rationale — an uncited claim wearing the costume of reasoning. The bug
was easy to make because one component was doing retrieval, judgement and
presentation, so there was no boundary at which "this is a claim about an
advisory" could be distinguished from "this is a sentence in a report". The fix
was to introduce that boundary.

The graph is that observation generalised. Each node has one output type and
one validator, and the validators are only writable because each node produces
one kind of thing:

| Node | Output | What its validator can therefore enforce |
|---|---|---|
| supervisor | a routing decision | the scope is one of three; a filter uses the inventory's own vocabulary |
| correlator | identification + an escalation queue | the model's version reading annotates the queue and **cannot reach the ranking** |
| researcher | cited findings | `chunk_id` was retrieved, `source_url` matches it, the CVE is named in the chunk |
| analyst | business framing | no field exists for a number; a sentence naming an unaffected host is dropped whole |
| planner | an ordering | the order is a permutation of the work — it cannot add, drop or re-date |
| critic | objections | three of four checks are computed, and a computed objection cannot be overruled |

A single agent with all of those tools produces one blob of prose in which
those guarantees are assertions in a prompt. Six agents produce six typed
objects in which they are properties of the code. That is the whole trade, and
it is the same reason `Finding` requires `chunk_id` with no default: removing
the capability beats asking for restraint.

The second reason is **adversarial review needs a second party.** A model
asked to critique its own output in the same context approves it; there is no
information asymmetry to exploit. Separating the critic gives it a different
prompt, a different input — the plan, not the reasoning that produced it — and
three deterministic checks the planner never sees. In the integration suite a
planner that silently drops one scheduled item is caught every time, and it is
caught by a computation rather than by a judgement.

## Consequences

**Good.**

- Every failure has a node name and an item name on it. `node.analyst` failing
  on `CVE-2021-44228@acme-app-01` is a bug report; "the agent got it wrong" is
  not.
- The failure paths became testable, and are tested. A dead correlator produces
  a degraded brief with a gap statement rather than a stack trace, and that is
  an integration test rather than a hope.
- Prompts got smaller and more specific. Each one describes one job and one
  output format, which is also why each one could be given a real "what you
  cannot do" section.
- M5's human gate has an obvious place to go: an edge between the critic and
  the brief. In a single-agent design the interrupt would have to be inside a
  loop.

**Bad, and accepted.**

- **Thirteen model calls where there was one.** A full-estate run is one
  supervisor call, five research calls, five analyst calls, one planner call
  and one critic call — before any revision. On the local 9B model that is the
  difference between a slow answer and a very slow one. Latency is fourth in
  the priority contract, and this is what fourth place costs.
- **More state to lose.** Every hand-off is a chance to drop something, which
  is why `state.py` is versioned from the first commit that has one, and why
  `gaps` accumulates rather than overwrites.
- **A whole class of new bug: the graph that runs but does nothing.** A node
  that returns an empty update looks identical to a node that had nothing to
  do. The mitigation is that every node annotates its span with counts, and
  the metrics layer reports which span kinds a run emitted at all.
- **The diagram is not the reference diagram.** The specialists are a chain,
  not a fan-out, because the correlator decides which pairs exist, the
  researcher looks for evidence about those pairs, and the analyst frames the
  ones that turned out to be evidenced. Run in parallel, two of the three have
  no input. `graph.py` draws what it builds.

## What was given up

**The single-agent design was the better answer for M2 and would still be the
better answer for a simpler product.** If the job were only "answer questions
about advisories with citations", the graph is overhead with a diagram attached
and this ADR would say so. What tips it is that the job is *four* jobs —
identify, assess, prioritize, and check the result — three of which have
correct answers that a model must not be allowed to override, and one of which
is specifically a review of the other three.

Also given up: the ability to reason across phases opportunistically. A single
agent noticing mid-answer that a scheduling constraint changes what is worth
researching can act on it. The graph cannot; the edges are fixed. That is a
real loss, and it is the price of being able to say what each stage is allowed
to do.

## Notes

The cost measurements behind the per-item calls are in
[0002](0002-per-cve-calls-vs-batched-context.md). The reason no node computes
anything is in [0003](0003-deterministic-scoring-split.md).
