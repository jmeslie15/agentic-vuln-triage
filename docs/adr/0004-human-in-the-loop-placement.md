# 0004 — The human gate sits after the critic

- **Status:** accepted
- **Date:** 2026-08-22
- **Milestone:** M5

## Context

The graph must be physically incapable of filing anything without a person
saying yes. That was settled before this milestone started; it is one of the
project's design principles and it is a structural claim rather than a
behavioural one. What was not settled is *where in the graph the person goes*,
and the choice changes what the reviewer is able to do and what they spend
their attention on.

Human attention is the scarcest resource in this loop by a wide margin. A run
costs a few minutes of wall clock and a few cents; a security lead reading a
plan properly costs fifteen minutes of the most expensive time in the
organisation, and they will not do it twice. Every option below is really an
argument about what those fifteen minutes are spent on.

## Options considered

**Before the planner.** The reviewer sees the ranked, evidenced findings and
approves a *direction* — these five items, this order, go and schedule them.
Maximum control: they can redirect the work before any sequencing exists.

**After the planner, before the critic.** The reviewer sees a concrete schedule
and approves it. They get dates and effort figures, and they see them first.

**After the critic.** The reviewer sees the schedule *and* the objections a
deterministic critic raised against it, including anything two revision passes
failed to settle. What was built.

**No gate; a prompt instruction.** Tell the model not to file without
confirmation. Listed only because it is what "human in the loop" frequently
means in practice, and it is worth being explicit that it was rejected without
argument: an instruction is not a control, and a control that a bad reply can
skip is decoration.

## Decision

The gate sits after the critic — and, more precisely, after the brief the
critic's verdict feeds into. `graph.py` wires it as
`critic → brief → approval_gate → ticket_draft`.

Three reasons, in the order they actually mattered.

**A human reviewing an un-critiqued plan spends their attention on errors the
critic catches for free.** Work missing from the schedule, an ordering that
contradicts the exposure data, a window holding items and claiming zero hours —
all three are computed, all three are caught every time, and none of them needs
a person. Putting the gate first would spend the scarcest resource in the loop
on the checks that are cheapest to automate, and it would spend it *worse* than
the automation does: a person skims, and a person skimming a plan of nine items
will miss the one that vanished.

**The objections are the interesting part of the screen.** Once the critic has
run, what reaches the reviewer is not "does this look right" but "the critic
and the planner disagree about this and could not settle it in two passes".
That is a question only a person can answer, and it is the question the
escalation path was built to ask. A gate placed earlier would have nothing to
show but the plan.

**The reviewer is approving the artefact, not a sketch of it.** The brief is
assembled before the gate deliberately, so what a person signs is the finished
answer — the schedule, the evidence under every claim, the cost, and the
explicit statement of what the run could not do. Approving a plan and then
having a brief written about it would mean the document nobody reviewed is the
document everybody reads.

## How the property is enforced

Four independent mechanisms, because the property is the one this milestone
exists for and one mechanism is one refactor away from none.

| Mechanism | What it stops |
|---|---|
| `ticket_draft` has exactly one incoming edge, from the gate node | A future edge added "just to speed things up". A test reads the compiled graph's edges rather than trusting the wiring to still say what it says today. |
| The gate node's first act is `interrupt()`, unconditionally | Anything that tries to satisfy the gate by *state*. A run started with an approval already in it stops exactly like every other, because the interrupt fires on entering the node rather than on failing a check. |
| `_guarded` re-raises `GraphBubbleUp` before its general handler | The gate disappearing through the error handler. Every node is wrapped so a failure becomes a gap statement, and LangGraph signals a suspension by raising — a wrapper that caught it would convert "wait for a person" into "that stage had a problem, carry on", while every other test still passed. |
| `write_draft` refuses a decision that is not an approval | A direct call from somewhere else, now or later. |

None of them is the interface. Deleting `ui/approval.py` does not make an
unapproved plan draftable; it makes the run stop with nobody there to answer,
which ends with no ticket. That is the test of whether a gate is structural: it
still holds when the thing a person touches is gone.

## What this gave up

**The reviewer cannot redirect the planner's approach.** They can accept, edit
or reject what it produced — drop an item, reorder the work, change an effort
estimate or a window — and every one of those is a change to the *output*. They
cannot say "sequence this by team instead of by risk" and have the planner try
again. That is the real cost of placing the gate last, and it is accepted
because the alternative spends human attention on a proposal that has not been
checked yet, to buy a kind of control that the reject path already provides
crudely: a rejection with a reason is a redirection, it is just an expensive
one.

**A reviewer cannot add work at the gate.** An item that reached the plan got
there by being identified, correlated, evidenced and costed; a work item typed
in at a review would have none of those behind it, and it would sit in a ticket
looking exactly like the ones that do. Adding work means changing the inventory
or the corpus and running again.

**The gate records what was decided, not who decided it.** There is no identity
in this system, no authentication, and no audit trail beyond the trace. A
free-text reviewer name would be a claim the software cannot support, and a
claim about *who approved this* that nothing verifies is worse than an honest
blank.

**A run does not survive the process that started it.** The checkpointer is in
memory. Close the interface while a plan is waiting and the run is gone — the
honest consequence being that nothing was drafted, which is the safe direction.
A durable checkpointer is a database and a migration story for a project whose
M7 target is a cold clone to first result in under five minutes, and the trade
is not worth it here. It is one line of `graph.compile` to change if it ever is.

**The command line cannot decide.** `bulwark brief` runs to the gate, reports
what is waiting there, and stops. A `--approve` flag would be the gate with a
command-line hole in it — an unattended approval is not a human in the loop —
and an interactive terminal prompt would be a second, worse editor to maintain
beside the real one.

## Consequences

**Good.**

- The most useful measurement this project produces falls out of the design:
  the difference between the plan the agents proposed and the plan a person was
  willing to sign, recorded per run as a diff and exported as a trace score.
  Everything else here is the system evaluating itself.
- An escalation has somewhere to go. Before this, the revision loop reaching
  its cap set a flag and wrote a sentence into the brief; now it puts two
  unsettled arguments in front of the person who can settle them.
- Work a reviewer removes is reported as work owed rather than deleted, so the
  identification-coverage rule survives contact with a human. A schedule that
  shrank quietly after review would be the same failure as one that shrank
  quietly during planning.

**Bad, and accepted.**

- **Every run now ends in a question.** A person who wanted a report and not a
  decision gets a decision anyway. That is the point, but it is a cost.
- **The reviewer's edits are re-planned, not obeyed.** Raise an effort estimate
  and the packer may move the item to another window or report it as
  unscheduled. This is correct — the arithmetic that made every other number
  here defensible does not stop applying to a number a human typed — but it
  surprises people, so the interface previews the re-packed schedule with the
  same function that will commit it.
- **A resumed run reads its state back out of a checkpoint**, so the objects
  that come back are reconstructions rather than the originals. Nothing depends
  on identity, and the tests that compare plans across the gate compare
  contents.

## Notes

The gate's domain — decisions, edits, the diff — is
`src/bulwark/agents/approval.py`, which imports neither LangGraph nor Chainlit.
The interface is `src/bulwark/ui/approval.py`. Why the draft is a local file
and will never be a ticketing integration is argued in the module docstring of
`src/bulwark/tools/ticket_draft.py` and is a decision about liability rather
than about scope. The revision cap the escalation path depends on is
[0001](0001-multi-agent-vs-single-agent.md); why the numbers a reviewer is
editing were never a model's to produce is [0003](0003-deterministic-scoring-split.md).
