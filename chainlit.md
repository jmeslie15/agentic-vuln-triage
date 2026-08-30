# Bulwark

Ask what to patch. The agents identify which **known, published** vulnerabilities
apply to this estate, assess what each one actually risks here, and propose a
schedule — and then they stop, and a person decides whether any of it gets
filed.

This does not detect, discover or scan for vulnerabilities, and it never probes
a host. It reads advisories other people have published, correlates them
against a committed inventory, and reports what they say.

## What happens when you ask

1. **Triage run** — a supervisor decomposes the request; the correlator
   identifies every CVE-to-asset pair and scores all of them; the researcher
   looks for advisory evidence one pair at a time; the analyst frames what each
   one costs this business; the planner sequences the work into real
   maintenance windows; a critic argues with the result and can send it back
   twice.
2. **The brief** — what to do, the evidence under every claim, and an explicit
   statement of what the run could not do.
3. **The gate** — approve, edit or reject. Nothing is drafted until you choose,
   and the graph is built so that it cannot be: the ticket-draft stage sits on
   the far side of an interrupt.

A full run makes one model call per item rather than one call per estate, so it
takes a few minutes. That trade is argued in
`docs/adr/0002-per-cve-calls-vs-batched-context.md`.

## The three resolutions are equal

**Approve** drafts the plan as it stands. **Edit** lets you drop work, reorder
it, or change an effort estimate or a window — every change is re-packed by the
same arithmetic the planner used, so what you see while editing is what you
get. **Reject** drafts nothing and asks why; the reason is recorded on the run.

All three are written back to the trace as scores. The difference between what
the agents proposed and what you were willing to sign is the most useful thing
this project measures about itself.

## The interesting cases

Ask about a CVE the corpus does not cover — `CVE-2020-15803`, on the Zabbix
monitoring host — and you will get an abstention rather than an answer. The
finding is real and the correlation is sound; there is simply no published
prose to cite, and answering anyway would mean reasoning from the model's
memory instead of from evidence.

Drop an item at the gate and watch where it goes. It is not deleted: it comes
back reported as work owed, with your note attached. Work that vanishes because
somebody removed it is the same failure as work that vanishes because a model
forgot it.
