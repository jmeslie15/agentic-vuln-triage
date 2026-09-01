# Disclaimer

Bulwark is a **research and educational tool**. Read this before relying on
anything it produces.

## What Bulwark does

Bulwark consumes public vulnerability intelligence (NVD, CISA KEV, FIRST EPSS)
and a **locally supplied** asset inventory, then performs three things:

- **Identification** — which published CVEs apply to this environment
- **Assessment** — how much real risk each one carries here
- **Prioritization** — what to fix first, with reasoning a human can audit

## What Bulwark does not do

Bulwark does not probe, interrogate, or connect to any host in your
environment. It has no network capability directed at your infrastructure. It
reasons over an inventory file you give it and public advisory data — nothing
more. It cannot tell you about a vulnerability that has not been published, and
it cannot confirm that a host is actually vulnerable rather than merely running
an affected version.

## The inventory rule

**Bulwark never accepts uploaded inventory data. Local files only. An inventory
is a target map; this project does not become a place where strangers store
one.**

There is no upload endpoint, no hosted instance, and no inventory persistence
outside the file you point the CLI at. This is a structural property of the
codebase, not a policy.

## Verify everything

Every remediation suggestion must be verified against the vendor's own advisory
before you act on it. Advisory text is fetched from the public internet and is
treated as untrusted input throughout. Risk scores are an **ordering heuristic**
designed to sequence a team's week — they are not an actuarial estimate of loss,
and they are not a compliance attestation.

**The same applies to every dollar figure, and more sharply.** Bulwark prices
expected annual loss in order to rank work by what an engineer-hour buys. Those
figures rest on published industry averages and on stated assumptions about
data volumes that this system cannot observe — the inventory records no record
counts, so it assumes them by business tier. They are built to order work
correctly, not to predict a loss, and none of them belongs in a budget, a board
paper, an insurance submission or a regulatory filing. Every constant, its
source, and a measured analysis of which ones actually move the ranking are in
[docs/business-model.md](docs/business-model.md). Replace them with your own
before anyone acts on the amounts.

Bulwark does not replace a vulnerability management program, a penetration test,
or a qualified security engineer's judgement. It is a tool for making one
engineer's triage faster and better evidenced.

## Sample data

The bundled `acme_corp.json` inventory is synthetic. Its hosts, addresses,
owners, and revenue figures are fabricated. It exists to make the system's
reasoning testable, not to describe any real organisation.
