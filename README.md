# Bulwark

**An agentic system that works out which published vulnerabilities actually
threaten a specific environment, and argues about which ones to fix first.**

Every organisation with a vulnerability feed has the same problem: the feed
returns four thousand findings, the team can fix forty this quarter, and
severity scores are close to useless for choosing between them. A CVSS 9.8 on
an air-gapped lab box is not the work. A CVSS 6.1 on the payment gateway,
already exploited in the wild, is.

Bulwark takes an asset inventory and public vulnerability intelligence, works
out which CVE-to-asset pairs genuinely exist, researches each one against
vendor advisories, prices the business consequence, and produces a schedule a
department head can approve — stopping to ask a person before anything is
drafted. Every claim in the output carries a citation that resolves, or the
system says it has no evidence and declines to answer.

```
uv run bulwark triage --inventory src/bulwark/inventory/fixtures/acme_corp.json
```

---

## Architecture

Nine nodes on a LangGraph `StateGraph` over a typed, versioned state object.
The edges below are the ones [`graph.py`](src/bulwark/agents/graph.py) builds —
the diagram is read off the source rather than drawn beside it.

```
   request ──▶ supervisor ──▶ correlator ──▶ researcher ──▶ analyst ──▶ planner
                                                                          │
                                                                          ▼
                              brief ◀── approve ──────────────────────  critic
                                │                                         │
                                │                             revise, up to 2 ┐
                                │       escalate, cap reached ◀────────────────┘
                                ▼                                         │
                       ╔════════════════╗                                 ▼
                       ║  HUMAN GATE    ║                              planner
                       ║  (interrupt)   ║
                       ╚═══╤════════╤═══╝
             approve/edit  │        │  reject
                           ▼        ▼
                   ticket draft    END
```

| Node | Responsibility |
|---|---|
| **supervisor** | Decomposes the request into what this run is actually asking for. |
| **correlator** | CPE identity and version-range matching, in pure Python. Escalates what the parser refuses to guess at rather than guessing. |
| **researcher** | Hybrid retrieval over an advisory corpus. Cannot emit an uncited claim — enforced by schema, not by prompt. |
| **analyst** | Turns a computed score into a consequence a non-security stakeholder can act on. |
| **planner** | Turns a ranking into a schedule: window, team, asset, engineer-hours. |
| **critic** | Adversarial review. Three of its four checks are computed; only plausibility goes to a model. |
| **brief** | Assembles everything the specialists produced into the document a person reads. |
| **gate** | `interrupt()`. Suspends the run and hands control to a person. |
| **ticket draft** | Reachable from the gate and nowhere else. Writes Markdown to a local file. |

---

## What this project is actually demonstrating

It is a vulnerability triage tool. It is also, deliberately, a worked example of
the problems that show up in every serious agentic system — and the design
answers are the point.

### The human gate is structural, not promptable

The graph reaches the ticket-drafting node from exactly one place, and that
node's first act is a LangGraph `interrupt()` backed by a checkpointer. There
is no flag that skips it, no argument that pre-approves, and no state a caller
can hand in that satisfies it: a run started with an approval already in its
state stops at the gate like every other, because the interrupt fires on
*entering* the node rather than on failing a check. Delete the entire UI and
the graph still stops.

That property survives one genuinely non-obvious hazard. Every node is wrapped
so a failure degrades into a written gap statement instead of a dead run — and
LangGraph signals suspension by *raising*. A wrapper that caught it would
silently convert "wait for a human" into "that stage had a problem, carry on",
with every failure-handling test still green. `GraphBubbleUp` is re-raised ahead
of the general handler, and a regression test fails if that line is removed.

### Capabilities are removed, not discouraged

"Always cite your sources" is a hope. It works most of the time, which is
exactly the problem — the failures are rare, plausible, and land in a report
somebody is about to act on.

So the retrieval tool has no return path that yields advisory prose without its
provenance. `CitedChunk` requires `source_url` and `chunk_id`; the rendering
helper refuses to emit text without an identifier and URL beside it. An agent
that *cannot* obtain a detached paragraph cannot make an uncitable claim. The
same reasoning removes `top_n` from the inventory tool: a triage run that
quietly assessed half the estate produces a confidently incomplete report,
which is worse than one that fails loudly.

### The model never does arithmetic

Risk, effort and expected annual loss are computed deterministically before any
model is involved. The scoring tool hands the analyst those figures with every
contributing factor already broken out and labelled, in a form whose obvious use
is to be quoted. There is no argument anywhere that asks a model for a number.
([ADR 0003](docs/adr/0003-deterministic-scoring-split.md))

### Most published vulnerabilities are in code that never runs

The inventory is not only a list of hosts. A repository's lockfile says what
the deployed artefact contains and what is only test, lint or build tooling, and
an `ast` parse of the committed tree says whether anything imports it — so a
CVSS 9.8 in a library that arrives transitively and is imported nowhere, or a
vulnerable test dependency only the tests import, can be deprioritized with a
`path:line` attached rather than by assertion. The verdict ladder runs `ABSENT`,
`DECLARED`, `IMPORTED`, `SYMBOL_REFERENCED`, `UNDETERMINED`, and no verdict can
be stated without evidence: there is no constructor that yields one without a
repo-relative path and a line number.

Two things keep it honest. **`UNDETERMINED` scores at 1.0**, the same as the
worst verdict, so an unreadable tree, an ecosystem with no parser or a missing
checkout can never make work disappear — otherwise the cheapest way to clear the
board is to break the parser. And **`DECLARED` means no import was found**,
never *this code cannot run*: import-level analysis cannot see dynamic dispatch,
reflection, entry points or framework-invoked calls, and that caveat is printed
wherever a verdict deprioritizes work. No model produces a verdict; a test
asserts nothing under `reachability/` can even import a model backend.
([ADR 0006](docs/adr/0006-code-reachability-as-a-second-factor.md))

### The revision loop terminates by construction

The critic can send a plan back to the planner, but the counter is incremented
in the critic node rather than in the router. A router that both decides and
counts is one refactor away from an infinite loop.

### Observability is unconditional

Spans are built in process for every model call, tool call, retrieval and
scoring invocation — always. Exporting them to Langfuse is a separate concern
allowed to fail. The alternative makes observability contingent on
infrastructure, and then the evaluation harness measures the collector instead
of the system. Every span carries model id, token counts, cost, and — the field
that does the real work — `subject`, the CVE or asset the call concerns.
Without it a failed run is attributable to "the agent"; with it, the failure has
an item's name on it.

### Budgets are failure detection, not a spending cap

A breach is meant to indicate something is broken — a loop that will not
terminate, a retry storm, a model answering forever — never that the analysis
was too thorough. So budgets sit high enough that a correct full run never
approaches them, and a breach is loud: `BudgetExceeded` carries the completed
work *and*, separately, the work that was planned and never reached. That second
list is the point. A run that quietly returns three findings instead of thirty
looks like a healthy estate, and that is the most dangerous failure this system
has.

---

## Measured, not asserted

An agentic system nobody has measured is a demo. The evaluation harness is the
artefact this project is judged on.

```bash
uv run python -m evals.harness --gate     # non-zero exit on regression
```

**47 cases across five categories** — correlation, prioritization, abstention,
business framing, and adversarial — baselined at **97.9%**, with a regression
gate that fails CI rather than reporting a number nobody reads. Cases are
grouped by the run they need: several cases assert different things about one
output, and executing the pipeline once per assertion would triple an already
slow suite to learn nothing.

**The LLM judge is calibrated.** It grades one thing a deterministic grader
genuinely cannot — whether a paragraph is actionable to a stakeholder — and it
answers PASS/FAIL with one sentence, never a score out of ten, because numeric
scores invite averaging, averaging invites partial credit, and partial credit is
how a gate stops firing. Judge-to-human agreement over hand-labelled outputs is
**82% on real judgements (14/17)**, published with its disagreements rather than
its headline. Until that number existed, a judge verdict was one model's opinion
of another model's paragraph, dressed as a measurement.

**Retrieval was measured before the architecture was kept.** The three-arm
hybrid — dense vectors, Postgres full-text, exact identifier matching, fused by
reciprocal rank — sits behind a cross-encoder reranker, the slowest stage in the
request path. Measured across three query shapes separately, because a blended
number hides the fact that they disagree:

| Query shape | Recall@1 (fusion only) | Recall@1 (+ rerank) | MRR (fusion only) | MRR (+ rerank) |
|---|---|---|---|---|
| identifier | 1.000 | 0.969 | 1.000 | 0.984 |
| prose | 0.875 | 0.875 | 0.897 | 0.904 |
| **remediation** | **0.000** | **0.625** | **0.086** | **0.677** |

Reranking is mildly *harmful* on identifier lookups and neutral on prose. It is
the difference between working and not working on remediation queries — "which
version contains the patch?" — which is the question an analyst actually asks,
and the only one that requires finding the right *section* of the right
document. Full method, latency cost and the sensitivity analysis are in
[docs/evaluation.md](docs/evaluation.md).

On today's corpus that harm is entirely one defect, which a live run found. The
cross-encoder cannot see which advisory a question *named*: asked about
Log4Shell, it ranked CVE-2021-45046's record — which opens by naming Log4Shell —
above Log4Shell's own, and pushed Log4Shell's description and severity out of
what the researcher reads. A stable partition after the reranker now puts the
advisory about a named identifier first and leaves the reranker to choose
between its sections. That returns identifier lookups to an MRR of 1.000 from
0.945 and lifts remediation from 0.676 to 0.766: 11 of 80 queries better, none
worse.

---

## Decision records

Where the interesting arguments live, including the ones that lost.

- [0001 — Multi-agent graph rather than a single agent with tools](docs/adr/0001-multi-agent-vs-single-agent.md)
- [0002 — One model call per CVE-to-asset pair, not one per run](docs/adr/0002-per-cve-calls-vs-batched-context.md)
- [0003 — Arithmetic never goes to the model](docs/adr/0003-deterministic-scoring-split.md)
- [0004 — The human gate sits after the critic](docs/adr/0004-human-in-the-loop-placement.md)
- [0005 — The ranking currency is loss removed per engineer-hour](docs/adr/0005-ranking-by-value-per-engineer-hour.md)
- [0006 — Code reachability is a second factor, and the unknown case is 1.0](docs/adr/0006-code-reachability-as-a-second-factor.md)

Severity is not a work-ordering signal, so the brief ranks by **expected annual
loss removed per engineer-hour** and opens with three lines a department head
can act on: what the week buys, the biggest single item, and what is
deliberately *not* on the list.

---

## Stack

| | |
|---|---|
| **Orchestration** | LangGraph — `StateGraph`, checkpointed `interrupt()`, conditional edges |
| **Model interface** | LangChain (`langchain-core`, `langchain-openai`) against the OpenAI-compatible *wire protocol* — a protocol, not a vendor commitment |
| **Default runtime** | [LM Studio](https://lmstudio.ai) on `localhost:1234`. No API key needed for any path |
| **Retrieval** | Postgres 17 + pgvector, hybrid dense/FTS/exact fusion, local cross-encoder rerank |
| **Embeddings** | `bge-small-en-v1.5`, 384-dim, local — byte-identical output on any machine, which is what makes the eval harness mean anything |
| **Tracing** | Langfuse (export optional; in-process spans mandatory) |
| **Interface** | Chainlit |
| **Quality** | pytest + hypothesis, `mypy --strict`, ruff, pre-commit — 786 tests, ~20k lines of source |

Nothing in the request path requires a hosted API. That is a deliberate
constraint: it keeps per-query cost at zero, and it makes evaluation
reproducible rather than dependent on whatever a vendor shipped this week.

---

## Run it

```bash
docker compose up -d
uv run python scripts/seed_db.py --vendor-only
uv run chainlit run src/bulwark/ui/app.py
```

Postgres publishes on **5433**, not 5432, so it does not fight a Postgres you
already run. A full corpus seed needs a GitHub token in `.env`; without one
GitHub allows 60 requests an hour, and `seed_db.py` tells you how long that
would take rather than quietly taking it. `--vendor-only` needs no token.

**The case worth trying first** is `CVE-2020-15803` on the Zabbix monitoring
host. The finding is real and the correlation is sound, but no published
advisory covers it — so the answer is an explicit abstention. A claim that
cannot be traced to a retrieved chunk is dropped by the schema, not softened.

```bash
uv run pytest tests/unit tests/integration
uv run ruff check . && uv run mypy --strict src/
```

Integration tests need Postgres and create their own throwaway database; they
skip with a message if it is absent. No test makes a live model call.

---

## Scope and limitations

Stated plainly, because a system that overclaims is worse than one that does
less. Full version in [DISCLAIMER.md](DISCLAIMER.md).

- **This system does not scan, probe or connect to any host.** It correlates
  published vulnerability intelligence against an inventory file you supply and
  reasons about what it finds. It has no network capability directed at your
  infrastructure. It reads a committed manifest and a committed tree from local
  paths, read-only, to answer "is this dependency used" — exactly as it reads an
  inventory file to answer "is this version installed". Nothing is cloned,
  fetched or executed.
- **Code reachability reads Python only, and says so where it cannot read.**
  A repository in any other ecosystem is reported unassessed **by name**, at a
  multiplier of 1.0 — never omitted, because a repository that silently
  contributes nothing reads as one with no exposure. The analysis is
  import-level: it cannot see dynamic dispatch, reflection, plugin entry points,
  or calls a framework makes on your behalf, so an unimported dependency is one
  with **no import found** rather than one proven unused. A development-only
  dependency is priced as not shipping, which holds only for a build that
  installs the runtime group alone.
- **Pointing it at a real repository is manual today.** The Poetry lockfile
  parser and the CycloneDX and SPDX parsers produce the same components, but an
  inventory lists a repository's components itself, and no command yet writes
  that entry from a local tree — nor can an inventory point at an SBOM.
- **A dependency correlates only when its CPE name is known.** There is no rule
  connecting a package name to a CPE — NVD publishes PyYAML as `pyyaml:pyyaml`,
  requests as `python:requests` — so unmapped packages are named in the run's
  gaps rather than treated as having no published vulnerabilities. Guessing
  `package:package` would correlate the PyPI `redis` client against the redis
  *server's* CVEs, including a 10.0.
- **The dollar figures are an ordering heuristic, not an actuarial estimate.**
  They exist to put the right work first, not to predict a loss. No figure
  belongs in a budget, a board paper or a filing. Every constant, its source,
  and a sensitivity analysis showing which inputs actually move the ranking are
  in [docs/business-model.md](docs/business-model.md).
- **One assumption is doing more work than the others.** The inventory records
  no data volumes, so records-at-risk is assumed by business tier. It is the
  first number to replace with a real one.
- **Nothing is filed anywhere.** An approved run writes Markdown to a
  gitignored `out/`. There is no ticketing integration and there will not be
  one — the value being demonstrated is *that the graph stops for a person*,
  and a local file demonstrates that exactly as well as an API call would,
  without turning a portfolio piece into something holding production
  credentials.
- **The bundled inventory is synthetic.** `acme_corp.json` is fabricated, as is
  `acme_repos.json` and the miniature codebase it points at. They exist to make
  the system's reasoning testable. The CVE records they are correlated against
  are real, fetched from NVD.

---

## Status

Actively developed. The system described above runs end to end today —
ingest, correlation, retrieval, the multi-agent graph, the critic loop, the
human gate, the business layer, tracing and the evaluation harness are all in
place and measured.

Work continuing: rewriting the eval baseline against the extended snapshot,
expanding the evaluation suite, hardening the failure paths,
and a final pass on documentation and reproducibility. Design notes and the
reasoning behind each stage are kept as they are written, in
[docs/](docs/) — including the arguments that were re-measured and lost.
