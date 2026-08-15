# Evaluation

Measurements of Bulwark's behaviour, and the decisions taken from them.

This document holds numbers and the reasoning attached to them. It is not the
evaluation harness — the harness, its gates and its adversarial cases are M3's
work. What is here is the measurement M2 owed: whether the rerank stage earns
its place.

---

## Retrieval

**Question.** Retrieval is a three-arm hybrid — dense vector similarity,
Postgres full-text, and exact identifier matching — fused by reciprocal rank.
A cross-encoder reranker sits after fusion. It is the slowest stage in the
request path. Does it improve retrieval accuracy enough to keep?

**Decision: keep it.** It is close to transformative on the query shape
analysts actually type, roughly neutral on one other, and mildly harmful on the
third. Details below.

### Method

Reproduce with:

```bash
uv run python scripts/measure_retrieval.py --sample 16
```

- **Corpus** — 1,516 chunks: 1,143 Microsoft, 270 GHSA, 76 Red Hat, 27 Cisco,
  covering 1,208 distinct CVE identifiers.
- **Embedding model** — `BAAI/bge-small-en-v1.5`, 384 dimensions, local.
- **Rerank model** — `cross-encoder/ms-marco-MiniLM-L6-v2`, local.
- **Labelled set** — 80 queries derived from the corpus with a fixed seed
  (`20260815`), so the set is identical on any machine.
- **Hardware** — Apple Silicon, CPU inference, Postgres 17 with pgvector 0.8.0
  in Docker. Latency figures are machine-specific; the accuracy figures are
  not.

The labelled set is generated, not human-written. That is a real limitation and
it is worth naming precisely rather than burying: the prose queries are drawn
from advisory titles, so they share vocabulary with the documents they should
retrieve, which flatters lexical matching. Three query shapes are measured
separately, because a single blended number hides the fact that they disagree —
and the disagreement is the finding.

| Shape | Query | Relevant set |
|---|---|---|
| **identifier** | "What should we do about CVE-X?" | any chunk of that advisory |
| **prose** | the advisory title, identifiers stripped | any chunk of that advisory |
| **remediation** | "How do I fix CVE-X? Which version contains the patch?" | only the patch/workaround sections |

The remediation shape is the one that matters. The other two ask "find me the
right document", which the identifier arm already answers almost perfectly, so
they measure a ceiling. Remediation asks "find me the right *section* of the
right document" — and section selection is exactly what fusion cannot do and a
cross-encoder can. Multi-section advisories are sampled as their own stratum,
because the corpus is dominated by single-chunk Microsoft items that have no
sections to choose between; a uniform sample of this corpus cannot measure the
reranker's actual job at all.

### Results

All figures are means over the labelled set. Recall@k is scored against the
relevant chunks that could fit inside the cut-off, so a cut-off of 1 is not
penalised for failing to hold five relevant chunks.

**All 80 queries**

| Configuration | Recall@1 | Recall@5 | Recall@10 | MRR | Median ms | p90 ms |
|---|---|---|---|---|---|---|
| hybrid only | 0.750 | 0.774 | 0.848 | 0.776 | 126 | 270 |
| hybrid + rerank | **0.863** | **0.881** | **0.905** | **0.891** | 526 | 1171 |

**Identifier queries (32)** — reranking is mildly harmful

| Configuration | Recall@1 | Recall@5 | Recall@10 | MRR | Median ms | p90 ms |
|---|---|---|---|---|---|---|
| hybrid only | **1.000** | **0.975** | **0.972** | **1.000** | 138 | 472 |
| hybrid + rerank | 0.969 | 0.961 | 0.959 | 0.984 | 425 | 853 |

**Prose queries (32)** — reranking is neutral

| Configuration | Recall@1 | Recall@5 | Recall@10 | MRR | Median ms | p90 ms |
|---|---|---|---|---|---|---|
| hybrid only | 0.875 | 0.938 | 0.969 | 0.897 | 195 | 551 |
| hybrid + rerank | 0.875 | 0.938 | 0.969 | **0.904** | 508 | 851 |

**Remediation queries (16)** — reranking is the difference between working and not

| Configuration | Recall@1 | Recall@5 | Recall@10 | MRR | Median ms | p90 ms |
|---|---|---|---|---|---|---|
| hybrid only | 0.000 | 0.047 | 0.359 | 0.086 | 112 | 153 |
| hybrid + rerank | **0.625** | **0.609** | **0.672** | **0.677** | 481 | 1095 |

### What the numbers say

**Fusion alone never puts the patch section first — not once in sixteen
queries.** Recall@1 of 0.000 and MRR of 0.086 are not a marginal weakness; on
the question an analyst most often asks, unreranked retrieval is close to
useless. The cause is structural rather than bad luck. Reciprocal rank fusion
scores a chunk by how highly each arm ranked it, and the identifier arm returns
*every* chunk of the matching advisory ordered by publication date. It has no
notion of which section answers the question, so the advisory's Summary
reliably arrives first and the Patches section sits below it. The dense arm is
little better: "how do I fix this" is semantically close to a vulnerability
description as well as to a fix.

The cross-encoder reads the query and the candidate together, so it can tell a
description of a flaw from an instruction to upgrade. MRR goes from 0.086 to
0.677 — a factor of nearly eight — and the patch section reaches the top slot
in 62.5% of queries, up from never.

**Where it hurts, it hurts trivially.** On identifier queries the exact-match
arm already has the answer, and reranking shuffles a perfect ordering into a
slightly worse one: MRR 1.000 to 0.984, one query in thirty-two demoted. That
is a real cost and it is a small one, against an eightfold gain elsewhere.

**The cost is latency, not money.** Both models run locally, so cost per query
is zero in currency. The rerank stage adds roughly 400 ms at the median and
900 ms at p90. Under the priority contract latency is fourth of four; a stage
that takes a category of question from broken to working is not dropped to save
half a second.

### Decision

**Keep the rerank stage.** `rerank_enabled` stays `true`.

Had the numbers gone the other way the stage would have been dropped and that
would have been reported as a finding rather than a failure. They did not: this
is the clearest result in the milestone, and it is clear only because the
labelled set was built to include the query shape the stage exists to serve.
The first version of this measurement used identifier and prose queries alone,
showed a 0.7% MRR difference, and would have made "drop it, it does nothing"
look like the evidence-led conclusion. It was the measurement that was wrong,
not the stage.

### Known limitations

1. **The labelled set is generated, not human-written.** Queries are derived
   from advisory titles and identifiers, so they are cleaner and better spelled
   than what an analyst types. Human-written queries would be harder.
2. **The relevant set for identifier and prose queries is generous.** Any chunk
   of the right advisory counts, which is why those two shapes sit near a
   ceiling. Only the remediation shape uses a narrow relevant set.
3. **The corpus is skewed.** 75% of it is Microsoft items, which are one chunk
   each — the vendor publishes a paragraph per CVE, not a document. The
   multi-section stratum comes almost entirely from GHSA.
4. **Red Hat advisories are unreachable by CVE.** Red Hat's RSS names no CVE
   identifier anywhere: 0 of 76 recorded entries yielded one, against 49 of 50
   for Cisco and 40 of 40 for Microsoft. Its description field is boilerplate
   referring the reader to a References section the feed does not contain. Red
   Hat chunks are therefore retrievable by RHSA identifier, package name and
   prose, but not by CVE. Recovering the mapping needs the errata page or Red
   Hat's Security Data API — neither of which is RSS, which is what the vendor
   feed module is specified to read. Carried as a known gap.
5. **Latency is measured on one machine** with CPU inference, and is not a
   claim about any other.

### Corpus coverage

The abstention path depends on the corpus genuinely *not* covering some
findings, which is a designed property of the M1 inventory rather than an
accident. `CVE-2020-15803` on `acme-mon-zabbix-01` is real, correlates
correctly, and has no prose in any of the four sources: Zabbix is not
distributed through an ecosystem GHSA covers and is not Cisco, Red Hat or
Microsoft. Asking about it produces an explicit abstention, which is the
behaviour designed case 5 exists to provoke.
