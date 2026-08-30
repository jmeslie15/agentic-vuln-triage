# Bulwark

An agentic workflow that identifies which known vulnerabilities threaten a
specific environment, and reasons about which ones to fix first.

> **Work in progress.** This README is a placeholder. The real one is written at
> M7, once there is a finished system to describe honestly. See
> [DISCLAIMER.md](DISCLAIMER.md) for what this tool does and does not do.

## Current state — M2, single-agent RAG with citations

Two paths exist so far.

### The deterministic ranking (M1)

No LLM is involved anywhere in this code path.

```bash
uv run bulwark triage --inventory src/bulwark/inventory/fixtures/acme_corp.json
```

Correlates NVD, CISA KEV and FIRST EPSS intelligence against a committed
synthetic inventory and prints a ranked list of CVE-to-asset pairs, showing
every component that produced each score.

The first run fetches from the three public feeds and takes a few minutes,
almost all of it spent honouring NVD's rate limit. Every run after that is
served from disk and touches nothing upstream.

### The interface (M2 onwards)

Retrieval-augmented research over a corpus of GitHub Security Advisories and
Cisco, Red Hat and Microsoft vendor advisories. Every claim carries a citation
that resolves, or the agent says it has no evidence and declines to answer.

Since M5 the same command runs the whole multi-agent graph rather than the
researcher alone: a question in, a plan out, and then it stops and asks a
person to approve, edit or reject it before anything is drafted. Nothing is
filed anywhere — an approved run writes Markdown to a gitignored `out/`, and
there is no integration with a real ticketing system.

```bash
docker compose up -d
uv run python scripts/seed_db.py --vendor-only
uv run chainlit run src/bulwark/ui/app.py
```

Postgres publishes on **5433**, not 5432, so it does not fight a Postgres you
already run.

A full seed — which pulls the GHSA prose for every CVE that correlates to the
inventory — needs a GitHub token in `.env`. Without one GitHub allows 60
requests an hour, and `seed_db.py` will tell you how long that would take
rather than quietly taking it. `--vendor-only` needs no token.

The researcher talks to an OpenAI-compatible endpoint, which is a wire protocol
rather than a vendor: the default is [LM Studio](https://lmstudio.ai) on
`localhost:1234`. Embedding and reranking both run locally through
sentence-transformers, so no part of this path needs an API key.

**The case worth trying** is a CVE the corpus does not cover —
`CVE-2020-15803`, on the Zabbix monitoring host. The finding is real and the
correlation is sound, but no published advisory covers it, so the answer is an
explicit abstention. A claim that cannot be traced to a retrieved chunk is
dropped by the schema, not softened.

Retrieval measurements, and the reasoning behind keeping the rerank stage, are
in [docs/evaluation.md](docs/evaluation.md).

### Checks

```bash
uv run pytest tests/unit tests/integration
uv run ruff check . && uv run mypy --strict src/
```

The integration suite needs Postgres running and creates its own throwaway
database; it skips with a message if the server is not there. No test makes a
live model call.
