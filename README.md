# Bulwark

An agentic workflow that identifies which known vulnerabilities threaten a
specific environment, and reasons about which ones to fix first.

> **Work in progress.** This README is a placeholder. The real one is written at
> M7, once there is a finished system to describe honestly. See
> [DISCLAIMER.md](DISCLAIMER.md) for what this tool does and does not do.

## Current state — M1, data and scoring foundation

The deterministic layer only. No LLM is involved anywhere in this code path.

```bash
uv run bulwark triage --inventory src/bulwark/inventory/fixtures/acme_corp.json
```

Correlates NVD, CISA KEV and FIRST EPSS intelligence against a committed
synthetic inventory and prints a ranked list of CVE-to-asset pairs, showing
every component that produced each score.

The first run fetches from the three public feeds and takes a few minutes,
almost all of it spent honouring NVD's rate limit. Every run after that is
served from disk and touches nothing upstream.

### Checks

```bash
uv run pytest tests/unit --cov=src/bulwark/scoring --cov-fail-under=100
uv run ruff check . && uv run mypy --strict src/
```
