"""Measure what batching would actually cost, so ADR 0002 can cite a number.

    uv run python -m scripts.measure_context_curve

Run as a module, not as a path. It reads ``evals.golden`` for the pinned
snapshot, and ``python scripts/...`` puts ``scripts/`` on the path instead of
the repository root.

The per-item decision — one model call per CVE-to-asset pair rather than one
call over the ranking — is the most expensive choice in this project and the
one an interviewer is most likely to push on. "Batching degrades attention" is
something everybody has read; it is not evidence. This script produces the
evidence, in two parts.

**Part one: the token curve.** Build the batched prompt that a single-call
design would have to send at each inventory size, and ask the endpoint how many
tokens it is. Not an estimate from a tokenizer this code chose — the endpoint's
own count, which is the number that would be billed and the number the context
window is measured against. Alongside it, the per-item total for the same work,
so the cost of the decision is visible rather than asserted.

**Part two: position accuracy.** Batch N items and ask one question per item
whose answer is stated verbatim in the prompt, then score by position. This is
the "lost in the middle" effect, measured on this model with this material
rather than cited from a paper about a different one. The task is deliberately
easy — copy a word back — because a degradation on an easy task is a much
stronger result than one on a hard task where the model might simply be wrong.

Nothing here runs in CI or in a triage run. It is a measurement somebody takes
deliberately, records, and cites.
"""

from __future__ import annotations

import json
import time
from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer
from evals.golden import GoldenSnapshot
from langchain_core.messages import HumanMessage, SystemMessage
from rich.console import Console

from bulwark.agents.graph import _question_for
from bulwark.agents.researcher import build_user_message
from bulwark.config import get_settings
from bulwark.correlate.match import CorrelatedFinding, correlate
from bulwark.inventory.fixtures.generator import INVENTORY_PATH
from bulwark.inventory.loader import load_inventory
from bulwark.rag.retrieve import retrieve
from bulwark.scoring.risk import rank

if TYPE_CHECKING:
    from langchain_core.language_models.chat_models import BaseChatModel

console = Console()
app = typer.Typer(add_completion=False)

#: Inventory sizes to measure the batched prompt at. The last is every pair the
#: committed fixture produces, which is the size a real single-call design
#: would have to survive.
BATCH_SIZES = (1, 2, 5, 10, 20, 40, 80, 160, 279)

#: Batch sizes for the position-accuracy probe. Small enough that the answer
#: fits comfortably in the reply budget at every size.
ACCURACY_SIZES = (5, 10, 20, 40)

#: How many per-item prompts to measure rather than assume.
#:
#: A sample, and stated as one. Per-item prompts do not vary much by
#: construction — every one is a question plus exactly ``retrieval_final_k``
#: retrieved chunks — so the interesting figures are the mean and the spread,
#: and counting all 279 would take hours of prompt processing to learn the same
#: thing. The spread is reported alongside the mean precisely so a reader can
#: see whether the sample was representative rather than take it on trust.
PER_ITEM_SAMPLE = 12


def _pair_block(finding: CorrelatedFinding, position: int) -> str:
    """One CVE-to-asset pair as a batched prompt would have to render it.

    Everything a per-item call gets about that pair: the identifier, the host,
    the exposure, the installed version and the evidence. A batched prompt that
    dropped any of it would be measuring a cheaper design that answers a
    different question.
    """
    return (
        f"--- item {position} ---\n"
        f"cve_id: {finding.cve.cve_id}\n"
        f"host: {finding.asset.hostname}\n"
        f"exposure: {finding.asset.exposure}\n"
        f"business_tier: {finding.asset.business_tier}\n"
        f"installed: {finding.service.name} {finding.service.version}\n"
        f"cvss: {finding.cve.base_score}\n"
        f"evidence: {finding.evidence.reason}\n"
    )


def _count_tokens(
    client: BaseChatModel,
    system: str,
    user: str,
) -> tuple[int, float, str | None]:
    """Ask the endpoint how many prompt tokens a message pair is.

    Generates a single token and reads the usage the server reports. Slower
    than a local tokenizer and correct, which is the trade worth making for a
    number that goes into an ADR: a local tokenizer measures the tokenizer this
    script imported, not the one the endpoint uses.

    A prompt the endpoint refuses is not an error here — it is the measurement.
    "This does not fit" is the strongest possible result for a batched design,
    and it is recorded rather than raised.
    """
    started = time.monotonic()
    try:
        response = client.invoke([SystemMessage(system), HumanMessage(user)])
    except Exception as exc:
        return 0, time.monotonic() - started, f"{type(exc).__name__}: {exc}"[:200]
    usage = getattr(response, "usage_metadata", None) or {}
    return int(usage.get("input_tokens", 0)), time.monotonic() - started, None


def _client(model: str, max_tokens: int) -> BaseChatModel:
    from langchain_openai import ChatOpenAI
    from pydantic import SecretStr

    settings = get_settings()
    return ChatOpenAI(
        base_url=settings.llm_base_url,
        api_key=SecretStr(settings.llm_api_key),
        model=model,
        temperature=0.0,
        max_completion_tokens=max_tokens,
        timeout=settings.llm_timeout_seconds,
        max_retries=0,
    )


@app.command()
def measure(
    model: Annotated[
        str | None,
        typer.Option("--model", help="Model identifier. Defaults to the configured one."),
    ] = None,
    out: Annotated[
        Path,
        typer.Option("--out", help="Where to write the measurements."),
    ] = Path("docs/measurements/context-curve.json"),
    skip_accuracy: Annotated[
        bool,
        typer.Option("--skip-accuracy", help="Token curve only. Much faster."),
    ] = False,
) -> None:
    """Measure the token curve and the position-accuracy curve."""
    settings = get_settings()
    resolved_model = model or settings.llm_model

    console.print(f"[bold]Model[/bold] {resolved_model} at {settings.llm_base_url}")

    snapshot = GoldenSnapshot.load("2026-08-01")
    assets = load_inventory(INVENTORY_PATH)
    result = correlate(
        assets,
        list(snapshot.cve_records),
        kev_entries=list(snapshot.kev_entries),
        epss_scores=list(snapshot.epss_scores),
        settings=settings,
    )
    scored = rank(result.findings, settings)
    findings = [finding for finding, _ in scored]
    console.print(f"[bold]Correlated[/bold] {len(findings)} CVE-to-asset pairs")

    payload: dict[str, Any] = {
        "model": resolved_model,
        "pairs_available": len(findings),
        "token_curve": [],
        "position_accuracy": [],
    }

    # -- part one: the token curve ---------------------------------------

    counter = _client(resolved_model, max_tokens=1)
    batched_system = (
        "You are triaging vulnerabilities. For every item below, decide how urgent it "
        "is for this environment and explain why, citing the evidence given."
    )

    store = snapshot.store()

    # -- the per-item side, sampled ---------------------------------------
    #
    # Measured once, before the curve, because every row of the curve needs it
    # and re-counting the same prompts per row would multiply the cost of the
    # measurement by the number of rows for no extra information.
    console.print(f"[bold]Per-item prompts[/bold] sampling {PER_ITEM_SAMPLE}")
    sampled: list[int] = []
    for finding in findings[:PER_ITEM_SAMPLE]:
        question = _question_for(finding)
        chunks, _ = retrieve(question, store=store, settings=settings, limit=6)
        counted, _, refused_item = _count_tokens(
            counter, batched_system, build_user_message(question, list(chunks))
        )
        if refused_item:
            console.print(f"    [yellow]refused: {refused_item}[/yellow]")
            continue
        sampled.append(counted)
        console.print(f"    {finding.cve.cve_id}@{finding.asset.hostname}: {counted:,} tokens")

    if not sampled:
        console.print("[bold red]No per-item prompt could be counted.[/bold red]")
        raise typer.Exit(code=1)

    mean_per_item = sum(sampled) / len(sampled)
    payload["per_item_sample"] = {
        "sampled": len(sampled),
        "mean_prompt_tokens": round(mean_per_item, 1),
        "min_prompt_tokens": min(sampled),
        "max_prompt_tokens": max(sampled),
        "counts": sampled,
    }
    console.print(
        f"  mean {mean_per_item:,.0f} tokens per call "
        f"(range {min(sampled):,}-{max(sampled):,} over {len(sampled)} sampled)"
    )

    # -- the batched side, measured exactly -------------------------------

    for size in BATCH_SIZES:
        if size > len(findings):
            continue
        subset = findings[:size]
        user = "\n".join(_pair_block(finding, n) for n, finding in enumerate(subset, start=1))
        tokens, seconds, refused = _count_tokens(counter, batched_system, user)

        row = {
            "pairs": size,
            "batched_prompt_tokens": tokens,
            "batched_refused": refused,
            "per_item_prompt_tokens_total": round(mean_per_item * size),
            "per_item_calls": size,
            "seconds_to_count": round(seconds, 2),
        }
        payload["token_curve"].append(row)
        if refused:
            console.print(
                f"  {size:4d} pairs — [bold red]the endpoint refused the batched "
                f"prompt[/bold red] ({refused})"
            )
        else:
            console.print(
                f"  {size:4d} pairs — batched {tokens:7,} prompt tokens in one call · "
                f"per-item ~{row['per_item_prompt_tokens_total']:7,} across {size} calls"
            )

    if skip_accuracy:
        _write(out, payload)
        return

    # -- part two: attention across a batched list -----------------------

    console.print("[bold]Position accuracy[/bold] — copying one stated word back per item")
    answerer = _client(resolved_model, max_tokens=2048)

    for size in ACCURACY_SIZES:
        if size > len(findings):
            continue
        subset = findings[:size]
        user = (
            "\n".join(_pair_block(finding, n) for n, finding in enumerate(subset, start=1))
            + f"\n\nFor each of the {size} items above, report its exposure tier exactly as "
            f'written. Reply with JSON only: {{"answers": [{{"item": 1, "exposure": "..."}}]}}'
        )
        started = time.monotonic()
        reply = answerer.invoke(
            [
                SystemMessage("Copy the requested field back for every item. JSON only."),
                HumanMessage(user),
            ]
        )
        elapsed = time.monotonic() - started

        correct, by_third = _score_positions(str(reply.content), subset)
        row = {
            "pairs": size,
            "correct": correct,
            "total": size,
            "accuracy": round(correct / size, 4) if size else 0.0,
            "by_third": by_third,
            "seconds": round(elapsed, 1),
        }
        payload["position_accuracy"].append(row)
        console.print(
            f"  {size:4d} items — {correct}/{size} correct "
            f"(first third {by_third['first']}, middle {by_third['middle']}, "
            f"last {by_third['last']}) in {elapsed:.0f}s"
        )

    _write(out, payload)


def _score_positions(
    reply: str,
    subset: list[CorrelatedFinding],
) -> tuple[int, dict[str, str]]:
    """Score the batched answer by position in the list.

    An item the model did not answer at all counts as wrong, not as absent.
    Dropping unanswered items from the denominator would turn "it stopped
    paying attention halfway down" into a perfect score on a shorter list,
    which is the exact effect being measured.
    """
    import re

    fenced = re.match(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", reply.strip(), re.DOTALL)
    body = fenced.group(1) if fenced else reply.strip()
    try:
        payload = json.loads(body)
        answers = {int(a["item"]): str(a.get("exposure", "")) for a in payload.get("answers", [])}
    except (json.JSONDecodeError, KeyError, TypeError, ValueError):
        answers = {}

    buckets: dict[str, list[bool]] = defaultdict(list)
    correct = 0
    third = max(len(subset) // 3, 1)

    for index, finding in enumerate(subset, start=1):
        hit = answers.get(index, "").strip().lower() == finding.asset.exposure
        correct += int(hit)
        if index <= third:
            buckets["first"].append(hit)
        elif index <= 2 * third:
            buckets["middle"].append(hit)
        else:
            buckets["last"].append(hit)

    return correct, {name: f"{sum(hits)}/{len(hits)}" for name, hits in sorted(buckets.items())}


def _write(out: Path, payload: dict[str, Any]) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    console.print(f"[bold green]Wrote {out}[/bold green]")


if __name__ == "__main__":
    app()
