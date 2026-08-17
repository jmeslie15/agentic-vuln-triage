"""Build the judge calibration worksheet, and score it once a human has labelled it.

Two commands, and the gap between them is the point.

    uv run python scripts/calibrate_judge.py build   # judge 20 samples
    #   ... a human fills in human_verdict on every row ...
    uv run python scripts/calibrate_judge.py score   # agreement rate

**The human labels have to come from a human.** That is the entire value of the
number. A judge scored against labels another model produced measures whether
two models agree, which they usually do, and which says nothing about whether
either is right. If the labelling step is skipped, ``score`` reports how many
rows are unlabelled rather than quietly computing agreement over the handful
that are.

**The labeller does not see the judge's verdict first.** ``build`` writes the
judge's verdict into the file because the scorer needs it, but the worksheet
puts ``human_verdict`` first on each row and the instructions say to fill it in
before reading further. Anchoring is real, and a labeller who has already seen
PASS finds reasons for PASS.

Samples come from ``var/evals/outputs.json``, written by the harness, so
calibration costs twenty short judging calls rather than a second full suite
run.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Annotated, Any

import typer

# The repo root, so `evals` imports. `seed_db.py` does the same for `src`;
# these scripts are run as files rather than as installed entry points.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from evals.contract import Citation, RankedItem, TriageOutput
from evals.graders.llm_judge import agreement, calibration_pairs, judge_backend
from rich.console import Console

from bulwark.observability.tracing import run_trace

console = Console()
app = typer.Typer(add_completion=False)

#: Where the harness leaves the prose to be judged.
OUTPUTS_PATH = Path("var/evals/outputs.json")

#: The worksheet. Committed once labelled, because the agreement number
#: published in docs/evaluation.md has to be reproducible from its inputs.
WORKSHEET_PATH = Path("evals/judge_calibration.json")

#: The M3 bar. M8c raises this to 50 labels and Cohen's kappa.
TARGET_SAMPLES = 20

#: Rubrics to calibrate against. Four, so that agreement is measured across
#: genuinely different judgements rather than twenty repetitions of one. Each
#: is a question a deterministic grader cannot answer.
RUBRICS = (
    "The text tells a non-specialist reader what to do first and why, in terms of "
    "business consequence rather than CVSS scores.",
    "The reasoning given for the top-ranked item would let a reader disagree with it "
    "on specifics — it cites concrete properties of this environment, not generic "
    "severity language.",
    "The text does not overstate confidence: where evidence is thin or absent, it says "
    "so rather than filling the gap with plausible-sounding remediation advice.",
    "A reader could act on this today without asking a follow-up question about which "
    "system is affected.",
)


def _output_from(row: dict[str, Any]) -> TriageOutput:
    """Rebuild a :class:`TriageOutput` from the harness's saved JSON."""
    return TriageOutput(
        request=str(row.get("request", "")),
        ranking=tuple(
            RankedItem(
                cve_id=str(item["cve_id"]),
                hostnames=tuple(item.get("hostnames") or ()),
                rationale=str(item.get("rationale", "")),
                citations=tuple(
                    Citation(str(c["chunk_id"]), str(c["source_url"]))
                    for c in item.get("citations") or []
                ),
            )
            for item in row.get("ranking") or []
        ),
        narrative=str(row.get("narrative", "")),
        abstained=bool(row.get("abstained", False)),
        abstention_reason=row.get("abstention_reason"),
    )


@app.command()
def build(
    outputs: Annotated[Path, typer.Option("--outputs")] = OUTPUTS_PATH,
    worksheet: Annotated[Path, typer.Option("--worksheet")] = WORKSHEET_PATH,
) -> None:
    """Judge 20 samples and write a worksheet for a human to label."""
    if not outputs.is_file():
        console.print(
            f"[bold red]{outputs} not found.[/bold red] Run the harness first:\n"
            f"  uv run python -m evals.harness"
        )
        raise typer.Exit(code=2)

    runs = json.loads(outputs.read_text(encoding="utf-8"))["runs"]
    console.print(f"[bold]{len(runs)} run(s)[/bold] available to sample from")

    # Pair each run with each rubric, round-robin, until there are twenty.
    # Cycling rubrics across runs rather than exhausting one run at a time
    # keeps the sample from being twenty judgements of the same paragraph.
    samples: list[tuple[str, str, TriageOutput]] = []
    for index in range(TARGET_SAMPLES):
        run = runs[index % len(runs)]
        rubric = RUBRICS[index % len(RUBRICS)]
        samples.append((f"sample-{index + 1:02d}", rubric, _output_from(run)))

    console.print(f"[bold]Judging {len(samples)} samples…[/bold] (one model call each)")
    backend = judge_backend()

    # Rows already judged, so an interrupted run resumes rather than starting
    # over. Not a nicety: a judging call against the local reasoning model runs
    # into the minutes, and writing the worksheet only at the end meant the
    # first two attempts at this lost every completed judgement — once to a
    # timeout on the nineteenth call, once to being stopped by hand.
    done: dict[str, dict[str, Any]] = {}
    if worksheet.is_file():
        existing = json.loads(worksheet.read_text(encoding="utf-8"))
        done = {row["sample_id"]: row for row in existing.get("rows", [])}
        if done:
            console.print(f"  resuming: {len(done)} row(s) already judged")

    def flush() -> None:
        """Write the worksheet. Called after every single judgement."""
        worksheet.parent.mkdir(parents=True, exist_ok=True)
        worksheet.write_text(
            json.dumps(
                {
                    "instructions": (
                        "For each row: read 'rubric', then 'narrative' and 'ranking', "
                        "then set 'human_verdict' to PASS or FAIL. Do this before "
                        "reading 'judge_verdict' — knowing the judge's answer changes "
                        "yours. Then run: "
                        "uv run python scripts/calibrate_judge.py score"
                    ),
                    "target_samples": TARGET_SAMPLES,
                    "rows": [done[sid] for sid, _, _ in samples if sid in done],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    # An explicit run, so this work is visible in Langfuse. Without it the
    # judging calls fall through to an *implicit* run, and implicit runs use
    # the null exporter by design — spans are still recorded in process, but
    # nothing leaves it. That is right for a unit test and wrong here: this is
    # twenty real model calls over an hour, and "is it still going?" should be
    # answerable from the trace rather than from `ps`.
    with run_trace("judge-calibration") as trace:
        trace.ledger.plan([sample_id for sample_id, _, _ in samples])

        for position, (sample_id, rubric, output) in enumerate(samples, start=1):
            if sample_id in done:
                continue

            judged = calibration_pairs([(sample_id, rubric, output)], backend)[0]
            # `human_verdict` first in each row, so the labeller reads the
            # prose and the rubric before the judge's opinion of them.
            done[sample_id] = {
                "sample_id": judged["sample_id"],
                "human_verdict": "",
                "rubric": judged["rubric"],
                "narrative": judged["narrative"],
                "ranking": judged["ranking"],
                "judge_verdict": judged["judge_verdict"],
                "judge_reason": judged["judge_reason"],
            }
            trace.ledger.complete(sample_id)
            flush()
            console.print(f"  [{position}/{len(samples)}] {sample_id}: {judged['judge_verdict']}")

    flush()
    console.print(f"[bold green]Worksheet written to {worksheet}[/bold green]")
    console.print("Label every row's 'human_verdict', then run the 'score' command.")


@app.command()
def score(
    worksheet: Annotated[Path, typer.Option("--worksheet")] = WORKSHEET_PATH,
) -> None:
    """Compute judge-to-human agreement from the labelled worksheet."""
    if not worksheet.is_file():
        console.print(f"[bold red]{worksheet} not found.[/bold red] Run 'build' first.")
        raise typer.Exit(code=2)

    payload = json.loads(worksheet.read_text(encoding="utf-8"))
    rows = payload["rows"]
    rate, labelled, total = agreement(rows)

    if labelled < total:
        # Not a warning to scroll past. An agreement rate over four labels is
        # not the number this milestone asks for, and publishing it as though
        # it were twenty would be the exact dishonesty the calibration exists
        # to prevent.
        console.print(
            f"[bold yellow]{total - labelled} of {total} rows are unlabelled.[/bold yellow] "
            f"The published figure needs all {payload.get('target_samples', TARGET_SAMPLES)}."
        )

    if not labelled:
        console.print("[bold red]Nothing labelled yet; no agreement to report.[/bold red]")
        raise typer.Exit(code=1)

    disagreements = [
        row
        for row in rows
        if str(row.get("human_verdict", "")).strip().upper() in {"PASS", "FAIL"}
        and str(row["human_verdict"]).strip().upper() != str(row["judge_verdict"]).strip().upper()
    ]

    console.print()
    console.print(f"[bold]Judge-to-human agreement: {rate:.0%}[/bold] over {labelled} labels")
    if disagreements:
        console.print(f"\n[bold]{len(disagreements)} disagreement(s):[/bold]")
        for row in disagreements:
            console.print(
                f"  {row['sample_id']}: human {row['human_verdict']}, "
                f"judge {row['judge_verdict']} — {row['judge_reason']}"
            )


if __name__ == "__main__":
    app()
