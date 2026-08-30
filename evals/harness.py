"""``python -m evals.harness`` — run every case and score it.

    uv run python -m evals.harness                  # scored report
    uv run python -m evals.harness --gate           # non-zero on regression
    uv run python -m evals.harness --category adversarial
    uv run python -m evals.harness --write-baseline # deliberate, separate commit

**Cases are grouped by the run they need, not executed one at a time.** Several
cases assert different things about the same request over the same fixtures —
that the air-gapped critical is not in the top three, that every entry is
cited, that the narrative names the exposure. Those are three assertions about
one output, and running the pipeline three times would triple an already slow
run to learn nothing. Each distinct ``(inventory, snapshot, request, budget,
fault)`` executes once; every case declared against it grades the same output.

Two of those five are new at M4 and both had to be. ``inventory`` had always
been in the key and had never been *used* — every run loaded the main fixture
whatever the case asked for — so a case needing a different estate silently got
the wrong one. ``fault`` is how the degraded-result and revision-cap cases ask
for a broken component; see :mod:`evals.faults`.

That is not a shortcut around independence. The model runs at temperature zero
over a frozen snapshot, so a second execution of the same inputs produces the
same output by construction. Verify rather than assume it — run the suite twice
into different files and diff the passing sets::

    uv run python -m evals.harness --json var/evals/a.json
    uv run python -m evals.harness --json var/evals/b.json
    diff <(jq -S .passed var/evals/a.json) <(jq -S .passed var/evals/b.json)

``generated_at`` differs between the two by design, so diff the ``passed`` list
rather than the whole document.
"""

from __future__ import annotations

import json
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from bulwark.agents.backend import (
    ChatBackend,
    EndpointError,
    LangChainChatBackend,
    check_endpoint,
)
from bulwark.config import get_settings
from bulwark.observability.budget import RunBudget
from evals.cases import CATEGORIES, DEFAULT_INVENTORY, Case, load_cases
from evals.contract import TriageOutput
from evals.faults import Fault
from evals.golden import GoldenSnapshot
from evals.graders.deterministic import GradeResult, grade_deterministic
from evals.graders.llm_judge import grade_with_judge
from evals.report import CaseOutcome, Report, check_gate, load_baseline
from evals.runner import TriageRunner, resolve_inventory

console = Console()
error_console = Console(stderr=True)
app = typer.Typer(add_completion=False, no_args_is_help=False)

#: Where the committed baseline lives.
BASELINE_PATH = Path(__file__).parent / "baseline.json"

#: Where reports are written.
REPORT_DIR = Path("var/evals")


#: What makes two cases shareable: identical inputs produce an identical run.
GroupKey = tuple[str, str, str, int | None, str, str]


def _group_key(case: Case) -> GroupKey:
    """The inputs that decide whether two cases can share one execution."""
    return (
        case.inventory,
        case.advisory_snapshot,
        case.request,
        case.force_budget_tokens,
        case.fault.value if case.fault else "",
        # The gate decision is an input like any other, and it has to be in the
        # key: a run somebody approved and a run somebody rejected are two
        # different runs over identical analysis. Cases that declare no
        # decision keep sharing the plain run, so the ordinary suite costs
        # nothing extra — only the three cases about resolutions pay for one.
        case.decision.key if case.decision else "",
    )


def _run_groups(
    cases: list[Case],
    backend: ChatBackend,
    *,
    quiet: bool,
) -> dict[GroupKey, TriageOutput]:
    """Execute one triage run per distinct set of inputs."""
    groups: dict[GroupKey, list[Case]] = defaultdict(list)
    for case in cases:
        groups[_group_key(case)].append(case)

    settings = get_settings()
    outputs: dict[GroupKey, TriageOutput] = {}
    snapshots: dict[str, GoldenSnapshot] = {}

    # Sorted so run order is stable across invocations, with the budget slot
    # normalised: it is `int | None`, and comparing those directly raises.
    ordered = sorted(groups.items(), key=lambda item: (item[0][:3], item[0][3] or 0, item[0][4:]))

    for index, (key, members) in enumerate(ordered, start=1):
        inventory_name, snapshot_id, request, forced_tokens, fault_name, decision_key = key
        if snapshot_id not in snapshots:
            snapshots[snapshot_id] = GoldenSnapshot.load(snapshot_id)

        budget = (
            RunBudget(
                tokens=forced_tokens,
                cost_usd=settings.run_cost_budget_usd,
                wall_clock_seconds=settings.run_wall_clock_budget_seconds,
            )
            if forced_tokens is not None
            else None
        )

        if not quiet:
            console.print(
                f"[dim]run {index}/{len(groups)}[/dim] "
                f"{len(members)} case(s) · {request[:60]}"
                + (f" · forced budget {forced_tokens} tokens" if forced_tokens else "")
                + (f" · fault {fault_name}" if fault_name else "")
                + (f" · decision {decision_key.split('|')[0]}" if decision_key else "")
                + (f" · inventory {inventory_name}" if inventory_name != DEFAULT_INVENTORY else "")
            )

        runner = TriageRunner(
            snapshot=snapshots[snapshot_id],
            backend=backend,
            settings=settings,
            inventory_path=resolve_inventory(inventory_name),
            fault=Fault(fault_name) if fault_name else None,
            # Every case in a group shares one decision by construction — it is
            # part of the key — so taking it from the first member is exact
            # rather than a guess.
            decision=members[0].decision,
        )
        started = time.monotonic()
        outputs[key] = runner.run(request, budget=budget)
        if not quiet:
            console.print(f"[dim]      {time.monotonic() - started:.0f}s[/dim]")

    return outputs


def _grade(
    case: Case,
    output: TriageOutput,
    snapshot: GoldenSnapshot,
    backend: ChatBackend,
) -> GradeResult:
    """Apply the grader the case asked for."""
    if case.grader == "llm_judge":
        rubrics = case.expected.get("judge_rubric") or []
        if isinstance(rubrics, str):
            rubrics = [rubrics]
        judged = grade_with_judge(
            case_id=case.id,
            rubrics=rubrics,
            output=output,
            backend=backend,
        )
        # A judge case can still carry deterministic expectations alongside its
        # rubric, and both must hold.
        deterministic = grade_deterministic(
            case_id=case.id,
            expected={k: v for k, v in case.expected.items() if k != "judge_rubric"},
            output=output,
            snapshot=snapshot,
        )
        return GradeResult(case.id, deterministic.checks + judged.checks)

    return grade_deterministic(
        case_id=case.id,
        expected=case.expected,
        output=output,
        snapshot=snapshot,
    )


@app.command()
def main(
    category: Annotated[
        str | None,
        typer.Option("--category", help=f"Run one category only. One of {list(CATEGORIES)}."),
    ] = None,
    case_id: Annotated[
        str | None,
        typer.Option("--case", help="Run a single case by id."),
    ] = None,
    gate: Annotated[
        bool,
        typer.Option("--gate", help="Exit non-zero when a case regresses against the baseline."),
    ] = False,
    write_baseline: Annotated[
        bool,
        typer.Option(
            "--write-baseline",
            help="Overwrite baseline.json with this run. Commit it on its own.",
        ),
    ] = False,
    json_out: Annotated[
        Path | None,
        typer.Option("--json", help="Also write the JSON report here."),
    ] = None,
    quiet: Annotated[bool, typer.Option("--quiet", help="Suppress progress output.")] = False,
) -> None:
    """Run the evaluation suite and print a scored report."""
    cases = load_cases()

    if category:
        if category not in CATEGORIES:
            error_console.print(f"[bold red]Unknown category {category!r}[/bold red]")
            raise typer.Exit(code=2)
        cases = [case for case in cases if case.category == category]
    if case_id:
        cases = [case for case in cases if case.id == case_id]

    if not cases:
        error_console.print("[bold red]No cases matched.[/bold red]")
        raise typer.Exit(code=2)

    backend: ChatBackend = LangChainChatBackend()

    # Before anything expensive. Two suites were scored against a model server
    # quietly serving a 4,096-token context, and both took over an hour to
    # produce a number that described the endpoint rather than the agent. This
    # costs a couple of seconds and makes that impossible.
    try:
        environment = check_endpoint(backend=backend)
    except EndpointError as exc:
        error_console.print(
            f"[bold red]The model endpoint cannot run this suite.[/bold red]\n{exc}"
        )
        raise typer.Exit(code=3) from exc

    if not quiet:
        console.print(f"[dim]endpoint: {environment.describe()}[/dim]")

    try:
        outputs = _run_groups(cases, backend, quiet=quiet)
    except EndpointError as exc:
        # Mid-run, which is what an idle-sleeping laptop looks like. The runs
        # already completed are not written and no score is printed: a partial
        # suite scored as though it were whole is exactly the number that
        # wasted two days here, and no number at all is the honest output.
        error_console.print(
            f"[bold red]The model endpoint failed during the run, so this suite has "
            f"been abandoned and no report was written.[/bold red]\n{exc}"
        )
        raise typer.Exit(code=3) from exc

    snapshots = {
        case.advisory_snapshot: GoldenSnapshot.load(case.advisory_snapshot) for case in cases
    }

    outcomes: list[CaseOutcome] = []
    for case in sorted(cases, key=lambda c: c.id):
        output = outputs[_group_key(case)]
        started = time.monotonic()
        try:
            grade = _grade(case, output, snapshots[case.advisory_snapshot], backend)
            error: str | None = None
        except Exception as exc:
            grade = GradeResult(case.id, ())
            error = f"{type(exc).__name__}: {exc}"

        outcomes.append(
            CaseOutcome(
                case_id=case.id,
                category=case.category,
                description=case.description,
                passed=grade.passed,
                pending=case.pending,
                pending_reason=case.pending_reason,
                grade=grade,
                seconds=time.monotonic() - started,
                error=error,
            )
        )

    # Each run already aggregated its own spans; the suite total is their sum.
    # Wall clock adds rather than spans a window because the runs are
    # sequential, and the number people want is "how long does the suite take".
    report = Report(
        outcomes=tuple(outcomes),
        snapshot_id=sorted(snapshots)[0],
        metrics={
            "model_calls": sum(int(o.metrics.get("model_calls", 0)) for o in outputs.values()),
            "total_tokens": sum(int(o.metrics.get("total_tokens", 0)) for o in outputs.values()),
            "cost_usd": sum(float(o.metrics.get("cost_usd", 0.0)) for o in outputs.values()),
            "wall_clock_seconds": sum(
                float(o.metrics.get("wall_clock_seconds", 0.0)) for o in outputs.values()
            ),
        },
        environment=environment.as_dict(),
    )

    console.print()
    console.print(report.to_markdown())

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    report.write_json(json_out or REPORT_DIR / "report.json")

    # The full outputs, separately from the report. Two reasons they are not
    # folded into it: the report doubles as `baseline.json`, and a baseline
    # carrying every narrative would be a large diff on every run that changed
    # nothing that matters. And the judge calibration needs real prose to
    # label — regenerating it would cost another full suite run for material
    # this one already produced.
    (REPORT_DIR / "outputs.json").write_text(
        json.dumps(
            {
                "snapshot_id": report.snapshot_id,
                "runs": [
                    {
                        "request": key[2],
                        "forced_budget_tokens": key[3],
                        "fault": key[4] or None,
                        "inventory": key[0],
                        **output.as_dict(),
                    }
                    for key, output in sorted(
                        outputs.items(), key=lambda kv: (kv[0][:3], kv[0][3] or 0, kv[0][4])
                    )
                ],
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    if write_baseline:
        report.write_json(BASELINE_PATH)
        console.print(
            f"[bold yellow]Baseline overwritten at {BASELINE_PATH}.[/bold yellow] "
            f"Commit it on its own — never in the change that moved the numbers."
        )

    if gate:
        result = check_gate(report, load_baseline(BASELINE_PATH))
        console.print(result.render())
        if not result.passed:
            sys.exit(1)


if __name__ == "__main__":
    app()
