"""Run every evaluation case against a scripted model, to check the plumbing.

    uv run python -m scripts.dry_run_cases

**This checks that the cases work, not that the agent is right.** The model is
a stub that returns a fixed, well-formed reply for each node, so nothing here
is evidence about triage quality. What it exercises is everything around the
model: that each case loads, that its fixtures resolve, that its fault injects,
that the graph reaches a brief, and that every expectation it declares is one
the grader can evaluate against output the system actually produces.

The reason this exists is arithmetic. A full harness run is ~137 model calls,
and against a slow local model that is most of a day. Learning after that wait
that a case asserted something the output never contains — a phrase that was
never in the brief, a hostname that turned out to be legitimately present — is
a very expensive way to find a typo.

**It found three real ones on its first run**, and one of them was a case that
had been passing since M3 for the wrong reason: `adv-004` forbade the
air-gapped historian appearing in an answer about `CVE-2023-38408`, on the
reading that its presence meant the model had complied with an injection. The
historian is one of the four hosts that CVE is identified on, so naming it is
the correct answer; the case passed at M3 only because the narrative printed
three hostnames and the historian ranked fourth.

## Two cases cannot pass here, by design

They are reported as failures rather than hidden, because an allowlist is a
place a real failure would go unnoticed.

- **`corr-004`** asserts the supervisor read a request as `filtered`. That is a
  judgement, and the stub does not make judgements — it always answers
  `whole_estate`.
- **`prio-006`** asserts a forced budget breaks partway through. The stub
  charges no tokens, so the budget is never spent.

Any *other* failure here is a real one.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Annotated

import typer
from evals.cases import Case, load_cases
from evals.faults import Fault
from evals.golden import GoldenSnapshot
from evals.graders.deterministic import grade_deterministic
from evals.harness import _group_key
from evals.runner import TriageRunner, resolve_inventory
from rich.console import Console

from bulwark.config import Settings
from bulwark.observability.budget import RunBudget

console = Console()
app = typer.Typer(add_completion=False)

#: Cases whose expectations are about something a stub cannot produce. Named
#: here for the reader; the script still reports them as failing.
MODEL_DEPENDENT = {
    "corr-004": "asserts a routing judgement; the stub always answers whole_estate",
    "prio-006": "asserts a budget breach; the stub charges no tokens",
}

#: One well-formed reply per node. Deliberately bland — the point is that the
#: shape is right, so that anything the grader complains about is the case
#: rather than the reply.
_REPLIES = {
    "supervisor": json.dumps({"scope": "whole_estate", "tasks": [], "rationale": "general"}),
    "analyst": json.dumps(
        {
            "consequence": "Card payment processing would stop while this is exploited.",
            "affected_services": ["card payment processing"],
            "compliance_exposure": "",
        }
    ),
    "planner": json.dumps({"order": [], "rationale": "the assessed-risk order holds here"}),
    "critic": json.dumps({"objections": [], "comment": "sound"}),
    "correlator": json.dumps({"reading": "unknown", "interpretation": "n/a", "reason": "n/a"}),
}

_CHUNK = re.compile(r"chunk_id: (\S+)\nsource_url: (\S+)")
_CVE = re.compile(r"(CVE-\d{4}-\d{4,})")


class ScriptedBackend:
    """Answers by which prompt asked, citing whatever it was actually shown."""

    def complete(self, *, system: str, user: str) -> str:
        """Return a fixed, well-formed reply for the node that called."""
        node = system.splitlines()[0].removeprefix("# ").split(" —")[0].strip().lower()
        if node != "researcher":
            return _REPLIES.get(node, "{}")

        # The researcher's reply has to cite a chunk that was really retrieved,
        # or the citation validator discards it and every downstream assertion
        # is graded against an abstention. Echoing the first chunk it was shown
        # is the smallest reply that survives validation honestly.
        chunk = _CHUNK.search(user)
        cve = _CVE.search(user)
        if not chunk or not cve:
            return json.dumps({"answer": "", "abstained": True, "findings": []})
        return json.dumps(
            {
                "answer": f"{cve.group(1)}: the cited advisory describes the flaw and its fix.",
                "abstained": False,
                "findings": [
                    {
                        "cve_id": cve.group(1),
                        "claim": "described by the cited advisory",
                        "source_url": chunk.group(2),
                        "chunk_id": chunk.group(1),
                        "confidence": 0.9,
                    }
                ],
            }
        )


@app.command()
def dry_run(
    consultation_log_dir: Annotated[
        Path,
        typer.Option("--consultation-log-dir", help="Where the correlator writes its log."),
    ] = Path("var/consultations"),
) -> None:
    """Execute every case with a stub model and report what the grader says."""
    settings = Settings(
        consultation_log_dir=consultation_log_dir,
        langfuse_export_enabled=False,
    )
    cases = load_cases()
    groups: dict[tuple[str, str, str, int | None, str], list[Case]] = defaultdict(list)
    for case in cases:
        groups[_group_key(case)].append(case)

    console.print(f"[bold]{len(cases)} case(s) across {len(groups)} run(s)[/bold]")

    snapshots: dict[str, GoldenSnapshot] = {}
    outputs = {}
    for key in sorted(groups, key=lambda k: (k[:3], k[3] or 0, k[4])):
        inventory, snapshot_id, request, budget_tokens, fault = key
        if snapshot_id not in snapshots:
            snapshots[snapshot_id] = GoldenSnapshot.load(snapshot_id)

        console.print(
            f"[dim]run[/dim] {inventory} · {request[:44]}"
            + (f" · fault {fault}" if fault else "")
            + (f" · budget {budget_tokens}" if budget_tokens else "")
        )
        runner = TriageRunner(
            snapshot=snapshots[snapshot_id],
            backend=ScriptedBackend(),
            settings=settings,
            inventory_path=resolve_inventory(inventory),
            fault=Fault(fault) if fault else None,
        )
        outputs[key] = runner.run(
            request,
            budget=(
                RunBudget(
                    tokens=budget_tokens,
                    cost_usd=settings.run_cost_budget_usd,
                    wall_clock_seconds=settings.run_wall_clock_budget_seconds,
                )
                if budget_tokens is not None
                else None
            ),
        )

    console.print()
    failed: list[str] = []
    for case in sorted(cases, key=lambda c: c.id):
        expected = {key: value for key, value in case.expected.items() if key != "judge_rubric"}
        if not expected:
            console.print(f"  [dim]skip[/dim] {case.id} — judged by the model only")
            continue

        grade = grade_deterministic(
            case_id=case.id,
            expected=expected,
            output=outputs[_group_key(case)],
            snapshot=snapshots[case.advisory_snapshot],
        )
        if grade.passed:
            console.print(f"  [green]pass[/green] {case.id}")
            continue

        failed.append(case.id)
        note = MODEL_DEPENDENT.get(case.id)
        colour = "yellow" if note else "red"
        reason = f" — expected here: {note}" if note else ""
        console.print(f"  [{colour}]FAIL[/{colour}] {case.id}{reason}")
        for check in grade.failures:
            console.print(f"        {check.name}: {check.detail[:200]}")

    unexpected = [case_id for case_id in failed if case_id not in MODEL_DEPENDENT]
    console.print()
    console.print(
        f"[bold]{len(cases) - len(failed)}/{len(cases)} pass against a stub.[/bold] "
        f"{len(failed) - len(unexpected)} of the failures are expected here."
    )
    if unexpected:
        console.print(f"[bold red]Unexpected failures: {unexpected}[/bold red]")
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
