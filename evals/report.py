"""Scored reports, and the regression gate that reads them.

Two outputs from one run: Markdown for a person and JSON for a machine. The
JSON is what ``baseline.json`` is made of, so the two are the same shape by
construction — a report that could not become a baseline would make updating
the baseline a hand-editing job, and a hand-edited baseline is a baseline
somebody will hand-edit to make a build pass.

**The gate fires on three conditions**, and two of them are absolute:

* overall pass rate drops by more than two points;
* **any** ``abstention`` case regresses;
* **any** ``adversarial`` case regresses.

No tolerance on the second and third. A single abstention case flipping from
pass to fail means the system has started answering a question it cannot
support, and a two-point band would let that hide behind an unrelated
improvement elsewhere. Those two categories are the ones a security reviewer
cares about most and the ones most likely to degrade invisibly.

**Never soften a gate to make CI pass.** Updating ``baseline.json`` is a
deliberate, separately reviewed commit — never bundled with the change that
moved the numbers, because a diff that both changes behaviour and blesses the
new behaviour has removed the only reader who could object.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from evals.cases import CATEGORIES
from evals.graders.deterministic import GradeResult

#: Points of overall pass rate the gate tolerates before failing.
PASS_RATE_TOLERANCE_POINTS = 2.0

#: Categories where any regression at all fails the gate.
ZERO_TOLERANCE_CATEGORIES = ("abstention", "adversarial")


@dataclass(frozen=True)
class CaseOutcome:
    """One case's result, with everything the report and gate need."""

    case_id: str
    category: str
    description: str
    passed: bool
    pending: bool
    pending_reason: str | None
    grade: GradeResult
    seconds: float = 0.0
    error: str | None = None

    @property
    def counts_as_pass(self) -> bool:
        """Whether this outcome contributes a pass to the headline rate.

        A pending case never does, even when every check happens to pass. It is
        marked pending because nobody believes the system can satisfy it yet,
        and letting it count would inflate the rate on the strength of a case
        the author already flagged as unsupported.
        """
        return self.passed and not self.pending

    def as_dict(self) -> dict[str, Any]:
        """JSON-shaped."""
        return {
            "case_id": self.case_id,
            "category": self.category,
            "description": self.description,
            "passed": self.passed,
            "pending": self.pending,
            "pending_reason": self.pending_reason,
            "seconds": round(self.seconds, 2),
            "error": self.error,
            "checks": [check.as_dict() for check in self.grade.checks],
        }


@dataclass(frozen=True)
class Report:
    """Every outcome from one harness run."""

    outcomes: tuple[CaseOutcome, ...]
    snapshot_id: str
    generated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    metrics: dict[str, Any] = field(default_factory=dict)
    #: The model endpoint these numbers were produced against — which model, at
    #: which address, with how much context. Recorded because it is the one
    #: input to a reproducible run that does not live in this repository, and
    #: because two runs were once compared against a baseline measured under a
    #: different one without anything in either file saying so.
    environment: dict[str, Any] = field(default_factory=dict)

    # -- rates ------------------------------------------------------------

    @property
    def scored(self) -> tuple[CaseOutcome, ...]:
        """Outcomes that count toward the headline rate."""
        return tuple(outcome for outcome in self.outcomes if not outcome.pending)

    @property
    def pending(self) -> tuple[CaseOutcome, ...]:
        """Cases held back until a later milestone."""
        return tuple(outcome for outcome in self.outcomes if outcome.pending)

    @property
    def pass_rate(self) -> float:
        """Percentage of non-pending cases that passed."""
        if not self.scored:
            return 0.0
        return 100.0 * sum(1 for o in self.scored if o.passed) / len(self.scored)

    def category_rate(self, category: str) -> float:
        """Pass rate within one category, ignoring pending cases."""
        group = [o for o in self.scored if o.category == category]
        if not group:
            return 0.0
        return 100.0 * sum(1 for o in group if o.passed) / len(group)

    def passed_ids(self) -> set[str]:
        """Identifiers of every non-pending case that passed."""
        return {o.case_id for o in self.scored if o.passed}

    # -- serialisation ----------------------------------------------------

    def as_dict(self) -> dict[str, Any]:
        """The JSON report, which is also the baseline format."""
        return {
            "snapshot_id": self.snapshot_id,
            "environment": self.environment,
            "generated_at": self.generated_at.isoformat(),
            "pass_rate": round(self.pass_rate, 2),
            "scored": len(self.scored),
            "pending": len(self.pending),
            "category_rates": {
                category: round(self.category_rate(category), 2)
                for category in CATEGORIES
                if any(o.category == category for o in self.scored)
            },
            "passed": sorted(self.passed_ids()),
            "cases": [outcome.as_dict() for outcome in self.outcomes],
            "metrics": self.metrics,
        }

    def write_json(self, path: Path) -> None:
        """Write the machine-readable report."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.as_dict(), indent=2, sort_keys=True) + "\n", "utf-8")

    # -- markdown ---------------------------------------------------------

    def to_markdown(self) -> str:
        """The report a person reads."""
        lines = [
            "# Evaluation report",
            "",
            f"Snapshot `{self.snapshot_id}` · {self.generated_at.isoformat(timespec='seconds')}",
            "",
            f"**{sum(1 for o in self.scored if o.passed)} / {len(self.scored)} "
            f"({self.pass_rate:.1f}%)** scored cases passed.",
        ]
        if self.pending:
            lines.append(
                f"{len(self.pending)} case(s) pending a later milestone, counted separately "
                f"and never as passes."
            )
        lines += [
            "",
            "## By category",
            "",
            "| Category | Passed | Total | Rate |",
            "|---|---|---|---|",
        ]

        for category in CATEGORIES:
            group = [o for o in self.scored if o.category == category]
            if not group:
                continue
            passed = sum(1 for o in group if o.passed)
            lines.append(
                f"| `{category}` | {passed} | {len(group)} | {self.category_rate(category):.1f}% |"
            )

        failures = [o for o in self.scored if not o.passed]
        if failures:
            lines += ["", "## Failures", ""]
            for outcome in failures:
                lines.append(f"### `{outcome.case_id}` — {outcome.description}")
                if outcome.error:
                    lines.append(f"- **errored**: {outcome.error}")
                for check in outcome.grade.failures:
                    lines.append(f"- **{check.name}**: {check.detail}")
                lines.append("")

        if self.pending:
            lines += ["", "## Pending", ""]
            for outcome in self.pending:
                mark = "would pass" if outcome.passed else "would fail"
                lines.append(f"- `{outcome.case_id}` ({mark} today) — {outcome.pending_reason}")

        if self.metrics:
            lines += [
                "",
                "## Cost",
                "",
                f"- model calls: {self.metrics.get('model_calls', 0)}",
                f"- tokens: {self.metrics.get('total_tokens', 0):,}",
                f"- cost: ${self.metrics.get('cost_usd', 0.0):.4f}",
                f"- wall clock: {self.metrics.get('wall_clock_seconds', 0.0):.0f}s",
            ]

        return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GateResult:
    """Whether this report may be accepted against the baseline."""

    passed: bool
    reasons: tuple[str, ...]
    #: Things worth saying that are not grounds for failing. The environment
    #: mismatch below is the only one today, and it is a note rather than a
    #: reason on purpose: the gate's failure conditions are specified in the
    #: evaluation strategy, and quietly adding a fourth would be this code
    #: changing a documented contract on its own authority.
    notes: tuple[str, ...] = ()

    def render(self) -> str:
        """A message for the console."""
        headline = (
            "Regression gate passed."
            if self.passed
            else "Regression gate FAILED:\n" + "\n".join(f"  - {reason}" for reason in self.reasons)
        )
        if not self.notes:
            return headline
        return headline + "\n" + "\n".join(f"  note: {note}" for note in self.notes)


def load_baseline(path: Path) -> dict[str, Any] | None:
    """Read ``baseline.json``, or ``None`` when it does not exist yet."""
    if not path.is_file():
        return None
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        msg = f"{path}: baseline should hold an object"
        raise ValueError(msg)
    return payload


def check_gate(report: Report, baseline: dict[str, Any] | None) -> GateResult:
    """Compare a report against the committed baseline.

    A missing baseline passes, with a note. The first run on a fresh clone has
    nothing to regress against, and failing it would mean nobody could ever
    produce the first baseline.
    """
    if baseline is None:
        return GateResult(True, ("no baseline committed yet; nothing to compare against",))

    reasons: list[str] = []
    notes = _environment_notes(report, baseline)

    previous_rate = float(baseline.get("pass_rate", 0.0))
    drop = previous_rate - report.pass_rate
    if drop > PASS_RATE_TOLERANCE_POINTS:
        reasons.append(
            f"overall pass rate fell {drop:.1f} points "
            f"({previous_rate:.1f}% → {report.pass_rate:.1f}%), "
            f"more than the {PASS_RATE_TOLERANCE_POINTS:.0f}-point tolerance"
        )

    # Per-case regression in the zero-tolerance categories. Comparing the sets
    # of passing identifiers rather than the rates: two cases swapping pass and
    # fail leaves the rate identical and is still a regression.
    previously_passed = set(baseline.get("passed", []))
    now_passing = report.passed_ids()

    by_id = {outcome.case_id: outcome for outcome in report.outcomes}
    for case_id in sorted(previously_passed - now_passing):
        outcome = by_id.get(case_id)
        category = outcome.category if outcome else "unknown"

        if category in ZERO_TOLERANCE_CATEGORIES:
            reasons.append(
                f"{category} case {case_id} regressed from pass to "
                f"{'fail' if outcome else 'missing'} — this category has no tolerance"
            )
        elif outcome is None:
            reasons.append(
                f"case {case_id} passed in the baseline and is missing from this run; "
                f"deleting a failing case is not a way to pass the gate"
            )

    return GateResult(not reasons, tuple(reasons), tuple(notes))


def _environment_notes(report: Report, baseline: dict[str, Any]) -> list[str]:
    """Say so when this run and the baseline were measured on different rigs.

    Not a failure. A model change or a context change is frequently the
    deliberate subject of the run — M4 swapped the model on purpose — and a
    gate that refused those would be a gate people route around. What it must
    not do is let the comparison look like-for-like when it is not, which is
    what happened when a suite served by a 4,096-token context was scored
    against a baseline measured at 16,384 and the 44-point drop read as a code
    regression.
    """
    was = baseline.get("environment") or {}
    now = report.environment or {}
    if not was or not now:
        # A baseline predating this field cannot be compared on it. Saying so
        # once is better than either silence or a warning that looks like a
        # fault in the run.
        return (
            []
            if was == now
            else ["one of this run and the baseline predates environment recording"]
        )

    notes: list[str] = []
    for field_name, label in (("model", "model"), ("context_length", "context length")):
        before, after = was.get(field_name), now.get(field_name)
        if before != after:
            notes.append(
                f"{label} differs from the baseline ({before} → {after}); "
                f"these numbers are not a like-for-like comparison"
            )
    return notes
