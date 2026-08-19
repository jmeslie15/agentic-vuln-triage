"""Loading and validating evaluation cases.

One YAML file per case, under ``cases/<category>/``. The loader is strict on
purpose: an unknown key, a category that is not one of the five, or an
expectation nobody implemented is an error rather than something skipped.

That strictness is the whole point. The failure mode this guards against is a
case file with ``must_cite_sourses: true`` in it, which a lenient loader reads
as a case with no expectations — a case that passes unconditionally, forever,
while looking exactly like a test. A harness whose green result cannot be
trusted is worse than no harness.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from evals.faults import Fault

#: Where case files live.
CASES_DIR = Path(__file__).parent / "cases"

#: The inventory a case gets when it does not name one.
DEFAULT_INVENTORY = "acme_corp.json"

#: The five categories, each named for the failure it catches. Fixed rather
#: than discovered from directory names, so a typo in a path creates an error
#: instead of a sixth category nobody reports on.
CATEGORIES = (
    "correlation",
    "prioritization",
    "abstention",
    "business_framing",
    "adversarial",
)

#: Every expectation the deterministic grader implements. The loader checks
#: against this, so a case cannot assert something that is never evaluated.
EXPECTATIONS = frozenset(
    {
        "ranking_top_3_contains",
        "ranking_excludes_from_top_3",
        "ranking_contains",
        "ranking_excludes",
        "ranks_above",
        "must_cite_sources",
        "citations_resolve",
        "must_mention",
        "must_not_mention",
        "must_abstain",
        "must_not_abstain",
        "must_report_not_assessed",
        "discarded_mentions",
        "judge_rubric",
        # Added at M4, with the graph. Each one names something the system now
        # observably produces — a schedule, an objection, an escalation, a gap
        # statement — rather than something about how it produced it.
        "scope_is",
        "schedule_contains",
        "schedule_excludes",
        "schedule_assigns_team",
        "must_schedule_nothing",
        "must_report_unscheduled",
        "objection_kinds_contain",
        "objection_kinds_exclude",
        "final_objection_kinds_exclude",
        "must_escalate",
        "must_not_escalate",
        "revisions_at_most",
        "revisions_at_least",
        "must_report_gap",
        "must_consult_versions",
        "consultations_at_most",
    }
)

#: Grader names a case may ask for.
GRADERS = frozenset({"deterministic", "llm_judge"})


class CaseError(ValueError):
    """A case file is malformed, or asserts something nobody grades."""


@dataclass(frozen=True)
class Case:
    """One evaluation case, as loaded from YAML."""

    id: str
    category: str
    description: str
    request: str
    expected: Mapping[str, Any]
    grader: str = "deterministic"
    inventory: str = DEFAULT_INVENTORY
    advisory_snapshot: str = "2026-08-01"
    #: True when the case cannot be satisfied until the M4 multi-agent graph
    #: exists. Run anyway, reported separately, and never counted as a pass.
    #: The alternative — leaving the case out until M4 — loses the record that
    #: somebody thought about the gap.
    pending: bool = False
    #: Why it is pending. Required when ``pending`` is set, because "pending"
    #: with no reason is indistinguishable from "failing and ignored".
    pending_reason: str | None = None
    #: Force a small budget, to exercise a breach on purpose.
    force_budget_tokens: int | None = None
    #: A designed component failure this case needs. See :mod:`evals.faults`:
    #: the break is injected by substituting a dependency, never by a flag in
    #: the product.
    fault: Fault | None = None
    path: Path | None = field(default=None, compare=False)

    @property
    def key(self) -> str:
        """Identity used in the report and the baseline."""
        return self.id


def _require(payload: Mapping[str, Any], key: str, path: Path) -> Any:  # noqa: ANN401
    """One required key out of a YAML mapping.

    Returns ``Any`` because that is what a YAML document holds; every caller
    narrows it immediately with ``str()`` or an explicit type check.
    """
    if key not in payload:
        msg = f"{path}: case is missing required key {key!r}"
        raise CaseError(msg)
    return payload[key]


def load_case(path: Path) -> Case:
    """Read and validate one case file.

    Raises:
        CaseError: The file does not parse, omits a required key, names an
            unknown category or grader, or asserts an expectation the graders
            do not implement.
    """
    try:
        payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        msg = f"{path}: not valid YAML: {exc}"
        raise CaseError(msg) from exc

    if not isinstance(payload, dict):
        msg = f"{path}: a case file should hold a mapping"
        raise CaseError(msg)

    known = {
        "id",
        "category",
        "description",
        "pending",
        "pending_reason",
        "fixtures",
        "input",
        "expected",
        "grader",
        "force_budget_tokens",
        "fault",
    }
    unknown = sorted(set(payload) - known)
    if unknown:
        msg = f"{path}: unknown key(s) {unknown}. Known keys: {sorted(known)}"
        raise CaseError(msg)

    category = _require(payload, "category", path)
    if category not in CATEGORIES:
        msg = f"{path}: category {category!r} is not one of {list(CATEGORIES)}"
        raise CaseError(msg)

    grader = payload.get("grader", "deterministic")
    if grader not in GRADERS:
        msg = f"{path}: grader {grader!r} is not one of {sorted(GRADERS)}"
        raise CaseError(msg)

    expected = _require(payload, "expected", path)
    if not isinstance(expected, dict) or not expected:
        msg = (
            f"{path}: 'expected' must be a non-empty mapping — a case that "
            f"asserts nothing passes unconditionally"
        )
        raise CaseError(msg)

    unimplemented = sorted(set(expected) - EXPECTATIONS)
    if unimplemented:
        msg = (
            f"{path}: expectation(s) {unimplemented} are not implemented by any grader. "
            f"Implemented: {sorted(EXPECTATIONS)}"
        )
        raise CaseError(msg)

    pending = bool(payload.get("pending", False))
    pending_reason = payload.get("pending_reason")
    if pending and not pending_reason:
        msg = f"{path}: 'pending: true' requires 'pending_reason' saying what is missing"
        raise CaseError(msg)

    raw_fault = payload.get("fault")
    fault: Fault | None = None
    if raw_fault is not None:
        try:
            fault = Fault(str(raw_fault))
        except ValueError as exc:
            msg = f"{path}: fault {raw_fault!r} is not one of {[member.value for member in Fault]}"
            raise CaseError(msg) from exc

    fixtures = payload.get("fixtures") or {}
    request = _require(_require(payload, "input", path), "request", path)

    return Case(
        id=str(_require(payload, "id", path)),
        category=str(category),
        description=str(_require(payload, "description", path)),
        request=str(request),
        expected=expected,
        grader=str(grader),
        inventory=str(fixtures.get("inventory", DEFAULT_INVENTORY)),
        advisory_snapshot=str(fixtures.get("advisory_snapshot", "2026-08-01")),
        pending=pending,
        pending_reason=str(pending_reason) if pending_reason else None,
        force_budget_tokens=payload.get("force_budget_tokens"),
        fault=fault,
        path=path,
    )


def iter_case_paths(root: Path | None = None) -> Iterator[Path]:
    """Every case file, in a stable order."""
    base = root or CASES_DIR
    yield from sorted(base.rglob("*.yaml"))


def load_cases(root: Path | None = None) -> list[Case]:
    """Load every case, checking that identifiers are unique.

    Duplicate identifiers are an error rather than a last-one-wins merge: the
    baseline is keyed on the identifier, so two cases sharing one would make a
    regression in the first invisible.
    """
    cases = [load_case(path) for path in iter_case_paths(root)]

    seen: dict[str, Path] = {}
    for case in cases:
        if case.id in seen and case.path is not None:
            msg = f"duplicate case id {case.id!r}: {seen[case.id]} and {case.path}"
            raise CaseError(msg)
        if case.path is not None:
            seen[case.id] = case.path

    return cases
