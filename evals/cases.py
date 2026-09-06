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
        # Added at M5, with the human gate. Every one of them names something
        # observable about the decision — that the run stopped for a person,
        # what they resolved, what they changed, and what was written to disk
        # because of it. None of them can be satisfied by a run that reached
        # the draft without an interrupt, because such a run cannot happen:
        # that property is proven structurally, in the integration suite.
        "must_await_approval",
        "must_draft_ticket",
        "decision_is",
        "ticket_mentions",
        "ticket_omits",
        "edit_changes_contain",
        "gate_shows_objection_kinds",
        # Added at M6, with the business layer. These are the checkable half of
        # "does this brief work for a stakeholder" — whether a dollar figure and
        # an effort figure exist, whether the ordering the brief claims is the
        # ordering it has, and whether severe work left undone was named with a
        # reason. They are deterministic deliberately: M3 measured the judge at
        # 82% agreement with **every** disagreement falling on the
        # business-framing rubrics, so a category graded entirely by that judge
        # would report on the instrument rather than on the system. The judge
        # keeps exactly one case here, and it grades prose quality alone.
        "must_state_expected_loss",
        "must_state_effort",
        "must_deprioritize",
        "deprioritized_contains",
        "deprioritized_reason_mentions",
        "value_ranks_above",
        # Added with the subject/mention split. ``citations_resolve`` asks
        # whether a citation points at something real; this asks whether the
        # something real is about the CVE it was offered for. A citation can
        # pass the first and fail the second, and that combination is the one
        # a reader has no way to catch.
        "citations_on_subject",
        # Added at M6c, with the dependency graph. The first asserts the
        # verdict for a named CVE-to-repository pair, which is the unit code
        # reachability reasons about — the same CVE can be SYMBOL_REFERENCED in
        # one repository and DECLARED in another, and a CVE-level assertion
        # could not express that. The second is a harness-level re-read of
        # every ``path:line`` a run cited, on the same pattern as
        # ``citations_resolve``: the validator and the thing it validates share
        # a code path, so the harness checks the tree itself.
        "reachability_verdict_is",
        "reachability_evidence_resolves",
    }
)

#: Grader names a case may ask for.
GRADERS = frozenset({"deterministic", "llm_judge"})

#: What a case may tell the gate to decide. A closed vocabulary, checked by the
#: loader, for the same reason the fault list is closed: a case asking for
#: ``aprove`` must be an error rather than a case that quietly runs to the gate
#: and stops there, passing every assertion about a run that never happened.
DECISIONS = frozenset({"approve", "edit", "reject"})


class CaseError(ValueError):
    """A case file is malformed, or asserts something nobody grades."""


@dataclass(frozen=True)
class CaseDecision:
    """The decision a case plays at the approval gate.

    The harness is standing in for a person here, which is worth being explicit
    about: it is not a way of switching the gate off. A case that declares no
    decision runs to the gate and stops, and that is the default, because it is
    what happens when nobody is watching.
    """

    action: str
    reason: str = ""
    #: Work item identifiers, ``CVE-ID::team``, the reviewer removed.
    drop: tuple[str, ...] = ()
    #: Work item identifiers to engineer-hours, where the reviewer disagreed
    #: with the effort model.
    effort_hours: Mapping[str, float] = field(default_factory=dict)

    @property
    def key(self) -> str:
        """Canonical form, so two identical decisions share one run."""
        effort = ",".join(f"{name}={hours}" for name, hours in sorted(self.effort_hours.items()))
        return f"{self.action}|{self.reason}|{','.join(sorted(self.drop))}|{effort}"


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
    #: What a person does at the approval gate, when the case is about what
    #: happens after one. ``None`` means nobody decided and the run stops
    #: there — which every other case in the suite asserts implicitly.
    decision: CaseDecision | None = None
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
    supplied = _require(payload, "input", path)
    request = _require(supplied, "request", path)
    decision = _load_decision(supplied.get("decision"), path)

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
        decision=decision,
        path=path,
    )


def _load_decision(payload: Any, path: Path) -> CaseDecision | None:  # noqa: ANN401
    """Read a case's gate decision, refusing one nobody could make.

    Strict in the same places the gate itself is strict, and for the same
    reason: a rejection with no reason and an edit that changes nothing are
    both decisions the product refuses, and a case able to express them would
    be a case testing something that cannot happen.
    """
    if payload is None:
        return None
    if not isinstance(payload, dict):
        msg = f"{path}: 'decision' must be a mapping, not a {type(payload).__name__}"
        raise CaseError(msg)

    action = str(payload.get("action", "")).strip().lower()
    if action not in DECISIONS:
        msg = f"{path}: decision action {action!r} is not one of {sorted(DECISIONS)}"
        raise CaseError(msg)

    reason = str(payload.get("reason", "")).strip()
    if action == "reject" and not reason:
        msg = f"{path}: a rejected decision needs a 'reason'; the product refuses one without"
        raise CaseError(msg)

    drop = tuple(str(item) for item in payload.get("drop") or ())
    try:
        effort = {
            str(name): float(hours)
            for name, hours in dict(payload.get("effort_hours") or {}).items()
        }
    except (TypeError, ValueError) as exc:
        msg = f"{path}: an effort override is not a number: {exc}"
        raise CaseError(msg) from exc

    if action == "edit" and not (drop or effort):
        msg = (
            f"{path}: an edited decision must change something — give it 'drop' or "
            f"'effort_hours'. An edit that changes nothing is an approval."
        )
        raise CaseError(msg)

    return CaseDecision(action=action, reason=reason, drop=drop, effort_hours=effort)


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
