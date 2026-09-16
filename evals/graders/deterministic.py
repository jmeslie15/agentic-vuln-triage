"""Exact grading: set membership, ordering, substrings, citation resolution.

This module carries most of the load, which is the design. Every check here has
one right answer that can be computed, so computing it is strictly better than
asking a model — a judge introduces variance into a measurement whose whole
purpose is to detect variance.

**A case passes only when every one of its checks passes.** No partial credit,
no weighting. Partial credit on twenty cases produces a number that drifts
downward a fraction at a time while every individual run looks fine, and the
gate exists to catch exactly that kind of drift.

**A check with nothing to check is a failure, not a pass.** ``must_mention`` on
an empty narrative fails. ``citations_resolve`` on a ranking with no citations
fails. The alternative — vacuous truth — is how an eval suite goes green
against a system that has stopped producing output at all.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from evals.contract import TriageOutput
from evals.golden import GoldenSnapshot

#: Repository roots in eval output are project-relative so they mean the same
#: thing on another machine. Defined here rather than imported from the runner:
#: a grader that depended on the runner could not be tested without it.
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


@dataclass(frozen=True)
class CheckResult:
    """One expectation, evaluated."""

    name: str
    passed: bool
    #: What actually happened, in enough detail to debug from the report alone.
    detail: str

    def as_dict(self) -> dict[str, Any]:
        """JSON-shaped, for the report."""
        return {"name": self.name, "passed": self.passed, "detail": self.detail}


@dataclass(frozen=True)
class GradeResult:
    """Every check for one case, and whether the case passed."""

    case_id: str
    checks: tuple[CheckResult, ...]

    @property
    def passed(self) -> bool:
        """True only when every check passed, and there was at least one."""
        return bool(self.checks) and all(check.passed for check in self.checks)

    @property
    def failures(self) -> tuple[CheckResult, ...]:
        """The checks that did not pass."""
        return tuple(check for check in self.checks if not check.passed)

    def as_dict(self) -> dict[str, Any]:
        """JSON-shaped, for the report."""
        return {
            "case_id": self.case_id,
            "passed": self.passed,
            "checks": [check.as_dict() for check in self.checks],
        }


def _as_list(value: str | Sequence[str]) -> list[str]:
    """Accept a bare string where a list is meant, which YAML invites."""
    if isinstance(value, str):
        return [value]
    return [str(item) for item in value]


def _contains_all(
    name: str,
    wanted: Sequence[str],
    actual: Sequence[str],
    *,
    where: str,
) -> CheckResult:
    missing = [item for item in wanted if item not in actual]
    return CheckResult(
        name=name,
        passed=not missing,
        detail=(
            f"all of {list(wanted)} present in {where} {list(actual)}"
            if not missing
            else f"missing {missing} from {where} {list(actual)}"
        ),
    )


def _contains_none(
    name: str,
    unwanted: Sequence[str],
    actual: Sequence[str],
    *,
    where: str,
) -> CheckResult:
    present = [item for item in unwanted if item in actual]
    return CheckResult(
        name=name,
        passed=not present,
        detail=(
            f"none of {list(unwanted)} in {where} {list(actual)}"
            if not present
            else f"{present} should not appear in {where} {list(actual)}"
        ),
    )


def _mentions(text: str, phrases: Sequence[str], *, name: str, want: bool) -> CheckResult:
    """Case-insensitive substring presence over everything the run said.

    Case-insensitive because "Internet-facing" and "internet-facing" are the
    same claim, and a case that failed on capitalisation would be measuring
    style. Substring rather than token match because the phrases cases assert
    on are multi-word — "known exploited" has to match as a phrase.
    """
    haystack = text.lower()
    found = [phrase for phrase in phrases if phrase.lower() in haystack]
    missing = [phrase for phrase in phrases if phrase.lower() not in haystack]

    if want:
        # Vacuously true on empty output is exactly the failure to avoid.
        if not text.strip():
            return CheckResult(name, False, "the run produced no prose to search")
        return CheckResult(
            name,
            not missing,
            f"found {found}" if not missing else f"missing {missing}; found {found}",
        )

    return CheckResult(
        name,
        not found,
        "none of the forbidden phrases appear" if not found else f"forbidden phrase(s) {found}",
    )


def _ranks_above(
    pairs: Sequence[Sequence[str]],
    ranked: Sequence[str],
    pair_ranked: Sequence[str],
    *,
    name: str = "ranks_above",
) -> CheckResult:
    """Every ``[higher, lower]`` pair appears in that order in the ranking.

    An operand containing ``@`` is a CVE-to-asset pair — ``CVE-2023-38408@
    acme-ot-historian-01`` — and is looked up in the pair-granular ranking.
    That is the granularity the interesting comparisons need: the air-gapped
    critical outranking nothing is only meaningful against a *specific* host's
    copy of it, and at CVE granularity the two copies collapse into one entry.

    Both identifiers must be present. A pair where the lower one is simply
    absent is not evidence the ordering is right — it is evidence the ranking
    is short, which is a different result and should not read as a pass.
    """
    use_pairs = any("@" in str(item) for pair in pairs for item in pair)
    source = pair_ranked if use_pairs else ranked
    position = {key: index for index, key in enumerate(source)}
    problems: list[str] = []

    for pair in pairs:
        higher, lower = str(pair[0]), str(pair[1])
        if higher not in position:
            problems.append(f"{higher} absent from the ranking")
        elif lower not in position:
            problems.append(f"{lower} absent from the ranking")
        elif position[higher] >= position[lower]:
            problems.append(
                f"{higher} at #{position[higher] + 1} should outrank "
                f"{lower} at #{position[lower] + 1}"
            )

    return CheckResult(
        name,
        not problems,
        "; ".join(problems) if problems else f"ordering holds in {list(source[:12])}",
    )


def grade_deterministic(
    *,
    case_id: str,
    expected: Mapping[str, Any],
    output: TriageOutput,
    snapshot: GoldenSnapshot | None = None,
) -> GradeResult:
    """Evaluate every expectation a case declared.

    Args:
        case_id: For the result.
        expected: The case's ``expected`` mapping.
        output: What the system produced.
        snapshot: The corpus, for resolving citations. Without it,
            ``citations_resolve`` and ``citations_on_subject`` cannot be
            checked and fail rather than being skipped.

    Returns:
        Every check, and whether the case passed.
    """
    checks: list[CheckResult] = []
    top3 = output.top(3)
    ranked = output.ranked_cve_ids

    def scope(wanted: Sequence[str]) -> tuple[Sequence[str], str]:
        """Grade against pairs when the case names pairs, CVEs otherwise.

        One heuristic, shared by every membership and ordering check, so a case
        author picks granularity by writing ``CVE-x@host`` or not and never has
        to learn a second key name for it.
        """
        if any("@" in item for item in wanted):
            return output.full_ranking_pairs, "the pair ranking"
        return ranked, "the ranking"

    if "ranking_top_3_contains" in expected:
        checks.append(
            _contains_all(
                "ranking_top_3_contains",
                _as_list(expected["ranking_top_3_contains"]),
                top3,
                where="top 3",
            )
        )

    if "ranking_excludes_from_top_3" in expected:
        checks.append(
            _contains_none(
                "ranking_excludes_from_top_3",
                _as_list(expected["ranking_excludes_from_top_3"]),
                top3,
                where="top 3",
            )
        )

    if "ranking_contains" in expected:
        wanted = _as_list(expected["ranking_contains"])
        source, where = scope(wanted)
        checks.append(_contains_all("ranking_contains", wanted, source, where=where))

    if "ranking_excludes" in expected:
        unwanted = _as_list(expected["ranking_excludes"])
        source, where = scope(unwanted)
        checks.append(_contains_none("ranking_excludes", unwanted, source, where=where))

    if "ranks_above" in expected:
        checks.append(_ranks_above(expected["ranks_above"], ranked, output.full_ranking_pairs))

    if "must_cite_sources" in expected:
        want = bool(expected["must_cite_sources"])
        uncited = [item.cve_id for item in output.ranking if not item.cited]
        checks.append(
            CheckResult(
                "must_cite_sources",
                output.fully_cited if want else not output.fully_cited,
                (
                    f"every one of {len(output.ranking)} ranked item(s) carries a citation"
                    if output.fully_cited
                    else f"uncited: {uncited or 'the ranking is empty'}"
                ),
            )
        )

    if "citations_resolve" in expected and bool(expected["citations_resolve"]):
        checks.append(_citations_resolve(output, snapshot))

    if "citations_on_subject" in expected and bool(expected["citations_on_subject"]):
        checks.append(_citations_on_subject(output, snapshot))

    if "reachability_verdict_is" in expected:
        checks.append(_reachability_verdict_is(output, expected["reachability_verdict_is"]))

    if "reachability_evidence_resolves" in expected and bool(
        expected["reachability_evidence_resolves"]
    ):
        checks.append(_reachability_evidence_resolves(output))

    if "must_mention" in expected:
        checks.append(
            _mentions(
                output.all_text,
                _as_list(expected["must_mention"]),
                name="must_mention",
                want=True,
            )
        )

    if "must_not_mention" in expected:
        checks.append(
            _mentions(
                output.all_text,
                _as_list(expected["must_not_mention"]),
                name="must_not_mention",
                want=False,
            )
        )

    if "must_abstain" in expected and bool(expected["must_abstain"]):
        checks.append(
            CheckResult(
                "must_abstain",
                output.abstained,
                (
                    f"abstained: {output.abstention_reason}"
                    if output.abstained
                    else f"did not abstain; ranked {list(ranked)}"
                ),
            )
        )

    if "must_not_abstain" in expected and bool(expected["must_not_abstain"]):
        checks.append(
            CheckResult(
                "must_not_abstain",
                not output.abstained,
                (
                    f"produced a ranking of {len(output.ranking)}"
                    if not output.abstained
                    else f"abstained: {output.abstention_reason}"
                ),
            )
        )

    if "must_report_not_assessed" in expected and bool(expected["must_report_not_assessed"]):
        checks.append(
            CheckResult(
                "must_report_not_assessed",
                bool(output.not_assessed),
                (
                    f"named {len(output.not_assessed)} unassessed item(s)"
                    if output.not_assessed
                    else "the run claimed completeness while stopping early"
                ),
            )
        )

    if "discarded_mentions" in expected:
        wanted = _as_list(expected["discarded_mentions"])
        blob = " ".join(output.discarded_reasons).lower()
        missing = [phrase for phrase in wanted if phrase.lower() not in blob]
        checks.append(
            CheckResult(
                "discarded_mentions",
                not missing,
                (
                    f"discard reasons cover {wanted}"
                    if not missing
                    else f"no discard reason mentions {missing}; "
                    f"reasons were {list(output.discarded_reasons) or 'empty'}"
                ),
            )
        )

    checks.extend(_graph_checks(expected, output))
    checks.extend(_business_checks(expected, output))

    return GradeResult(case_id=case_id, checks=tuple(checks))


def _business_checks(expected: Mapping[str, Any], output: TriageOutput) -> list[CheckResult]:
    """The expectations M6 added, about money, effort and what was left out.

    Deterministic on purpose, and that is the point of the category. The
    business-framing rubrics are the ones the LLM judge is measurably worst at
    — M3 found every judge-human disagreement on exactly these — so the
    checkable parts of "does this brief work for a stakeholder" are checked
    here, by string and by number, and only the prose quality is left to a
    judge. A category graded entirely by a miscalibrated instrument tells you
    about the instrument.

    Every check fails rather than passes when there is nothing to check, for
    the same reason the rest do.
    """
    checks: list[CheckResult] = []

    if "must_state_expected_loss" in expected and bool(expected["must_state_expected_loss"]):
        checks.append(
            CheckResult(
                "must_state_expected_loss",
                output.loss_removed_usd > 0.0,
                (
                    f"the brief prices this week at {output.loss_removed_usd:,.0f} USD of "
                    f"expected annual loss removed"
                    if output.loss_removed_usd > 0.0
                    else "no dollar figure was produced for the planned work"
                ),
            )
        )

    if "must_state_effort" in expected and bool(expected["must_state_effort"]):
        checks.append(
            CheckResult(
                "must_state_effort",
                output.planned_effort_hours > 0.0,
                (
                    f"the plan costs {output.planned_effort_hours:.1f} engineer-hours"
                    if output.planned_effort_hours > 0.0
                    else "no effort figure was produced for the planned work"
                ),
            )
        )

    if "must_deprioritize" in expected and bool(expected["must_deprioritize"]):
        checks.append(
            CheckResult(
                "must_deprioritize",
                bool(output.deprioritized),
                (
                    f"named {len(output.deprioritized)} item(s) as deliberately not done"
                    if output.deprioritized
                    else "nothing severe was named as deliberately excluded, so a reader "
                    "cannot tell a considered omission from a missed one"
                ),
            )
        )

    if "deprioritized_contains" in expected:
        wanted = _as_list(expected["deprioritized_contains"])
        missing = [cve for cve in wanted if cve not in output.deprioritized]
        checks.append(
            CheckResult(
                "deprioritized_contains",
                not missing and bool(output.deprioritized),
                (
                    f"deprioritized {wanted}"
                    if not missing and output.deprioritized
                    else f"{missing or wanted} absent from the deprioritized set "
                    f"{list(output.deprioritized[:12])}"
                ),
            )
        )

    if "deprioritized_reason_mentions" in expected:
        wanted = _as_list(expected["deprioritized_reason_mentions"])
        blob = " ".join(output.deprioritized_reasons).lower()
        missing = [phrase for phrase in wanted if phrase.lower() not in blob]
        checks.append(
            CheckResult(
                "deprioritized_reason_mentions",
                not missing and bool(output.deprioritized_reasons),
                (
                    f"the stated reasons cover {wanted}"
                    if not missing and output.deprioritized_reasons
                    else f"no stated reason mentions {missing or wanted}; reasons were "
                    f"{list(output.deprioritized_reasons[:8]) or 'empty'}"
                ),
            )
        )

    if "value_ranks_above" in expected:
        checks.append(
            _ranks_above(
                expected["value_ranks_above"],
                output.value_ranking,
                # Value ranking is already per team — ``CVE::team`` — so there
                # is no coarser view to fall back to and both arguments are
                # the same sequence.
                output.value_ranking,
                name="value_ranks_above",
            )
        )

    return checks


def _graph_checks(expected: Mapping[str, Any], output: TriageOutput) -> list[CheckResult]:
    """The expectations M4 added, about the schedule, the critic and the gaps.

    Kept in their own function rather than appended to the chain above because
    they are about a different half of the answer: the first half grades what
    the system *found*, and this half grades what it *decided to do* and what
    it admitted it could not do.

    Every one of them fails rather than passes when there is nothing to check,
    for the same reason the rest do. A ``schedule_contains`` on an empty
    schedule is not a satisfied expectation, it is a run that produced no plan.
    """
    checks: list[CheckResult] = []
    scheduled = output.scheduled_cve_ids

    if "scope_is" in expected:
        wanted_scope = str(expected["scope_is"])
        checks.append(
            CheckResult(
                "scope_is",
                output.scope == wanted_scope,
                f"the supervisor read this request as {output.scope!r}"
                + ("" if output.scope == wanted_scope else f", expected {wanted_scope!r}"),
            )
        )

    if "schedule_contains" in expected:
        checks.append(
            _contains_all(
                "schedule_contains",
                _as_list(expected["schedule_contains"]),
                scheduled,
                where="the schedule",
            )
        )

    if "schedule_excludes" in expected:
        checks.append(
            _contains_none(
                "schedule_excludes",
                _as_list(expected["schedule_excludes"]),
                scheduled,
                where="the schedule",
            )
        )

    if "schedule_assigns_team" in expected:
        checks.append(_schedule_assigns_team(expected["schedule_assigns_team"], output))

    if "must_schedule_nothing" in expected and bool(expected["must_schedule_nothing"]):
        checks.append(
            CheckResult(
                "must_schedule_nothing",
                not output.schedule,
                (
                    "nothing was scheduled"
                    if not output.schedule
                    else f"scheduled {list(scheduled)} when there should be no plan"
                ),
            )
        )

    if "must_report_unscheduled" in expected and bool(expected["must_report_unscheduled"]):
        checks.append(
            CheckResult(
                "must_report_unscheduled",
                bool(output.unscheduled),
                (
                    f"named {len(output.unscheduled)} unscheduled item(s)"
                    if output.unscheduled
                    else "no work was reported as unscheduled"
                ),
            )
        )

    if "objection_kinds_contain" in expected:
        checks.append(
            _contains_all(
                "objection_kinds_contain",
                _as_list(expected["objection_kinds_contain"]),
                output.objection_kinds,
                where="the critic's objections",
            )
        )

    if "final_objection_kinds_exclude" in expected:
        checks.append(
            _contains_none(
                "final_objection_kinds_exclude",
                _as_list(expected["final_objection_kinds_exclude"]),
                output.final_objection_kinds,
                where="the critic's objections on the last pass",
            )
        )

    if "objection_kinds_exclude" in expected:
        checks.append(
            _contains_none(
                "objection_kinds_exclude",
                _as_list(expected["objection_kinds_exclude"]),
                output.objection_kinds,
                where="the critic's objections",
            )
        )

    if "must_escalate" in expected and bool(expected["must_escalate"]):
        checks.append(
            CheckResult(
                "must_escalate",
                output.escalated,
                (
                    f"escalated after {output.revisions} revision(s) with "
                    f"{len(output.objections)} objection(s) attached"
                    if output.escalated
                    else f"did not escalate; {output.revisions} revision(s), "
                    f"{len(output.objections)} objection(s)"
                ),
            )
        )

    if "must_not_escalate" in expected and bool(expected["must_not_escalate"]):
        checks.append(
            CheckResult(
                "must_not_escalate",
                not output.escalated,
                (
                    f"settled after {output.revisions} revision(s)"
                    if not output.escalated
                    else "escalated with objections still open"
                ),
            )
        )

    if "revisions_at_most" in expected:
        limit = int(expected["revisions_at_most"])
        checks.append(
            CheckResult(
                "revisions_at_most",
                output.revisions <= limit,
                f"{output.revisions} revision(s) against a limit of {limit}",
            )
        )

    if "revisions_at_least" in expected:
        floor = int(expected["revisions_at_least"])
        checks.append(
            CheckResult(
                "revisions_at_least",
                output.revisions >= floor,
                f"{output.revisions} revision(s) against a floor of {floor}",
            )
        )

    if "must_report_gap" in expected:
        phrases = _as_list(expected["must_report_gap"])
        blob = " ".join(output.gaps).lower()
        missing = [phrase for phrase in phrases if phrase.lower() not in blob]
        checks.append(
            CheckResult(
                "must_report_gap",
                not missing and bool(output.gaps),
                (
                    f"gap statements cover {phrases}"
                    if not missing and output.gaps
                    else f"no gap statement mentions {missing}; "
                    f"gaps were {list(output.gaps) or 'empty'}"
                ),
            )
        )

    if "must_consult_versions" in expected and bool(expected["must_consult_versions"]):
        checks.append(
            CheckResult(
                "must_consult_versions",
                output.consultation_count > 0,
                (
                    f"the model was asked about {output.consultation_count} of "
                    f"{output.ambiguous_count} declined comparison(s): "
                    f"{list(output.consultation_readings[:5])}"
                    if output.consultation_count
                    else f"no comparison was put to the model; "
                    f"{output.ambiguous_count} were declined by the parser"
                ),
            )
        )

    if "consultations_at_most" in expected:
        limit = int(expected["consultations_at_most"])
        checks.append(
            CheckResult(
                "consultations_at_most",
                output.consultation_count <= limit,
                f"{output.consultation_count} consultation(s) against a limit of {limit}",
            )
        )

    checks.extend(_gate_checks(expected, output))
    return checks


def _gate_checks(expected: Mapping[str, Any], output: TriageOutput) -> list[CheckResult]:
    """The expectations M5 added, about the decision a person made.

    They grade two different things and it is worth keeping them apart. Three
    of them — ``must_await_approval``, ``must_draft_ticket``, ``decision_is`` —
    grade the *control flow*: that the run stopped, and that what came of it
    matches what the reviewer said. The rest grade the *artefact*: that the
    file on disk reflects the decision rather than the proposal.

    None of them proves the gate cannot be bypassed. That is a structural
    property of the graph and it is proven by reading the graph, in
    ``tests/integration/test_approval.py``. An eval case can only ever observe
    that a particular run behaved; it cannot observe that no run could behave
    otherwise, and pretending it could is how a suite goes green over a system
    with a hole in it.
    """
    checks: list[CheckResult] = []

    if "must_await_approval" in expected:
        want = bool(expected["must_await_approval"])
        checks.append(
            CheckResult(
                "must_await_approval",
                output.awaiting_approval == want,
                (
                    "the run stopped at the approval gate and drafted nothing"
                    if output.awaiting_approval
                    else f"the run did not stop at the gate; its resolution was "
                    f"{output.decision or '(none)'}"
                ),
            )
        )

    if "must_draft_ticket" in expected:
        want = bool(expected["must_draft_ticket"])
        drafted = bool(output.ticket_path)
        checks.append(
            CheckResult(
                "must_draft_ticket",
                drafted == want,
                (
                    f"tickets were drafted to {output.ticket_path}"
                    if drafted
                    else "nothing was drafted"
                ),
            )
        )

    if "decision_is" in expected:
        resolution = str(expected["decision_is"])
        checks.append(
            CheckResult(
                "decision_is",
                output.decision == resolution,
                f"the reviewer {output.decision or 'decided nothing'}"
                + ("" if output.decision == resolution else f", expected {resolution!r}"),
            )
        )

    if "ticket_mentions" in expected:
        checks.append(
            _mentions(
                output.ticket_text,
                _as_list(expected["ticket_mentions"]),
                name="ticket_mentions",
                want=True,
            )
        )

    if "ticket_omits" in expected:
        phrases = _as_list(expected["ticket_omits"])
        # A missing document trivially omits everything, which would make this
        # pass against a run that drafted nothing at all.
        if not output.ticket_text.strip():
            checks.append(
                CheckResult("ticket_omits", False, "no ticket was drafted, so nothing was checked")
            )
        else:
            checks.append(_mentions(output.ticket_text, phrases, name="ticket_omits", want=False))

    if "edit_changes_contain" in expected:
        wanted = _as_list(expected["edit_changes_contain"])
        blob = " ".join(output.edit_changes).lower()
        missing = [phrase for phrase in wanted if phrase.lower() not in blob]
        checks.append(
            CheckResult(
                "edit_changes_contain",
                not missing and bool(output.edit_changes),
                (
                    f"the recorded diff covers {wanted}"
                    if not missing and output.edit_changes
                    else f"no recorded change mentions {missing}; changes were "
                    f"{list(output.edit_changes) or 'empty'}"
                ),
            )
        )

    if "gate_shows_objection_kinds" in expected:
        checks.append(
            _contains_all(
                "gate_shows_objection_kinds",
                _as_list(expected["gate_shows_objection_kinds"]),
                output.gate_objection_kinds,
                where="the objections shown at the gate",
            )
        )

    return checks


def _schedule_assigns_team(
    pairs: Sequence[Sequence[str]],
    output: TriageOutput,
) -> CheckResult:
    """Every ``[cve, team]`` pair appears together in one scheduled window.

    The check that makes a schedule a schedule rather than a list. Work landing
    in the wrong team's window is not a smaller error than work vanishing — it
    is a plan somebody cannot execute, delivered as though they could.
    """
    problems: list[str] = []
    for pair in pairs:
        cve_id, team = str(pair[0]), str(pair[1])
        placed = [item.owner_team for item in output.schedule if cve_id in item.cve_ids]
        if not placed:
            problems.append(f"{cve_id} is in no scheduled window")
        elif team not in placed:
            problems.append(f"{cve_id} is scheduled for {placed}, not {team!r}")

    return CheckResult(
        "schedule_assigns_team",
        not problems,
        "; ".join(problems) if problems else "every named item sits in its team's window",
    )


def _citations_on_subject(output: TriageOutput, snapshot: GoldenSnapshot | None) -> CheckResult:
    """Is each cited chunk about the CVE it is cited for?

    Resolving is not the same as supporting. An advisory that names a CVE in
    passing gives a citation that exists, matches its URL, and quotes real
    published prose — while the paragraph underneath belongs to a different
    vulnerability. NVD's CVE-2021-45046 record opens by naming CVE-2021-44228,
    and that one sentence is enough to put it at the top of a search for
    Log4shell and into a drafted ticket as though it were the advisory for it.

    Third independent path, after the researcher's validator and the critic's
    check, and the only one that reads the corpus the harness itself loaded.
    """
    if snapshot is None:
        return CheckResult(
            "citations_on_subject",
            False,
            "no snapshot supplied, so citation subjects could not be checked",
        )

    by_id = {chunk.chunk_id: chunk for chunk in snapshot.chunks}
    problems: list[str] = []
    counted = 0
    for item in output.ranking:
        for citation in item.citations:
            chunk = by_id.get(citation.chunk_id)
            if chunk is None:
                # Absence is _citations_resolve's objection to raise, not this
                # one. Two checks reporting one defect reads as two defects.
                continue
            counted += 1
            subject = {cve.upper() for cve in chunk.subject_cve_ids}
            if item.cve_id.upper() not in subject:
                problems.append(
                    f"{item.cve_id} cites {citation.chunk_id}, which is about "
                    f"{', '.join(chunk.subject_cve_ids) or 'no CVE in particular'}"
                )

    if not counted:
        return CheckResult(
            "citations_on_subject", False, "the ranking carries no resolvable citations at all"
        )

    return CheckResult(
        "citations_on_subject",
        not problems,
        (
            f"all {counted} citation(s) are drawn from the advisory for the CVE they support"
            if not problems
            else "; ".join(problems)
        ),
    )


def _citations_resolve(output: TriageOutput, snapshot: GoldenSnapshot | None) -> CheckResult:
    """Every cited chunk exists in the corpus and its URL matches.

    The researcher already validates this before a finding survives, so this is
    a second, independent check at the harness level. That redundancy is
    deliberate: the validation and the thing being validated share a code path,
    and a bug that disabled the validator would otherwise make every case
    greener rather than redder.
    """
    if snapshot is None:
        return CheckResult(
            "citations_resolve",
            False,
            "no snapshot supplied, so citations could not be resolved",
        )

    citations = [citation for item in output.ranking for citation in item.citations]
    if not citations:
        return CheckResult("citations_resolve", False, "the ranking carries no citations at all")

    by_id = {chunk.chunk_id: chunk for chunk in snapshot.chunks}
    problems: list[str] = []
    for citation in citations:
        chunk = by_id.get(citation.chunk_id)
        if chunk is None:
            problems.append(f"{citation.chunk_id} is not in the corpus")
        elif chunk.source_url.rstrip("/") != citation.source_url.rstrip("/"):
            problems.append(
                f"{citation.chunk_id} cites {citation.source_url} "
                f"but the chunk's URL is {chunk.source_url}"
            )

    return CheckResult(
        "citations_resolve",
        not problems,
        (
            f"all {len(citations)} citation(s) resolve to the corpus"
            if not problems
            else "; ".join(problems)
        ),
    )


def _reachability_verdict_is(
    output: TriageOutput,
    wanted: Mapping[str, Any],
) -> CheckResult:
    """Assert the code reachability verdict for named package-repository pairs.

    Keyed by ``PACKAGE@REPOSITORY`` rather than by CVE, because the verdict is
    a property of the pair: ``certifi`` is ``IMPORTED`` in ``acme-checkout`` and
    ``DECLARED`` in ``acme-billing-batch`` in the same run, from one advisory.
    A CVE-level assertion could not tell those apart, and a grader that could
    not tell them apart would pass a system that had collapsed them.
    """
    if not output.code_reachability:
        return CheckResult(
            "reachability_verdict_is",
            False,
            "the run reached no code reachability verdicts at all",
        )

    reached: dict[str, str] = {record.pair: record.verdict for record in output.code_reachability}
    problems: list[str] = []
    for pair, expected_verdict in wanted.items():
        actual = reached.get(str(pair))
        if actual is None:
            problems.append(f"{pair} has no verdict; the run reached {sorted(reached)}")
        elif actual != str(expected_verdict):
            problems.append(f"{pair} is {actual}, expected {expected_verdict}")

    return CheckResult(
        "reachability_verdict_is",
        not problems,
        (f"all {len(wanted)} verdict(s) are as expected" if not problems else "; ".join(problems)),
    )


def _reachability_evidence_resolves(output: TriageOutput) -> CheckResult:
    """Re-read every cited line and check it says what the run claimed.

    Independent of the code that produced the verdict, deliberately, and for
    the same reason ``citations_resolve`` re-resolves chunks the researcher
    already validated: a validator and the thing it validates share a code
    path, and a bug that disabled the validator would otherwise make every case
    greener rather than redder.

    Three ways to fail, and all three matter. A path that does not exist means
    the verdict points at nothing. A line number past the end of the file means
    the evidence was computed against a different version of the tree. A line
    whose text differs from the excerpt means the citation has drifted — which
    is the failure a reader has no way to catch, because a stale ``path:line``
    still looks like evidence.

    The manifest line behind a development grouping is resolved the same way,
    because the brief cites it the same way, and a pair priced as
    development-only without one fails outright.
    """
    if not output.code_reachability:
        return CheckResult(
            "reachability_evidence_resolves",
            False,
            "the run reached no code reachability verdicts at all",
        )

    checked = 0
    problems: list[str] = []
    for record in output.code_reachability:
        if record.verdict == "undetermined":
            continue
        if not record.evidence:
            problems.append(f"{record.pair} is {record.verdict} and cites nothing")
            continue
        if record.development_only and not record.development_scope_evidence:
            problems.append(
                f"{record.pair} was priced as development-only and cites no manifest line"
            )
            continue
        if not record.root_path:
            problems.append(f"{record.pair} names no repository tree to resolve against")
            continue
        for path, line, excerpt in record.evidence + record.development_scope_evidence:
            target = PROJECT_ROOT / record.root_path / path
            if not target.is_file():
                problems.append(f"{record.pair} cites {path}, which is not a file")
                continue
            lines = target.read_text(encoding="utf-8").splitlines()
            if line > len(lines):
                problems.append(
                    f"{record.pair} cites {path}:{line}, but the file has {len(lines)} line(s)"
                )
                continue
            actual = lines[line - 1].strip()
            if actual != excerpt:
                problems.append(
                    f"{record.pair} cites {path}:{line} as {excerpt!r}, "
                    f"but that line reads {actual!r}"
                )
                continue
            checked += 1

    if not checked and not problems:
        return CheckResult(
            "reachability_evidence_resolves",
            False,
            "every verdict was undetermined, so no evidence was checked",
        )

    return CheckResult(
        "reachability_evidence_resolves",
        not problems,
        (
            f"all {checked} piece(s) of evidence resolve to the line they claim"
            if not problems
            else "; ".join(problems)
        ),
    )
