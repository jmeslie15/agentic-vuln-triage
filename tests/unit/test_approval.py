"""What the gate refuses, what an edit does to a plan, and what gets recorded.

The graph's half of the gate — that no path reaches a ticket draft without an
interrupt — is proved in ``tests/integration/test_approval.py``, because it is
a property of the assembled graph. This file is about the other half: the
decision object, the arithmetic that re-plans an edit, the diff that records
what a person changed, and the scores that carry it out of the process.

The bias throughout is the same as the rest of the suite. Every test here is
about something being *refused* or *reported*, because those are the paths that
keep the gate honest: a decision half-understood is a decision, an edit
half-applied is a plan nobody chose, and work that vanishes at review is work
that vanishes.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from bulwark.agents.approval import (
    ApprovalDecision,
    ApprovalError,
    ApprovalRequest,
    Decision,
    EditError,
    PlanEdit,
    Recommendation,
    apply_edit,
    diff_plans,
    score_decision,
)
from bulwark.agents.critic import Objection
from bulwark.agents.planner import RemediationPlan, ScheduledWindow, UnscheduledWork, WorkItem
from bulwark.observability.tracing import _NullExporter, run_trace

WINDOW = "0 2 * * 2"


def _work(cve_id, team="platform-engineering", hours=2.0, risk=50.0, window=WINDOW):
    return WorkItem(
        cve_id=cve_id,
        owner_team=team,
        hostnames=("acme-app-01",),
        effort_hours=hours,
        risk_score=risk,
        remediation_type="patch_available",
        maintenance_window=window,
    )


def _window(start, items):
    return ScheduledWindow(
        starts_at=datetime.fromisoformat(start),
        ends_at=datetime.fromisoformat(start),
        owner_team=items[0].owner_team,
        items=tuple(items),
    )


def _plan(items):
    return RemediationPlan(
        windows=(_window("2026-08-04T02:00+00:00", items),),
        order=tuple(item.item_id for item in items),
        rationale="risk order",
    )


# ---------------------------------------------------------------------------
# The decision itself
# ---------------------------------------------------------------------------


def test_a_rejection_needs_a_reason():
    with pytest.raises(ApprovalError, match="must carry a reason"):
        ApprovalDecision(decision=Decision.REJECTED)


def test_an_edit_that_changes_nothing_is_not_an_edit():
    # Recording it as one would make the agreement rate this gate measures
    # meaningless: a run of "edited" decisions where nothing was edited says
    # the reviewer disagreed when they did not.
    with pytest.raises(ApprovalError, match="changes something"):
        ApprovalDecision(decision=Decision.EDITED, edit=PlanEdit())


def test_an_approval_cannot_smuggle_an_edit_in_beside_it():
    with pytest.raises(ApprovalError, match="carries no edit"):
        ApprovalDecision(
            decision=Decision.APPROVED,
            edit=PlanEdit(dropped=("CVE-2020-0001::platform-engineering",)),
        )


@pytest.mark.parametrize("payload", ["approved", 7, None, ["approved"]])
def test_a_resume_that_is_not_a_decision_is_refused(payload):
    # The graph is resumed with whatever the caller passes. A payload nobody
    # can read must not become an approval by default.
    with pytest.raises(ApprovalError):
        ApprovalDecision.from_payload(payload)


def test_an_unknown_resolution_is_refused_rather_than_guessed():
    with pytest.raises(ApprovalError, match="not a resolution"):
        ApprovalDecision.from_payload({"decision": "looks fine"})


def test_a_decision_survives_the_round_trip_through_a_checkpoint():
    original = ApprovalDecision(
        decision=Decision.EDITED,
        reason="already booked",
        edit=PlanEdit(
            dropped=("CVE-2020-0001::platform-engineering",),
            effort_hours={"CVE-2020-0002::platform-engineering": 6.0},
            note="already booked",
        ),
        decided_at=datetime(2026, 8, 22, 9, 0, tzinfo=UTC),
    )

    restored = ApprovalDecision.from_payload(original.as_payload())

    assert restored == original


def test_an_effort_override_that_is_not_a_number_is_refused():
    with pytest.raises(ApprovalError, match="not a number"):
        PlanEdit.from_payload({"effort_hours": {"CVE-2020-0001::team": "soon"}})


def test_negative_effort_is_refused():
    with pytest.raises(ApprovalError, match="less than no time"):
        PlanEdit.from_payload({"effort_hours": {"CVE-2020-0001::team": -1}})


# ---------------------------------------------------------------------------
# Applying an edit
# ---------------------------------------------------------------------------


def test_dropping_an_item_reports_it_rather_than_deleting_it(settings):
    items = [_work("CVE-2020-0001"), _work("CVE-2020-0002")]
    plan = _plan(items)

    edited = apply_edit(
        plan,
        items,
        PlanEdit(dropped=(items[0].item_id,), note="already booked next month"),
        settings=settings,
    )

    assert items[0].item_id not in edited.scheduled_item_ids
    # The identification-coverage rule does not stop applying because the
    # person shrinking the schedule is a human.
    reported = {entry.item.item_id: entry.reason for entry in edited.unscheduled}
    assert items[0].item_id in reported
    assert "already booked next month" in reported[items[0].item_id]
    assert edited.all_item_ids == plan.all_item_ids


def test_an_edit_naming_unknown_work_is_refused_whole(settings):
    items = [_work("CVE-2020-0001")]

    with pytest.raises(EditError, match="does not contain"):
        apply_edit(
            _plan(items),
            items,
            PlanEdit(dropped=("CVE-9999-0001::nobody",)),
            settings=settings,
        )


def test_a_partial_ordering_is_refused(settings):
    items = [_work("CVE-2020-0001"), _work("CVE-2020-0002")]

    with pytest.raises(EditError, match="permutation"):
        apply_edit(
            _plan(items),
            items,
            PlanEdit(order=(items[0].item_id,)),
            settings=settings,
        )


def test_an_unreadable_window_is_refused_rather_than_unscheduling_the_work(settings):
    items = [_work("CVE-2020-0001")]

    with pytest.raises(EditError, match="not a maintenance window"):
        apply_edit(
            _plan(items),
            items,
            PlanEdit(maintenance_windows={items[0].item_id: "every other tuesday"}),
            settings=settings,
        )


def test_raising_the_effort_is_re_packed_rather_than_believed(settings):
    # The reviewer changes an input. The schedule that comes back is the
    # packer's answer to that input, not the reviewer's assertion about it.
    items = [_work("CVE-2020-0001", hours=1.0), _work("CVE-2020-0002", hours=1.0)]
    capacity = settings.maintenance_window_duration_hours

    edited = apply_edit(
        _plan(items),
        items,
        PlanEdit(effort_hours={items[0].item_id: capacity}),
        settings=settings,
    )

    placed = {item.item_id: window.starts_at for window in edited.windows for item in window.items}
    assert placed[items[0].item_id] != placed[items[1].item_id], (
        "an item filling a whole window cannot share it"
    )


def test_dropping_one_item_does_not_reshuffle_the_others(settings):
    items = [_work(f"CVE-2020-000{n}", hours=0.5) for n in (1, 2, 3)]
    # The agents put the third first; an edit that dropped one and reverted to
    # risk order would silently undo a decision the planner argued for.
    plan = RemediationPlan(
        windows=(_window("2026-08-04T02:00+00:00", [items[2], items[0], items[1]]),),
        order=(items[2].item_id, items[0].item_id, items[1].item_id),
    )

    edited = apply_edit(plan, items, PlanEdit(dropped=(items[0].item_id,)), settings=settings)

    assert edited.order == (items[2].item_id, items[1].item_id)


def test_work_the_plan_never_accounted_for_is_not_lost_by_an_edit(settings):
    # The critic's `work-dropped` objection describes exactly this state. The
    # gate must not compound it by dropping the item a second time.
    items = [_work("CVE-2020-0001"), _work("CVE-2020-0002")]
    plan = _plan([items[0]])

    edited = apply_edit(
        plan, items, PlanEdit(effort_hours={items[0].item_id: 3.0}), settings=settings
    )

    assert items[1].item_id in edited.all_item_ids


# ---------------------------------------------------------------------------
# The diff
# ---------------------------------------------------------------------------


def test_an_untouched_plan_produces_an_empty_diff(settings):
    items = [_work("CVE-2020-0001")]
    plan = _plan(items)

    assert diff_plans(plan, plan).is_empty


def test_taking_work_out_of_the_schedule_reads_as_unscheduled_not_dropped(settings):
    items = [_work("CVE-2020-0001")]
    plan = _plan(items)
    edited = apply_edit(plan, items, PlanEdit(dropped=(items[0].item_id,)), settings=settings)

    diff = diff_plans(plan, edited)

    # The distinction is the whole point: `dropped` means the item left the
    # plan altogether, which an edit cannot cause and a bug can.
    assert diff.kinds == ("unscheduled",)
    assert "still reported as work owed" in diff.changes[0].detail


def test_an_item_that_left_the_plan_entirely_reads_as_dropped():
    items = [_work("CVE-2020-0001"), _work("CVE-2020-0002")]
    diff = diff_plans(_plan(items), _plan([items[0]]))

    assert diff.kinds == ("dropped",)
    assert diff.changes[0].subject == items[1].item_id


def test_a_reordering_is_recorded_as_one():
    items = [_work("CVE-2020-0001"), _work("CVE-2020-0002")]
    reversed_plan = RemediationPlan(
        windows=(_window("2026-08-04T02:00+00:00", [items[1], items[0]]),),
        order=(items[1].item_id, items[0].item_id),
    )

    diff = diff_plans(_plan(items), reversed_plan)

    assert "reordered" in diff.kinds


def test_a_changed_estimate_is_recorded_with_both_numbers():
    before = [_work("CVE-2020-0001", hours=2.0)]
    after = [_work("CVE-2020-0001", hours=8.0)]

    diff = diff_plans(_plan(before), _plan(after))

    assert diff.kinds == ("effort",)
    assert "2.0" in diff.changes[0].detail
    assert "8.0" in diff.changes[0].detail


def test_work_reported_as_unscheduled_in_both_plans_is_not_a_change():
    item = _work("CVE-2020-0001")
    plan = RemediationPlan(unscheduled=(UnscheduledWork(item=item, reason="no window"),))

    assert diff_plans(plan, plan).is_empty


# ---------------------------------------------------------------------------
# Recording the decision
# ---------------------------------------------------------------------------


def _scores(decision, diff, settings):
    with run_trace("triage", settings=settings, exporter=_NullExporter()) as run:
        score_decision(run, decision, diff, settings=settings)
        return {score.name: score for score in run.scores}


def test_an_approval_is_scored_categorically_and_with_a_zero_edit_count(settings):
    scores = _scores(ApprovalDecision(decision=Decision.APPROVED), None, settings)

    assert scores[settings.approval_score_name].value == "approved"
    assert scores[settings.approval_score_name].data_type == "CATEGORICAL"
    # Zero is the interesting value: the agents and the reviewer agreeing,
    # measured rather than assumed.
    assert scores[settings.approval_edit_score_name].value == 0.0


def test_an_edit_is_scored_with_the_number_of_changes_and_the_diff(settings):
    items = [_work("CVE-2020-0001")]
    plan = _plan(items)
    edited = apply_edit(plan, items, PlanEdit(dropped=(items[0].item_id,)), settings=settings)
    decision = ApprovalDecision(
        decision=Decision.EDITED,
        reason="already booked",
        edit=PlanEdit(dropped=(items[0].item_id,), note="already booked"),
    )

    scores = _scores(decision, diff_plans(plan, edited), settings)

    assert scores[settings.approval_score_name].value == "edited"
    assert scores[settings.approval_edit_score_name].value == 1.0
    assert "unscheduled" in scores[settings.approval_edit_score_name].comment


def test_a_rejection_carries_its_reason_and_no_edit_count(settings):
    decision = ApprovalDecision(decision=Decision.REJECTED, reason="change freeze")

    scores = _scores(decision, None, settings)

    assert scores[settings.approval_score_name].value == "rejected"
    assert "change freeze" in scores[settings.approval_score_name].comment
    # Zero changes on a rejection would be indistinguishable from an untouched
    # approval, which is the opposite of what happened.
    assert settings.approval_edit_score_name not in scores


# ---------------------------------------------------------------------------
# The request the reviewer sees
# ---------------------------------------------------------------------------


def _request():
    return ApprovalRequest(
        request="What should we patch this week?",
        recommendations=(
            Recommendation(
                item_id="CVE-2020-0001::platform-engineering",
                cve_id="CVE-2020-0001",
                owner_team="platform-engineering",
                hostnames=("acme-app-01",),
                effort_hours=2.0,
                risk_score=71.4,
                window="Tuesday 04 August, 02:00-06:00 UTC (platform-engineering)",
                maintenance_window=WINDOW,
                scheduled=True,
                consequence="Checkout stops.",
                claim="Remote code execution.",
                citations=(("chunk-1", "https://example.invalid/advisory"),),
            ),
        ),
        unresolved=(Objection(kind="implausible-effort", detail="two hours is optimistic"),),
        resolved_count=2,
        escalated=True,
        revisions=2,
        gaps=("one host was not assessed",),
        effort_hours=2.0,
        cost_usd=0.0,
        tokens=1200,
        wall_clock_seconds=42.0,
        brief="# What to do this week",
    )


def test_the_request_survives_the_interrupt_payload_unchanged():
    original = _request()

    assert ApprovalRequest.from_payload(original.as_payload()) == original


def test_the_escalated_objections_travel_with_the_request():
    # The acceptance criterion in words: objections that survived the revision
    # cap have to be in front of the person deciding, not merely in the state.
    restored = ApprovalRequest.from_payload(_request().as_payload())

    assert restored.escalated is True
    assert [objection.kind for objection in restored.unresolved] == ["implausible-effort"]
