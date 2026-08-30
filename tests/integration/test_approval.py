"""The human gate: that it cannot be bypassed, and that all three paths work.

Integration rather than unit, and for the same reason the graph's other tests
are: these run the whole pipeline, over the committed golden corpus, with every
model reply scripted. A gate tested against a stubbed graph proves that an
interrupt suspends a function call. What has to be proved here is that *this
graph*, assembled the way the product assembles it, cannot produce a ticket
that no person approved.

**No model and no database.** Every reply comes from the scripted backend in
``conftest.py``, and the corpus is the committed snapshot, so these run with
nothing up at all.
"""

from __future__ import annotations

from dataclasses import replace

import pytest
from langgraph.errors import GraphInterrupt
from langgraph.graph import END

from bulwark.agents.approval import (
    ApprovalDecision,
    ApprovalError,
    Decision,
    PlanEdit,
)
from bulwark.agents.backend import EndpointError, EndpointFault
from bulwark.agents.graph import (
    BRIEF,
    GATE,
    TICKET,
    TriageGraph,
    _after_gate,
    _guarded,
)
from bulwark.agents.state import initial_state
from bulwark.observability.budget import BudgetExceeded

REQUEST = "What should we patch this week?"


@pytest.fixture
def paused(evidenced_deps):
    """A run suspended at the gate, with a real plan behind it."""
    graph = TriageGraph(evidenced_deps)
    state, metrics = graph.run(REQUEST)
    return graph, state, metrics


# ---------------------------------------------------------------------------
# The path that does not exist
# ---------------------------------------------------------------------------


def test_the_draft_node_is_reachable_from_the_gate_and_from_nowhere_else(evidenced_deps):
    # The structural claim, read off the compiled graph rather than off the
    # source. Somebody adding an edge to speed things up has to make this test
    # fail on purpose in order to do it.
    drawn = TriageGraph(evidenced_deps)._compiled.get_graph()
    sources = {edge.source for edge in drawn.edges if edge.target == TICKET}

    assert sources == {GATE}, f"the ticket draft is reachable from {sources}"


def test_the_gate_sits_between_the_brief_and_everything_after_it(evidenced_deps):
    drawn = TriageGraph(evidenced_deps)._compiled.get_graph()
    into_gate = {edge.source for edge in drawn.edges if edge.target == GATE}

    assert into_gate == {BRIEF}


def test_a_run_stops_at_the_gate_with_nothing_drafted(paused):
    _, state, _ = paused

    assert state["awaiting_approval"] is True
    assert state["approval_request"] is not None
    assert state["ticket_draft"] is None
    assert state["approval"] is None
    # The whole answer is finished. What is missing is a person, not analysis.
    assert state["brief"]
    assert state["plan"] is not None and state["plan"].windows


def test_an_approval_forged_into_the_starting_state_does_not_reach_the_draft(
    evidenced_deps,
    graph_settings,
):
    # The bypass attempt the milestone asks for, made the way somebody would
    # actually make it: hand the graph a state that already says approved and
    # invoke it directly, underneath the public API.
    graph = TriageGraph(evidenced_deps)
    forged = initial_state(REQUEST, run_id="r", session_id="s", thread_id="forged")
    forged["approval"] = ApprovalDecision(decision=Decision.APPROVED)
    forged["approved_plan"] = None
    forged["awaiting_approval"] = False

    raw = graph._compiled.invoke(forged, config={"configurable": {"thread_id": "forged"}})

    # The interrupt fires on entering the node, not on failing a check, so a
    # pre-filled approval changes nothing about where the run stops.
    assert raw.get("__interrupt__"), "the graph ran past the gate"
    assert raw.get("ticket_draft") is None
    assert not list(graph_settings.ticket_draft_dir.glob("*.md"))


def test_the_node_guard_re_raises_a_suspension_instead_of_swallowing_it():
    # `_guarded` turns a node's failure into a gap statement. LangGraph signals
    # a suspension by raising, so a guard that caught everything would convert
    # "wait for a person" into "that stage had a problem, carry on" — the gate
    # disappearing through the error handler. Deleting the re-raise in
    # `_guarded` makes this fail and nothing else in the suite notice.
    def suspend() -> dict[str, object]:
        raise GraphInterrupt(())

    with pytest.raises(GraphInterrupt):
        _guarded("approval_gate", suspend)


def test_the_node_guard_still_catches_an_ordinary_failure():
    def die() -> dict[str, object]:
        msg = "simulated"
        raise RuntimeError(msg)

    update = _guarded("approval_gate", die, on_failure={"approval": None})

    assert update["approval"] is None
    assert any("approval_gate stage failed" in gap for gap in update["gaps"])


def test_a_budget_breach_is_still_re_raised_by_the_guard():
    def breach() -> dict[str, object]:
        raise BudgetExceeded(
            dimension="tokens",
            limit=1.0,
            consumed=2.0,
            completed=(),
            not_assessed=("CVE-2021-44228",),
            partial={},
        )

    with pytest.raises(BudgetExceeded):
        _guarded("approval_gate", breach)


def test_a_broken_endpoint_is_re_raised_rather_than_written_into_a_gap():
    # The distinction M5 had to learn twice: a node that failed because a feed
    # was corrupt produced a thinner answer, and a node that failed because the
    # endpoint is misconfigured produced none — and every node after it will
    # fail identically. Degrading here turns one wrong setting into a full run
    # of empty results that reads as an agent which got worse.
    def refused() -> dict[str, object]:
        raise EndpointError(
            fault=EndpointFault.CONTEXT_TOO_SMALL,
            detail="n_keep: 4236 >= n_ctx: 4096",
            remedy="load it larger",
            base_url="http://localhost:1234/v1",
            model="test-model",
        )

    with pytest.raises(EndpointError):
        _guarded("researcher", refused)


def test_a_broken_endpoint_stops_the_run_instead_of_producing_an_empty_brief(graph_deps):
    class Refusing:
        """A backend whose endpoint cannot carry this system's prompts."""

        def complete(self, *, system: str, user: str) -> str:
            raise EndpointError(
                fault=EndpointFault.CONTEXT_TOO_SMALL,
                detail="n_keep: 4236 >= n_ctx: 4096",
                remedy="load it larger",
                base_url="http://localhost:1234/v1",
                model="test-model",
            )

    backend = Refusing()
    broken = replace(
        graph_deps,
        backend=backend,
        supervisor=replace(graph_deps.supervisor, backend=backend),
    )

    # It leaves the graph rather than arriving as a brief. A brief assembled
    # over nothing is the failure this project treats as most dangerous: an
    # empty estate that reads as a clean one.
    with pytest.raises(EndpointError) as caught:
        TriageGraph(broken).run(REQUEST)

    assert caught.value.fault is EndpointFault.CONTEXT_TOO_SMALL
    assert "load it larger" in str(caught.value)


def test_the_router_refuses_every_state_that_is_not_an_explicit_yes():
    state = initial_state(REQUEST)
    assert _after_gate(state) == END

    state["approval"] = ApprovalDecision(decision=Decision.REJECTED, reason="not this week")
    assert _after_gate(state) == END

    # An approval with no approved plan behind it is not a route either: it is
    # a gate that failed after the decision was read.
    state["approval"] = ApprovalDecision(decision=Decision.APPROVED)
    state["approved_plan"] = None
    assert _after_gate(state) == END


def test_the_draft_node_refuses_a_state_no_human_resolved(evidenced_deps, graph_settings):
    # Called directly, underneath the router, because one mechanism guarding
    # this property is one refactor away from none. The node is wrapped like
    # every other, so the refusal arrives as a gap statement rather than as an
    # exception — what matters is that no file was written and that the run
    # says why in words.
    graph = TriageGraph(evidenced_deps)

    update = graph._ticket_draft(initial_state(REQUEST))

    assert "ticket_draft" not in update
    assert any("UnapprovedDraftError" in gap for gap in update["gaps"])
    assert not list(graph_settings.ticket_draft_dir.glob("*.md"))


# ---------------------------------------------------------------------------
# Approve
# ---------------------------------------------------------------------------


def test_approving_drafts_the_plan_as_it_stands(paused, graph_settings):
    graph, state, _ = paused
    scheduled = state["plan"].scheduled_item_ids

    final, _ = graph.resume(state, ApprovalDecision(decision=Decision.APPROVED))

    assert final["approval"].decision is Decision.APPROVED
    assert final["awaiting_approval"] is False
    assert final["edit_diff"].is_empty
    # Equal in content rather than identical. A resumed run reads its state
    # back out of the checkpoint, so what comes back is a reconstruction of
    # what went in — the same windows, the same items, rebuilt.
    assert final["approved_plan"].scheduled_item_ids == state["plan"].scheduled_item_ids
    assert final["approved_plan"].effort_hours == state["plan"].effort_hours

    draft = final["ticket_draft"]
    assert draft is not None
    assert draft.path.exists()
    assert draft.path.parent == graph_settings.ticket_draft_dir
    drafted = {ticket.cve_id for ticket in draft.tickets}
    assert {item_id.split("::")[0] for item_id in scheduled} <= drafted


def test_a_decided_run_still_says_what_was_put_in_front_of_the_reviewer(paused):
    # The finished state keeps the gate's request, not only the answer to it.
    # A record of what somebody decided that has lost what they were shown is
    # the less interesting half of the record.
    graph, state, _ = paused
    shown = state["approval_request"].item_ids

    final, _ = graph.resume(state, ApprovalDecision(decision=Decision.APPROVED))

    assert final["approval_request"] is not None
    assert final["approval_request"].item_ids == shown


def test_an_approved_run_records_the_decision_in_the_brief(paused):
    graph, state, _ = paused
    final, _ = graph.resume(state, ApprovalDecision(decision=Decision.APPROVED))

    assert "## The decision" in final["brief"]
    assert "approved this plan unchanged" in final["brief"]
    assert "filed nowhere" in final["brief"]


def test_every_resolution_is_scored_against_the_run_that_produced_it(paused, monkeypatch):
    # What the score *contains* is asserted where it is built, in
    # `tests/unit/test_approval.py`. What matters here is that resuming a run
    # cannot finish without recording one, and that the score lands on the same
    # trace the analysis was written to rather than on a new one.
    recorded: list[tuple[str, object, object]] = []

    def capture(trace, decision, diff, *, settings):
        recorded.append((trace.trace_id, decision.decision, diff))

    monkeypatch.setattr("bulwark.agents.graph.score_decision", capture)
    graph, state, _ = paused
    graph.resume(state, ApprovalDecision(decision=Decision.APPROVED))

    assert recorded == [(state["run_id"], Decision.APPROVED, state.get("edit_diff"))] or (
        recorded[0][0] == state["run_id"] and recorded[0][1] is Decision.APPROVED
    )


# ---------------------------------------------------------------------------
# Edit
# ---------------------------------------------------------------------------


def test_an_edited_plan_drafts_the_edit_rather_than_the_original(paused):
    graph, state, _ = paused
    dropped = state["plan"].windows[0].items[0].item_id

    final, _ = graph.resume(
        state,
        ApprovalDecision(
            decision=Decision.EDITED,
            reason="already booked elsewhere",
            edit=PlanEdit(dropped=(dropped,), note="already booked elsewhere"),
        ),
    )

    edited = final["approved_plan"]
    assert edited is not state["plan"]
    assert dropped not in edited.scheduled_item_ids
    # Dropped is not deleted. The rule about identification coverage does not
    # stop applying because the person shrinking the schedule is a human.
    assert dropped in {entry.item.item_id for entry in edited.unscheduled}

    document = final["ticket_draft"].path.read_text()
    assert "reviewer removed this item" in document
    assert "already booked elsewhere" in document


def test_the_agent_versus_human_difference_is_recorded(paused):
    graph, state, _ = paused
    dropped = state["plan"].windows[0].items[0].item_id

    final, _ = graph.resume(
        state,
        ApprovalDecision(
            decision=Decision.EDITED,
            reason="already booked elsewhere",
            edit=PlanEdit(dropped=(dropped,), note="already booked elsewhere"),
        ),
    )

    diff = final["edit_diff"]
    assert not diff.is_empty
    assert "unscheduled" in diff.kinds
    assert any(change.subject == dropped for change in diff.changes)
    # And it reaches the artefact a person reads, not only the state.
    assert "What the reviewer changed" in final["ticket_draft"].path.read_text()
    assert "## The decision" in final["brief"]


def test_an_edit_that_raises_the_effort_is_re_packed_rather_than_believed(paused):
    graph, state, _ = paused
    item = state["plan"].windows[0].items[0]

    final, _ = graph.resume(
        state,
        ApprovalDecision(
            decision=Decision.EDITED,
            reason="the regression testing alone is a day",
            edit=PlanEdit(
                effort_hours={item.item_id: item.effort_hours + 12.0},
                note="the regression testing alone is a day",
            ),
        ),
    )

    # The reviewer changed an input; the schedule was recomputed from it by the
    # same packer the planner uses. Twelve extra hours does not fit a four-hour
    # window beside anything else, so the item is placed alone or reported.
    diff = final["edit_diff"]
    assert "effort" in diff.kinds
    assert final["approved_plan"].effort_hours != state["plan"].effort_hours


def test_an_edit_naming_work_this_plan_does_not_hold_drafts_nothing(paused):
    graph, state, _ = paused

    final, _ = graph.resume(
        state,
        ApprovalDecision(
            decision=Decision.EDITED,
            reason="typo",
            edit=PlanEdit(dropped=("CVE-9999-0001::nobody",), note="typo"),
        ),
    )

    # The edit is refused whole. Nothing is drafted, the run says why, and the
    # failure lands on the safe side: an edit half-applied is a plan nobody
    # chose, and drafting it would be worse than drafting nothing.
    assert final["ticket_draft"] is None
    assert any("approval_gate stage failed" in gap for gap in final["gaps"])


# ---------------------------------------------------------------------------
# Reject
# ---------------------------------------------------------------------------


def test_rejecting_drafts_nothing_and_keeps_the_reason(paused, graph_settings):
    graph, state, _ = paused

    final, _ = graph.resume(
        state,
        ApprovalDecision(decision=Decision.REJECTED, reason="we are in a change freeze"),
    )

    assert final["ticket_draft"] is None
    assert final["approval"].decision is Decision.REJECTED
    assert not list(graph_settings.ticket_draft_dir.glob("*.md"))
    assert any("rejected at the approval gate" in gap for gap in final["gaps"])
    assert "we are in a change freeze" in final["brief"]


def test_a_rejected_run_does_not_read_as_a_clean_estate(paused):
    graph, state, _ = paused
    final, _ = graph.resume(
        state,
        ApprovalDecision(decision=Decision.REJECTED, reason="we are in a change freeze"),
    )

    # The most dangerous thing a rejection could do is make the estate look
    # fine. The findings and the schedule are still in the brief; what changed
    # is that nobody filed them.
    assert "Nothing was set aside" not in final["brief"]
    assert final["plan"].windows
    assert "rejected this plan" in final["brief"]


def test_a_rejection_without_a_reason_cannot_be_constructed():
    with pytest.raises(ApprovalError):
        ApprovalDecision(decision=Decision.REJECTED, reason="   ")


# ---------------------------------------------------------------------------
# Resuming
# ---------------------------------------------------------------------------


def test_a_run_can_only_be_resumed_once(paused):
    graph, state, _ = paused
    graph.resume(state, ApprovalDecision(decision=Decision.APPROVED))

    with pytest.raises(ValueError, match="no run is suspended"):
        graph.resume(state, ApprovalDecision(decision=Decision.APPROVED))


def test_a_state_from_another_graph_object_cannot_be_resumed(paused, evidenced_deps):
    _, state, _ = paused
    # The checkpointer lives in the process. A second graph is a second
    # checkpointer, and it must say so rather than resuming a run it never had.
    with pytest.raises(ValueError, match="no run is suspended"):
        TriageGraph(evidenced_deps).resume(state, ApprovalDecision(decision=Decision.APPROVED))


def test_a_run_with_no_plan_still_reaches_the_gate(graph_deps):
    # The default researcher abstains on everything, so nothing is evidenced
    # and nothing is scheduled. The gate is not skipped for being uneventful:
    # a reviewer is entitled to see that the answer is "nothing to do", and to
    # disagree with it.
    graph = TriageGraph(graph_deps)
    state, _ = graph.run(REQUEST)

    assert state["awaiting_approval"] is True
    assert state["approval_request"].recommendations == ()

    final, _ = graph.resume(state, ApprovalDecision(decision=Decision.APPROVED))
    assert final["ticket_draft"] is not None
    assert final["ticket_draft"].tickets == ()


def test_the_gate_shows_the_objections_the_loop_could_not_settle(evidenced_deps):
    from evals.faults import DroppingPlanner

    looping = replace(
        evidenced_deps,
        planner=DroppingPlanner(evidenced_deps.backend, evidenced_deps.settings, always=True),
    )
    state, _ = TriageGraph(looping).run(REQUEST)

    request = state["approval_request"]
    assert state["escalated"] is True
    assert request.escalated is True
    assert "work-dropped" in {objection.kind for objection in request.unresolved}


def test_the_gate_emits_a_span_of_its_own(paused):
    graph, state, metrics = paused
    assert "node.approval_gate" in {node.name for node in metrics.nodes}

    _, resumed = graph.resume(state, ApprovalDecision(decision=Decision.APPROVED))
    names = {node.name for node in resumed.nodes}
    assert "node.approval_gate.resolved" in names
    assert "tool.ticket_draft" in names
