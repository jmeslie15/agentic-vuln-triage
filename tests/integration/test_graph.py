"""The graph's control flow: routing, the revision cap, and degraded runs.

Integration rather than unit, and the reason is retrieval. These tests run the
whole graph, which means the researcher node really retrieves — hybrid search,
a real embedding model, the committed golden corpus. That is the point: a
revision loop tested against a stubbed researcher proves the loop counts, not
that the graph works.

**No model, still.** Every reply comes from :class:`ScriptedBackend`. The
acceptance criterion is that no live model call happens anywhere in the suite,
and a scripted backend makes that true by construction rather than by
discipline.

**No database, either.** The corpus is the committed snapshot, which
implements the same :class:`~bulwark.rag.store.ChunkStore` interface over a
file — so these run with nothing up at all, unlike the retrieval tests
alongside them.
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from bulwark.agents.critic import CriticVerdict, Objection, Verdict
from bulwark.agents.graph import BRIEF, PLANNER, TriageGraph, _after_critic
from bulwark.agents.planner import RemediationPlan
from bulwark.agents.state import (
    STATE_VERSION,
    StateVersionError,
    check_state_version,
    initial_state,
)
from bulwark.observability.budget import RunBudget
from bulwark.observability.tracing import SpanKind, span

from tests.integration.conftest import GraphBackend

# ---------------------------------------------------------------------------
# State versioning
# ---------------------------------------------------------------------------


def test_a_fresh_state_carries_the_current_version():
    check_state_version(initial_state("anything"))


def test_a_state_from_another_schema_is_refused_rather_than_read():
    stale = initial_state("anything")
    stale["state_version"] = STATE_VERSION + 1
    with pytest.raises(StateVersionError) as caught:
        check_state_version(stale)
    assert str(STATE_VERSION) in str(caught.value)


def test_every_key_is_present_from_the_start():
    # The graph reads state without guarding each access, which is only safe
    # because the entry point filled every key in.
    state = initial_state("anything")
    for key in ("tasks", "correlation", "scored", "researched", "assessments", "plan"):
        assert key in state
    for key in ("reviews", "gaps", "consultations", "not_assessed"):
        assert state[key] == []


# ---------------------------------------------------------------------------
# The revision router
# ---------------------------------------------------------------------------


def _verdict(verdict, objections=()):
    return CriticVerdict(
        verdict=verdict,
        objections=tuple(Objection(kind="k", detail=d) for d in objections),
    )


def test_an_approved_plan_goes_to_the_brief():
    state = initial_state("q")
    state["reviews"] = [_verdict(Verdict.APPROVE)]
    assert _after_critic(state) == BRIEF


def test_a_rejected_plan_goes_back_to_the_planner():
    state = initial_state("q")
    state["reviews"] = [_verdict(Verdict.REVISE, ["dropped work"])]
    assert _after_critic(state) == PLANNER


def test_an_escalated_run_stops_looping():
    state = initial_state("q")
    state["reviews"] = [_verdict(Verdict.REVISE, ["still dropped"])]
    state["escalated"] = True
    assert _after_critic(state) == BRIEF


def test_no_review_at_all_goes_to_the_brief():
    # The critic is skipped when nothing was planned. The router must not read
    # that as an unreviewed plan to send back, which would loop forever over a
    # plan that does not exist.
    assert _after_critic(initial_state("q")) == BRIEF


# ---------------------------------------------------------------------------
# Degraded runs
# ---------------------------------------------------------------------------


def test_a_dead_correlator_yields_a_brief_that_says_so(graph_deps):
    from evals.faults import BrokenCorrelator

    broken = replace(
        graph_deps, correlator=BrokenCorrelator(graph_deps.backend, graph_deps.settings)
    )
    state, metrics = TriageGraph(broken).run("What should we patch this week?")

    assert state["gaps"], "a failed stage must leave a gap statement"
    assert any("correlator" in gap for gap in state["gaps"])
    assert state["brief"], "a degraded run still produces a brief"
    assert "What this run could not do" in state["brief"]
    # The failure is on the trace, not only in the prose.
    assert metrics.error_count >= 1


def test_a_degraded_run_never_claims_the_estate_is_clean(graph_deps):
    from evals.faults import BrokenCorrelator

    broken = replace(
        graph_deps, correlator=BrokenCorrelator(graph_deps.backend, graph_deps.settings)
    )
    state, _ = TriageGraph(broken).run("What should we patch this week?")

    brief = state["brief"]
    # The most dangerous failure this system has is a smaller-looking result,
    # so the brief must not read as a clean bill of health.
    assert "Nothing was set aside" not in brief
    assert "no priority is offered" in brief.lower()


# ---------------------------------------------------------------------------
# The revision cap
# ---------------------------------------------------------------------------


def test_a_planner_that_keeps_dropping_work_escalates_at_the_cap(evidenced_deps):
    from evals.faults import DroppingPlanner

    broken = replace(
        evidenced_deps,
        planner=DroppingPlanner(evidenced_deps.backend, evidenced_deps.settings, always=True),
    )
    state, _ = TriageGraph(broken).run("What should we patch this week?")

    assert state["revisions"] == evidenced_deps.settings.critic_max_revisions
    assert state["escalated"] is True
    # Every pass is kept, not just the last: the escalation carries the whole
    # argument to whoever has to settle it.
    assert len(state["reviews"]) == evidenced_deps.settings.critic_max_revisions + 1
    assert any("work-dropped" in o.kind for r in state["reviews"] for o in r.objections)
    assert any("escalated rather than looping" in gap for gap in state["gaps"])


def test_a_planner_that_fixes_itself_settles_without_escalating(evidenced_deps):
    from evals.faults import DroppingPlanner

    recovering = replace(
        evidenced_deps,
        planner=DroppingPlanner(evidenced_deps.backend, evidenced_deps.settings, always=False),
    )
    state, _ = TriageGraph(recovering).run("What should we patch this week?")

    assert state["revisions"] == 1
    assert state["escalated"] is False
    assert state["reviews"][-1].verdict is Verdict.APPROVE


def test_the_critic_is_skipped_when_there_is_no_plan_to_review(graph_deps):
    # The default researcher abstains on everything, so nothing is evidenced.
    state, _ = TriageGraph(graph_deps).run("What should we patch this week?")

    assert state["plan"] is not None
    assert state["plan"].windows == ()
    assert state["reviews"] == []
    assert any("no plan reached the critic" in gap.lower() for gap in state["gaps"])


# ---------------------------------------------------------------------------
# Budget breaches
# ---------------------------------------------------------------------------


def test_a_budget_breach_returns_a_partial_ranking_and_names_what_it_skipped(graph_deps):
    """A breach stops the run and must not throw away what it already paid for."""

    class Metered(GraphBackend):
        """A backend that charges the ledger, as a real one does."""

        def complete(self, *, system: str, user: str) -> str:
            with span("llm.complete", kind=SpanKind.GENERATION) as generation:
                generation.record_generation(
                    model=graph_deps.settings.llm_model, input_tokens=800, output_tokens=200
                )
            return super().complete(system=system, user=user)

    backend = Metered()
    metered = replace(
        graph_deps, backend=backend, researcher=replace(graph_deps.researcher, backend=backend)
    )
    budget = RunBudget(tokens=2500, cost_usd=1.0, wall_clock_seconds=600.0)

    state, _ = TriageGraph(metered).run("What should we patch this week?", budget=budget)

    # The ranking itself is deterministic and complete even under a breach —
    # what is partial is the researched evidence.
    assert state["scored"], "correlation and scoring happen before any model call"
    assert state["not_assessed"], "a partial run must name what it never reached"
    assert any("NOT ASSESSED" in gap for gap in state["gaps"])
    assert state["brief"], "a breached run still hands back a brief"


# ---------------------------------------------------------------------------
# Tracing
# ---------------------------------------------------------------------------


def test_every_node_emits_a_span(evidenced_deps):
    _, metrics = TriageGraph(evidenced_deps).run("What should we patch this week?")

    names = {node.name for node in metrics.nodes}
    for expected in (
        "node.supervisor",
        "node.correlator",
        "node.researcher",
        "node.analyst",
        "node.planner",
        "node.critic",
        "node.brief",
    ):
        assert expected in names, f"{expected} emitted no span"


def test_a_failing_node_emits_a_span_too(graph_deps):
    from evals.faults import BrokenCorrelator

    broken = replace(
        graph_deps, correlator=BrokenCorrelator(graph_deps.backend, graph_deps.settings)
    )
    _, metrics = TriageGraph(broken).run("What should we patch this week?")

    failed = [node for node in metrics.nodes if node.errors]
    assert failed, "a node that raised must leave an errored span behind"


def test_a_critic_that_dies_escalates_rather_than_looping(evidenced_deps):
    from bulwark.agents.critic import Critic

    class DyingCritic(Critic):
        """A reviewer that raises. Models a review step that broke."""

        def review(self, plan, researched, expected):
            msg = "review backend unreachable (simulated)"
            raise RuntimeError(msg)

    broken = replace(
        evidenced_deps,
        critic=DyingCritic(evidenced_deps.backend, evidenced_deps.settings),
    )
    state, _ = TriageGraph(broken).run("What should we patch this week?")

    # The router sends a run back to the planner while the latest review says
    # REVISE. A critic that raises leaves whatever was there last, so without
    # the escalation this loops between two nodes until the recursion limit.
    assert state["escalated"] is True
    assert any("critic stage failed" in gap for gap in state["gaps"])
    assert state["brief"]


def test_the_brief_states_each_gap_once(evidenced_deps):
    from evals.faults import DroppingPlanner

    looping = replace(
        evidenced_deps,
        planner=DroppingPlanner(evidenced_deps.backend, evidenced_deps.settings, always=True),
    )
    state, _ = TriageGraph(looping).run("What should we patch this week?")

    # The planner reruns on every revision and reports the same unscheduled
    # work each time. The state keeps every statement because it is the record;
    # the brief shows each once because somebody reads it.
    section = state["brief"].split("## What this run could not do")[1]
    bullets = [line for line in section.splitlines() if line.startswith("- ")]
    assert len(bullets) == len(set(bullets))


def test_an_empty_plan_is_still_a_plan_object():
    # Distinguishing "planned nothing" from "never planned" matters to the
    # brief, which says different things about each.
    empty = RemediationPlan(rationale="nothing to schedule")
    assert empty.windows == ()
    assert empty.all_item_ids == frozenset()
    assert empty.effort_hours == 0.0


# ---------------------------------------------------------------------------
# Citations, end to end
# ---------------------------------------------------------------------------


def test_evidence_from_a_neighbouring_advisory_reaches_nothing(misciting_deps):
    """The defect this check was rewritten for, run through the whole graph.

    The researcher here cites the top-ranked chunk without asking what it is
    about, which for a Log4j question is reliably the CVE-2021-45046 advisory —
    it opens by naming CVE-2021-44228. Nothing downstream can catch that: the
    chunk exists, the URL resolves, the prose is real and on topic to a reader.

    So the assertion is not "the plan looks sensible". It is that no item in
    the state carries evidence drawn from another CVE's advisory, whatever the
    model tried to hand it.
    """
    state, _ = TriageGraph(misciting_deps).run("What should we patch this week?")

    off_subject = [
        (item["cve_id"], chunk_id)
        for item in state["researched"]
        for chunk_id, _ in item["citations"]
        if chunk_id.partition("#")[0].startswith("CVE-")
        and chunk_id.partition("#")[0] != item["cve_id"]
    ]

    assert off_subject == []


def test_a_finding_about_a_neighbouring_cve_is_not_filed_under_this_one(
    neighbour_reporting_deps,
):
    """The honest version of the same mistake, which the validator cannot see.

    The finding says it is about CVE-2021-45046 and cites CVE-2021-45046's
    advisory, so every check on the finding itself passes. Whether it is
    evidence for the *item* is a question only the graph can ask, because only
    the graph knows which item the research was for.
    """
    state, _ = TriageGraph(neighbour_reporting_deps).run("What should we patch this week?")

    assert state["researched"], "the head should have been researched"
    for item in state["researched"]:
        for chunk_id, _ in item["citations"]:
            assert chunk_id.partition("#")[0] == item["cve_id"], (item["cve_id"], chunk_id)
        if not item["citations"]:
            assert item["unevidenced"]
            assert item["claim"] == ""


def test_evidence_set_aside_for_being_about_another_cve_is_named(neighbour_reporting_deps):
    """Set aside, not dropped: the brief says what came back and why it was not used."""
    state, _ = TriageGraph(neighbour_reporting_deps).run("What should we patch this week?")

    set_aside = [gap for gap in state["gaps"] if "set aside rather than cited" in gap]
    assert set_aside
    assert all("returned evidence about CVE-" in gap for gap in set_aside)


def test_an_item_whose_only_evidence_was_off_subject_is_reported_unevidenced(
    misciting_deps,
):
    """Dropping the citation must not quietly drop the vulnerability.

    An item that loses its evidence is still identified, still correlated, and
    still owed work. It has to come out of the run as something the brief says
    it could not evidence — never as an item that silently stopped existing,
    which is the failure mode this project treats as most dangerous.
    """
    state, _ = TriageGraph(misciting_deps).run("What should we patch this week?")

    unevidenced = [item for item in state["researched"] if item["unevidenced"]]

    assert unevidenced, "the misciting researcher should have lost at least one citation"
    for item in unevidenced:
        assert item["citations"] == []
    assert "## What this run could not do" in state["brief"]
