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

import json
from dataclasses import replace

import pytest

from bulwark.agents.correlator import Intelligence
from bulwark.agents.critic import CriticVerdict, Objection, Verdict
from bulwark.agents.graph import BRIEF, PLANNER, TriageDependencies, TriageGraph, _after_critic
from bulwark.agents.planner import RemediationPlan
from bulwark.agents.state import (
    STATE_VERSION,
    StateVersionError,
    check_state_version,
    initial_state,
)
from bulwark.observability.budget import RunBudget
from bulwark.observability.tracing import SpanKind, span


class ScriptedBackend:
    """Replies chosen by which prompt asked, so one double serves six nodes."""

    def __init__(self, **overrides: str) -> None:
        self.overrides = overrides
        self.systems: list[str] = []

    def complete(self, *, system: str, user: str) -> str:
        name = system.splitlines()[0].removeprefix("# ").split(" —")[0].strip().lower()
        self.systems.append(name)
        if name in self.overrides:
            return self.overrides[name]
        return _DEFAULT_REPLIES.get(name, "{}")


_DEFAULT_REPLIES = {
    "supervisor": json.dumps({"scope": "whole_estate", "tasks": [], "rationale": "general"}),
    "researcher": json.dumps({"answer": "", "abstained": True, "findings": []}),
    "analyst": json.dumps({"consequence": "Checkout stops.", "affected_services": []}),
    "planner": json.dumps({"order": [], "rationale": "risk order"}),
    "critic": json.dumps({"objections": [], "comment": "sound"}),
    "correlator": json.dumps({"reading": "unknown", "interpretation": "", "reason": ""}),
}


@pytest.fixture
def deps(golden_snapshot, graph_settings):
    return TriageDependencies.build(
        store=golden_snapshot.store(),
        intelligence=Intelligence(
            cve_records=golden_snapshot.cve_records,
            kev_entries=golden_snapshot.kev_entries,
            epss_scores=golden_snapshot.epss_scores,
        ),
        backend=ScriptedBackend(),
        settings=graph_settings,
    )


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


def test_a_dead_correlator_yields_a_brief_that_says_so(deps):
    from evals.faults import BrokenCorrelator

    broken = replace(deps, correlator=BrokenCorrelator(deps.backend, deps.settings))
    state, metrics = TriageGraph(broken).run("What should we patch this week?")

    assert state["gaps"], "a failed stage must leave a gap statement"
    assert any("correlator" in gap for gap in state["gaps"])
    assert state["brief"], "a degraded run still produces a brief"
    assert "What this run could not do" in state["brief"]
    # The failure is on the trace, not only in the prose.
    assert metrics.error_count >= 1


def test_a_degraded_run_never_claims_the_estate_is_clean(deps):
    from evals.faults import BrokenCorrelator

    broken = replace(deps, correlator=BrokenCorrelator(deps.backend, deps.settings))
    state, _ = TriageGraph(broken).run("What should we patch this week?")

    brief = state["brief"]
    # The most dangerous failure this system has is a smaller-looking result,
    # so the brief must not read as a clean bill of health.
    assert "Nothing was set aside" not in brief
    assert "no priority is offered" in brief.lower()


# ---------------------------------------------------------------------------
# The revision cap
# ---------------------------------------------------------------------------


def _evidenced_backend():
    """A backend whose researcher cites the first chunk it is shown."""

    class Citing(ScriptedBackend):
        def complete(self, *, system: str, user: str) -> str:
            import re

            name = system.splitlines()[0].removeprefix("# ").split(" —")[0].strip().lower()
            if name == "researcher":
                self.systems.append(name)
                found = re.search(r"chunk_id: (\S+)\nsource_url: (\S+)", user)
                cve = re.search(r"(CVE-\d{4}-\d+)", user)
                if not found or not cve:
                    return _DEFAULT_REPLIES["researcher"]
                return json.dumps(
                    {
                        "answer": f"{cve.group(1)} is described by the cited advisory.",
                        "abstained": False,
                        "findings": [
                            {
                                "cve_id": cve.group(1),
                                "claim": "described",
                                "source_url": found.group(2),
                                "chunk_id": found.group(1),
                                "confidence": 0.9,
                            }
                        ],
                    }
                )
            return super().complete(system=system, user=user)

    return Citing()


def test_a_planner_that_keeps_dropping_work_escalates_at_the_cap(deps):
    from evals.faults import DroppingPlanner

    backend = _evidenced_backend()
    broken = replace(
        deps,
        backend=backend,
        researcher=replace(deps.researcher, backend=backend),
        planner=DroppingPlanner(backend, deps.settings, always=True),
    )
    state, _ = TriageGraph(broken).run("What should we patch this week?")

    assert state["revisions"] == deps.settings.critic_max_revisions
    assert state["escalated"] is True
    # Every pass is kept, not just the last: the escalation carries the whole
    # argument to whoever has to settle it.
    assert len(state["reviews"]) == deps.settings.critic_max_revisions + 1
    assert any("work-dropped" in o.kind for r in state["reviews"] for o in r.objections)
    assert any("escalated rather than looping" in gap for gap in state["gaps"])


def test_a_planner_that_fixes_itself_settles_without_escalating(deps):
    from evals.faults import DroppingPlanner

    backend = _evidenced_backend()
    recovering = replace(
        deps,
        backend=backend,
        researcher=replace(deps.researcher, backend=backend),
        planner=DroppingPlanner(backend, deps.settings, always=False),
    )
    state, _ = TriageGraph(recovering).run("What should we patch this week?")

    assert state["revisions"] == 1
    assert state["escalated"] is False
    assert state["reviews"][-1].verdict is Verdict.APPROVE


def test_the_critic_is_skipped_when_there_is_no_plan_to_review(deps):
    # The default researcher abstains on everything, so nothing is evidenced.
    state, _ = TriageGraph(deps).run("What should we patch this week?")

    assert state["plan"] is not None
    assert state["plan"].windows == ()
    assert state["reviews"] == []
    assert any("no plan reached the critic" in gap.lower() for gap in state["gaps"])


# ---------------------------------------------------------------------------
# Budget breaches
# ---------------------------------------------------------------------------


def test_a_budget_breach_returns_a_partial_ranking_and_names_what_it_skipped(deps):
    """A breach stops the run and must not throw away what it already paid for."""

    class Metered(ScriptedBackend):
        """A backend that charges the ledger, as a real one does."""

        def complete(self, *, system: str, user: str) -> str:
            with span("llm.complete", kind=SpanKind.GENERATION) as generation:
                generation.record_generation(
                    model=deps.settings.llm_model, input_tokens=800, output_tokens=200
                )
            return super().complete(system=system, user=user)

    backend = Metered()
    metered = replace(deps, backend=backend, researcher=replace(deps.researcher, backend=backend))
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


def test_every_node_emits_a_span(deps):
    backend = _evidenced_backend()
    wired = replace(deps, backend=backend, researcher=replace(deps.researcher, backend=backend))
    _, metrics = TriageGraph(wired).run("What should we patch this week?")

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


def test_a_failing_node_emits_a_span_too(deps):
    from evals.faults import BrokenCorrelator

    broken = replace(deps, correlator=BrokenCorrelator(deps.backend, deps.settings))
    _, metrics = TriageGraph(broken).run("What should we patch this week?")

    failed = [node for node in metrics.nodes if node.errors]
    assert failed, "a node that raised must leave an errored span behind"


def test_a_critic_that_dies_escalates_rather_than_looping(deps):
    from bulwark.agents.critic import Critic

    class DyingCritic(Critic):
        """A reviewer that raises. Models a review step that broke."""

        def review(self, plan, researched, expected):
            msg = "review backend unreachable (simulated)"
            raise RuntimeError(msg)

    backend = _evidenced_backend()
    broken = replace(
        deps,
        backend=backend,
        researcher=replace(deps.researcher, backend=backend),
        critic=DyingCritic(backend, deps.settings),
    )
    state, _ = TriageGraph(broken).run("What should we patch this week?")

    # The router sends a run back to the planner while the latest review says
    # REVISE. A critic that raises leaves whatever was there last, so without
    # the escalation this loops between two nodes until the recursion limit.
    assert state["escalated"] is True
    assert any("critic stage failed" in gap for gap in state["gaps"])
    assert state["brief"]


def test_the_brief_states_each_gap_once(deps):
    from evals.faults import DroppingPlanner

    backend = _evidenced_backend()
    looping = replace(
        deps,
        backend=backend,
        researcher=replace(deps.researcher, backend=backend),
        planner=DroppingPlanner(backend, deps.settings, always=True),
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
