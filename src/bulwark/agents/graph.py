"""The graph. Read the edges below and you have the diagram.

```
   request ──▶ supervisor ──▶ correlator ──▶ researcher ──▶ analyst ──▶ planner
                                                                          │
                                                                          ▼
                              brief ◀── approve ──────────────────────  critic
                                │                                         │
                                │                             revise, up to 2 ┐
                                │       escalate, cap reached ◀────────────────┘
                                ▼                                         │
                       ╔════════════════╗                                 ▼
                       ║  HUMAN GATE    ║                              planner
                       ║  (interrupt)   ║
                       ╚═══╤════════╤═══╝
             approve/edit  │        │  reject
                           ▼        ▼
                   ticket draft    END
```

**Why the three specialists are a chain and not a fan-out.** The reference
diagram draws researcher, correlator and analyst as siblings branching off the
supervisor. They cannot be, and the reason is a data dependency rather than a
preference: the correlator decides which CVE-to-asset pairs exist, the
researcher looks for evidence about *those* pairs, and the analyst frames the
business consequence of the ones that turned out to be evidenced. Run in
parallel, the researcher has nothing to search for and the analyst has nothing
to frame. The diagram above is the graph this file builds; the divergence is
deliberate and is the honest drawing.

**Every node is wrapped, and a wrapped node cannot kill the run.**
:func:`_guarded` catches whatever a node raises, marks its span failed, writes a
plain sentence into ``gaps``, and lets the graph continue. A run where the
correlator died and the brief says so is more useful than a stack trace, and it
is an acceptance criterion of this milestone. The one exception is
:class:`~bulwark.observability.budget.BudgetExceeded`, which is re-raised: a
budget breach means the run must stop, and it already carries its own partial
result and its own statement of what was never assessed.

**The revision loop terminates by construction.** :func:`_after_critic` routes
back to the planner only while ``revisions < critic_max_revisions``. The counter
is incremented in the critic node itself rather than in the router, so there is
no path that loops without counting — a router that both decides and counts is a
router one refactor away from an infinite loop.

**The gate is a structural property, not an instruction.** The graph reaches
the ticket-draft node from exactly one place — the approval node — and that
node's first act is :func:`~langgraph.types.interrupt`, which suspends the run
and returns control to whoever called it. There is no configuration that skips
it, no argument that pre-approves, and no state a caller can hand in that
satisfies it: a run started with an approval already in its state stops at the
gate exactly like every other, because the interrupt fires on entering the node
rather than on failing a check. Delete the interface and the graph still stops.

That property survives one non-obvious hazard, and :func:`_guarded` is where.
Every node here is wrapped so that a failure becomes a gap statement rather
than a dead run — and LangGraph signals a suspension by *raising*. A wrapper
that caught it would convert "wait for a person" into "that stage had a
problem, carry on", which is the gate quietly disappearing while every test
about failure handling still passes. So the bubbling exceptions are re-raised
before the general handler, and there is a regression test that would fail if
somebody removed that line.

**Nothing here samples.** The correlator sees every asset and every record, and
the ranking is complete before the first model call about any item. What the
supervisor's routing narrows is which pairs get the expensive per-item
attention; the full ordering travels to the brief either way.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.errors import GraphBubbleUp
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from bulwark.agents.analyst import Analyst, BusinessAssessment
from bulwark.agents.approval import (
    ApprovalDecision,
    ApprovalRequest,
    Decision,
    PlanDiff,
    build_approval_request,
    diff_plans,
    edited_plan,
    score_decision,
)
from bulwark.agents.backend import ChatBackend, EndpointError, LangChainChatBackend
from bulwark.agents.correlator import Correlator, Intelligence
from bulwark.agents.critic import Critic, Verdict
from bulwark.agents.planner import Planner, build_work_items
from bulwark.agents.researcher import Finding, Researcher, ResearchResult
from bulwark.agents.state import STATE_VERSION, ResearchedItem, TriageState, initial_state
from bulwark.agents.supervisor import Supervisor
from bulwark.config import Settings, get_settings
from bulwark.correlate.match import CorrelatedFinding
from bulwark.inventory.fixtures.generator import INVENTORY_PATH
from bulwark.inventory.loader import load_environment, load_inventory
from bulwark.observability.budget import BudgetExceeded, RunBudget
from bulwark.observability.metrics import RunMetrics, aggregate
from bulwark.observability.tracing import SpanKind, current_run, run_trace, span
from bulwark.rag.store import ChunkStore
from bulwark.scoring.risk import RiskBreakdown, rank
from bulwark.tools.ticket_draft import UnapprovedDraftError, write_draft

if TYPE_CHECKING:
    from langgraph.graph.state import CompiledStateGraph

#: Node names, matching the diagram above. Named constants rather than string
#: literals scattered through the wiring, because a typo in an edge is a graph
#: that silently never reaches a node.
SUPERVISOR = "supervisor"
CORRELATOR = "correlator"
RESEARCHER = "researcher"
ANALYST = "analyst"
PLANNER = "planner"
CRITIC = "critic"
BRIEF = "brief"
GATE = "approval_gate"
TICKET = "ticket_draft"


@dataclass(frozen=True)
class TriageDependencies:
    """Everything the graph needs from outside itself.

    Every specialist is a required field, and :meth:`build` is how you get one
    without naming all six. That shape is deliberate: an optional dependency
    that a constructor fills in later has to be re-checked at every use, and
    the checks read like defensive noise in the node bodies where the actual
    logic lives.

    Injected rather than constructed inside the graph, and that is what makes
    the failure paths testable. An integration test proving "killing the
    correlator yields a degraded result" supplies a correlator that raises,
    which is ordinary dependency injection — no fault flag has to live in
    production code for the acceptance criterion to be provable.
    """

    store: ChunkStore
    intelligence: Intelligence
    backend: ChatBackend
    settings: Settings
    inventory_path: Path
    supervisor: Supervisor
    correlator: Correlator
    researcher: Researcher
    analyst: Analyst
    planner: Planner
    critic: Critic

    @classmethod
    def build(
        cls,
        *,
        store: ChunkStore,
        intelligence: Intelligence,
        backend: ChatBackend | None = None,
        settings: Settings | None = None,
        inventory_path: Path | None = None,
        supervisor: Supervisor | None = None,
        correlator: Correlator | None = None,
        researcher: Researcher | None = None,
        analyst: Analyst | None = None,
        planner: Planner | None = None,
        critic: Critic | None = None,
    ) -> TriageDependencies:
        """Assemble the dependencies, defaulting every specialist.

        Pass one to replace it — that is the seam the integration tests and the
        evaluation harness use, and the only one they need.
        """
        resolved_settings = settings or get_settings()
        resolved_backend = backend or LangChainChatBackend(resolved_settings)
        return cls(
            store=store,
            intelligence=intelligence,
            backend=resolved_backend,
            settings=resolved_settings,
            inventory_path=inventory_path or INVENTORY_PATH,
            supervisor=supervisor or Supervisor(resolved_backend, resolved_settings),
            correlator=correlator or Correlator(resolved_backend, resolved_settings),
            researcher=researcher
            or Researcher(store=store, backend=resolved_backend, settings=resolved_settings),
            analyst=analyst or Analyst(resolved_backend, resolved_settings),
            planner=planner or Planner(resolved_backend, resolved_settings),
            critic=critic or Critic(resolved_backend, resolved_settings),
        )


def _guarded(
    name: str,
    work: Callable[[], dict[str, Any]],
    *,
    on_failure: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run one node, converting a failure into a gap rather than an exit.

    The gap statement is written for whoever reads the brief, not for a log:
    it names the stage, says plainly what is missing because of it, and does
    not claim the run was fine. A degraded run that reads as complete is the
    outcome this whole mechanism exists to prevent.

    ``on_failure`` carries state a node needs to set even when it died. Only
    the critic uses it, and it has to: the router sends a run back to the
    planner while the latest review says REVISE, so a critic that raises leaves
    a stale REVISE in place and the graph loops between two nodes forever. A
    reviewer that died is a run a human has to look at, so it escalates —
    which is both the honest reading and the terminating one.

    ``BudgetExceeded`` is re-raised. A breach is not a degraded stage — it is
    the run being stopped on purpose, and it carries its own account of what
    was never assessed.

    ``EndpointError`` is re-raised for a related but distinct reason. A node
    that failed because a *feed* was corrupt produced a thinner answer, and a
    gap statement is the honest way to say so. A node that failed because the
    model endpoint is misconfigured produced no answer at all, and every node
    after it will fail the same way — so degrading turns one broken setting
    into a full run of empty results that reads as an agent which got worse.
    That is not a hypothetical: it happened twice at M5 and cost two evaluation
    runs. See :class:`~bulwark.agents.backend.EndpointError`.

    ``GraphBubbleUp`` is re-raised, and this line is load-bearing. It is the
    base class of the exception LangGraph raises to *suspend* a run at an
    interrupt, and suspension is how the approval gate works. Catching it here
    would turn "stop and wait for a person" into a gap statement and let the
    run continue past the gate — the one failure this milestone exists to make
    impossible, arriving through the error handler rather than through the
    graph. There is a test that fails if this clause is removed.
    """
    try:
        return work()
    except GraphBubbleUp:
        raise
    except BudgetExceeded:
        raise
    except EndpointError:
        raise
    except Exception as exc:
        tracked = current_run()
        if tracked is not None:
            with span(f"node.{name}.failed", kind=SpanKind.NODE) as failure:
                failure.fail(f"{type(exc).__name__}: {exc}")
        return {
            "gaps": [
                f"The {name} stage failed with {type(exc).__name__}: {exc}. Everything that "
                f"depended on it is missing from this run — treat what follows as partial, "
                f"and note that the missing work has not been shown to be unimportant, it "
                f"has not been done."
            ],
            **(on_failure or {}),
        }


def _hosts_by_team(
    item: ResearchedItem,
    findings: Sequence[CorrelatedFinding],
) -> list[tuple[str, tuple[str, ...]]]:
    """Split one researched item's hosts by the team that owns them.

    The same rule :func:`bulwark.agents.planner.build_work_items` applies, and
    deliberately not a call into it: the planner needs a plan's worth of state
    that does not exist when the analyst runs. Keeping the rule in one shape in
    two places is a real risk, so a test asserts the two splits agree over the
    committed inventory.

    Ordering is by team name, and hosts within a team keep the item's ranking
    order, so the representative host an assessment is written about is the
    worst one that team owns.
    """
    owners: dict[str, list[str]] = {}
    for hostname in item["hostnames"]:
        asset = next(
            (
                finding.asset
                for finding in findings
                if finding.cve.cve_id == item["cve_id"] and finding.asset.hostname == hostname
            ),
            None,
        )
        if asset is None:
            continue
        owners.setdefault(asset.owner_team, []).append(hostname)
    return [(team, tuple(hosts)) for team, hosts in sorted(owners.items())]


@dataclass
class TriageGraph:
    """The compiled multi-agent graph, and the run that drives it."""

    deps: TriageDependencies

    def __post_init__(self) -> None:
        """Compile the state machine once."""
        self._compiled = self._build()

    # -- wiring ------------------------------------------------------------

    def _build(self) -> CompiledStateGraph[TriageState, None, TriageState, TriageState]:
        """Wire the nodes and edges. This is the diagram."""
        graph: StateGraph[TriageState, None, TriageState, TriageState] = StateGraph(TriageState)

        graph.add_node(SUPERVISOR, self._supervisor)
        graph.add_node(CORRELATOR, self._correlator)
        graph.add_node(RESEARCHER, self._researcher)
        graph.add_node(ANALYST, self._analyst)
        graph.add_node(PLANNER, self._planner)
        graph.add_node(CRITIC, self._critic)
        graph.add_node(BRIEF, self._brief)
        graph.add_node(GATE, self._gate)
        graph.add_node(TICKET, self._ticket_draft)

        graph.add_edge(START, SUPERVISOR)
        graph.add_edge(SUPERVISOR, CORRELATOR)
        graph.add_edge(CORRELATOR, RESEARCHER)
        graph.add_edge(RESEARCHER, ANALYST)
        graph.add_edge(ANALYST, PLANNER)
        graph.add_edge(PLANNER, CRITIC)

        # Back to the planner while revisions remain, onward to the brief
        # otherwise. Nothing about this branch changed when the gate arrived.
        graph.add_conditional_edges(CRITIC, _after_critic, {PLANNER: PLANNER, BRIEF: BRIEF})

        # The gate. The brief is assembled *before* it, deliberately: the thing
        # a reviewer is being asked to approve is the finished answer, evidence
        # and gaps included, and a gate placed earlier would ask them to sign
        # something they had not been shown.
        #
        # `TICKET` has exactly one incoming edge and it starts here. That is
        # the structural claim this milestone makes, and it is asserted by a
        # test that reads the compiled graph's edges rather than trusting the
        # three lines below to still say what they say today.
        graph.add_edge(BRIEF, GATE)
        graph.add_conditional_edges(GATE, _after_gate, {TICKET: TICKET, END: END})
        graph.add_edge(TICKET, END)

        # A checkpointer is what makes the interrupt real rather than a fancy
        # exception: the state at the moment of suspension is written down, so
        # the run can be picked up later by whoever the person turns out to be.
        # In memory, because a Bulwark run is answered by the process that
        # started it and a durable store would be a database nobody asked for.
        # The cost of that choice is stated plainly in ADR 0004: a run whose
        # process exits before the decision cannot be resumed, and the honest
        # consequence is that nothing was drafted.
        return graph.compile(checkpointer=InMemorySaver())

    # -- nodes -------------------------------------------------------------

    def _supervisor(self, state: TriageState) -> dict[str, Any]:
        """Decide what this request is asking for."""

        def work() -> dict[str, Any]:
            assets = load_inventory(self.deps.inventory_path)
            tasks = self.deps.supervisor.decompose(
                state["request"],
                known_hostnames=frozenset(asset.hostname for asset in assets),
            )
            return {"tasks": tasks}

        return _guarded(SUPERVISOR, work)

    def _correlator(self, state: TriageState) -> dict[str, Any]:
        """Identify which published CVEs apply here, and score every pair."""

        def work() -> dict[str, Any]:
            environment = load_environment(self.deps.inventory_path)
            report = self.deps.correlator.identify(
                environment.assets,
                self.deps.intelligence,
                repositories=environment.repositories,
                inventory_root=environment.root,
            )
            scored = rank(report.result.findings, self.deps.settings)
            update: dict[str, Any] = {
                "correlation": report,
                "scored": scored,
                "consultations": list(report.consultations),
            }
            gaps: list[str] = []
            if report.not_consulted:
                gaps.append(
                    f"{report.not_consulted} ambiguous version comparison(s) were not put to "
                    f"the model this run because the consultation limit was reached. Every one "
                    f"of them is still in the escalation queue, unresolved — they are declined "
                    f"comparisons, not safe ones."
                )
            # A repository that contributes nothing reads as a repository with
            # no exposure. Both of these name what was not assessed, for the
            # same reason `unmatched_products` does: a smaller result is the
            # most dangerous failure this system has.
            if report.result.unreadable_repositories:
                named = ", ".join(report.result.unreadable_repositories)
                gaps.append(
                    f"{len(report.result.unreadable_repositories)} repositor(y/ies) are in an "
                    f"ecosystem this build has no parser for and were not assessed at all: "
                    f"{named}. Nothing has been established about their dependencies either "
                    f"way, and they are scored as unknown rather than as clean."
                )
            if report.result.unmapped_components:
                named = ", ".join(
                    sorted(
                        {
                            f"{item.package} ({item.repository})"
                            for item in report.result.unmapped_components
                        }
                    )
                )
                gaps.append(
                    f"{len(report.result.unmapped_components)} dependenc(y/ies) carry no CPE "
                    f"name in this build's mapping, so no published CVE could be correlated "
                    f"against them: {named}. That is a gap in the mapping, not a statement "
                    f"that these packages have no published vulnerabilities."
                )
            if gaps:
                update["gaps"] = gaps
            return update

        return _guarded(CORRELATOR, work)

    def _researcher(self, state: TriageState) -> dict[str, Any]:
        """Find advisory evidence for the head of the ranking, one pair at a time."""

        def work() -> dict[str, Any]:
            scored = state.get("scored", [])
            tasks = state.get("tasks")
            if tasks is None or not scored:
                return {}

            head = self.deps.supervisor.select_head(tasks, scored)
            run = current_run()
            if run is not None:
                run.ledger.plan([breakdown.cve_id for _, breakdown in head])

            researched: list[ResearchedItem] = []
            set_aside: list[str] = []
            for finding, breakdown in head:
                if run is not None:
                    run.ledger.check(partial={**state, "researched": researched})

                with span("node.item", kind=SpanKind.NODE, subject=breakdown.cve_id):
                    result = self.deps.researcher.research(_question_for(finding))

                # Evidence for an item is evidence about the item's CVE. The
                # researcher's validator holds each finding to its own chunk — a
                # finding claiming CVE-X must cite an advisory about CVE-X — but
                # it never learns which item it was asked for, so a finding that
                # is correctly about a neighbouring CVE passes it. Filing every
                # surviving finding under the item put CVE-2021-45046's advisory
                # beneath CVE-2021-44228 in every whole-estate eval run, with the
                # validator, the URL and the prose each individually correct.
                about_item: list[Finding] = []
                elsewhere: list[Finding] = []
                for found in result.findings:
                    if found.cve_id.upper() == breakdown.cve_id.upper():
                        about_item.append(found)
                    else:
                        elsewhere.append(found)
                set_aside_cve_ids = _set_aside_cve_ids(elsewhere)
                if elsewhere:
                    set_aside.append(_set_aside_statement(breakdown.cve_id, elsewhere))

                citations = [(found.chunk_id, str(found.source_url)) for found in about_item]
                researched.append(
                    ResearchedItem(
                        cve_id=breakdown.cve_id,
                        hostnames=_hostnames_for(scored, breakdown.cve_id),
                        pair_id=f"{breakdown.cve_id}@{breakdown.hostname}",
                        # An item with no surviving citation carries no claim
                        # either. Keeping the prose would present an abstention
                        # as though it were reasoning about the vulnerability,
                        # which is the cite-or-abstain violation M3 caught.
                        claim=_claim_for(result, about_item, elsewhere),
                        citations=citations,
                        risk_score=round(breakdown.composite, 4),
                        exposure=str(breakdown.exposure),
                        business_tier=str(breakdown.business_tier),
                        in_kev=breakdown.in_kev,
                        epss_probability=breakdown.epss_probability,
                        cvss_base_score=breakdown.cvss_base_score,
                        unevidenced=not citations,
                        # Carried on the item rather than left implicit in
                        # the gap statement. The brief has to distinguish an
                        # item nothing came back for from an item whose
                        # evidence came back about something else, and those
                        # are owed different sentences; recovering the
                        # difference by parsing the gap prose would be reading
                        # a sentence to get back a fact the graph had in hand
                        # when it wrote it.
                        set_aside_cve_ids=set_aside_cve_ids,
                    )
                )
                if run is not None:
                    run.ledger.complete(breakdown.cve_id)

            update: dict[str, Any] = {"researched": researched}
            if set_aside:
                update["gaps"] = set_aside
            return update

        return _guarded(RESEARCHER, work)

    def _analyst(self, state: TriageState) -> dict[str, Any]:
        """Frame each evidenced item as a business consequence, one call per team.

        **Per owning team, not per CVE**, and that is a correctness fix rather
        than a refinement. The planner splits one CVE into one work item per
        team that owns affected hosts, because engineer-hours are not
        transferable between teams. A single assessment per CVE was then
        reused across every one of those splits, so the sentence written about
        the worst-affected host was printed against hosts in other teams'
        slices — in one live run, telling the team that owns an air-gapped OT
        historian that their box stops customer checkout.

        The split is recomputed here from the findings rather than read from
        the plan, because the plan does not exist yet; it uses the same rule
        the planner uses, and there is a test asserting the two agree.
        """

        def work() -> dict[str, Any]:
            correlation = state.get("correlation")
            if correlation is None:
                return {}

            findings = correlation.result.findings
            run = current_run()
            assessments: list[BusinessAssessment] = []
            for item in state.get("researched", []):
                if item["unevidenced"]:
                    # Framing the business consequence of a claim nothing
                    # supports would smuggle an uncited claim into the brief
                    # through the side door.
                    continue
                for team, hostnames in _hosts_by_team(item, findings):
                    if run is not None:
                        run.ledger.check(partial={**state, "assessments": assessments})
                    assessment = self.deps.analyst.assess(
                        item,
                        findings=findings,
                        hostnames=hostnames,
                        owner_team=team,
                    )
                    if assessment is not None:
                        assessments.append(assessment)
            return {"assessments": assessments}

        return _guarded(ANALYST, work)

    def _planner(self, state: TriageState) -> dict[str, Any]:
        """Sequence the evidenced work into concrete maintenance windows."""

        def work() -> dict[str, Any]:
            correlation = state.get("correlation")
            evidenced = [item for item in state.get("researched", []) if not item["unevidenced"]]
            findings: Sequence[CorrelatedFinding] = (
                () if correlation is None else correlation.result.findings
            )

            reviews = state.get("reviews", [])
            objections = (
                [objection.detail for objection in reviews[-1].objections] if reviews else []
            )
            plan = self.deps.planner.plan(evidenced, findings, objections=objections)

            update: dict[str, Any] = {"plan": plan}
            if plan.discarded:
                # The planner refusing part of a model's reply is not an
                # internal detail. It changed what the reader is looking at —
                # the sequence in front of them is not the one that was
                # proposed — and a brief that hides that is a brief presenting
                # a fallback as a decision.
                update["gaps"] = [
                    f"The planner refused part of the proposed sequence: {reason}"
                    for reason in plan.discarded
                ]
            if plan.unscheduled:
                update.setdefault("gaps", [])
                update["gaps"] = [
                    *update["gaps"],
                    *(
                        f"{entry.item.cve_id} on {', '.join(entry.item.hostnames)} "
                        f"({entry.item.owner_team}) was not scheduled: {entry.reason}"
                        for entry in plan.unscheduled
                    ),
                ]
            return update

        return _guarded(PLANNER, work)

    def _critic(self, state: TriageState) -> dict[str, Any]:
        """Review the plan, and count this pass."""

        def work() -> dict[str, Any]:
            plan = state.get("plan")
            correlation = state.get("correlation")
            evidenced = [item for item in state.get("researched", []) if not item["unevidenced"]]

            if plan is None or not evidenced:
                # Nothing was planned, so there is nothing to review. Spending
                # a model call to be told so would be theatre; saying it in the
                # state is not.
                return {
                    "gaps": [
                        "No plan reached the critic, because no item carried evidence to "
                        "schedule. Nothing has been reviewed."
                    ]
                }

            findings = () if correlation is None else correlation.result.findings
            expected = build_work_items(evidenced, findings, self.deps.settings)
            verdict = self.deps.critic.review(plan, evidenced, expected)

            revisions = state.get("revisions", 0)
            sending_back = (
                verdict.verdict is Verdict.REVISE
                and revisions < self.deps.settings.critic_max_revisions
            )
            capped = (
                verdict.verdict is Verdict.REVISE
                and revisions >= self.deps.settings.critic_max_revisions
            )

            update: dict[str, Any] = {
                "reviews": [verdict],
                # Counted here, not in the router. A router that both decides
                # and counts is one refactor away from an unbounded loop.
                "revisions": revisions + 1 if sending_back else revisions,
                "escalated": capped,
            }
            if capped:
                update["gaps"] = [
                    f"The critic's objections were not resolved after "
                    f"{self.deps.settings.critic_max_revisions} revision(s), so the run "
                    f"escalated rather than looping. The plan below is the last one the "
                    f"planner produced and the objections against it are still open: "
                    + "; ".join(objection.detail for objection in verdict.objections)
                ]
            return update

        # See `_guarded`: a critic that raises must not leave the run circling
        # between the planner and a review that never arrives.
        return _guarded(CRITIC, work, on_failure={"escalated": True})

    def _brief(self, state: TriageState) -> dict[str, Any]:
        """Assemble the stakeholder brief. What the reviewer is shown at the gate."""

        def work() -> dict[str, Any]:
            return {"brief": self.deps.supervisor.assemble(state)}

        return _guarded(BRIEF, work)

    def _gate(self, state: TriageState) -> dict[str, Any]:
        """Stop, and put the whole answer in front of a person.

        The node is short because the interesting part is where it sits, not
        what it does. It assembles what the reviewer needs, suspends the run,
        and — whenever the run is picked up again — turns the payload it was
        resumed with into a decision, applying an edit through the same
        deterministic packer the planner used.

        It runs twice per decided run: once up to the suspension, and once from
        the top when the run resumes. Everything above the interrupt is
        therefore required to be free of side effects, and is: assembling a
        request out of state is a pure function of that state.
        """

        def work() -> dict[str, Any]:
            run = current_run()
            request = build_approval_request(
                state,
                spend=run.ledger.snapshot() if run is not None else None,
            )

            # Annotated and closed before the interrupt rather than around it.
            # A span held open across a suspension would be marked failed by
            # the exception that suspends the run, and every gate in the trace
            # history would read as an error.
            with span("node.approval_gate", kind=SpanKind.NODE) as node:
                node.annotate(
                    items=len(request.recommendations),
                    scheduled=len(request.scheduled),
                    unresolved=len(request.unresolved),
                    escalated=request.escalated,
                    effort_hours=request.effort_hours,
                )

            resolution = ApprovalDecision.from_payload(interrupt(request.as_payload()))

            with span("node.approval_gate.resolved", kind=SpanKind.NODE) as resolved:
                resolved.annotate(decision=str(resolution.decision), reason=resolution.reason)
                update = self._resolve(state, resolution, request)
                diff = update.get("edit_diff")
                resolved.annotate(changes=0 if diff is None else len(diff.changes))
                if resolution.decision is Decision.REJECTED:
                    resolved.warn(f"rejected: {resolution.reason}")
                return update

        # A gate that failed leaves no approval behind it, and `_after_gate`
        # reads a missing approval as a refusal. That is the safe direction:
        # the cost of an unreadable decision is a run that drafted nothing and
        # says why, and the cost of the other direction is a ticket nobody
        # agreed to.
        return _guarded(GATE, work, on_failure={"approval": None, "approved_plan": None})

    def _resolve(
        self,
        state: TriageState,
        resolution: ApprovalDecision,
        request: ApprovalRequest,
    ) -> dict[str, Any]:
        """Turn one human resolution into the state the rest of the run reads.

        The request is written into the state here as well as handed out
        through the interrupt. It is what the person was looking at when they
        decided, and a finished run that no longer says what was put in front
        of the reviewer has lost the more interesting half of the record.
        """
        update: dict[str, Any] = {
            "approval": resolution,
            "awaiting_approval": False,
            "approval_request": request,
        }

        if resolution.decision is Decision.REJECTED:
            update["gaps"] = [
                f"The plan was rejected at the approval gate and nothing was drafted. "
                f"The reviewer's reason: “{resolution.reason}”. Everything this "
                f"run identified and assessed still stands — a rejected plan is a rejected "
                f"*plan*, and not a finding that the estate is fine."
            ]
            return update

        plan = state.get("plan")
        if plan is None:
            update["approved_plan"] = None
            update["gaps"] = [
                "The approval gate was resolved for a run that produced no plan, so there "
                "is nothing to draft."
            ]
            return update

        if resolution.decision is Decision.EDITED and resolution.edit is not None:
            # The same function the interface previews with, so the schedule
            # the reviewer was looking at when they pressed the button is the
            # schedule this commits.
            edited = edited_plan(state, resolution.edit, settings=self.deps.settings)
            update["approved_plan"] = edited
            update["edit_diff"] = diff_plans(plan, edited)
            return update

        update["approved_plan"] = plan
        update["edit_diff"] = PlanDiff()
        return update

    def _ticket_draft(self, state: TriageState) -> dict[str, Any]:
        """Write the approved work out as tickets, to a local file and nowhere else."""

        def work() -> dict[str, Any]:
            resolution = state.get("approval")
            plan = state.get("approved_plan")
            if resolution is None or plan is None:
                # Unreachable through the graph — the router refuses this state
                # — and checked anyway. The property being defended is the one
                # the milestone is about, and one mechanism guarding it is one
                # refactor away from none.
                msg = (
                    "the ticket-draft node was reached with no approved plan behind it. "
                    "Nothing is drafted without a human resolution."
                )
                raise UnapprovedDraftError(msg)

            diff = state.get("edit_diff")
            draft = write_draft(
                plan,
                request=state.get("request", ""),
                decision=resolution,
                settings=self.deps.settings,
                researched=state.get("researched", []),
                assessments=state.get("assessments", []),
                changes=() if diff is None else tuple(c.detail for c in diff.changes),
                gaps=state.get("gaps", []),
                run_id=state.get("run_id", ""),
            )
            return {"ticket_draft": draft}

        return _guarded(TICKET, work)

    # -- driving it --------------------------------------------------------

    def run(
        self,
        request: str,
        *,
        budget: RunBudget | None = None,
        trace_name: str = "triage",
    ) -> tuple[TriageState, RunMetrics]:
        """Answer one request, up to the point where a person has to decide.

        **This method does not finish the run, and cannot.** It returns when
        the graph suspends at the approval gate, with ``awaiting_approval`` set
        and ``approval_request`` carrying everything the reviewer needs. Pass
        that state and their decision to :meth:`resume` to go further. There is
        no argument here that skips the gate, because a caller that could skip
        it is the gate not existing.

        Args:
            request: The analyst's question, verbatim.
            budget: Override the configured run budget. The evaluation harness
                passes a small one to force a breach on purpose.
            trace_name: Trace name, so an eval run is distinguishable from a
                real one in the trace history.

        Returns:
            The state at the gate and this run's metrics. A budget breach does
            not raise out of here: the partial state comes back with a gap
            statement naming everything that was never assessed, because a run
            that returns nothing has thrown away work it already paid for. A
            breached run never reaches the gate and never drafts anything.
        """
        session_id = uuid.uuid4().hex
        run_id = uuid.uuid4().hex
        thread_id = uuid.uuid4().hex

        with run_trace(
            trace_name,
            settings=self.deps.settings,
            budget=budget,
            session_id=session_id,
            trace_id=run_id,
        ) as trace:
            start = initial_state(
                request,
                run_id=run_id,
                session_id=session_id,
                thread_id=thread_id,
            )
            try:
                raw = self._compiled.invoke(start, config=_thread(thread_id))
            except BudgetExceeded as breach:
                partial = breach.partial if isinstance(breach.partial, dict) else {}
                final: TriageState = {**start, **partial}
                final["gaps"] = [*final.get("gaps", []), breach.gap_statement]
                final["not_assessed"] = list(breach.not_assessed)
                final["brief"] = self.deps.supervisor.assemble(final)
            else:
                final = _settle(raw, start)

            final["state_version"] = STATE_VERSION
            return final, aggregate(trace.records)

    def resume(
        self,
        state: TriageState,
        decision: ApprovalDecision,
        *,
        budget: RunBudget | None = None,
        trace_name: str = "triage-decision",
    ) -> tuple[TriageState, RunMetrics]:
        """Carry a suspended run past its gate with a human resolution.

        Args:
            state: The state :meth:`run` returned. Its ``thread_id`` is what
                identifies the suspended run to the checkpointer, which is why
                the caller hands the state back rather than an opaque handle.
            decision: What the person decided. An approval or an edit drafts
                tickets; a rejection does not.
            budget: Override the budget for the continuation. Nothing here
                calls a model, so the default is generous by a wide margin.
            trace_name: The continuation reopens the *same* trace by
                identifier and updates its name, so this is what a decided run
                is called in the trace history. That rename is the marker: a
                trace still called ``triage`` is one nobody has answered.

        Returns:
            The finished state and the continuation's metrics. The brief is
            re-assembled so that the artefact records what was decided, and the
            decision is written to the run's trace as scores.

        Raises:
            ValueError: The state names no suspended run, or names one this
                graph object never started. The checkpointer is in memory, so
                a run can only be resumed by the object that started it — a
                second process is a different graph with an empty checkpointer,
                and pretending otherwise would resume a run that does not
                exist.
        """
        thread_id = state.get("thread_id", "")
        if not thread_id:
            msg = (
                "this state carries no thread identifier, so there is no suspended run "
                "to resume. Only a state returned by `run` can be resumed."
            )
            raise ValueError(msg)

        config = _thread(thread_id)
        if not self._compiled.get_state(config).next:
            msg = (
                f"no run is suspended on thread {thread_id}. Either it was already "
                f"decided, or it was started by a different graph object — the "
                f"checkpointer lives in this process and does not outlive it."
            )
            raise ValueError(msg)

        with run_trace(
            trace_name,
            settings=self.deps.settings,
            budget=budget,
            session_id=state.get("session_id") or uuid.uuid4().hex,
            trace_id=state.get("run_id") or uuid.uuid4().hex,
        ) as trace:
            raw = self._compiled.invoke(Command(resume=decision.as_payload()), config=config)
            final = _settle(raw, state)
            final["state_version"] = STATE_VERSION
            # Re-assembled after the decision, not before, so the brief on
            # record says what was decided. Deterministic and model-free — see
            # `Supervisor.assemble` — so this costs nothing and cannot drift.
            final["brief"] = self.deps.supervisor.assemble(final)

            resolution = final.get("approval")
            if resolution is not None:
                score_decision(
                    trace,
                    resolution,
                    final.get("edit_diff"),
                    settings=self.deps.settings,
                )
            return final, aggregate(trace.records)


def _thread(thread_id: str) -> RunnableConfig:
    """The config that names one checkpointed run."""
    return {"configurable": {"thread_id": thread_id}}


def _settle(raw: dict[str, Any], previous: TriageState) -> TriageState:
    """Read what came back from an invocation, suspended or finished.

    LangGraph reports a suspension by putting an ``__interrupt__`` key beside
    the state rather than by raising, so the two cases differ by one key. It is
    lifted out into ``awaiting_approval`` and a typed
    :class:`~bulwark.agents.approval.ApprovalRequest` here, once, so that
    nothing downstream has to know the framework's spelling — and so that a
    caller cannot mistake a suspended run for a finished one, which is the
    mistake that would end with an unapproved plan being treated as a result.
    """
    interrupts = raw.get("__interrupt__") or ()
    final: TriageState = {**previous, **{k: v for k, v in raw.items() if k != "__interrupt__"}}  # type: ignore[typeddict-item]

    if interrupts:
        final["awaiting_approval"] = True
        final["approval_request"] = ApprovalRequest.from_payload(interrupts[0].value)
    else:
        final["awaiting_approval"] = False
    return final


def _after_gate(state: TriageState) -> str:
    """To the draft on an approval or an edit, and nowhere on anything else.

    Reads the decision and never writes one, the same discipline
    :func:`_after_critic` follows. Every path that is not an explicit human yes
    — a rejection, a decision that could not be read, a gate that failed —
    lands on the same branch, because there is only one way to draft a ticket
    and everything else is not it.
    """
    resolution = state.get("approval")
    if resolution is None or not resolution.decision.drafts:
        return END
    if state.get("approved_plan") is None:
        return END
    return TICKET


def _after_critic(state: TriageState) -> str:
    """Back to the planner while revisions remain, onward otherwise.

    The router reads the counter and never writes it. Both halves of that
    sentence matter: reading it is how the loop terminates, and not writing it
    is why the termination cannot be broken by a change to this function.
    """
    reviews = state.get("reviews", [])
    if not reviews:
        return BRIEF
    if reviews[-1].verdict is Verdict.APPROVE:
        return BRIEF
    if state.get("escalated"):
        return BRIEF
    return PLANNER


def _question_for(finding: CorrelatedFinding) -> str:
    """The question the researcher is asked about one ranked pair.

    Names the product as well as the identifier. The identifier arm of
    retrieval will find the record either way, but the prose arms need
    something to match on, and a question that is only a CVE number retrieves
    nothing from a vendor advisory that describes the flaw without numbering it.
    """
    return (
        f"What is known about {finding.cve.cve_id} affecting "
        f"{finding.service.cpe_product} {finding.service.version}, and what does the "
        f"published advisory say about its severity and remediation?"
    )


def _set_aside_cve_ids(elsewhere: Sequence[Finding]) -> list[str]:
    """The CVEs a research call returned evidence about instead of the item's own."""
    return sorted({found.cve_id for found in elsewhere})


def _set_aside_statement(cve_id: str, elsewhere: Sequence[Finding]) -> str:
    """Say which findings were not filed under an item, and why.

    Set aside rather than dropped silently: the finding survived validation and
    is real evidence about something, and an item that comes out unevidenced
    with no explanation reads as nothing having been published about it.
    """
    about = ", ".join(_set_aside_cve_ids(elsewhere))
    cited = ", ".join(found.chunk_id for found in elsewhere)
    return (
        f"Research into {cve_id} returned evidence about {about} instead ({cited}). It was "
        f"set aside rather than cited for {cve_id}: an advisory about a neighbouring "
        f"vulnerability is not evidence about this one."
    )


def _claim_for(
    result: ResearchResult,
    about_item: Sequence[Finding],
    elsewhere: Sequence[Finding],
) -> str:
    """The prose an item carries, from findings that are about it and nothing else.

    The model's answer is kept only when every finding it wrote was about the
    item. Otherwise the answer may be describing the evidence that was set
    aside — the free-text field beside a checked one is where a discarded claim
    walks back in, as M2 found — so the item speaks only through its own
    findings, each of which was checked against the chunk it cites.
    """
    if not about_item:
        return ""
    if not elsewhere:
        return result.answer
    return " ".join(found.claim for found in about_item)


def _hostnames_for(
    scored: Sequence[tuple[CorrelatedFinding, RiskBreakdown]],
    cve_id: str,
) -> list[str]:
    """Every host this CVE was identified on, in ranking order."""
    return list(
        dict.fromkeys(breakdown.hostname for _, breakdown in scored if breakdown.cve_id == cve_id)
    )


def build_graph(deps: TriageDependencies) -> TriageGraph:
    """Build the graph from its dependencies."""
    return TriageGraph(deps)
