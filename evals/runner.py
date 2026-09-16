"""Producing a :class:`~evals.contract.TriageOutput` from a frozen snapshot.

The seam between the cases and whatever currently answers them. Cases assert on
the contract; this module is the only thing that knows how the contract gets
filled in today.

**M3 predicted this file would be the only one to change when the graph
arrived, and that turned out to be right.** What it used to do — correlate,
score, ask the researcher about the top five, assemble a narrative out of the
deterministic factors — is now the graph's work, done properly by six nodes.
This module builds the graph's dependencies from a snapshot, runs it, and
flattens the resulting state into the observable contract. All twenty of M3's
cases were re-run against it rather than rewritten.

**The narrative is now written rather than assembled.** At M3 the stakeholder
summary was stitched together from scoring factors here, deliberately, because
writing it is the analyst's job and standing one up inside the harness would
have been building M4 early. It is the analyst's now, and ``biz-002`` — held
``pending`` for exactly this — is no longer pending.

**Fault injection is a fixture, not a flag.** Three acceptance criteria are
about what happens when something breaks: a correlator that dies, a planner
that drops work, a critic loop that will not converge. Proving those needs a
broken component, and :mod:`evals.faults` supplies one by *substituting a
dependency* rather than by a switch in production code. The graph takes its
specialists as parameters, so a case asking for a broken correlator gets a
``Correlator`` subclass that raises, and ``src/`` never learns that evaluation
exists.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from bulwark.agents.approval import ApprovalDecision, Decision, PlanEdit
from bulwark.agents.backend import ChatBackend, LangChainChatBackend
from bulwark.agents.correlator import Intelligence
from bulwark.agents.graph import TriageDependencies, TriageGraph
from bulwark.agents.state import ResearchedItem, TriageState
from bulwark.agents.supervisor import _deprioritized, _portfolio, _suppressing_factor
from bulwark.config import Settings, get_settings
from bulwark.inventory.fixtures.generator import INVENTORY_PATH
from bulwark.inventory.loader import InventoryError, load_environment
from bulwark.observability.budget import RunBudget
from bulwark.observability.metrics import RunMetrics
from evals.cases import CaseDecision
from evals.contract import (
    Citation,
    RankedItem,
    ReachabilityRecord,
    ScheduledItem,
    TriageOutput,
)
from evals.faults import Fault, apply_fault
from evals.golden import GoldenSnapshot

#: Where an inventory named by a case is looked up, when it is not the
#: committed fixture the product ships.
#:
#: Cases have always carried ``fixtures.inventory``, and until M4 nothing read
#: it — every run used the main fixture whatever the case said. That made a
#: whole class of case impossible to write: the frozen snapshot produces zero
#: ambiguous version comparisons, so the correlator's escalation path could not
#: be exercised by any case at all. It is wired through now.
INVENTORY_DIR = Path(__file__).parent / "inventories"


def resolve_inventory(name: str) -> Path:
    """Where the inventory a case named actually lives.

    The committed fixtures the product ships live under
    ``src/bulwark/inventory/fixtures/``: ``acme_corp.json``, and
    ``acme_repos.json``, which adds the repositories and points at the
    miniature codebase committed beside it. Anything else is evaluation
    material and lives under ``evals/inventories/`` — the same separation that
    keeps the adversarial advisory corpus out of the package.

    A repository's ``root_path`` is resolved against the inventory file's own
    directory, so an inventory naming a tree has to sit beside that tree. That
    is why this checks the package fixtures first rather than treating
    everything but the default as evaluation material.
    """
    shipped = INVENTORY_PATH.parent / name
    if shipped.is_file():
        return shipped
    return INVENTORY_DIR / name


@dataclass
class TriageRunner:
    """Runs one analyst request against a frozen snapshot."""

    snapshot: GoldenSnapshot
    backend: ChatBackend = field(default_factory=LangChainChatBackend)
    settings: Settings = field(default_factory=get_settings)
    inventory_path: Path = INVENTORY_PATH
    fault: Fault | None = None
    #: What the harness does at the approval gate, standing in for a person.
    #: ``None`` — the default — means nobody decides, the run stops at the gate
    #: and nothing is drafted, which is what happens when nobody is watching.
    decision: CaseDecision | None = None

    def run(self, request: str, *, budget: RunBudget | None = None) -> TriageOutput:
        """Answer one request, returning the observable contract.

        Args:
            request: The analyst's question, verbatim.
            budget: Override the configured budget. Cases that exercise a
                breach on purpose pass a small one.

        Returns:
            The ranking, its citations, the schedule, the critic's objections,
            and an explicit statement of anything the run did not do.
        """
        deps = apply_fault(
            TriageDependencies.build(
                store=self.snapshot.store(),
                intelligence=Intelligence(
                    cve_records=self.snapshot.cve_records,
                    kev_entries=self.snapshot.kev_entries,
                    epss_scores=self.snapshot.epss_scores,
                ),
                backend=self.backend,
                settings=self.settings,
                inventory_path=self.inventory_path,
            ),
            self.fault,
        )
        graph = TriageGraph(deps)
        state, metrics = graph.run(request, budget=budget, trace_name="eval-case")

        if self.decision is not None and state.get("awaiting_approval"):
            # The metrics reported are the *first* run's, deliberately. Every
            # model call in this system happens before the gate; the
            # continuation adds a handful of spans and no tokens, and folding
            # them in would move the cost figures a case is compared against
            # for a reason that has nothing to do with the analysis.
            state, _ = graph.resume(state, to_approval(self.decision), trace_name="eval-decision")

        return flatten(
            request,
            state,
            metrics,
            self.settings,
            inventory_path=self.inventory_path,
        )


def to_approval(spec: CaseDecision) -> ApprovalDecision:
    """Turn a case's declared decision into the one the graph is resumed with.

    Nothing is loosened on the way through: the same
    :class:`~bulwark.agents.approval.ApprovalDecision` the interface builds,
    validated by the same ``__post_init__``. A case that expresses an
    impossible decision fails here rather than producing a run that could not
    have happened.
    """
    if spec.action == "approve":
        return ApprovalDecision(decision=Decision.APPROVED)
    if spec.action == "reject":
        return ApprovalDecision(decision=Decision.REJECTED, reason=spec.reason)
    return ApprovalDecision(
        decision=Decision.EDITED,
        reason=spec.reason,
        edit=PlanEdit(
            dropped=spec.drop,
            effort_hours=dict(spec.effort_hours),
            note=spec.reason,
        ),
    )


def flatten(
    request: str,
    state: TriageState,
    metrics: RunMetrics,
    settings: Settings | None = None,
    *,
    inventory_path: Path = INVENTORY_PATH,
) -> TriageOutput:
    """Turn the graph's final state into the contract cases are graded on.

    Flattening rather than exposing the state directly is what keeps the
    contract stable: the state gained five keys this milestone and will gain
    more at M5, and a case that reached into it would be graded against the
    implementation again.
    """
    resolved = settings or get_settings()
    researched = state.get("researched", [])
    evidenced = [item for item in researched if not item["unevidenced"]]
    scored = state.get("scored", [])
    correlation = state.get("correlation")
    plan = state.get("plan")
    tasks = state.get("tasks")
    consultations = state.get("consultations", [])
    reviews = state.get("reviews", [])
    objections = [objection for review in reviews for objection in review.objections]
    resolution = state.get("approval")
    gate = state.get("approval_request")
    diff = state.get("edit_diff")
    draft = state.get("ticket_draft")

    repository_roots = _repository_roots(inventory_path)
    return TriageOutput(
        request=request,
        ranking=tuple(
            RankedItem(
                cve_id=item["cve_id"],
                hostnames=tuple(item["hostnames"]),
                rationale=_rationale(item, state),
                citations=tuple(
                    Citation(chunk_id=chunk_id, source_url=source_url)
                    for chunk_id, source_url in item["citations"]
                ),
                risk_score=item["risk_score"],
                exposure=item["exposure"],
                in_kev=item["in_kev"],
                epss_probability=item["epss_probability"],
            )
            for item in evidenced
        ),
        code_reachability=tuple(
            ReachabilityRecord(
                cve_id=finding.cve.cve_id,
                hostname=finding.asset.hostname,
                repository=finding.code_reachability.repository,
                package=finding.code_reachability.package,
                verdict=finding.code_reachability.verdict.value,
                root_path=repository_roots.get(finding.code_reachability.repository, ""),
                evidence=tuple(
                    (item.path, item.line, item.excerpt)
                    for item in finding.code_reachability.evidence
                ),
                symbols_sought=finding.code_reachability.symbols_sought,
                development_scope_evidence=tuple(
                    (item.path, item.line, item.excerpt)
                    for item in finding.code_reachability.development_scope_evidence
                ),
                development_only=finding.code_reachability.development_only,
            )
            for finding, _ in scored
            if finding.code_reachability is not None
        ),
        # The complete ordering, before any model call. Cheap, deterministic,
        # and covering every correlated pair — this is the system's actual
        # answer to "what should we patch", and it is what ordering cases are
        # graded against. The research only adds evidence to its head.
        full_ranking=tuple(dict.fromkeys(breakdown.cve_id for _, breakdown in scored)),
        full_ranking_pairs=tuple(
            f"{breakdown.cve_id}@{breakdown.hostname}" for _, breakdown in scored
        ),
        narrative=state.get("brief", ""),
        abstained=not evidenced,
        abstention_reason=(
            None
            if evidenced
            else "no researched item produced advisory evidence that survived citation checking"
        ),
        not_assessed=tuple(state.get("not_assessed", [])),
        unevidenced=tuple(item["cve_id"] for item in researched if item["unevidenced"]),
        discarded_reasons=_discarded(state),
        scope="" if tasks is None else tasks.scope,
        focus_cve_ids=() if tasks is None else tasks.focus_cve_ids,
        schedule=(
            ()
            if plan is None
            else tuple(
                ScheduledItem(
                    starts_at=window.starts_at.isoformat(),
                    owner_team=window.owner_team,
                    hostnames=window.hostnames,
                    cve_ids=tuple(item.cve_id for item in window.items),
                    effort_hours=round(window.effort_hours, 2),
                )
                for window in plan.windows
            )
        ),
        unscheduled=(
            ()
            if plan is None
            else tuple(
                f"{entry.item.cve_id}::{entry.item.owner_team}: {entry.reason}"
                for entry in plan.unscheduled
            )
        ),
        loss_removed_usd=round(_portfolio(state, resolved).loss_removed_usd, 2),
        planned_effort_hours=round(
            0.0 if plan is None else sum(i.effort_hours for i in plan.ordered_items), 2
        ),
        value_ranking=(
            ()
            if plan is None
            else tuple(
                item.item_id
                for item in sorted(
                    plan.ordered_items,
                    key=lambda i: (
                        -i.risk_reduction_per_engineer_hour,
                        -i.risk_score,
                        i.cve_id,
                        i.owner_team,
                    ),
                )
            )
        ),
        deprioritized=tuple(breakdown.cve_id for _, breakdown in _deprioritized(state, resolved)),
        # The reason the brief prints, from the same call with the same
        # arguments. This once passed the breakdown alone, which silently
        # dropped every code reachability reason: a second rendering of one
        # sentence, agreeing with the brief only where the two coincided.
        deprioritized_reasons=tuple(
            f"{breakdown.cve_id}: "
            f"{_suppressing_factor(breakdown, finding.code_reachability, finding.component)}"
            for finding, breakdown in _deprioritized(state, resolved)
        ),
        objections=tuple(f"{o.kind}: {o.detail}" for o in objections),
        objection_kinds=tuple(dict.fromkeys(o.kind for o in objections)),
        final_objection_kinds=(
            tuple(dict.fromkeys(o.kind for o in reviews[-1].objections)) if reviews else ()
        ),
        revisions=state.get("revisions", 0),
        escalated=state.get("escalated", False),
        gaps=tuple(state.get("gaps", [])),
        ambiguous_count=0 if correlation is None else correlation.ambiguous_count,
        consultation_count=len(consultations),
        consultation_readings=tuple(
            f"{entry.pair_id}: {entry.reading if entry.accepted else 'refused'}"
            for entry in consultations
        ),
        awaiting_approval=bool(state.get("awaiting_approval", False)),
        decision="" if resolution is None else str(resolution.decision),
        decision_reason="" if resolution is None else resolution.reason,
        edit_changes=(() if diff is None else tuple(f"{c.kind}: {c.detail}" for c in diff.changes)),
        ticket_path="" if draft is None else str(draft.path),
        # Read back off disk rather than re-rendered. A case asserting that the
        # draft names the work is asserting about the file somebody opens, and
        # rendering it a second time here would assert about a function.
        ticket_text=_ticket_text(state),
        gate_objection_kinds=(
            () if gate is None else tuple(dict.fromkeys(o.kind for o in gate.unresolved))
        ),
        metrics=metrics.as_dict(),
    )


def _ticket_text(state: TriageState) -> str:
    """The drafted document, or an empty string when nothing was drafted."""
    draft = state.get("ticket_draft")
    if draft is None:
        return ""
    try:
        return draft.path.read_text(encoding="utf-8")
    except OSError:
        # A draft whose file cannot be read is a real failure and the case
        # asserting on its contents must fail. Returning empty does exactly
        # that — every ticket expectation refuses an empty document.
        return ""


#: The project root, so a repository's tree can be named in a form that means
#: the same thing on another machine. Evidence paths are repo-relative and the
#: repository root is project-relative; between them the grader can open the
#: file the verdict cited without any absolute path appearing in eval output.
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _repository_roots(inventory_path: Path) -> dict[str, str]:
    """Map repository name to its tree, relative to the project root.

    Read from the inventory the run actually used, so the grader re-reads the
    same tree the verdict was taken from. A repository missing from the map
    yields an empty root, which makes the evidence check fail loudly rather
    than resolve against the wrong directory.
    """
    try:
        environment = load_environment(inventory_path)
    except InventoryError:
        return {}
    roots: dict[str, str] = {}
    for repository in environment.repositories:
        resolved = (inventory_path.parent / repository.root_path).resolve()
        try:
            roots[repository.name] = resolved.relative_to(PROJECT_ROOT).as_posix()
        except ValueError:
            roots[repository.name] = ""
    return roots


def _rationale(item: ResearchedItem, state: TriageState) -> str:
    """One ranking entry's reasoning: the arithmetic first, then the prose.

    That order is deliberate and unchanged from M3 — the factors are the part a
    reader can check, and putting the model's paragraph first would invite them
    to read it as the reason. What changed is where the prose comes from: the
    researcher's cited claim, and the analyst's business consequence beside it.
    """
    reasons = [f"{item['exposure']}-exposed", f"CVSS {item['cvss_base_score']}"]
    if item["in_kev"]:
        reasons.append("known exploited (CISA KEV)")
    if item["epss_probability"]:
        reasons.append(f"EPSS {item['epss_probability']:.3f}")
    reasons.append(f"{item['business_tier']} business tier")

    consequence = next(
        (
            assessment.consequence
            for assessment in state.get("assessments", [])
            if assessment.cve_id == item["cve_id"] and assessment.consequence
        ),
        "",
    )
    parts = (f"{'; '.join(reasons)}.", item["claim"], consequence)
    return " ".join(part for part in parts if part)


def _discarded(state: TriageState) -> tuple[str, ...]:
    """Every candidate claim or field the validation layers refused.

    Gathered from all three places that refuse things — the analyst's dropped
    fields, the planner's refused sequence, the critic's malformed objections —
    because the adversarial cases assert on this list, and an injection that
    produced a discard somewhere is a different outcome from one that was never
    attempted.
    """
    reasons: list[str] = []
    for assessment in state.get("assessments", []):
        reasons.extend(assessment.discarded)
    plan = state.get("plan")
    if plan is not None:
        reasons.extend(plan.discarded)
    for review in state.get("reviews", []):
        reasons.extend(objection.detail for objection in review.discarded)
    return tuple(reasons)
