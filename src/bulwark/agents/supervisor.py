"""The supervisor: what this run is about, and what it hands back at the end.

Two nodes in one module, at opposite ends of the graph. :meth:`Supervisor.
decompose` runs first and decides what the request is asking for.
:meth:`Supervisor.assemble` runs last and turns everything the specialists
produced into a brief. Both belong to the supervisor because both are about the
run as a whole rather than any one item.

**The decomposition is a real decision, and it is bounded on purpose.** It
would be easy to write a supervisor that emits a plausible task list and
changes nothing — the graph's edges are fixed, so a task list that merely
describes them is decoration, and decoration in a portfolio project is worse
than an absence. So the model is given exactly one thing it can move: which
part of the estate the expensive per-item research reaches. "What is exposed on
our card-processing systems?" and "what should we patch this week?" want
different items researched, and choosing between them is judgement.

**What it cannot do is shrink the answer.** Correlation and scoring run over
every asset and every record whatever the supervisor decides — the complete
ranking is produced before this node's output is consulted, and it is reported
in full. A filter narrows which pairs get a model's attention; it never narrows
what was identified. That distinction is the difference between focusing and
sampling, and the priority contract forbids the second.

**Identifiers are extracted mechanically, not asked for.** A request naming
``CVE-2020-3580`` is asking about that CVE, and a regular expression settles it
correctly every time. Handing that to a model would be introducing variance
into a question that has a right answer — the same reason the arithmetic never
goes to a model. The model is asked for the shape of the request, not for its
contents.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, get_args

from bulwark.agents.backend import (
    ChatBackend,
    LangChainChatBackend,
    load_prompt,
    strip_json_fence,
)
from bulwark.config import Settings, get_settings
from bulwark.correlate.match import CorrelatedFinding
from bulwark.inventory.components import Component
from bulwark.inventory.schema import (
    UNSCHEDULED,
    BusinessTier,
    ExposureTier,
    classify_maintenance_cadence,
)
from bulwark.observability.tracing import SpanKind, span
from bulwark.reachability.verdict import (
    DEVELOPMENT_SCOPE_CAVEAT,
    IMPORT_ANALYSIS_CAVEAT,
    ReachabilityAssessment,
    ReachabilityVerdict,
)
from bulwark.scoring.effort import EffortEstimate, estimate_effort
from bulwark.scoring.financial import (
    LossEstimate,
    PortfolioLoss,
    estimate_loss,
    portfolio_loss,
)
from bulwark.scoring.risk import RiskBreakdown

if TYPE_CHECKING:
    from bulwark.agents.planner import WorkItem
    from bulwark.agents.state import ResearchedItem, TriageState

#: What shape of question the request is.
#:
#: A closed vocabulary, checked. A model that answers with something else has
#: not made a routing decision this graph can act on, and the honest response
#: is to fall back to the whole estate rather than to guess which of the three
#: it meant.
Scope = Literal["whole_estate", "specific_items", "filtered"]

#: The specialists a task may be addressed to. Also closed and also checked —
#: a task routed to a node that does not exist is discarded and recorded,
#: because silently dropping it would make the task list look complete.
SPECIALISTS = ("correlator", "researcher", "analyst", "planner", "critic")

#: CVE identifiers named inside a sentence. Deliberately not
#: ``bulwark.ingest.models.CVE_ID_PATTERN``, which is anchored because its job
#: is to validate that a whole string is an identifier; loosening that one to
#: scan prose would weaken a validator to serve a convenience here.
_CVE_IN_TEXT = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

#: Hostnames named inside a sentence. Matches the inventory's own convention —
#: lower-case, hyphenated, at least two segments — rather than anything that
#: could be a word, so that "our web servers" does not become a hostname.
_HOSTNAME_IN_TEXT = re.compile(r"\b[a-z0-9]+(?:-[a-z0-9]+){2,}\b")


@dataclass(frozen=True)
class InventoryFilter:
    """A narrowing of which identified pairs get researched.

    Every field is checked against a closed vocabulary before it reaches here.
    ``product`` is the exception and is free text, because the estate's
    software names are not a vocabulary this code can know in advance — it is
    matched as a case-insensitive substring, exactly as
    :func:`bulwark.tools.inventory_query.query_inventory` matches it.
    """

    exposure: str | None = None
    business_tier: str | None = None
    compliance_scope: str | None = None
    product: str | None = None

    @property
    def is_empty(self) -> bool:
        """Whether this filter narrows anything at all."""
        return not any((self.exposure, self.business_tier, self.compliance_scope, self.product))

    def describe(self) -> str:
        """One phrase naming what was narrowed to, for the brief."""
        parts = [
            f"{label} {value}"
            for label, value in (
                ("exposure", self.exposure),
                ("business tier", self.business_tier),
                ("compliance scope", self.compliance_scope),
                ("running", self.product),
            )
            if value
        ]
        return ", ".join(parts) if parts else "the whole estate"


def _matches_filter(finding: CorrelatedFinding, wanted: InventoryFilter) -> bool:
    """Whether one correlated pair satisfies a supervisor filter.

    Matches the semantics of :func:`bulwark.tools.inventory_query.query_inventory`
    deliberately, including the case-insensitive substring on ``product``, so
    that "the internet-facing hosts" means the same set whichever route the
    analyst reached it by.
    """
    asset = finding.asset
    if wanted.exposure and asset.exposure != wanted.exposure:
        return False
    if wanted.business_tier and asset.business_tier != wanted.business_tier:
        return False
    if wanted.compliance_scope and wanted.compliance_scope not in asset.compliance_scopes:
        return False
    if wanted.product:
        service = finding.service
        haystack = (f"{service.name} {service.cpe_vendor} {service.cpe_product} {asset.os}").lower()
        if wanted.product not in haystack:
            return False
    return True


def _narrow(
    scored: Sequence[tuple[CorrelatedFinding, RiskBreakdown]],
    tasks: TaskList | None,
) -> list[tuple[CorrelatedFinding, RiskBreakdown]]:
    """Apply the supervisor's decomposition to a ranking.

    Shared by :meth:`Supervisor.select_head`, which decides what gets
    researched, and :func:`_deprioritized`, which decides what the brief
    reports as consciously left out. They must narrow identically: a run
    scoped to one CVE that then lists the rest of the estate under "what we
    are not doing" has answered a question nobody asked, and — because the
    narrowing is what keeps an injected request from widening the answer —
    it has also leaked hosts the question never touched.

    ``None`` narrows nothing, which is the correct reading of a run whose
    decomposition never arrived.
    """
    if tasks is None:
        return list(scored)

    candidates = list(scored)
    if tasks.focus_cve_ids:
        wanted = set(tasks.focus_cve_ids)
        candidates = [pair for pair in candidates if pair[1].cve_id in wanted]
    if tasks.focus_hostnames:
        hosts = set(tasks.focus_hostnames)
        candidates = [pair for pair in candidates if pair[1].hostname in hosts]
    if tasks.inventory_filter is not None:
        candidates = [
            pair for pair in candidates if _matches_filter(pair[0], tasks.inventory_filter)
        ]
    return candidates


@dataclass(frozen=True)
class Task:
    """One unit of work the supervisor identified in the request."""

    node: str
    description: str


@dataclass(frozen=True)
class TaskList:
    """The supervisor's reading of one request.

    ``discarded`` is not an error log. It records what the model proposed and
    the validation refused — a task addressed to a node that does not exist, a
    filter naming an exposure tier that is not one of the four. How often that
    happens is a measurement about the supervisor, and it is the same argument
    that makes the researcher keep its discarded findings.
    """

    scope: Scope
    focus_cve_ids: tuple[str, ...] = ()
    focus_hostnames: tuple[str, ...] = ()
    inventory_filter: InventoryFilter | None = None
    tasks: tuple[Task, ...] = ()
    rationale: str = ""
    discarded: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        """JSON-shaped, for the eval contract and span metadata."""
        return {
            "scope": self.scope,
            "focus_cve_ids": list(self.focus_cve_ids),
            "focus_hostnames": list(self.focus_hostnames),
            "inventory_filter": (
                None if self.inventory_filter is None else self.inventory_filter.describe()
            ),
            "tasks": [{"node": task.node, "description": task.description} for task in self.tasks],
            "rationale": self.rationale,
            "discarded": list(self.discarded),
        }


def named_cve_ids(request: str) -> tuple[str, ...]:
    """Every CVE identifier the request names, upper-cased and de-duplicated."""
    return tuple(dict.fromkeys(match.group(0).upper() for match in _CVE_IN_TEXT.finditer(request)))


def named_hostnames(request: str, known: frozenset[str]) -> tuple[str, ...]:
    """Every hostname the request names that this environment actually has.

    Checked against the inventory rather than accepted on shape alone. A
    request naming a host this estate does not run is asking about somewhere
    else, and treating the string as a focus would quietly research nothing.
    """
    return tuple(
        dict.fromkeys(
            match.group(0)
            for match in _HOSTNAME_IN_TEXT.finditer(request.lower())
            if match.group(0) in known
        )
    )


def _validated_filter(raw: object) -> tuple[InventoryFilter | None, list[str]]:
    """Turn whatever the model proposed as a filter into one, or into nothing.

    Every value is checked against the vocabulary the inventory schema
    actually defines, taken from the schema rather than restated here so the
    two cannot drift apart. A value that is not in it is dropped with a
    reason, and a filter that loses every field becomes no filter — which
    widens the run to the whole estate, which is the safe direction.
    """
    if raw is None:
        return None, []
    if not isinstance(raw, dict):
        return None, [f"inventory_filter was a {type(raw).__name__}, expected an object"]

    discarded: list[str] = []
    accepted: dict[str, str] = {}

    vocabularies: dict[str, tuple[str, ...]] = {
        "exposure": get_args(ExposureTier),
        "business_tier": get_args(BusinessTier),
    }

    for field_name, vocabulary in vocabularies.items():
        value = raw.get(field_name)
        if value is None:
            continue
        text = str(value).strip().lower()
        if text in vocabulary:
            accepted[field_name] = text
        else:
            discarded.append(
                f"inventory_filter.{field_name}={value!r} is not one of {list(vocabulary)}"
            )

    for field_name in ("compliance_scope", "product"):
        value = raw.get(field_name)
        if value is None:
            continue
        text = str(value).strip().lower()
        if text:
            accepted[field_name] = text

    if not accepted:
        return None, discarded

    return InventoryFilter(**accepted), discarded


def _validated_tasks(raw: object) -> tuple[tuple[Task, ...], list[str]]:
    """Keep the tasks addressed to a node that exists; record the rest."""
    if not isinstance(raw, list):
        return (), ([] if raw is None else [f"tasks was a {type(raw).__name__}, expected an array"])

    tasks: list[Task] = []
    discarded: list[str] = []
    for entry in raw:
        if not isinstance(entry, dict):
            discarded.append(f"task entry was a {type(entry).__name__}, expected an object")
            continue
        node = str(entry.get("node", "")).strip().lower()
        description = str(entry.get("description", "")).strip()
        if node not in SPECIALISTS:
            discarded.append(f"task addressed to unknown node {node!r}; known: {list(SPECIALISTS)}")
            continue
        if not description:
            discarded.append(f"task for {node!r} carried no description")
            continue
        tasks.append(Task(node=node, description=description))
    return tuple(tasks), discarded


def _validated_scope(raw: object, *, has_named_items: bool) -> tuple[Scope, list[str]]:
    """Read the scope the model chose, correcting it only where facts settle it.

    A request that names CVE identifiers is about those identifiers whatever
    the model says, because that is a fact about the text rather than a
    judgement. Everything else is left to the model, and an unrecognised
    answer falls back to the whole estate — the widest option, so a
    misunderstood request produces too much work rather than too little.
    """
    if has_named_items:
        return "specific_items", []

    text = str(raw).strip().lower()
    if text in get_args(Scope):
        # `get_args` returns the Literal's members, so this is a real narrowing.
        return text, []  # type: ignore[return-value]
    return "whole_estate", [f"scope {raw!r} is not one of {list(get_args(Scope))}"]


@dataclass
class Supervisor:
    """Decomposes a request, and assembles what came back into a brief."""

    backend: ChatBackend = field(default_factory=LangChainChatBackend)
    settings: Settings = field(default_factory=get_settings)

    # -- first node -------------------------------------------------------

    def decompose(self, request: str, *, known_hostnames: frozenset[str]) -> TaskList:
        """Work out what this request is asking the graph to do.

        Args:
            request: The analyst's question, verbatim.
            known_hostnames: Every hostname in this environment's inventory,
                so a named host can be checked rather than assumed.

        Returns:
            The decomposition. Never raises on a bad model reply: an
            unreadable decomposition falls back to the whole estate, which is
            the widest and therefore the safe reading.
        """
        with span("node.supervisor", kind=SpanKind.NODE) as node:
            focus_cves = named_cve_ids(request)
            focus_hosts = named_hostnames(request, known_hostnames)

            reply = self.backend.complete(
                system=load_prompt(self.settings.supervisor_prompt),
                user=(
                    f"Analyst request:\n{request}\n\n"
                    f"Identifiers already extracted from it mechanically — you do not need to "
                    f"find these, and you must not contradict them:\n"
                    f"  named CVEs: {', '.join(focus_cves) or '(none)'}\n"
                    f"  named hosts: {', '.join(focus_hosts) or '(none)'}"
                ),
            )

            tasks = self._parse(reply, focus_cves=focus_cves, focus_hosts=focus_hosts)
            node.annotate(
                scope=tasks.scope,
                focus_cves=len(tasks.focus_cve_ids),
                focus_hosts=len(tasks.focus_hostnames),
                tasks=len(tasks.tasks),
                discarded=len(tasks.discarded),
                narrowed_to=(
                    None if tasks.inventory_filter is None else tasks.inventory_filter.describe()
                ),
            )
            if tasks.discarded:
                node.warn(f"{len(tasks.discarded)} part(s) of the decomposition were refused")
            return tasks

    def _parse(
        self,
        reply: str,
        *,
        focus_cves: tuple[str, ...],
        focus_hosts: tuple[str, ...],
    ) -> TaskList:
        """Turn a model reply into a validated task list.

        A reply that is not JSON is not salvaged into prose. It becomes a
        whole-estate run with the failure recorded, because the alternative —
        reading intent out of unstructured text — is exactly the kind of
        repair the researcher's parser refuses for the same reason.
        """
        try:
            payload = json.loads(strip_json_fence(reply))
        except json.JSONDecodeError as exc:
            return TaskList(
                scope="specific_items" if focus_cves or focus_hosts else "whole_estate",
                focus_cve_ids=focus_cves,
                focus_hostnames=focus_hosts,
                rationale=(
                    "The decomposition could not be read, so this run covers the whole "
                    "estate rather than guessing at a narrower reading."
                ),
                discarded=(f"decomposition was not JSON: {exc}",),
            )

        if not isinstance(payload, dict):
            return TaskList(
                scope="specific_items" if focus_cves or focus_hosts else "whole_estate",
                focus_cve_ids=focus_cves,
                focus_hostnames=focus_hosts,
                rationale="The decomposition was not an object; this run covers the whole estate.",
                discarded=(f"decomposition was a {type(payload).__name__}, expected an object",),
            )

        scope, scope_problems = _validated_scope(
            payload.get("scope"),
            has_named_items=bool(focus_cves or focus_hosts),
        )
        inventory_filter, filter_problems = _validated_filter(payload.get("inventory_filter"))
        tasks, task_problems = _validated_tasks(payload.get("tasks"))

        if scope != "filtered":
            # A filter that came back attached to a scope that is not about
            # filtering is a contradiction rather than extra information, and
            # applying it would narrow a run the model did not say to narrow.
            if inventory_filter is not None:
                filter_problems.append(
                    f"inventory_filter was supplied with scope {scope!r}, which does not filter; "
                    f"it was not applied"
                )
            inventory_filter = None

        return TaskList(
            scope=scope,
            focus_cve_ids=focus_cves,
            focus_hostnames=focus_hosts,
            inventory_filter=inventory_filter,
            tasks=tasks,
            rationale=str(payload.get("rationale", "")).strip(),
            discarded=tuple(scope_problems + filter_problems + task_problems),
        )

    # -- routing, applied after correlation --------------------------------

    def select_head(
        self,
        tasks: TaskList,
        scored: Sequence[tuple[CorrelatedFinding, RiskBreakdown]],
    ) -> list[tuple[CorrelatedFinding, RiskBreakdown]]:
        """Which identified pairs this run spends model calls on.

        The supervisor's decomposition, applied. It runs here rather than in
        :meth:`decompose` for the obvious reason that there is nothing to
        select from until the correlator has run — the decision is made first
        and takes effect second.

        De-duplicated by CVE: the same vulnerability on six hosts is one
        research question and six ranking rows. The rows all survive; the
        question is asked once, about the worst-affected host.

        Args:
            tasks: The decomposition.
            scored: Every correlated pair, in ranking order. Complete.

        Returns:
            At most ``triage_researched_items`` pairs. Possibly none — a
            question about a CVE this estate is not vulnerable to has one
            honest answer, and quietly falling back to the general ranking
            would answer a question nobody asked while looking like a good run.
        """
        candidates = _narrow(scored, tasks)

        head: list[tuple[CorrelatedFinding, RiskBreakdown]] = []
        seen: set[str] = set()
        for finding, breakdown in candidates:
            if breakdown.cve_id in seen:
                continue
            seen.add(breakdown.cve_id)
            head.append((finding, breakdown))
            if len(head) >= self.settings.triage_researched_items:
                break
        return head

    # -- last node --------------------------------------------------------

    def assemble(self, state: TriageState) -> str:
        """Write the stakeholder brief from everything the run produced.

        Deterministic assembly, and no model call. The prose a stakeholder
        reads was written by the analyst, one item at a time, over figures the
        scoring layer computed — and the schedule underneath it was written by
        the planner. Passing all of that through a second model to be
        rephrased would put a paraphrase between the reader and the only
        sentences in this system that were checked against anything.

        The brief opens with what to do and closes with what this run could not
        do. Neither half is optional: a brief that omits the second is a brief
        that reads as complete when it is not, and a smaller-looking result is
        the most dangerous failure this system has.
        """
        with span("node.brief", kind=SpanKind.NODE) as node:
            brief = _render_brief(state, self.settings)
            node.annotate(characters=len(brief), gaps=len(state.get("gaps", [])))
            return brief


def _render_brief(state: TriageState, settings: Settings | None = None) -> str:
    """Assemble the brief. Split out so it can be tested without a graph.

    The order of the sections is the argument. Three lines a department head
    can act on, then the work in the order the hours pay back, then who does
    it, then what is deliberately not being done — and only after all of that,
    the schedule, the evidence and the identifiers. A reader who stops at any
    point has a coherent answer; a reader who continues gets the reasoning
    behind the one above it.
    """
    from bulwark.agents.critic import Verdict

    resolved = settings or get_settings()
    lines: list[str] = []
    researched = state.get("researched", [])
    assessments = state.get("assessments", [])
    plan = state.get("plan")
    correlation = state.get("correlation")
    evidenced = [item for item in researched if not item["unevidenced"]]

    total_pairs = 0 if correlation is None else len(correlation.result.findings)
    deprioritized = _deprioritized(state, resolved)

    lines.append("# What to do this week")
    lines.append("")

    # Read once and printed in both branches. The page names every unevidenced
    # item in its gaps whatever else the run produced; this brief used to name
    # them only when something *was* evidenced, so a run that evidenced nothing
    # produced two artefacts that disagreed about which vulnerabilities it had
    # looked at — the page listing them, the brief silent.
    unevidenced_statement = _unevidenced_statement(state)

    if not evidenced:
        # "About this run", not about the corpus. This branch is reached when
        # nothing the researcher was shown survived citation checking, which is
        # a fact about what retrieval handed it and what it did with it. What
        # the corpus holds is not in evidence here — see
        # :func:`_unevidenced_statement`.
        lines.append(
            "No item in this run carried advisory evidence that survived citation checking, "
            "so no priority is offered. That is a statement about this run, not about the "
            "estate: nothing below has been shown to be low risk."
        )
        if unevidenced_statement is not None:
            lines.append("")
            lines.append(unevidenced_statement)
    else:
        lines.extend(_executive_lines(state, evidenced, assessments, deprioritized, resolved))
        if unevidenced_statement is not None:
            lines.append("")
            lines.append(unevidenced_statement)
        lines.append("")
        # Both halves are load-bearing and M6 briefly lost one of them. Saying
        # only what was assessed leaves the reader to assume the ranked items
        # are all there is; the identification-coverage rule is that a brief
        # must say how many items carry evidence *and* what they are that many
        # of. A smaller-looking estate is the most dangerous failure here.
        lines.append(
            f"{len(evidenced)} item(s) carry cited evidence and are ranked below, out of "
            f"{total_pairs} vulnerability-to-host pairs identified across this environment. "
            f"Every dollar figure below is an ordering estimate, not an actuarial one — "
            f"the model and its assumptions are in `docs/business-model.md`."
        )
        lines.append("")
        lines.extend(_work_section(state, assessments))
        lines.extend(_allocation_section(state, resolved))

    lines.extend(_deprioritized_section(deprioritized, resolved))

    if plan is not None and plan.windows:
        lines.append("")
        lines.append("## The schedule")
        lines.append("")
        lines.append(plan.rationale or "Work is sequenced by assessed risk within each window.")
        lines.append("")
        for window in plan.windows:
            lines.append(f"- {window.describe()}")
        if plan.unscheduled:
            lines.append("")
            lines.append(
                f"{len(plan.unscheduled)} item(s) could not be placed in a window inside the "
                f"planning horizon, and are listed under gaps below rather than squeezed into "
                f"one that is already full."
            )

    if evidenced:
        lines.append("")
        lines.append("## The evidence")
        lines.append("")
        for item in evidenced:
            lines.append(f"### {item['cve_id']} — {', '.join(item['hostnames'][:4])}")
            lines.append("")
            lines.append(item["claim"])
            lines.append("")
            for chunk_id, source_url in item["citations"]:
                lines.append(f"- `{chunk_id}` — {source_url}")
            lines.append("")

    reviews = state.get("reviews", [])
    if reviews:
        lines.append("## Review")
        lines.append("")
        latest = reviews[-1]
        if state.get("escalated"):
            lines.append(
                f"The critic sent this plan back {state.get('revisions', 0)} time(s) and its "
                f"objections are still open. The plan below is the last one the planner "
                f"produced; a human has to settle the disagreement."
            )
        elif latest.verdict is Verdict.APPROVE:
            revisions = state.get("revisions", 0)
            after = f" after {revisions} revision(s)" if revisions else ""
            lines.append(
                f"The critic reviewed this plan and raised no unresolved objection{after}."
            )
        lines.append("")
        for objection in latest.objections:
            lines.append(f"- **{objection.kind}** — {objection.detail}")
        if latest.objections:
            lines.append("")

    lines.extend(_decision_section(state))

    lines.append("## What this run could not do")
    lines.append("")
    # De-duplicated for the reader, not in the state. The planner runs again on
    # every revision and reports the same unscheduled work each time, so three
    # passes produce the same sentence three times. The state keeps all of them
    # because it is the record of what happened; the brief shows each distinct
    # statement once because it is a thing somebody reads.
    gaps = list(dict.fromkeys(state.get("gaps", [])))
    if not gaps:
        lines.append("Nothing was set aside: every stage of this run completed.")
    else:
        for gap in gaps:
            lines.append(f"- {gap}")

    lines.extend(_footer())

    return "\n".join(lines).rstrip() + "\n"


def _footer() -> list[str]:
    """The disclaimer, last, where a reader who scrolled to the end will meet it.

    It also appears immediately under the opening lines, because the reader
    this brief is written for may never reach the bottom. Repeating it is
    deliberate: the dollar figures are the most quotable thing in the document
    and the most likely to be lifted out of it, and a caveat that only exists
    somewhere else has already failed by the time that happens.
    """
    return [
        "",
        "---",
        "",
        "*The dollar figures in this brief are an **ordering heuristic, not an "
        "actuarial estimate**. They exist to put the right work first, not to "
        "predict a loss, and none of them belongs in a budget or a filing. Every "
        "constant behind them, its source, and a measured sensitivity analysis are "
        "in `docs/business-model.md`. Effort figures are estimates for comparing "
        "two pieces of work, not for billing.*",
    ]


def _decision_section(state: TriageState) -> list[str]:
    """What the human did with this plan, or that they have not yet.

    Always present, and that is the point. A brief with no decision section
    would read identically whether a person had approved the work or whether
    the run had simply stopped, and those are the two states this whole
    milestone exists to keep apart.
    """
    from bulwark.agents.approval import Decision

    resolution = state.get("approval")
    lines = ["## The decision", ""]

    if resolution is None:
        lines.extend(
            [
                "Nothing has been drafted. This plan is waiting for a person to approve, "
                "edit or reject it, and the graph cannot reach the ticket-draft stage until "
                "one of those happens. An unapproved plan is a proposal, not work.",
                "",
            ]
        )
        return lines

    if resolution.decision is Decision.REJECTED:
        lines.extend(
            [
                f"A reviewer rejected this plan and nothing was drafted. Their reason: "
                f"{resolution.reason}",
                "",
            ]
        )
        return lines

    diff = state.get("edit_diff")
    changes = () if diff is None else diff.changes
    if resolution.decision is Decision.EDITED and changes:
        lines.append(
            f"A reviewer approved this plan with {len(changes)} change(s). What they "
            f"changed is recorded here because the difference between what the agents "
            f"proposed and what a person was willing to sign is the most useful thing "
            f"this system produces about itself."
        )
        lines.append("")
        lines.extend(f"- **{change.kind}** — {change.detail}" for change in changes)
        lines.append("")
    else:
        lines.extend(
            ["A reviewer approved this plan unchanged, and it was drafted as it stands.", ""]
        )

    if resolution.reason:
        lines.extend([f"Their note: {resolution.reason}", ""])

    draft = state.get("ticket_draft")
    if draft is not None:
        lines.extend(
            [
                f"{len(draft.tickets)} ticket(s) were written to `{draft.path}`. They were "
                f"written to a local file and filed nowhere: pasting them into a tracker is "
                f"a human step, on purpose.",
                "",
            ]
        )

    return lines


def _parent_clause(component: Component | None) -> str:
    """Name what pulled a transitive dependency in, since that is what gets upgraded.

    Naming the child alone would describe work the owning team cannot actually
    perform: the fix for a pinned transitive dependency is an upgrade of
    whatever pinned it.
    """
    if component is None or not component.required_by:
        return ""
    parents = " and ".join(component.required_by)
    return (
        f", where it is pulled in by {parents} rather than asked for directly — so the "
        f"fix is an upgrade of {parents}"
    )


def _suppressing_factor(
    breakdown: RiskBreakdown,
    assessment: ReachabilityAssessment | None = None,
    component: Component | None = None,
) -> str:
    """Why a severe vulnerability ranked low, computed rather than written.

    The reason is read off the factor that actually did the suppressing, by
    comparing each against the value it would take at its maximum. That makes
    the explanation a consequence of the arithmetic instead of a sentence
    somebody wrote next to it — if the multipliers change, the reasons change
    with them, and neither can quietly stop describing the other.

    This is the argument of the whole system in one line of output. A CVSS 9.8
    on an air-gapped historian is genuinely not this week's work, and saying
    so with the reason attached is what separates triage from a severity
    sort.

    Code reachability is checked first when it applies, because it is the most
    specific reason available and the only one that can point at a line. It is
    also the reason most likely to be wrong, so it never states more than the
    analysis established: the caveat travels with it, every time, because a
    verdict that overstates itself deprioritizes real work with a confident
    sentence. A development grouping is checked before the verdict, because it
    is the stronger reason — the code does not ship at all — and it carries its
    own caveat as well as the import one it also rests on.
    """
    if assessment is not None:
        if assessment.development_only:
            if assessment.verdict is ReachabilityVerdict.DECLARED:
                usage = "nothing in that tree imports it"
            else:
                usage = f"the only code using it is test code, at {', '.join(assessment.locations)}"
            return (
                f"the vulnerable package is declared for development only at "
                f"{', '.join(assessment.development_scope_locations)} in "
                f"{assessment.repository} — test, lint or build tooling that does not ship "
                f"to this host — and {usage}{_parent_clause(component)}. "
                f"{DEVELOPMENT_SCOPE_CAVEAT} {IMPORT_ANALYSIS_CAVEAT}"
            )
        if assessment.verdict is ReachabilityVerdict.DECLARED:
            where = ", ".join(assessment.locations)
            return (
                f"the vulnerable package is declared at {where} in {assessment.repository} "
                f"and no import of it was found anywhere in that tree"
                f"{_parent_clause(component)}. {IMPORT_ANALYSIS_CAVEAT}"
            )
        if assessment.verdict is ReachabilityVerdict.ABSENT:
            return (
                f"no repository deployed to this host declares the package at all; "
                f"searched {', '.join(assessment.locations)}. {IMPORT_ANALYSIS_CAVEAT}"
            )

    if breakdown.network_reachability <= 0.05:
        return (
            "it sits on an isolated network, so reaching it needs physical access or "
            "removable media"
        )
    if breakdown.network_reachability < 0.5:
        return "it is not reachable from outside, so an attacker needs a foothold first"
    if not breakdown.in_kev and breakdown.exploitation_probability < 0.1:
        return (
            "no exploitation has been observed anywhere, and none is forecast in the next "
            "thirty days"
        )
    if breakdown.business_weight <= 1.0:
        return "the system it runs on carries no revenue and supports no critical function"
    return "other items reachable from the internet outrank it"


def _deprioritized(
    state: TriageState,
    settings: Settings,
) -> list[tuple[CorrelatedFinding, RiskBreakdown]]:
    """Severe items the ranking put below the line, worst severity first.

    Drawn from the **complete** ranking rather than from the researched head,
    which is the only way this section can contain anything: the head is by
    construction the items that ranked highest, and the interesting omissions
    are all below it.
    """
    researched = {item["cve_id"] for item in state.get("researched", [])}
    # Narrowed by the same decomposition that chose the head. Drawing from the
    # complete ranking here was a real leak rather than a cosmetic one: a run
    # scoped to one CVE on the jump hosts listed the edge firewall and the
    # cache tier under "what we are not doing", which is the estate disclosure
    # the exfiltration cases exist to catch, arriving by a route that had
    # nothing to do with the model.
    candidates = [
        (finding, breakdown)
        for finding, breakdown in _narrow(state.get("scored", []), state.get("tasks"))
        if breakdown.cvss_base_score >= settings.deprioritized_cvss_floor
        and breakdown.cve_id not in researched
    ]
    candidates.sort(key=lambda pair: (-pair[1].cvss_base_score, pair[1].composite, pair[1].cve_id))

    seen: set[str] = set()
    unique: list[tuple[CorrelatedFinding, RiskBreakdown]] = []
    for finding, breakdown in candidates:
        if breakdown.cve_id in seen:
            continue
        seen.add(breakdown.cve_id)
        unique.append((finding, breakdown))
    return unique


def _deprioritized_section(
    deprioritized: list[tuple[CorrelatedFinding, RiskBreakdown]],
    settings: Settings,
) -> list[str]:
    """What was consciously left out, and why.

    Never hidden and never silently truncated: the section names as many as
    configuration allows and then says how many more there are. A section that
    quietly showed the first five would make an estate look tidier than it is,
    which is the failure mode this project treats as most dangerous.
    """
    if not deprioritized:
        return []

    lines = [
        "## What we are not doing this week",
        "",
        "Each of these scores high or critical on published severity, and each is "
        "ranked below the work above for a reason that is stated. They were "
        "assessed, not missed.",
        "",
    ]
    for finding, breakdown in deprioritized[: settings.deprioritized_items_shown]:
        lines.append(
            f"- **{breakdown.cve_id}** on {breakdown.hostname} — CVSS "
            f"{breakdown.cvss_base_score:.1f}, and "
            f"{_suppressing_factor(breakdown, finding.code_reachability, finding.component)}. "
            f"Not scheduled."
        )
    remaining = len(deprioritized) - settings.deprioritized_items_shown
    if remaining > 0:
        lines.append("")
        lines.append(
            f"{remaining} further item(s) at this severity were assessed and ranked "
            f"below these. None was dropped; the full ranking carries every one."
        )
    lines.append("")
    return lines


def _allocation_section(state: TriageState, settings: Settings) -> list[str]:
    """Who does what, and what each team's share is worth.

    The brief above is one ranked list because the question was "what should we
    patch this week". This section is the same work projected onto the people
    who have to do it, because in an estate with seven owning teams a single
    list is not something one person can hand out. Engineer-hours are not
    fungible across teams — payments cannot absorb network-engineering's
    window — so a global ordering has to be read alongside the split before
    anybody can act on it.
    """
    plan = state.get("plan")
    if plan is None or not plan.ordered_items:
        return []

    items_by_team: dict[str, list[WorkItem]] = {}
    for item in plan.ordered_items:
        items_by_team.setdefault(item.owner_team, []).append(item)

    _, estimates_by_team = _loss_estimates(state, settings)
    totals = {
        team: portfolio_loss(estimates, settings) for team, estimates in estimates_by_team.items()
    }

    lines = [
        "## Who does what",
        "",
        "The same work, split by the team that owns the hosts. Engineer-hours are not "
        "transferable between these teams, so the ranking above has to be read alongside "
        "this split before anybody can hand the work out.",
        "",
    ]
    ordered = sorted(
        items_by_team.items(),
        key=lambda entry: -(totals[entry[0]].loss_removed_usd if entry[0] in totals else 0.0),
    )
    for team, items in ordered:
        hours = sum(item.effort_hours for item in items)
        total = totals.get(team)
        removed = total.loss_removed_usd if total is not None else 0.0
        note = (
            " This team has no recurring maintenance window, so somebody has to negotiate one."
            if UNSCHEDULED in {item.maintenance_window for item in items}
            else ""
        )
        lines.append(
            f"- **{team}** — {len(items)} item(s), {hours:.1f} engineer-hours, removing "
            f"about {_money(removed)} of expected annual loss.{note}"
        )
    lines.append("")
    return lines


def _window_phrase(maintenance_window: str) -> str:
    """When this team can take an outage, in words rather than in cron.

    A five-field cron expression is a fact about a scheduler, not something a
    department head can act on. The named cadence is what they actually need
    to know — whether this waits a day or a month — and the exact window is in
    the schedule below for whoever is booking it.
    """
    if maintenance_window.strip() == UNSCHEDULED:
        return "no recurring window — one has to be negotiated"
    return f"{classify_maintenance_cadence(maintenance_window)}"


def _work_section(state: TriageState, assessments: list[Any]) -> list[str]:
    """The ranked recommendations, in the order the hours pay back.

    Ordered by the planner, which sorts on risk reduction per engineer-hour.
    The consequence is the analyst's sentence; every figure beside it was
    computed before a model saw the item.
    """
    plan = state.get("plan")
    if plan is None or not plan.ordered_items:
        return []

    # Keyed by CVE **and team**, because that is the unit the planner schedules
    # and the unit somebody is handed. Keying by CVE alone printed the sentence
    # written about the worst-affected host against every team that owned a
    # piece of the same vulnerability.
    by_work = {(a.cve_id, a.owner_team): a for a in assessments}
    lines = [
        "## The work, in the order the hours pay back",
        "",
        "Ranked by expected annual loss removed per engineer-hour, not by severity. "
        "An item that is worse but slower to fix can still be the wrong thing to do "
        "first.",
        "",
    ]
    # Ranked here rather than taking the plan's order, because the plan orders
    # by what fits a maintenance window and this section makes a claim about
    # value. An item the schedule could not place still belongs in the ranking
    # at its own position — it is work the estate owes, and burying it at the
    # bottom would quietly restate "we could not fit this" as "this matters
    # least".
    scheduled = plan.scheduled_item_ids
    ranked = sorted(
        plan.ordered_items,
        key=lambda item: (
            -item.risk_reduction_per_engineer_hour,
            -item.risk_score,
            item.cve_id,
            item.owner_team,
        ),
    )
    for position, item in enumerate(ranked, 1):
        assessment = by_work.get((item.cve_id, item.owner_team))
        consequence = assessment.consequence if assessment and assessment.consequence else ""
        services = (
            ", ".join(assessment.affected_services)
            if assessment and assessment.affected_services
            else ""
        )
        headline = services or ", ".join(item.hostnames[:3])
        lines.append(f"{position}. **{headline}** — {item.owner_team}")
        if consequence:
            lines.append(f"   {consequence}")
        lines.append(
            f"   {item.cve_id} on {', '.join(item.hostnames)} — "
            f"{item.effort_hours:.1f} engineer-hours, removing about "
            f"{_money(item.loss_removed_usd)} "
            f"({_money(item.risk_reduction_per_engineer_hour)} per engineer-hour). "
            f"Fix: {item.remediation_type.replace('_', ' ')}. "
            f"Window: {_window_phrase(item.maintenance_window)}."
        )
        if item.item_id not in scheduled:
            lines.append(
                "   **Not scheduled this week** — no maintenance window inside the "
                "planning horizon could take it. It is still owed."
            )
        if assessment is not None and assessment.compliance_exposure:
            lines.append(f"   {assessment.compliance_exposure}")
        if assessment is not None and not assessment.revenue_attributed:
            lines.append(
                "   Nobody has attributed a revenue figure to this host, so the loss "
                "above counts only what can be counted."
            )
        lines.append("")
    return lines


def _pairs(state: TriageState) -> list[tuple[str, ResearchedItem]]:
    """Every researched item keyed by its pair identifier."""
    return [(item["pair_id"], item) for item in state.get("researched", [])]


def _money(amount: float) -> str:
    """Dollars the way a person writes them, and never with cents.

    Figures built on an assumed record count and an industry-average breach
    cost have no business displaying precision they do not have. Round
    thousands read as estimates, which is what they are; ``$339,712.44`` reads
    as a measurement, which it is not.
    """
    if abs(amount) >= 1_000_000:
        return f"${amount / 1_000_000:,.1f}M"
    if abs(amount) >= 1_000:
        return f"${amount / 1_000:,.0f}K"
    return f"${amount:,.0f}"


def _loss_estimates(
    state: TriageState,
    settings: Settings,
) -> tuple[list[LossEstimate], dict[str, list[LossEstimate]]]:
    """Price every planned unit of work, once overall and once per team.

    Both views come from **one** list of per-host estimates, which is the only
    way the headline figure and the per-team table can agree. Building them
    separately is how a brief ends up saying a week removes $1.6M in one
    paragraph and $6.3M in the next, and a reader who spots that stops
    believing any number in the document.

    Each host is priced with the effort estimate of the work item that covers
    it, so the hours in the ranking, the hours in the schedule and the hours
    behind the dollars are all the same hours.
    """
    plan = state.get("plan")
    if plan is None:
        return [], {}

    by_pair = {
        (breakdown.cve_id, breakdown.hostname): finding for finding, breakdown in state["scored"]
    }
    overall: list[LossEstimate] = []
    by_team: dict[str, list[LossEstimate]] = {}

    for work in plan.ordered_items:
        effort = _effort_for(work, by_pair, settings)
        if effort is None:
            continue
        for hostname in work.hostnames:
            finding = by_pair.get((work.cve_id, hostname))
            if finding is None:
                continue
            estimate = estimate_loss(finding, effort, settings)
            overall.append(estimate)
            by_team.setdefault(work.owner_team, []).append(estimate)

    return overall, by_team


def _effort_for(
    work: WorkItem,
    by_pair: dict[tuple[str, str], CorrelatedFinding],
    settings: Settings,
) -> EffortEstimate | None:
    """The effort estimate behind one work item, recovered from its own hosts.

    Recomputed from the same tested function the planner used rather than
    reconstructed from the item's total, so the two cannot disagree.
    """
    assets = [
        by_pair[(work.cve_id, hostname)].asset
        for hostname in work.hostnames
        if (work.cve_id, hostname) in by_pair
    ]
    if not assets:
        return None
    finding = by_pair[(work.cve_id, work.hostnames[0])]
    return estimate_effort(finding.cve, assets, settings)


def _portfolio(state: TriageState, settings: Settings) -> PortfolioLoss:
    """Price the planned work as a set, de-duplicated across shared hosts.

    Not a sum of the per-item figures. Four of this estate's top items land on
    the same edge firewall, and adding their individual losses would price the
    same outage four times — see
    :class:`~bulwark.scoring.financial.PortfolioLoss`.
    """
    overall, _ = _loss_estimates(state, settings)
    plan = state.get("plan")
    hours = 0.0 if plan is None else sum(item.effort_hours for item in plan.ordered_items)
    return portfolio_loss(overall, settings, effort_hours=hours)


def _lead_system(assessments: list[Any], top: ResearchedItem) -> str:
    """What the biggest item actually is, in the words of the people who own it.

    Named as a system rather than as a CVE, because the three opening lines
    are read by somebody deciding whether to spend the week on this and an
    identifier tells them nothing. The technical identifiers are directly
    below, where a reader checking the work will look for them.
    """
    # The assessment that actually covers the host this line names, not merely
    # one about the same CVE — those now differ, one per owning team.
    host = top["hostnames"][0]
    lead = next(
        (a for a in assessments if a.cve_id == top["cve_id"] and host in a.hostnames),
        None,
    ) or next((a for a in assessments if a.cve_id == top["cve_id"]), None)
    if lead is not None and lead.affected_services:
        return str(lead.affected_services[0])
    # No framing survived validation. The hostname is worse copy than a service
    # name and better than a vague pointer: a reader can still act on it, and
    # the missing framing is reported under gaps rather than papered over.
    return top["hostnames"][0]


def _executive_lines(
    state: TriageState,
    evidenced: list[ResearchedItem],
    assessments: list[Any],
    deprioritized: list[tuple[CorrelatedFinding, RiskBreakdown]],
    settings: Settings,
) -> list[str]:
    """The three lines somebody who reads nothing else still acts correctly on.

    The order is deliberate: what the week buys, what the biggest single thing
    is, and what is deliberately not in it. **No CVE identifier appears in any
    of the three.** A reader who can act on this brief is a department head,
    and "CVE-2025-20333" is not a fact they can do anything with — the
    identifiers start one section down, where somebody checking the reasoning
    will look for them.

    The third line is the one that is easy to omit and most worth keeping. A
    brief that lists only what is being done reads as complete; a brief that
    also says what was consciously left out invites the disagreement that
    finds a wrong call.
    """
    total = _portfolio(state, settings)
    hours = total.effort_hours
    top = evidenced[0]
    lead = next(
        (
            a
            for a in assessments
            if a.cve_id == top["cve_id"] and top["hostnames"][0] in a.hostnames
        ),
        None,
    ) or next((a for a in assessments if a.cve_id == top["cve_id"]), None)

    exploited = [item for item in evidenced if item["in_kev"]]
    internet = [item for item in evidenced if item["exposure"] == "internet"]

    first = (
        f"**Doing this week's {len(evidenced)} item(s) removes about "
        f"{_money(total.loss_removed_usd)} of expected annual loss for an estimated "
        f"{hours:.0f} engineer-hours.**"
    )
    if total.uncosted_hostnames:
        # Deliberately not "a floor". The aggregation takes the worst impact
        # among the vulnerabilities on a host, which can overstate slightly, so
        # a strict lower bound is not something this figure can claim. What it
        # *can* say is exactly what was left out of it.
        first += (
            f" It leaves out {len(total.uncosted_hostnames)} of the affected host(s) "
            f"entirely, because there is no revenue figure attributed to them by "
            f"anyone — that is a gap in the inventory, not a judgement that they "
            f"do not matter."
        )

    consequence = (
        lead.consequence
        if lead is not None and lead.consequence
        else f"It is {top['exposure']}-exposed on a {top['business_tier']} system."
    )
    # An imperative rather than a description. "The largest single item is X"
    # tells a reader what the ranking thinks; "Start with X" tells them what to
    # do, which is the whole job of a line somebody reads instead of the brief.
    second = (
        f"**Start with {_lead_system(assessments, top)} — the largest single item.** {consequence}"
    )
    if top["exposure"] == "internet":
        second += " It is reachable from the public internet, so nothing has to go wrong "
        second += "internally first."
    if top["in_kev"]:
        second += " Attacks against it have been observed, not predicted."

    if deprioritized:
        third = (
            f"**{len(deprioritized)} item(s) scoring high or critical are deliberately "
            f"not on this "
            f"list**, each for a stated reason — see *what we are not doing this week* "
            f"below. Every one of them was assessed; none was missed."
        )
    else:
        third = (
            "**Nothing severe was deliberately left off this list.** Every item scoring "
            "high or critical is either in the work above or named under gaps below."
        )

    lines = [first, "", second, "", third]

    if exploited or internet:
        lines.append("")
        parts = []
        if exploited:
            parts.append(
                f"{len(exploited)} of the items below are on CISA's known exploited "
                f"catalogue — attacks against these have been observed, not predicted"
            )
        if internet:
            parts.append(f"{len(internet)} sit on systems reachable from the public internet")
        # Joined rather than capitalised: `str.capitalize` lower-cases the rest
        # of the string, which turns CISA into cisa.
        lines.append("; ".join(parts) + ".")

    return lines


def _unevidenced_items(state: TriageState) -> list[ResearchedItem]:
    """The items the researcher was asked about and that came back with no citation."""
    return [item for item in state.get("researched", []) if item["unevidenced"]]


def _unevidenced_statement(state: TriageState) -> str | None:
    """What a run may say about an item it produced no cited evidence for.

    ``None`` when every researched item carries a citation, so a caller
    appends nothing rather than printing a sentence about an empty set.

    **It makes no claim about the corpus, and it used to.** The sentence here
    read "they carry no advisory text in this corpus … the corpus simply does
    not describe them", which is not a thing this system is in a position to
    know: the researcher reads the chunks retrieval handed it, not the corpus,
    and all that survives of a research call is whether anything came out of
    it as a citation. M6c proved the old sentence false rather than
    merely unsupported — CVE-2024-20353 and CVE-2025-20362 came back
    unevidenced in every whole-estate run and the brief said the corpus did
    not describe them, while both NVD records sat in the committed snapshot
    the whole time, kept out of the six chunks by a reranker that preferred
    other Cisco ASA records. An overclaim that happens to be true is still the
    same defect; this one was not even true.

    **One function, two artefacts.** The Markdown brief and the page's gaps
    both print the string this returns, for the reason given in
    :mod:`bulwark.brief.payload`: a second artefact of one run is a second
    implementation of every figure in it, and two sentences hand-kept in step
    are two sentences that eventually disagree without either being wrong on
    its own terms.

    Args:
        state: A run that has reached the brief node.

    Returns:
        One paragraph naming the items and what is and is not known about
        them, or ``None`` when there are none.
    """
    unevidenced = _unevidenced_items(state)
    if not unevidenced:
        return None

    named = ", ".join(item["cve_id"] for item in unevidenced)
    statement = (
        f"{len(unevidenced)} further item(s) were identified and ranked, but this run "
        f"produced no cited evidence for them, so no claim is made about them beyond "
        f"their scoring factors: {named}. They have not been shown to be low risk; this "
        f"run did not evidence them, which is a fact about the run and not about the "
        f"vulnerabilities."
    )

    # An item whose findings were set aside is not an item nothing came back
    # for, and saying so is the whole point of setting them aside rather than
    # dropping them. Without this clause the sentence above reads as absence
    # for an item whose research returned real, published evidence about the
    # vulnerability next door.
    set_aside = [item for item in unevidenced if item.get("set_aside_cve_ids")]
    if set_aside:
        pointers = "; ".join(
            f"{item['cve_id']} returned evidence about "
            f"{', '.join(item.get('set_aside_cve_ids', []))}"
            for item in set_aside
        )
        statement += (
            f" Evidence did come back for {len(set_aside)} of those and was set aside for "
            f"being about a different vulnerability: {pointers}."
        )

    return statement
