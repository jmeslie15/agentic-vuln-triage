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
from bulwark.inventory.schema import BusinessTier, ExposureTier
from bulwark.observability.tracing import SpanKind, span
from bulwark.scoring.risk import RiskBreakdown

if TYPE_CHECKING:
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
            brief = _render_brief(state)
            node.annotate(characters=len(brief), gaps=len(state.get("gaps", [])))
            return brief


def _render_brief(state: TriageState) -> str:
    """Assemble the brief. Split out so it can be tested without a graph."""
    from bulwark.agents.critic import Verdict

    lines: list[str] = []
    researched = state.get("researched", [])
    assessments = state.get("assessments", [])
    plan = state.get("plan")
    correlation = state.get("correlation")
    evidenced = [item for item in researched if not item["unevidenced"]]

    total_pairs = 0 if correlation is None else len(correlation.result.findings)
    distinct = len({item["cve_id"] for _, item in _pairs(state)}) if correlation else 0

    lines.append("# What to do this week")
    lines.append("")

    if not evidenced:
        lines.append(
            "No item in this run carried advisory evidence that survived citation checking, "
            "so no priority is offered. That is a statement about the corpus, not about the "
            "estate: nothing below has been shown to be low risk."
        )
    else:
        lines.extend(_headline(state, evidenced, assessments, total_pairs, distinct))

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

    return "\n".join(lines).rstrip() + "\n"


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


def _pairs(state: TriageState) -> list[tuple[str, ResearchedItem]]:
    """Every researched item keyed by its pair identifier."""
    return [(item["pair_id"], item) for item in state.get("researched", [])]


def _headline(
    state: TriageState,
    evidenced: list[ResearchedItem],
    assessments: list[Any],
    total_pairs: int,
    distinct: int,
) -> list[str]:
    """The opening lines, written for somebody who reads only those.

    Three sentences, and the order is deliberate: what to do first, what it
    costs, and what happens if it waits. A reader who stops after this should
    still have made the right call about the week.
    """
    top = evidenced[0]
    by_cve = {assessment.cve_id: assessment for assessment in assessments}
    lead = by_cve.get(top["cve_id"])

    hours = sum(assessment.effort_hours for assessment in assessments)
    lines = [
        f"**Start with {top['cve_id']} on {top['hostnames'][0]}.** "
        + (
            lead.consequence
            if lead is not None and lead.consequence
            else (
                f"It is {top['exposure']}-exposed on a {top['business_tier']} system"
                + (" and is being exploited in the wild." if top["in_kev"] else ".")
            )
        ),
        "",
        f"{len(evidenced)} item(s) carry cited evidence and are ranked below, out of "
        f"{total_pairs} vulnerability-to-host pairs identified across this environment. "
        f"Closing the {len(evidenced)} costs an estimated {hours:.0f} engineer-hours.",
    ]

    exploited = [item for item in evidenced if item["in_kev"]]
    internet = [item for item in evidenced if item["exposure"] == "internet"]
    if exploited:
        lines.append("")
        lines.append(
            f"{len(exploited)} of them are on CISA's known-exploited catalogue "
            f"({', '.join(item['cve_id'] for item in exploited)}) — attacks against these have "
            f"been observed, not predicted."
        )
    if internet:
        lines.append("")
        lines.append(
            f"{len(internet)} sit on systems reachable from the public internet "
            f"({', '.join(item['cve_id'] for item in internet)}), so nothing has to go wrong "
            f"internally first."
        )

    unevidenced = [item for item in state.get("researched", []) if item["unevidenced"]]
    if unevidenced:
        lines.append("")
        lines.append(
            f"{len(unevidenced)} further item(s) were identified and ranked but carry no "
            f"advisory text in this corpus, so no claim is made about them beyond their "
            f"scoring factors: {', '.join(item['cve_id'] for item in unevidenced)}. They have "
            f"not been shown to be low risk; the corpus simply does not describe them."
        )

    return lines
