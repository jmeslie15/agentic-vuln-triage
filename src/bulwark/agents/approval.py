"""The human gate: what a reviewer is shown, what they may do, and what changed.

Everything in this module is about one edge of the graph — the one between a
plan the agents produced and a ticket somebody has to act on. None of it knows
about Chainlit, and none of it knows about LangGraph either. The graph calls
:func:`build_approval_request` to say what the reviewer is deciding about, and
resumes with a payload this module turns back into an
:class:`ApprovalDecision`; the interface renders the first and collects the
second. Keeping the domain here is what lets the whole gate be tested without
a browser and without a checkpointer.

**Three resolutions, all first-class.** Approve, edit and reject are not a
success path and two error paths. A rejection with a reason is a *result*: it
says the plan was wrong and why, and it is the only signal in this system that
comes from outside it. An edit is more valuable still — the difference between
what the agents proposed and what a person was willing to sign is the one
measurement here that no amount of self-evaluation produces.

**An edit cannot conjure work.** :func:`apply_edit` reorders, drops, and
adjusts effort and windows over the item set the planner was given. It cannot
add an item, because an item that reached the plan reached it by being
identified, evidenced and costed, and a work item typed in at the gate would
have none of those things behind it. That is a real limitation and it is
argued in ADR 0004 rather than hidden.

**Dropping is not deleting.** An item the reviewer removes from the schedule
comes back as :class:`~bulwark.agents.planner.UnscheduledWork` carrying who
removed it and why. This project's rule about identification coverage — a
finding either reaches the output or appears in a list of what did not and why
— does not stop applying because the person removing it is a human. A schedule
that silently shrinks after review is exactly the failure the rule exists for.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any, cast

from bulwark.agents.critic import Objection
from bulwark.agents.planner import (
    CronError,
    RemediationPlan,
    ScheduledWindow,
    UnscheduledWork,
    WorkItem,
    build_work_items,
    pack,
    window_occurrences,
)
from bulwark.config import Settings
from bulwark.observability.tracing import RunTrace

if TYPE_CHECKING:
    from bulwark.agents.state import ResearchedItem, TriageState


class ApprovalError(ValueError):
    """A decision payload is not one a person could have made.

    Raised rather than coerced into something workable. Every other refusal in
    this codebase works the same way — an ordering that is not a permutation is
    discarded whole, a finding with no citation cannot be constructed — and the
    reasoning is strongest here: a half-understood approval is an approval, and
    an approval is the thing this milestone exists to make hard.
    """


class EditError(ValueError):
    """An edit names work the plan does not contain, or a window nobody can read."""


class Decision(StrEnum):
    """What the reviewer resolved to do.

    String values because they are written to a Langfuse score, read out of a
    JSON payload, and shown in a brief. One spelling, defined once.
    """

    APPROVED = "approved"
    EDITED = "edited"
    REJECTED = "rejected"

    @property
    def drafts(self) -> bool:
        """Whether this resolution produces a ticket draft."""
        return self in (Decision.APPROVED, Decision.EDITED)


@dataclass(frozen=True)
class PlanEdit:
    """The changes a reviewer made to the agents' schedule.

    Deliberately four narrow fields rather than a free-form plan document. A
    reviewer who could hand back arbitrary JSON could hand back a schedule with
    invented dates, invented hosts and invented effort, and the arithmetic that
    produced those numbers would have been bypassed by the one participant
    nobody validates. These four are the changes a person actually wants to
    make at a review, and every one of them is re-packed by the same
    deterministic packer the planner uses.
    """

    #: Work the reviewer took out of the schedule, by ``item_id``. It does not
    #: disappear — it comes back as unscheduled, carrying :attr:`note`.
    dropped: tuple[str, ...] = ()
    #: A new sequence over the items that remain. Partial orders are refused,
    #: for the same reason the planner refuses them: an order somebody half
    #: gave is an order nobody chose.
    order: tuple[str, ...] = ()
    #: ``item_id`` to engineer-hours. The reviewer knows their estate; the
    #: effort model is a published baseline and says so.
    effort_hours: Mapping[str, float] = field(default_factory=dict)
    #: ``item_id`` to a five-field cron expression. Checked before it is
    #: applied — an unreadable window would silently unschedule the work.
    maintenance_windows: Mapping[str, str] = field(default_factory=dict)
    #: Why. Attached to every item the edit removed, and to the trace score.
    note: str = ""

    @property
    def is_empty(self) -> bool:
        """Whether this edit changes nothing at all."""
        return not (self.dropped or self.order or self.effort_hours or self.maintenance_windows)

    @property
    def touched(self) -> tuple[str, ...]:
        """Every item identifier this edit names, in a stable order."""
        return tuple(
            dict.fromkeys(
                [*self.dropped, *self.order, *self.effort_hours, *self.maintenance_windows]
            )
        )

    def as_payload(self) -> dict[str, Any]:
        """JSON-shaped, for the interrupt payload and the checkpoint."""
        return {
            "dropped": list(self.dropped),
            "order": list(self.order),
            "effort_hours": {key: float(value) for key, value in self.effort_hours.items()},
            "maintenance_windows": dict(self.maintenance_windows),
            "note": self.note,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> PlanEdit:
        """Read an edit out of a payload, refusing anything malformed."""
        try:
            effort = {
                str(key): float(value)
                for key, value in dict(payload.get("effort_hours") or {}).items()
            }
        except (TypeError, ValueError) as exc:
            msg = f"an effort override was not a number: {exc}"
            raise ApprovalError(msg) from exc

        if any(hours < 0 for hours in effort.values()):
            msg = "an effort override was negative; work cannot take less than no time"
            raise ApprovalError(msg)

        return cls(
            dropped=tuple(str(item) for item in payload.get("dropped") or ()),
            order=tuple(str(item) for item in payload.get("order") or ()),
            effort_hours=effort,
            maintenance_windows={
                str(key): str(value)
                for key, value in dict(payload.get("maintenance_windows") or {}).items()
            },
            note=str(payload.get("note", "")).strip(),
        )


@dataclass(frozen=True)
class ApprovalDecision:
    """One human resolution, and the record of it.

    Frozen, and carrying its own timestamp. This is the only object in the
    system whose contents nothing here computed, so it is worth being exact
    about what it does and does not claim: it records *what* was decided and
    *why*, and it deliberately does not record *who* decided. There is no
    identity in this system, and a free-text reviewer name would be a claim the
    software cannot support.
    """

    decision: Decision
    #: Required on a rejection. A rejection with no reason is indistinguishable
    #: from a run somebody abandoned, and the reason is the whole value of it.
    reason: str = ""
    edit: PlanEdit | None = None
    decided_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def __post_init__(self) -> None:
        """Refuse a resolution that is missing the part that makes it one."""
        if self.decision is Decision.REJECTED and not self.reason.strip():
            msg = (
                "a rejection must carry a reason. Rejecting without one records that "
                "somebody said no and loses why, which is the only part of a rejection "
                "anybody can act on."
            )
            raise ApprovalError(msg)
        if self.decision is Decision.EDITED and (self.edit is None or self.edit.is_empty):
            msg = (
                "an edited decision must carry an edit that changes something. An empty "
                "edit is an approval, and recording it as an edit would make the "
                "agreement rate this gate measures meaningless."
            )
            raise ApprovalError(msg)
        if self.decision is Decision.APPROVED and self.edit is not None:
            msg = "an approval carries no edit; use Decision.EDITED for a changed plan"
            raise ApprovalError(msg)

    def as_payload(self) -> dict[str, Any]:
        """JSON-shaped. What ``Command(resume=...)`` carries into the graph."""
        return {
            "decision": str(self.decision),
            "reason": self.reason,
            "edit": None if self.edit is None else self.edit.as_payload(),
            "decided_at": self.decided_at.isoformat(),
        }

    @classmethod
    def from_payload(cls, payload: object) -> ApprovalDecision:
        """Read a decision out of whatever the graph was resumed with.

        Raises:
            ApprovalError: The payload is not a mapping, names a resolution
                that does not exist, or omits the part that makes its
                resolution meaningful.
        """
        if not isinstance(payload, Mapping):
            msg = (
                f"the approval gate was resumed with a {type(payload).__name__}, not a "
                f"decision. Nothing is drafted from a payload nobody can read."
            )
            raise ApprovalError(msg)

        raw = str(payload.get("decision", "")).strip().lower()
        try:
            decision = Decision(raw)
        except ValueError as exc:
            msg = (
                f"{raw!r} is not a resolution. The gate accepts "
                f"{[str(member) for member in Decision]}."
            )
            raise ApprovalError(msg) from exc

        edit_payload = payload.get("edit")
        edit = PlanEdit.from_payload(edit_payload) if isinstance(edit_payload, Mapping) else None
        decided_at = payload.get("decided_at")
        return cls(
            decision=decision,
            reason=str(payload.get("reason", "")).strip(),
            edit=edit,
            decided_at=(
                datetime.fromisoformat(str(decided_at)) if decided_at else datetime.now(UTC)
            ),
        )


# ---------------------------------------------------------------------------
# What the reviewer is shown
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Recommendation:
    """One piece of work, with everything needed to judge it on one screen.

    Assembled rather than looked up, because the point of the gate is that a
    reviewer decides *without leaving the screen*. A recommendation that made
    somebody open the brief to find the evidence, and the trace to find the
    cost, would be a confirmation dialog rather than a review.
    """

    item_id: str
    cve_id: str
    owner_team: str
    hostnames: tuple[str, ...]
    effort_hours: float
    risk_score: float
    #: When this is booked, in words, or why it is not booked at all.
    window: str
    #: The window's cron expression, so an edit has something to change.
    maintenance_window: str
    scheduled: bool
    #: The analyst's sentence about what it costs this business.
    consequence: str = ""
    #: The researcher's cited claim about the vulnerability itself.
    claim: str = ""
    citations: tuple[tuple[str, str], ...] = ()

    def as_payload(self) -> dict[str, Any]:
        """JSON-shaped, for the interrupt payload."""
        return {
            "item_id": self.item_id,
            "cve_id": self.cve_id,
            "owner_team": self.owner_team,
            "hostnames": list(self.hostnames),
            "effort_hours": self.effort_hours,
            "risk_score": self.risk_score,
            "window": self.window,
            "maintenance_window": self.maintenance_window,
            "scheduled": self.scheduled,
            "consequence": self.consequence,
            "claim": self.claim,
            "citations": [list(citation) for citation in self.citations],
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> Recommendation:
        """Rebuild one recommendation from its payload."""
        return cls(
            item_id=str(payload["item_id"]),
            cve_id=str(payload["cve_id"]),
            owner_team=str(payload["owner_team"]),
            hostnames=tuple(str(host) for host in payload.get("hostnames", ())),
            effort_hours=float(payload.get("effort_hours", 0.0)),
            risk_score=float(payload.get("risk_score", 0.0)),
            window=str(payload.get("window", "")),
            maintenance_window=str(payload.get("maintenance_window", "")),
            scheduled=bool(payload.get("scheduled", False)),
            consequence=str(payload.get("consequence", "")),
            claim=str(payload.get("claim", "")),
            citations=tuple((str(pair[0]), str(pair[1])) for pair in payload.get("citations", ())),
        )


@dataclass(frozen=True)
class ApprovalRequest:
    """Everything a person needs to approve, edit or reject this run.

    The payload the interrupt carries. It is a snapshot rather than a handle:
    the run may be resumed minutes or hours later, from a different thread, and
    a request that held references to live objects would be a request that
    decayed while somebody was reading it.
    """

    request: str
    recommendations: tuple[Recommendation, ...] = ()
    #: Objections still standing when the critic stopped. On an escalated run
    #: these are the ones two revision passes failed to settle, and they are
    #: the reason this screen exists rather than a formality on it.
    unresolved: tuple[Objection, ...] = ()
    #: How many objections earlier passes raised and the planner answered.
    #: Shown as a count: "the critic raised four and three were fixed" is
    #: context for how much weight to give the fourth.
    resolved_count: int = 0
    escalated: bool = False
    revisions: int = 0
    gaps: tuple[str, ...] = ()
    effort_hours: float = 0.0
    cost_usd: float = 0.0
    tokens: int = 0
    wall_clock_seconds: float = 0.0
    brief: str = ""

    @property
    def scheduled(self) -> tuple[Recommendation, ...]:
        """The work that has a window, in schedule order."""
        return tuple(item for item in self.recommendations if item.scheduled)

    @property
    def item_ids(self) -> tuple[str, ...]:
        """Every item this gate is deciding about."""
        return tuple(item.item_id for item in self.recommendations)

    def as_payload(self) -> dict[str, Any]:
        """JSON-shaped. What ``interrupt(...)`` carries out of the graph."""
        return {
            "request": self.request,
            "recommendations": [item.as_payload() for item in self.recommendations],
            "unresolved": [objection.as_dict() for objection in self.unresolved],
            "resolved_count": self.resolved_count,
            "escalated": self.escalated,
            "revisions": self.revisions,
            "gaps": list(self.gaps),
            "effort_hours": self.effort_hours,
            "cost_usd": self.cost_usd,
            "tokens": self.tokens,
            "wall_clock_seconds": self.wall_clock_seconds,
            "brief": self.brief,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> ApprovalRequest:
        """Rebuild the request an interrupt handed out.

        The interface works with this rather than with the raw mapping, so that
        a payload which lost a field fails here — once, loudly — rather than
        rendering a gate with a blank section in it.
        """
        return cls(
            request=str(payload.get("request", "")),
            recommendations=tuple(
                Recommendation.from_payload(item) for item in payload.get("recommendations", ())
            ),
            unresolved=tuple(
                Objection(
                    kind=str(entry.get("kind", "")),
                    detail=str(entry.get("detail", "")),
                    subject=str(entry.get("subject", "")),
                    computed=bool(entry.get("computed", True)),
                )
                for entry in payload.get("unresolved", ())
            ),
            resolved_count=int(payload.get("resolved_count", 0)),
            escalated=bool(payload.get("escalated", False)),
            revisions=int(payload.get("revisions", 0)),
            gaps=tuple(str(gap) for gap in payload.get("gaps", ())),
            effort_hours=float(payload.get("effort_hours", 0.0)),
            cost_usd=float(payload.get("cost_usd", 0.0)),
            tokens=int(payload.get("tokens", 0)),
            wall_clock_seconds=float(payload.get("wall_clock_seconds", 0.0)),
            brief=str(payload.get("brief", "")),
        )


def _window_text(window: ScheduledWindow) -> str:
    """One booked window, in the words a calendar invitation would use."""
    return (
        f"{window.starts_at:%A %d %B}, {window.starts_at:%H:%M}-{window.ends_at:%H:%M} UTC "
        f"({window.owner_team})"
    )


def build_approval_request(
    state: TriageState,
    *,
    spend: Mapping[str, float] | None = None,
) -> ApprovalRequest:
    """Assemble what the reviewer decides about, from the run's own state.

    Args:
        state: The run, after the critic and after the brief.
        spend: The budget ledger's snapshot, for the cost and duration lines.
            Optional because the figures are context rather than the decision,
            and a gate that refused to render because the meter was missing
            would be a gate somebody works around.

    Returns:
        The request. Never partial by omission: a run with nothing to schedule
        still produces one, carrying the gaps that explain why.
    """
    plan = state.get("plan")
    reviews = state.get("reviews", [])
    latest = reviews[-1] if reviews else None
    earlier = sum(len(review.objections) for review in reviews[:-1]) if len(reviews) > 1 else 0
    unresolved = latest.objections if latest else ()
    measurements = dict(spend or {})

    return ApprovalRequest(
        request=state.get("request", ""),
        recommendations=_recommendations(state, plan),
        unresolved=tuple(unresolved),
        # Objections raised on an earlier pass and gone by the last one were
        # answered by a revision. Counted rather than listed: the reviewer is
        # deciding about the plan in front of them, and an argument the loop
        # already settled is history rather than evidence.
        resolved_count=max(earlier - len(unresolved), 0),
        escalated=bool(state.get("escalated", False)),
        revisions=int(state.get("revisions", 0)),
        gaps=tuple(dict.fromkeys(state.get("gaps", []))),
        effort_hours=0.0 if plan is None else round(plan.effort_hours, 2),
        cost_usd=float(measurements.get("cost_usd", 0.0)),
        tokens=int(measurements.get("tokens", 0)),
        wall_clock_seconds=float(measurements.get("wall_clock_seconds", 0.0)),
        brief=state.get("brief", ""),
    )


def _recommendations(
    state: TriageState,
    plan: RemediationPlan | None,
) -> tuple[Recommendation, ...]:
    """Every work item in the plan, scheduled first, each with its evidence."""
    if plan is None:
        return ()

    claims = {item["cve_id"]: item for item in state.get("researched", [])}
    consequences = {
        assessment.cve_id: assessment.consequence
        for assessment in state.get("assessments", [])
        if assessment.consequence
    }

    def build(item: WorkItem, *, window: str, scheduled: bool) -> Recommendation:
        researched: ResearchedItem | None = claims.get(item.cve_id)
        return Recommendation(
            item_id=item.item_id,
            cve_id=item.cve_id,
            owner_team=item.owner_team,
            hostnames=item.hostnames,
            effort_hours=round(item.effort_hours, 2),
            risk_score=item.risk_score,
            window=window,
            maintenance_window=item.maintenance_window,
            scheduled=scheduled,
            consequence=consequences.get(item.cve_id, ""),
            claim="" if researched is None else researched["claim"],
            citations=() if researched is None else tuple(researched["citations"]),
        )

    scheduled = [
        build(item, window=_window_text(window), scheduled=True)
        for window in plan.windows
        for item in window.items
    ]
    unscheduled = [
        build(entry.item, window=f"not booked — {entry.reason}", scheduled=False)
        for entry in plan.unscheduled
    ]
    return tuple(scheduled + unscheduled)


# ---------------------------------------------------------------------------
# Applying an edit
# ---------------------------------------------------------------------------


def apply_edit(
    plan: RemediationPlan,
    items: Sequence[WorkItem],
    edit: PlanEdit,
    *,
    settings: Settings,
) -> RemediationPlan:
    """Re-plan the reviewer's version of the work, deterministically.

    The same packer the planner uses, over the same work items, in whatever
    order the reviewer left them. That is the point: the human changes the
    inputs, and the arithmetic that turns inputs into dates is the arithmetic
    that has been unit-tested since M1. A gate that let a reviewer hand back
    hand-written dates would have put the one unvalidated participant in the
    loop in charge of the schedule.

    Args:
        plan: What the agents produced. Its ordering is the starting point, so
            that dropping one item does not silently reshuffle the rest.
        items: Every work item the planner was given, from
            :func:`~bulwark.agents.planner.build_work_items`.
        edit: The reviewer's changes.
        settings: For the window duration and planning horizon.

    Returns:
        The edited plan. Work the reviewer removed is present as unscheduled
        with their note attached, never absent.

    Raises:
        EditError: The edit names an item the plan does not hold, gives a
            partial ordering, or supplies a window that will not parse.
    """
    known = {item.item_id: item for item in items}
    unknown = sorted(name for name in edit.touched if name not in known)
    if unknown:
        msg = (
            f"the edit names {unknown}, which this plan does not contain. Its items are "
            f"{sorted(known)}. An edit is applied whole or not at all — a partially "
            f"applied one is a plan nobody chose."
        )
        raise EditError(msg)

    dropped = tuple(dict.fromkeys(edit.dropped))
    remaining_ids = [item_id for item_id in _base_order(plan, items) if item_id not in dropped]

    if edit.order:
        proposed = list(dict.fromkeys(edit.order))
        if sorted(proposed) != sorted(remaining_ids):
            msg = (
                f"the ordering covers {sorted(proposed)} but the remaining work is "
                f"{sorted(remaining_ids)}. An ordering must be a permutation of what is "
                f"left after the drops, for the same reason the planner's must be."
            )
            raise EditError(msg)
        remaining_ids = proposed

    adjusted = [_adjust(known[item_id], edit, settings=settings) for item_id in remaining_ids]
    windows, unscheduled = pack(adjusted, settings=settings)

    removed = tuple(
        UnscheduledWork(
            item=known[item_id],
            reason=(
                "the reviewer removed this item from the schedule at the approval gate"
                # The note is a sentence somebody typed, and people do not end
                # those with full stops. Without this the reason reads
                # "...booked elsewhere It was identified", which looks like the
                # record is corrupt rather than like a reviewer wrote a note.
                + (f": {_sentence(edit.note)}" if edit.note else ".")
                + " It was identified, evidenced and costed, and it is reported here rather "
                "than dropped."
            ),
        )
        for item_id in dropped
    )

    return RemediationPlan(
        windows=windows,
        unscheduled=tuple(sorted(unscheduled + removed, key=_unscheduled_key)),
        rationale=(
            "Sequenced by the reviewer at the approval gate"
            + (f": {edit.note}" if edit.note else ".")
        ),
        order=tuple(item.item_id for item in adjusted),
    )


def work_items_for(state: TriageState, settings: Settings) -> list[WorkItem]:
    """Every unit of work this run's plan was built from.

    The same call the planner and the critic make, over the same evidenced
    items — so an edit is applied to the set the agents were working with,
    never to a set the gate reconstructed differently.
    """
    correlation = state.get("correlation")
    evidenced = [item for item in state.get("researched", []) if not item["unevidenced"]]
    findings = () if correlation is None else correlation.result.findings
    return build_work_items(evidenced, findings, settings)


def edited_plan(state: TriageState, edit: PlanEdit, *, settings: Settings) -> RemediationPlan:
    """The plan this run would have if the reviewer's edit were applied.

    One function, called by both the graph node that commits an edit and the
    interface that previews one, which is what makes the preview trustworthy:
    the schedule a reviewer sees while editing is produced by the code that
    will produce the schedule they get, not by something that resembles it.

    Raises:
        EditError: There is no plan to edit, or the edit does not apply.
    """
    plan = state.get("plan")
    if plan is None:
        msg = "this run produced no plan, so there is nothing to edit"
        raise EditError(msg)
    return apply_edit(plan, work_items_for(state, settings), edit, settings=settings)


def preview_recommendations(
    state: TriageState,
    edit: PlanEdit,
    *,
    settings: Settings,
) -> tuple[Recommendation, ...]:
    """What the work looks like with an edit applied but not yet committed.

    Exists so an interface can show a reviewer the actual re-packed schedule
    while they are still deciding, rather than a list with an item crossed out.
    Dropping four hours out of a Tuesday window frequently pulls something else
    into it, and an editor that hid that would let somebody approve a week they
    had not seen.
    """
    plan = state.get("plan") if edit.is_empty else edited_plan(state, edit, settings=settings)
    previewed = cast("TriageState", {**state, "plan": plan})
    return build_approval_request(previewed).recommendations


def _sentence(text: str) -> str:
    """One piece of free text, punctuated so it can be joined to another."""
    stripped = text.strip()
    if not stripped or stripped[-1] in ".!?":
        return stripped
    return f"{stripped}."


def _base_order(plan: RemediationPlan, items: Sequence[WorkItem]) -> list[str]:
    """The order an edit starts from: the agents', with nothing lost.

    ``plan.order`` is what the planner placed, which is what the reviewer was
    looking at. Anything the plan never accounted for is appended rather than
    forgotten — a work item missing from the plan is the critic's
    ``work-dropped`` objection, and the gate must not compound it by dropping
    the item a second time.
    """
    ordered = [item_id for item_id in plan.order if any(i.item_id == item_id for i in items)]
    placed = set(ordered)
    ordered.extend(item.item_id for item in items if item.item_id not in placed)
    return ordered


def _adjust(item: WorkItem, edit: PlanEdit, *, settings: Settings) -> WorkItem:
    """One work item with the reviewer's effort and window applied."""
    effort = float(edit.effort_hours.get(item.item_id, item.effort_hours))
    expression = edit.maintenance_windows.get(item.item_id, item.maintenance_window).strip()

    if expression != item.maintenance_window:
        try:
            window_occurrences(
                expression,
                reference=settings.inventory_as_of_date,
                horizon_days=settings.planner_horizon_days,
                limit=1,
            )
        except CronError as exc:
            msg = (
                f"the window {expression!r} given for {item.item_id} is not a maintenance "
                f"window this code can read ({exc}). An unreadable window would quietly "
                f"unschedule the work rather than move it."
            )
            raise EditError(msg) from exc

    if effort == item.effort_hours and expression == item.maintenance_window:
        return item
    return dataclasses.replace(item, effort_hours=effort, maintenance_window=expression)


def _unscheduled_key(entry: UnscheduledWork) -> tuple[str, str]:
    """Stable ordering for the unscheduled list, matching the planner's."""
    return (entry.item.cve_id, entry.item.owner_team)


# ---------------------------------------------------------------------------
# What changed
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PlanChange:
    """One difference between what the agents proposed and what a person signed."""

    kind: str
    subject: str
    detail: str

    def as_dict(self) -> dict[str, str]:
        """JSON-shaped, for the state, the report and the trace score."""
        return {"kind": self.kind, "subject": self.subject, "detail": self.detail}


@dataclass(frozen=True)
class PlanDiff:
    """The agent-versus-human difference. The most interesting data here.

    Everything else this system produces is the system evaluating itself. This
    is the one measurement that comes from outside: it is a person, looking at
    a specific plan, saying *not that, this*. Counted over time it is the
    honest answer to "is the agent any good", and it is why the gate records
    the diff rather than merely the verdict.
    """

    changes: tuple[PlanChange, ...] = ()

    @property
    def is_empty(self) -> bool:
        """Whether the reviewer's plan is the agents' plan."""
        return not self.changes

    @property
    def kinds(self) -> tuple[str, ...]:
        """Which sorts of change were made, de-duplicated."""
        return tuple(dict.fromkeys(change.kind for change in self.changes))

    def describe(self) -> str:
        """One line per change, for a comment field or a terminal."""
        if not self.changes:
            return "The reviewer changed nothing."
        return "\n".join(f"- {change.kind}: {change.detail}" for change in self.changes)

    def as_dict(self) -> dict[str, Any]:
        """JSON-shaped, for the state and the report."""
        return {"changes": [change.as_dict() for change in self.changes]}


def diff_plans(agent: RemediationPlan, human: RemediationPlan) -> PlanDiff:
    """What a reviewer changed, item by item.

    Compared on placement, effort and sequence rather than on rendered text,
    because the interesting question is whether the *plan* differs, and a
    schedule whose prose changed while every date stayed the same has not been
    edited in any sense a measurement should count.

    Five kinds of change, and the distinction between the first two is the
    point of the whole module. ``dropped`` means the item left the plan
    altogether; ``unscheduled`` means the reviewer took it out of the calendar
    and it is still reported, with their reason on it. An edit made through
    :func:`apply_edit` can only produce the second, and a ``dropped`` entry in
    a diff is therefore a bug rather than a decision — which is exactly why it
    is a distinct kind rather than the two being collapsed.

    There is deliberately no "added" case either: a reviewer at this gate
    cannot introduce work, so an addition would be a defect and is asserted
    against in the tests rather than rendered as a change.
    """
    before = _placements(agent)
    after = _placements(human)
    changes: list[PlanChange] = []

    for item_id, placed in before.items():
        arrived = after.get(item_id)
        if arrived is None:
            changes.append(
                PlanChange(
                    kind="dropped",
                    subject=item_id,
                    detail=(
                        f"{item_id} was in the plan the agents produced and is in no part "
                        f"of the reviewer's, neither scheduled nor reported"
                    ),
                )
            )
            continue

        if placed.starts_at and not arrived.starts_at:
            changes.append(
                PlanChange(
                    kind="unscheduled",
                    subject=item_id,
                    detail=(
                        f"{item_id} was booked for {placed.when} and the reviewer took it "
                        f"out of the schedule. It is still reported as work owed."
                    ),
                )
            )
        elif not placed.starts_at and arrived.starts_at:
            changes.append(
                PlanChange(
                    kind="scheduled",
                    subject=item_id,
                    detail=(
                        f"{item_id} had no window and the reviewer booked it for {arrived.when}"
                    ),
                )
            )
        elif placed.starts_at != arrived.starts_at:
            changes.append(
                PlanChange(
                    kind="rescheduled",
                    subject=item_id,
                    detail=f"{item_id} moved from {placed.when} to {arrived.when}",
                )
            )

        if abs(placed.effort_hours - arrived.effort_hours) > 0.005:
            changes.append(
                PlanChange(
                    kind="effort",
                    subject=item_id,
                    detail=(
                        f"{item_id} was estimated at {placed.effort_hours:.1f} engineer-hours "
                        f"and the reviewer made it {arrived.effort_hours:.1f}"
                    ),
                )
            )

    common = [item_id for item_id in agent.order if item_id in after]
    reviewer = [item_id for item_id in human.order if item_id in before]
    if common != reviewer and set(common) == set(reviewer):
        changes.append(
            PlanChange(
                kind="reordered",
                subject="",
                detail=f"the sequence changed from {common} to {reviewer}",
            )
        )

    return PlanDiff(changes=tuple(changes))


@dataclass(frozen=True)
class _Placement:
    """Where one work item ended up in a plan.

    Two spellings of the same fact, and both are needed: the diff *compares* on
    the timestamp, which is exact, and *reports* in words, because the sentence
    it produces ends up in a ticket somebody reads.
    """

    #: ISO timestamp of the window it was booked into, empty when it has none.
    starts_at: str
    #: The same moment in the words a calendar would use.
    when: str
    effort_hours: float
    owner_team: str


def _placements(plan: RemediationPlan) -> dict[str, _Placement]:
    """Where every item in a plan ended up.

    Unscheduled work is present with an empty ``starts_at`` rather than absent,
    which is what lets the diff tell "the reviewer took this out of the
    calendar and reported it" apart from "this item is gone".
    """
    placements: dict[str, _Placement] = {}
    for window in plan.windows:
        for item in window.items:
            placements[item.item_id] = _Placement(
                starts_at=window.starts_at.isoformat(),
                when=_window_text(window),
                effort_hours=item.effort_hours,
                owner_team=item.owner_team,
            )
    for entry in plan.unscheduled:
        placements[entry.item.item_id] = _Placement(
            starts_at="",
            when="no window",
            effort_hours=entry.item.effort_hours,
            owner_team=entry.item.owner_team,
        )
    return placements


# ---------------------------------------------------------------------------
# Recording the decision
# ---------------------------------------------------------------------------


def score_decision(
    trace: RunTrace,
    decision: ApprovalDecision,
    diff: PlanDiff | None,
    *,
    settings: Settings,
) -> None:
    """Write the human's resolution back onto the run as trace scores.

    This is the loop closing. Everything else the observability layer records
    is the system measuring itself — how long a node took, how many tokens it
    spent, whether its own critic objected. A score written here came from
    outside: a person read the plan and said yes, not like that, or no. Over a
    hundred runs that is the only signal in this project with genuine external
    validity, and it is worth more than any amount of self-evaluation.

    Two scores rather than one, because they answer different questions.
    ``approved | edited | rejected`` is categorical and groups; the number of
    changes is numeric and trends. A run of zeroes on the second is the
    interesting result — it is the agents and the reviewer agreeing, measured
    rather than assumed — and it cannot be read off the first.

    A rejection gets no edit score. Zero changes would be indistinguishable
    from an untouched approval, which is the opposite of what happened.
    """
    summary = decision.reason or "(no reason given)"
    if diff is not None and not diff.is_empty:
        summary = f"{summary}\n\n{diff.describe()}"

    trace.score(
        settings.approval_score_name,
        str(decision.decision),
        data_type="CATEGORICAL",
        comment=summary,
    )

    if decision.decision.drafts:
        changes = () if diff is None else diff.changes
        trace.score(
            settings.approval_edit_score_name,
            float(len(changes)),
            data_type="NUMERIC",
            comment=(
                "the reviewer changed nothing"
                if not changes
                else "\n".join(f"- {change.kind}: {change.detail}" for change in changes)
            ),
        )
