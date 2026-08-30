"""Writing an approved plan out as tickets somebody pastes into a tracker.

**This module writes to a local file and nothing else. It will never integrate
with a real ticketing system — not behind a flag, not as an optional extra, not
as a documented "if you want to" example.** That is a decision about what this
project is, not a gap in it. A portfolio piece that can file into somebody's
Jira is a liability: it turns a demonstration into a thing with production
credentials, and the first bad run files ten tickets somebody has to close by
hand. The value being shown here is *that the graph stops for a person*, and a
local file demonstrates that exactly as well as an API call would.

There is no network client in this module and there is a test asserting that by
reading its imports. A comment saying "do not add one" is a comment; a test is
a decision.

**The output is a document a human hands to another human.** Not JSON, not a
schema — a title, a team, the hosts, what it costs the business in plain words,
the window, the effort, and the citations under every claim. Somebody who has
never seen this system should be able to read one section and know what they
are being asked to do on Tuesday night.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC
from pathlib import Path
from typing import TYPE_CHECKING, Any

from bulwark.agents.approval import ApprovalDecision, Decision
from bulwark.agents.planner import RemediationPlan, ScheduledWindow, WorkItem
from bulwark.config import Settings
from bulwark.observability.tracing import SpanKind, span

if TYPE_CHECKING:
    from bulwark.agents.analyst import BusinessAssessment
    from bulwark.agents.state import ResearchedItem


class UnapprovedDraftError(RuntimeError):
    """Something tried to draft a ticket without a human approval behind it.

    The last line of defence rather than the first. The graph is wired so that
    the draft node is unreachable except through an interrupt — see
    ``agents/graph.py`` — and this exception exists for the case where somebody
    later calls the function directly, wires a new edge, or resumes a run with
    a decision that never happened. Two independent mechanisms, because the
    property being protected is the one the whole milestone is about.
    """


@dataclass(frozen=True)
class Ticket:
    """One unit of work, addressed to the team that has to do it."""

    cve_id: str
    owner_team: str
    hostnames: tuple[str, ...]
    effort_hours: float
    #: When it is booked, in words, or why it has no window yet.
    window: str
    scheduled: bool
    #: The analyst's sentence about what this costs the business.
    consequence: str = ""
    #: The researcher's cited claim about the vulnerability.
    evidence: str = ""
    citations: tuple[tuple[str, str], ...] = ()

    @property
    def title(self) -> str:
        """The line that goes in the tracker's subject field."""
        hosts = ", ".join(self.hostnames[:3])
        more = f" and {len(self.hostnames) - 3} more" if len(self.hostnames) > 3 else ""
        return f"Remediate {self.cve_id} on {hosts}{more} ({self.owner_team})"

    def render(self) -> str:
        """One ticket, as Markdown a person can paste into a tracker."""
        lines = [
            f"## {self.title}",
            "",
            f"- **Owning team** — {self.owner_team}",
            f"- **Affected hosts** — {', '.join(self.hostnames)}",
            f"- **Maintenance window** — {self.window}",
            f"- **Estimated effort** — {self.effort_hours:.1f} engineer-hours",
            "",
            "### Why this matters",
            "",
            self.consequence
            or (
                "No business consequence was written for this item. That is a gap in this "
                "run rather than a statement that the item is unimportant."
            ),
        ]

        if self.evidence:
            lines.extend(["", "### What the advisory says", "", self.evidence])

        lines.extend(["", "### Evidence", ""])
        if self.citations:
            lines.extend(
                f"- `{chunk_id}` — {source_url}" for chunk_id, source_url in self.citations
            )
        else:
            # A ticket with no citation should not exist: only evidenced work
            # reaches the plan. Saying so is better than an empty heading,
            # because an empty heading reads as a formatting slip rather than
            # as the thing somebody should go and check.
            lines.append(
                "- None. This item reached the plan without surviving evidence, which "
                "should not be possible — do not action this ticket, report it."
            )

        return "\n".join(lines)


@dataclass(frozen=True)
class TicketDraft:
    """Every ticket from one approved run, and the file they were written to."""

    tickets: tuple[Ticket, ...]
    path: Path
    decision: Decision
    #: What the reviewer changed, one line each. Empty on a plain approval.
    changes: tuple[str, ...] = ()

    @property
    def effort_hours(self) -> float:
        """Engineer-hours across every drafted ticket."""
        return sum(ticket.effort_hours for ticket in self.tickets)


def build_tickets(
    plan: RemediationPlan,
    *,
    researched: Sequence[ResearchedItem] = (),
    assessments: Sequence[BusinessAssessment] = (),
) -> tuple[Ticket, ...]:
    """Turn an approved plan into tickets, scheduled work first.

    Unscheduled work becomes a ticket too, and that is deliberate. Work with no
    window is work somebody has to negotiate a window for, which is a task with
    an owner and a cost — writing it into the plan and then omitting it from
    the output is how the estate quietly looks smaller than it is.
    """
    claims: Mapping[str, ResearchedItem] = {item["cve_id"]: item for item in researched}
    consequences = {
        assessment.cve_id: assessment.consequence
        for assessment in assessments
        if assessment.consequence
    }

    def build(item: WorkItem, *, window: str, scheduled: bool) -> Ticket:
        researched_item = claims.get(item.cve_id)
        return Ticket(
            cve_id=item.cve_id,
            owner_team=item.owner_team,
            hostnames=item.hostnames,
            effort_hours=round(item.effort_hours, 2),
            window=window,
            scheduled=scheduled,
            consequence=consequences.get(item.cve_id, ""),
            evidence="" if researched_item is None else researched_item["claim"],
            citations=() if researched_item is None else tuple(researched_item["citations"]),
        )

    tickets = [
        build(item, window=_window_text(window), scheduled=True)
        for window in plan.windows
        for item in window.items
    ]
    tickets.extend(
        build(entry.item, window=f"none yet — {entry.reason}", scheduled=False)
        for entry in plan.unscheduled
    )
    return tuple(tickets)


def _window_text(window: ScheduledWindow) -> str:
    """One booked window, in the words a calendar invitation would use."""
    return f"{window.starts_at:%A %d %B %Y}, {window.starts_at:%H:%M}-{window.ends_at:%H:%M} UTC"


def render_draft(
    tickets: Sequence[Ticket],
    *,
    request: str,
    decision: ApprovalDecision,
    changes: Sequence[str] = (),
    gaps: Sequence[str] = (),
    run_id: str = "",
) -> str:
    """Render the whole draft: the header, every ticket, and what is missing.

    The header is not decoration. Whoever opens this file weeks later needs to
    know which question produced it, that a person approved it, whether that
    person changed anything, and what the run could not do — in that order,
    before the first ticket.
    """
    stamp = decision.decided_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Remediation tickets — draft",
        "",
        f"- **Request** — {request}",
        f"- **Decision** — {decision.decision} at {stamp}",
        f"- **Tickets** — {len(tickets)}",
        f"- **Total effort** — {sum(ticket.effort_hours for ticket in tickets):.1f} engineer-hours",
    ]
    if run_id:
        lines.append(f"- **Run** — `{run_id}`")
    if decision.reason:
        lines.append(f"- **Reviewer's note** — {decision.reason}")
    lines.extend(
        [
            "",
            "> Drafted by Bulwark and approved by a person. These tickets were filed "
            "nowhere: this file is the whole output, and pasting them into a tracker "
            "is a human step, on purpose.",
            "",
        ]
    )

    if changes:
        lines.extend(
            [
                "## What the reviewer changed",
                "",
                "The agents proposed one plan and a person signed a different one. The "
                "differences are recorded here because they are the most useful thing this "
                "system produces about itself.",
                "",
            ]
        )
        lines.extend(f"- {change}" for change in changes)
        lines.append("")

    for ticket in tickets:
        lines.extend([ticket.render(), ""])

    lines.extend(["", "## What this run could not do", ""])
    if gaps:
        lines.extend(f"- {gap}" for gap in dict.fromkeys(gaps))
    else:
        lines.append("Nothing was set aside: every stage of this run completed.")

    return "\n".join(lines).rstrip() + "\n"


def write_draft(
    plan: RemediationPlan,
    *,
    request: str,
    decision: ApprovalDecision,
    settings: Settings,
    researched: Sequence[ResearchedItem] = (),
    assessments: Sequence[BusinessAssessment] = (),
    changes: Sequence[str] = (),
    gaps: Sequence[str] = (),
    run_id: str = "",
) -> TicketDraft:
    """Draft the tickets for one approved run and write them to a local file.

    Args:
        plan: The approved plan. On an edited decision this is the *reviewer's*
            plan, not the agents' — the whole point of the edit path.
        request: The analyst's original question, for the header.
        decision: The human resolution. Anything other than an approval or an
            edit raises.
        settings: For :attr:`~bulwark.config.Settings.ticket_draft_dir`.
        researched: The evidenced items, for citations and advisory prose.
        assessments: The analyst's framing, for the business consequence.
        changes: What the reviewer changed, one line each.
        gaps: What the run could not do.
        run_id: This run's trace identifier, so a draft can be traced back.

    Returns:
        The draft, including the path written.

    Raises:
        UnapprovedDraftError: No approval, or a rejection. Nothing is written.
    """
    if decision.decision is Decision.REJECTED or not decision.decision.drafts:
        msg = (
            f"a ticket draft was requested for a run whose resolution was "
            f"{decision.decision!s}. Nothing is drafted without an approval, and the "
            f"reviewer's reason was: {decision.reason or '(none recorded)'}"
        )
        raise UnapprovedDraftError(msg)

    with span("tool.ticket_draft", kind=SpanKind.TOOL) as tool:
        tickets = build_tickets(plan, researched=researched, assessments=assessments)
        document = render_draft(
            tickets,
            request=request,
            decision=decision,
            changes=changes,
            gaps=gaps,
            run_id=run_id,
        )

        directory = Path(settings.ticket_draft_dir)
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / _filename(decision, run_id)
        path.write_text(document, encoding="utf-8")

        tool.annotate(
            tickets=len(tickets),
            scheduled=sum(1 for ticket in tickets if ticket.scheduled),
            decision=str(decision.decision),
            changes=len(changes),
            path=str(path),
        )
        return TicketDraft(
            tickets=tickets,
            path=path,
            decision=decision.decision,
            changes=tuple(changes),
        )


def _filename(decision: ApprovalDecision, run_id: str) -> str:
    """One file per approved run, named so a directory listing sorts by time."""
    stamp = decision.decided_at.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    suffix = f"-{run_id[:8]}" if run_id else ""
    return f"tickets-{stamp}{suffix}.md"


def as_dict(draft: TicketDraft) -> dict[str, Any]:
    """JSON-shaped, for the graph state and the evaluation contract."""
    return {
        "path": str(draft.path),
        "decision": str(draft.decision),
        "tickets": [
            {
                "cve_id": ticket.cve_id,
                "owner_team": ticket.owner_team,
                "hostnames": list(ticket.hostnames),
                "effort_hours": ticket.effort_hours,
                "window": ticket.window,
                "scheduled": ticket.scheduled,
            }
            for ticket in draft.tickets
        ],
        "changes": list(draft.changes),
    }
