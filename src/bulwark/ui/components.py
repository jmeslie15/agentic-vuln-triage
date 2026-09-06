"""Rendering findings, citations and retrieval traces.

Kept apart from :mod:`bulwark.ui.app` so that every string the user sees can be
unit-tested without starting a web server. Nothing here touches Chainlit; these
functions take results and return Markdown.

The rendering rules are not cosmetic. A citation renders as a clickable link to
the actual advisory, because a citation nobody can follow is decoration. A
discarded finding is shown rather than hidden, because "the model tried to
claim this and could not support it" is information about how much to trust the
rest. And an abstention is rendered as prominently as an answer, because the
whole point is that declining to answer is a first-class result.
"""

from __future__ import annotations

from collections.abc import Sequence

from bulwark.agents.approval import (
    ApprovalDecision,
    ApprovalRequest,
    Decision,
    PlanDiff,
    Recommendation,
)
from bulwark.agents.researcher import DiscardedFinding, Finding, ResearchResult
from bulwark.observability.metrics import RunMetrics
from bulwark.rag.retrieve import RetrievalTrace
from bulwark.rag.store import RetrievedChunk
from bulwark.tools.ticket_draft import TicketDraft

#: How much of a chunk to show in the evidence panel before trimming. The full
#: text is always one click away at the source URL.
_PREVIEW_CHARACTERS = 400


def render_trace(trace: RetrievalTrace) -> str:
    """Describe what each retrieval arm contributed.

    This is the "watch the retrieval steps" half of the milestone's demo. It is
    written as a sentence per arm rather than a table because the interesting
    part is the comparison — an identifier query that matched nothing exactly
    is a different situation from one that matched twelve chunks.
    """
    lines = [
        f"**Query** `{trace.query}`",
        "",
        f"- Vector search returned **{trace.vector_hits}** candidates",
        f"- Full-text search returned **{trace.lexical_hits}** candidates",
    ]

    if trace.identifiers:
        identifiers = ", ".join(f"`{identifier}`" for identifier in trace.identifiers)
        lines.append(
            f"- Identifier search on {identifiers} returned "
            f"**{trace.identifier_hits}** exact matches"
        )
    else:
        lines.append("- No identifier in the question, so exact-match search did not run")

    lines.append(f"- Reciprocal rank fusion kept **{trace.fused_hits}**")
    lines.append(
        f"- Cross-encoder rerank: **{'ran' if trace.reranked else 'skipped'}**, "
        f"returning **{trace.returned}** chunks"
    )
    return "\n".join(lines)


def render_chunk(hit: RetrievedChunk, position: int) -> str:
    """Render one retrieved chunk with its provenance and a source link."""
    chunk = hit.chunk
    preview = chunk.text.strip()
    if len(preview) > _PREVIEW_CHARACTERS:
        preview = f"{preview[:_PREVIEW_CHARACTERS].rstrip()}…"

    # Split the same way the researcher sees it. One "CVEs:" list next to a
    # retrieved chunk reads as "this is evidence for all of these", which is
    # the reading that put one advisory's prose under another CVE's heading.
    subject = {cve.upper() for cve in chunk.subject_cve_ids}
    about = ", ".join(f"`{cve}`" for cve in chunk.subject_cve_ids) or "_none named_"
    mentioned = ", ".join(f"`{cve}`" for cve in chunk.cve_ids if cve.upper() not in subject)
    lines = [
        f"**{position}. [{chunk.title}]({chunk.source_url})** — {chunk.section}\n",
        f"{chunk.source} · published {chunk.published.date().isoformat()} · "
        f"score {hit.score:.3f} · via {hit.retrieved_by}\n",
        f"About: {about}  ",
    ]
    if mentioned:
        lines.append(f"Also mentions: {mentioned}  ")
    lines.append(f"`{chunk.chunk_id}`\n")
    lines.append(f"> {preview.replace(chr(10), chr(10) + '> ')}")
    return "\n".join(lines)


def render_finding(finding: Finding, position: int) -> str:
    """Render one cited finding as a risk card.

    The citation is a link and the ``chunk_id`` is shown verbatim, so a reader
    can go and check the claim against the exact piece of text it came from
    rather than against the advisory as a whole.
    """
    return (
        f"### {position}. {finding.cve_id}\n\n"
        f"{finding.claim}\n\n"
        f"**Source** · [{finding.source_url}]({finding.source_url})  \n"
        f"**Evidence** · `{finding.chunk_id}`  \n"
        f"**Confidence** · {finding.confidence:.2f}"
    )


def render_discarded(discarded: tuple[DiscardedFinding, ...]) -> str:
    """Render the claims that failed citation checking.

    Shown, not hidden. A model that tried to make four claims and could support
    one is telling you something useful about the other three, and burying that
    would make the surviving finding look better evidenced than it is.
    """
    if not discarded:
        return ""

    lines = [
        f"**{len(discarded)} claim(s) were discarded before you saw them.** "
        "A finding that cannot be traced to retrieved evidence is dropped by the "
        "schema, not softened.",
        "",
    ]
    for item in discarded:
        cve = item.raw.get("cve_id", "unattributed")
        lines.append(f"- `{cve}` — {item.reason}")
    return "\n".join(lines)


def render_answer(result: ResearchResult) -> str:
    """Render the headline answer, abstention included.

    An abstention gets a heading of its own. It is not an error state and it is
    not a smaller answer than any other — the corpus having nothing to say is
    frequently the most useful thing the system can tell an analyst.
    """
    if result.abstained:
        reason = result.abstention_reason or "no supporting evidence was retrieved"
        return (
            f"## No supporting evidence\n\n"
            f"{result.answer}\n\n"
            f"**Why** · {reason}\n\n"
            f"_No ranking is offered for this question. The corpus holds nothing "
            f"citable, and answering anyway would mean reasoning from the model's "
            f"own memory rather than from evidence._"
        )

    return f"## Answer\n\n{result.answer}"


def render_findings(findings: tuple[Finding, ...]) -> str:
    """Render every surviving finding as a sequence of risk cards."""
    if not findings:
        return ""
    cards = [render_finding(finding, position) for position, finding in enumerate(findings, 1)]
    return "## Findings\n\n" + "\n\n---\n\n".join(cards)


def render_result(result: ResearchResult) -> str:
    """Render a whole research result: answer, findings, discards.

    Used by the UI and by anything that wants the same output without one.
    """
    sections = [render_answer(result)]

    findings = render_findings(result.findings)
    if findings:
        sections.append(findings)

    discarded = render_discarded(result.discarded)
    if discarded:
        sections.append(discarded)

    return "\n\n".join(sections)


# ---------------------------------------------------------------------------
# The approval gate
# ---------------------------------------------------------------------------


def render_run_summary(metrics: RunMetrics) -> str:
    """What the run cost, per stage.

    Shown before the decision rather than after it. A reviewer deciding whether
    to send a plan back is entitled to know what sending it back costs, and a
    figure that only appears once the work is done is a figure that informs
    nothing.
    """
    lines = [
        f"**{metrics.model_calls}** model call(s) · **{metrics.total_tokens:,}** tokens · "
        f"**${metrics.cost_usd:.4f}** · **{metrics.wall_clock_seconds:.0f}s** across "
        f"{metrics.span_count} spans",
        "",
        "| Stage | Calls | Seconds | Tokens |",
        "|---|---:|---:|---:|",
    ]
    lines.extend(
        f"| `{node.name}` | {node.calls} | {node.total_seconds:.1f} | {node.total_tokens:,} |"
        for node in metrics.nodes
        if node.name.startswith("node.")
    )
    return "\n".join(lines)


def render_recommendation(item: Recommendation, position: int) -> str:
    """One piece of work, with its evidence under it.

    The citation is a link for the same reason it is in a finding card: a
    reviewer approving work is making a claim about evidence they can check,
    and evidence nobody can open is evidence nobody checked.
    """
    lines = [
        f"**{position}. {item.cve_id}** — {item.owner_team} — {', '.join(item.hostnames)}",
        "",
        f"- **When** · {item.window}",
        f"- **Effort** · {item.effort_hours:.1f} engineer-hours",
        f"- **Assessed risk** · {item.risk_score:.2f}",
    ]
    if item.consequence:
        lines.append(f"- **Consequence** · {item.consequence}")
    if item.claim:
        lines.extend(["", f"> {item.claim}"])
    if item.citations:
        lines.append("")
        lines.extend(f"- `{chunk_id}` — [{url}]({url})" for chunk_id, url in item.citations)
    return "\n".join(lines)


def render_gate(request: ApprovalRequest) -> str:
    """The whole decision, on one screen.

    Ordered by what a reviewer needs first: whether anything is disputed, then
    what they are being asked to sign, then what the run could not do. The
    objections come *before* the work deliberately — a screen that opens with a
    tidy schedule and buries the critic's unresolved complaint at the bottom is
    a screen designed to be approved.
    """
    lines = [
        "# A person has to decide",
        "",
        f"**{len(request.scheduled)}** scheduled item(s), "
        f"**{len(request.recommendations) - len(request.scheduled)}** without a window, "
        f"**{request.effort_hours:.1f}** engineer-hours in total. Nothing has been drafted "
        f"and nothing will be until you say so.",
        "",
    ]

    if request.unresolved:
        lines.append("## Objections nobody settled")
        lines.append("")
        if request.escalated:
            lines.append(
                f"The critic sent this plan back {request.revisions} time(s) and these "
                f"objections are still standing. The revision loop stopped rather than "
                f"looping; settling this is what you are here for."
            )
        else:
            lines.append("The critic raised these and they are still open.")
        lines.append("")
        lines.extend(
            f"- **{objection.kind}**"
            + (" (computed)" if objection.computed else " (judged)")
            + f" — {objection.detail}"
            for objection in request.unresolved
        )
        lines.append("")
    if request.resolved_count:
        lines.append(
            f"_{request.resolved_count} earlier objection(s) were raised and answered by a "
            f"revision._"
        )
        lines.append("")

    lines.append("## The work")
    lines.append("")
    if request.recommendations:
        lines.extend(
            render_recommendation(item, position)
            for position, item in enumerate(request.recommendations, start=1)
        )
    else:
        lines.append(
            "Nothing was scheduled. Approving this drafts nothing; the gaps below say why."
        )
    lines.append("")

    lines.extend(["## What this run could not do", ""])
    if request.gaps:
        lines.extend(f"- {gap}" for gap in request.gaps)
    else:
        lines.append("Nothing was set aside: every stage of this run completed.")

    lines.extend(
        [
            "",
            f"_This run cost ${request.cost_usd:.4f}, {request.tokens:,} tokens and "
            f"{request.wall_clock_seconds:.0f}s._",
        ]
    )
    return "\n".join(lines)


def render_plan_preview(recommendations: Sequence[Recommendation]) -> str:
    """The schedule as it currently stands while somebody is editing it.

    A table rather than cards. During an edit the question is "what does the
    week look like now", and that is a question about shape — nine rows a
    reviewer can scan and compare, not nine sections they have to scroll.
    """
    if not recommendations:
        return "_Nothing is scheduled._"

    lines = [
        "| # | Vulnerability | Team | Hosts | When | Hours |",
        "|---:|---|---|---|---|---:|",
    ]
    lines.extend(
        f"| {position} | {item.cve_id} | {item.owner_team} | "
        f"{', '.join(item.hostnames[:3])} | {item.window} | {item.effort_hours:.1f} |"
        for position, item in enumerate(recommendations, start=1)
    )
    return "\n".join(lines)


def render_diff(diff: PlanDiff) -> str:
    """What the reviewer changed, in the words the record will keep."""
    if diff.is_empty:
        return "**No changes.** The plan you are approving is the plan the agents produced."
    lines = [f"**{len(diff.changes)} change(s).**", ""]
    lines.extend(f"- **{change.kind}** — {change.detail}" for change in diff.changes)
    return "\n".join(lines)


def render_decision(decision: ApprovalDecision, draft: TicketDraft | None) -> str:
    """The receipt: what was decided, and what came of it."""
    if decision.decision is Decision.REJECTED:
        return (
            f"## Rejected\n\n"
            f"Nothing was drafted. Your reason is on the run: _{decision.reason}_\n\n"
            f"The identification and the assessment stand — a rejected plan is a rejected "
            f"plan, not a finding that the estate is fine."
        )

    if draft is None:
        return (
            "## Approved, but nothing was drafted\n\n"
            "The decision was recorded and the draft stage produced no file. That is a "
            "fault in this run rather than an outcome; the gaps in the brief say what "
            "went wrong."
        )

    verb = "approved unchanged" if decision.decision is Decision.APPROVED else "approved with edits"
    lines = [
        f"## {len(draft.tickets)} ticket(s) drafted",
        "",
        f"You {verb}. They were written to `{draft.path}` and filed nowhere — pasting "
        f"them into a tracker is a human step, on purpose.",
        "",
    ]
    if draft.changes:
        lines.extend(["**What you changed:**", ""])
        lines.extend(f"- {change}" for change in draft.changes)
        lines.append("")
    lines.extend(
        f"- **{ticket.title}** — {ticket.window}, {ticket.effort_hours:.1f}h"
        for ticket in draft.tickets
    )
    return "\n".join(lines)
