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

from bulwark.agents.researcher import DiscardedFinding, Finding, ResearchResult
from bulwark.rag.retrieve import RetrievalTrace
from bulwark.rag.store import RetrievedChunk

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

    cves = ", ".join(f"`{cve}`" for cve in chunk.cve_ids) or "_none named_"
    return (
        f"**{position}. [{chunk.title}]({chunk.source_url})** — {chunk.section}\n\n"
        f"{chunk.source} · published {chunk.published.date().isoformat()} · "
        f"score {hit.score:.3f} · via {hit.retrieved_by}\n\n"
        f"CVEs: {cves}  \n"
        f"`{chunk.chunk_id}`\n\n"
        f"> {preview.replace(chr(10), chr(10) + '> ')}"
    )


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
