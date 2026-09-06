"""Searching the advisory corpus, with provenance welded on.

The important property of this module is what it *cannot* do: there is no way
to get advisory text out of it without the citation that goes with it. The
return type is a list of :class:`CitedChunk`, every field of which is required,
and the rendering helper refuses to emit text without an identifier and a URL
beside it.

That is not politeness. An agent that can obtain a paragraph of advisory prose
detached from its source is an agent that can make a claim it cannot cite, and
no amount of prompt instruction reliably prevents it from doing so. Removing
the capability is more effective than asking.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Annotated

from pydantic import BaseModel, ConfigDict, Field

from bulwark.config import Settings, get_settings
from bulwark.observability.tracing import SpanKind, span
from bulwark.rag.retrieve import retrieve
from bulwark.rag.store import ChunkStore

if TYPE_CHECKING:
    from langchain_core.tools import BaseTool

#: Upper bound on how many chunks one call may return, whatever the model asks
#: for. Every chunk is untrusted text from the internet, so a wide context is
#: both more expensive and more attackable; a model that asks for fifty is
#: usually about to summarise rather than to cite.
MAX_RESULTS = 12


class CitedChunk(BaseModel):
    """One retrieved chunk, inseparable from its citation.

    Every field is required. There is no constructor here that produces text
    without ``chunk_id`` and ``source_url`` beside it, which is what makes the
    cite-or-abstain rule enforceable rather than merely requested.
    """

    model_config = ConfigDict(frozen=True)

    chunk_id: str
    source_url: str
    source: str
    title: str
    section: str
    published: str
    cve_ids: tuple[str, ...]
    #: The CVEs this chunk is about, as opposed to the ones it names. Rendered
    #: separately below, because the difference is invisible in prose: an
    #: advisory that opens "the fix for CVE-X was incomplete" is about neither
    #: CVE-X nor obviously about the other one.
    subject_cve_ids: tuple[str, ...] = ()
    text: str
    relevance: float

    @property
    def mentioned_cve_ids(self) -> tuple[str, ...]:
        """CVEs this chunk names without being about them."""
        subject = {cve.upper() for cve in self.subject_cve_ids}
        return tuple(cve for cve in self.cve_ids if cve.upper() not in subject)

    def render(self) -> str:
        """Render for a model to read, identifiers first.

        ``about`` and ``also mentions`` are separate lines rather than one
        ``cve_ids`` list, because the list was read as permission to cite this
        chunk for any identifier in it — which is how an advisory about one CVE
        came to be quoted as the advisory for another.
        """
        mentioned = self.mentioned_cve_ids
        lines = [
            f"chunk_id: {self.chunk_id}",
            f"source_url: {self.source_url}",
            f"source: {self.source} ({self.published})",
            f"about: {', '.join(self.subject_cve_ids) or '(no CVE named)'}",
        ]
        if mentioned:
            lines.append(f"also mentions (not citable for these): {', '.join(mentioned)}")
        lines.append(f"section: {self.title} — {self.section}")
        lines.append(f"text:\n{self.text}")
        return "\n".join(lines)


class AdvisorySearchArgs(BaseModel):
    """Arguments for :func:`search_advisories`."""

    query: Annotated[
        str,
        Field(
            min_length=3,
            description=(
                "What to search for. A question, a CVE identifier such as "
                "CVE-2021-44228, a vendor advisory identifier such as "
                "RHSA-2026:12345, or a product name. Identifiers are matched "
                "exactly as well as semantically, so paste them verbatim "
                "rather than describing them."
            ),
        ),
    ]
    limit: Annotated[
        int,
        Field(
            default=6,
            ge=1,
            le=MAX_RESULTS,
            description=(
                f"How many chunks to return, at most {MAX_RESULTS}. Ask for "
                f"more only when comparing several advisories; a narrower "
                f"query beats a wider result set."
            ),
        ),
    ] = 6


def search_advisories(
    query: str,
    *,
    store: ChunkStore,
    limit: int = 6,
    settings: Settings | None = None,
) -> list[CitedChunk]:
    """Search published security advisories for text relevant to a query.

    Use this before making any claim about a vulnerability. It searches a local
    corpus of GitHub Security Advisories and Cisco, Red Hat and Microsoft
    vendor advisories, matching both on meaning and on exact identifiers.

    An empty result means the corpus holds nothing on the subject. That is a
    real and useful answer: say so and decline to rank. It does not mean the
    vulnerability is harmless, and it is not an invitation to answer from
    memory.

    Args:
        query: What to search for. Paste identifiers verbatim.
        store: The corpus.
        limit: Maximum chunks to return.
        settings: Override the process settings, for tests.

    Returns:
        Chunks in relevance order, each carrying the citation needed to use it.
        Text and provenance are not separable.
    """
    resolved = settings or get_settings()

    with span("tool.advisory_search", kind=SpanKind.TOOL) as tool:
        tool.annotate(query=query, limit=min(limit, MAX_RESULTS))

        hits, _ = retrieve(
            query,
            store=store,
            settings=resolved,
            limit=min(limit, MAX_RESULTS),
        )

        results = [
            CitedChunk(
                chunk_id=hit.chunk.chunk_id,
                source_url=hit.chunk.source_url,
                source=hit.chunk.source,
                title=hit.chunk.title,
                section=hit.chunk.section,
                published=hit.chunk.published.date().isoformat(),
                cve_ids=hit.chunk.cve_ids,
                subject_cve_ids=hit.chunk.subject_cve_ids,
                text=hit.chunk.text,
                relevance=hit.score,
            )
            for hit in hits
        ]

        tool.annotate(
            returned=len(results),
            chunk_ids=[chunk.chunk_id for chunk in results],
        )
        if not results:
            # An empty corpus answer is the input to an abstention, and
            # abstentions are the thing the eval harness weights most heavily.
            # Worth being able to find in a trace without reading the output.
            tool.warn("corpus returned nothing for this query")

        return results


def build_advisory_search_tool(
    store: ChunkStore,
    settings: Settings | None = None,
) -> BaseTool:
    """Build the LangChain tool, bound to a corpus.

    A factory rather than a module-level ``@tool``: the store is a live
    connection, and a tool that opens its own would leak one per call.
    """
    from langchain_core.tools import StructuredTool

    resolved = settings or get_settings()

    def _run(query: str, limit: int = 6) -> str:
        results = search_advisories(query, store=store, limit=limit, settings=resolved)
        if not results:
            return (
                "No advisory in the corpus matches this query. The corpus has "
                "nothing to cite on this subject; say so rather than answering "
                "from memory."
            )
        return "\n\n---\n\n".join(chunk.render() for chunk in results)

    return StructuredTool.from_function(
        func=_run,
        name="advisory_search",
        description=(search_advisories.__doc__ or "").strip(),
        args_schema=AdvisorySearchArgs,
    )
