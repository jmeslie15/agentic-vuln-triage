"""Rendering, tested without a browser.

Every string the analyst sees is built here rather than in ``ui/app.py``, which
is why these are unit tests and why the Chainlit module stays thin.
"""

from __future__ import annotations

from datetime import UTC, datetime

from bulwark.agents.researcher import (
    ABSTENTION_ANSWER,
    DiscardedFinding,
    Finding,
    ResearchResult,
)
from bulwark.rag.chunking import Chunk
from bulwark.rag.retrieve import RetrievalTrace
from bulwark.rag.store import RetrievedChunk
from bulwark.ui.components import (
    render_answer,
    render_chunk,
    render_discarded,
    render_result,
    render_trace,
)

SOURCE_URL = "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"


def make_chunk() -> Chunk:
    return Chunk(
        chunk_id="GHSA-jfh8-c2jp-5v3q#patches",
        advisory_id="GHSA-jfh8-c2jp-5v3q",
        source="ghsa",
        source_url=SOURCE_URL,
        title="Remote code injection in Log4j",
        section="Patches",
        published=datetime(2021, 12, 10, tzinfo=UTC),
        cve_ids=("CVE-2021-44228",),
        text="[ghsa · CVE-2021-44228 · Patches]\nLog4j 2.15.0 removes message lookups.",
    )


def make_finding() -> Finding:
    return Finding(
        cve_id="CVE-2021-44228",
        claim="Log4j 2.15.0 removes the message lookup behaviour.",
        source_url=SOURCE_URL,
        chunk_id="GHSA-jfh8-c2jp-5v3q#patches",
        confidence=0.92,
    )


class TestCitationRendering:
    def test_a_citation_is_a_followable_link(self):
        # A citation nobody can follow is decoration.
        rendered = render_chunk(RetrievedChunk(make_chunk(), 0.8, "identifier"), 1)

        assert f"({SOURCE_URL})" in rendered

    def test_the_chunk_identifier_is_shown_verbatim(self):
        # So a reader can check the claim against the exact text it came from,
        # rather than against the advisory as a whole.
        rendered = render_chunk(RetrievedChunk(make_chunk(), 0.8, "identifier"), 1)

        assert "GHSA-jfh8-c2jp-5v3q#patches" in rendered

    def test_a_finding_card_carries_source_evidence_and_confidence(self):
        rendered = render_result(
            ResearchResult(question="q", answer="a", findings=(make_finding(),))
        )

        assert SOURCE_URL in rendered
        assert "GHSA-jfh8-c2jp-5v3q#patches" in rendered
        assert "0.92" in rendered

    def test_which_arms_found_a_chunk_is_visible(self):
        rendered = render_chunk(RetrievedChunk(make_chunk(), 0.8, "identifier+lexical"), 1)

        assert "identifier+lexical" in rendered


class TestTraceRendering:
    def test_every_arm_is_reported(self):
        trace = RetrievalTrace(
            query="CVE-2021-44228",
            identifiers=("CVE-2021-44228",),
            vector_hits=30,
            lexical_hits=5,
            identifier_hits=2,
            fused_hits=20,
            reranked=True,
            returned=6,
        )

        rendered = render_trace(trace)

        assert "Vector search returned **30**" in rendered
        assert "Full-text search returned **5**" in rendered
        assert "**2** exact matches" in rendered
        assert "**ran**" in rendered

    def test_a_question_with_no_identifier_says_so(self):
        trace = RetrievalTrace(
            query="what should we patch first",
            identifiers=(),
            vector_hits=30,
            lexical_hits=5,
            identifier_hits=0,
            fused_hits=20,
            reranked=False,
            returned=6,
        )

        rendered = render_trace(trace)

        assert "No identifier in the question" in rendered
        assert "**skipped**" in rendered


class TestAbstentionRendering:
    def test_an_abstention_gets_a_heading_of_its_own(self):
        result = ResearchResult(
            question="q",
            answer=ABSTENTION_ANSWER,
            abstained=True,
            abstention_reason="no advisory covers it",
        )

        rendered = render_answer(result)

        assert rendered.startswith("## No supporting evidence")
        assert "no advisory covers it" in rendered
        assert "No ranking is offered" in rendered

    def test_an_answer_gets_a_plain_heading(self):
        result = ResearchResult(question="q", answer="Upgrade to 2.15.0.")

        assert render_answer(result).startswith("## Answer")


class TestDiscardRendering:
    def test_discards_are_shown_not_hidden(self):
        # Burying them would make the surviving finding look better evidenced
        # than it is.
        discarded = (
            DiscardedFinding(
                raw={"cve_id": "CVE-2021-44228"},
                reason="cites chunk_id 'made-up', which was not among the 6 chunks retrieved",
            ),
        )

        rendered = render_discarded(discarded)

        assert "1 claim(s) were discarded" in rendered
        assert "CVE-2021-44228" in rendered
        assert "not among the 6 chunks" in rendered

    def test_no_discards_renders_nothing(self):
        assert render_discarded(()) == ""

    def test_the_whole_result_composes_answer_findings_and_discards(self):
        result = ResearchResult(
            question="q",
            answer="Upgrade to 2.15.0.",
            findings=(make_finding(),),
            discarded=(DiscardedFinding(raw={"cve_id": "CVE-9999-1"}, reason="fabricated"),),
        )

        rendered = render_result(result)

        assert "## Answer" in rendered
        assert "## Findings" in rendered
        assert "discarded" in rendered
