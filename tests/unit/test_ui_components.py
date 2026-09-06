"""Rendering, tested without a browser.

Every string the analyst sees is built here rather than in ``ui/app.py``, which
is why these are unit tests and why the Chainlit module stays thin.
"""

from __future__ import annotations

from datetime import UTC, datetime

from bulwark.agents.approval import (
    ApprovalDecision,
    ApprovalRequest,
    Decision,
    PlanChange,
    PlanDiff,
    Recommendation,
)
from bulwark.agents.critic import Objection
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
    render_decision,
    render_diff,
    render_discarded,
    render_gate,
    render_plan_preview,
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

    def test_a_chunk_card_separates_what_it_is_about_from_what_it_names(self):
        # The reader of this card decides whether a claim is supported. One
        # undifferentiated CVE list invites the same mistake the researcher's
        # validator now refuses.
        chunk = make_chunk().model_copy(
            update={
                "cve_ids": ("CVE-2021-44228", "CVE-2021-45046"),
                "subject_cve_ids": ("CVE-2021-45046",),
            }
        )

        rendered = render_chunk(RetrievedChunk(chunk, 0.8, "identifier"), 1)

        assert "About: `CVE-2021-45046`" in rendered
        assert "Also mentions: `CVE-2021-44228`" in rendered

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


# ---------------------------------------------------------------------------
# The approval gate
# ---------------------------------------------------------------------------


def _recommendation(**overrides):
    fields = {
        "item_id": "CVE-2021-44228::payments",
        "cve_id": "CVE-2021-44228",
        "owner_team": "payments",
        "hostnames": ("acme-pay-01",),
        "effort_hours": 3.0,
        "risk_score": 88.4,
        "window": "Tuesday 04 August, 02:00-06:00 UTC (payments)",
        "maintenance_window": "0 2 * * 2",
        "scheduled": True,
        "consequence": "Card payment processing stops.",
        "claim": "Log4j before 2.15.0 executes attacker-supplied code.",
        "citations": (("GHSA-jfh8#summary", SOURCE_URL),),
    }
    return Recommendation(**{**fields, **overrides})


def _request(**overrides):
    fields = {
        "request": "What should we patch this week?",
        "recommendations": (_recommendation(),),
        "unresolved": (),
        "resolved_count": 0,
        "escalated": False,
        "revisions": 0,
        "gaps": (),
        "effort_hours": 3.0,
        "cost_usd": 0.0,
        "tokens": 1200,
        "wall_clock_seconds": 42.0,
        "brief": "# What to do this week",
    }
    return ApprovalRequest(**{**fields, **overrides})


def test_the_gate_says_plainly_that_nothing_has_been_drafted():
    rendered = render_gate(_request())

    assert "Nothing has been drafted" in rendered
    assert "3.0" in rendered


def test_the_gate_shows_the_evidence_under_every_recommendation():
    # A reviewer approving work is making a claim about evidence they can
    # check, and evidence nobody can open is evidence nobody checked.
    rendered = render_gate(_request())

    assert "CVE-2021-44228" in rendered
    assert "Card payment processing stops." in rendered
    assert f"[{SOURCE_URL}]({SOURCE_URL})" in rendered
    assert "GHSA-jfh8#summary" in rendered


def test_unresolved_objections_come_before_the_work():
    # A screen that opens with a tidy schedule and buries the critic's
    # unresolved complaint at the bottom is a screen designed to be approved.
    rendered = render_gate(
        _request(
            unresolved=(Objection(kind="implausible-effort", detail="two hours is optimistic"),),
            escalated=True,
            revisions=2,
        )
    )

    assert rendered.index("implausible-effort") < rendered.index("## The work")
    assert "sent this plan back 2 time(s)" in rendered
    assert "two hours is optimistic" in rendered


def test_a_gate_with_nothing_scheduled_says_approving_drafts_nothing():
    rendered = render_gate(_request(recommendations=(), effort_hours=0.0))

    assert "Approving this drafts nothing" in rendered


def test_the_gate_reports_what_the_run_could_not_do():
    rendered = render_gate(_request(gaps=("one host was never assessed",)))

    assert "one host was never assessed" in rendered


def test_the_preview_is_a_table_a_reviewer_can_scan():
    rendered = render_plan_preview((_recommendation(), _recommendation(cve_id="CVE-2020-3580")))

    assert rendered.count("| 1 |") == 1
    assert "CVE-2020-3580" in rendered


def test_an_empty_preview_says_so_rather_than_rendering_an_empty_table():
    assert "Nothing is scheduled" in render_plan_preview(())


def test_an_unchanged_plan_renders_as_no_changes():
    assert "No changes" in render_diff(PlanDiff())


def test_a_diff_names_every_change():
    diff = PlanDiff(
        changes=(
            PlanChange(kind="unscheduled", subject="CVE-2021-44228::payments", detail="taken out"),
            PlanChange(kind="effort", subject="CVE-2020-3580::network", detail="2.0 to 8.0"),
        )
    )
    rendered = render_diff(diff)

    assert "2 change(s)" in rendered
    assert "taken out" in rendered
    assert "2.0 to 8.0" in rendered


def test_a_rejection_receipt_keeps_the_reason_and_claims_nothing_about_the_estate():
    rendered = render_decision(
        ApprovalDecision(decision=Decision.REJECTED, reason="change freeze"),
        None,
    )

    assert "change freeze" in rendered
    assert "not a finding that the estate is fine" in rendered


def test_an_approval_with_no_draft_behind_it_reads_as_a_fault_not_a_result():
    rendered = render_decision(ApprovalDecision(decision=Decision.APPROVED), None)

    assert "nothing was drafted" in rendered.lower()
    assert "fault in this run" in rendered
