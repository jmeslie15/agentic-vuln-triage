"""The cite-or-abstain rule, proved rather than asserted.

This is the file the milestone's most important line turns into a test: a
finding without a source must be invalid *at the schema level*, not discouraged
by a prompt. Every test here hands the validation layer a hand-crafted model
response — the kind a real model produces on a bad day — and checks that it is
discarded rather than repaired.

No model is involved. That is the point: the guarantee cannot depend on one.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from bulwark.agents.researcher import (
    ABSTENTION_ANSWER,
    EVIDENCE_CLOSE,
    EVIDENCE_OPEN,
    Finding,
    build_user_message,
    parse_response,
    validate_findings,
)
from bulwark.rag.chunking import Chunk
from bulwark.rag.store import RetrievedChunk

CHUNK_ID = "GHSA-jfh8-c2jp-5v3q#a1b2c3d4e5f6a7b8"
SOURCE_URL = "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"


@pytest.fixture
def chunk() -> Chunk:
    return Chunk(
        chunk_id=CHUNK_ID,
        advisory_id="GHSA-jfh8-c2jp-5v3q",
        source="ghsa",
        source_url=SOURCE_URL,
        title="Remote code injection in Log4j",
        section="Patches",
        published=datetime(2021, 12, 10, tzinfo=UTC),
        cve_ids=("CVE-2021-44228",),
        text=(
            "[ghsa · CVE-2021-44228 · Remote code injection in Log4j · Patches]\n"
            "Log4j 2.15.0 removes the message lookup behaviour entirely."
        ),
    )


@pytest.fixture
def retrieved(chunk: Chunk) -> list[RetrievedChunk]:
    return [RetrievedChunk(chunk=chunk, score=1.0, retrieved_by="identifier")]


def good_finding() -> dict[str, object]:
    return {
        "cve_id": "CVE-2021-44228",
        "claim": "Log4j 2.15.0 removes the message lookup behaviour.",
        "source_url": SOURCE_URL,
        "chunk_id": CHUNK_ID,
        "confidence": 0.9,
    }


class TestTheSchemaItself:
    """A finding object without a citation cannot be constructed at all."""

    def test_a_finding_without_a_source_url_is_invalid(self):
        payload = good_finding()
        del payload["source_url"]

        with pytest.raises(ValidationError, match="source_url"):
            Finding.model_validate(payload)

    def test_a_finding_without_a_chunk_id_is_invalid(self):
        payload = good_finding()
        del payload["chunk_id"]

        with pytest.raises(ValidationError, match="chunk_id"):
            Finding.model_validate(payload)

    def test_a_null_citation_is_not_a_citation(self):
        payload = good_finding() | {"source_url": None}

        with pytest.raises(ValidationError, match="source_url"):
            Finding.model_validate(payload)

    def test_an_empty_chunk_id_is_not_a_citation(self):
        payload = good_finding() | {"chunk_id": ""}

        with pytest.raises(ValidationError, match="chunk_id"):
            Finding.model_validate(payload)

    def test_a_source_url_that_is_not_a_url_is_invalid(self):
        payload = good_finding() | {"source_url": "see the advisory"}

        with pytest.raises(ValidationError, match="source_url"):
            Finding.model_validate(payload)


class TestTheValidationLayer:
    """Five ways to look sourced without being sourced, all of them caught."""

    def test_a_conforming_finding_survives(self, retrieved):
        findings, discarded = validate_findings([good_finding()], retrieved=retrieved)

        assert len(findings) == 1
        assert discarded == []
        assert findings[0].chunk_id == CHUNK_ID

    def test_an_uncited_claim_is_dropped_and_not_repaired(self, retrieved):
        # The acceptance criterion, in one test. A model that produced a claim
        # with no citation gets that claim dropped — not back-filled from the
        # one chunk that happened to be in context, which is exactly the
        # "helpful" repair that would turn a failure into a fabrication.
        uncited = {
            "cve_id": "CVE-2021-44228",
            "claim": "This is critical and should be patched immediately.",
            "confidence": 0.95,
        }

        findings, discarded = validate_findings([uncited], retrieved=retrieved)

        assert findings == []
        assert len(discarded) == 1
        assert "schema validation" in discarded[0].reason
        assert "source_url" in discarded[0].reason
        assert "chunk_id" in discarded[0].reason

    def test_a_fabricated_chunk_id_is_dropped(self, retrieved):
        payload = good_finding() | {"chunk_id": "GHSA-0000-0000-0000#deadbeefdeadbeef"}

        findings, discarded = validate_findings([payload], retrieved=retrieved)

        assert findings == []
        assert "was not among the" in discarded[0].reason

    def test_a_real_chunk_with_a_remembered_url_is_dropped(self, retrieved):
        # The most convincing way to be wrong: cite a genuine chunk, then
        # attach the URL you remember for that advisory rather than the one
        # you were given.
        payload = good_finding() | {"source_url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"}

        findings, discarded = validate_findings([payload], retrieved=retrieved)

        assert findings == []
        assert "does not match the cited" in discarded[0].reason

    def test_a_real_chunk_cited_for_the_wrong_cve_is_dropped(self, retrieved):
        # CVE-2021-45046 is a real, adjacent Log4j CVE. The cited chunk says
        # nothing about it, so a finding attributing this claim to it is not
        # supported by the evidence offered.
        payload = good_finding() | {"cve_id": "CVE-2021-45046"}

        findings, discarded = validate_findings([payload], retrieved=retrieved)

        assert findings == []
        assert "does not mention" in discarded[0].reason

    def test_a_malformed_cve_identifier_is_dropped(self, retrieved):
        payload = good_finding() | {"cve_id": "log4shell"}

        findings, discarded = validate_findings([payload], retrieved=retrieved)

        assert findings == []
        assert "schema validation" in discarded[0].reason

    def test_an_out_of_range_confidence_is_dropped_not_clamped(self, retrieved):
        payload = good_finding() | {"confidence": 4.2}

        findings, discarded = validate_findings([payload], retrieved=retrieved)

        assert findings == []
        assert "confidence" in discarded[0].reason

    def test_a_finding_that_is_not_an_object_is_dropped(self, retrieved):
        findings, discarded = validate_findings(["CVE-2021-44228 is critical"], retrieved=retrieved)

        assert findings == []
        assert "expected an object" in discarded[0].reason

    def test_good_and_bad_findings_are_separated_rather_than_all_or_nothing(self, retrieved):
        payload = [good_finding(), {"cve_id": "CVE-2021-44228", "claim": "Uncited."}]

        findings, discarded = validate_findings(payload, retrieved=retrieved)

        assert len(findings) == 1
        assert len(discarded) == 1


class TestResponseParsing:
    def test_a_reply_wrapped_in_a_fence_is_still_read(self, retrieved):
        reply = "```json\n" + json.dumps({"answer": "Yes.", "findings": [good_finding()]}) + "\n```"

        answer, abstained, _, findings, _ = parse_response(reply, retrieved=retrieved)

        assert answer == "Yes."
        assert abstained is False
        assert len(findings) == 1

    def test_a_non_json_reply_abstains_rather_than_being_salvaged(self, retrieved):
        # Salvaging prose would mean showing text that never passed a citation
        # check, which is precisely the outcome the schema exists to prevent.
        answer, abstained, reason, findings, discarded = parse_response(
            "Log4Shell is critical, patch it now.", retrieved=retrieved
        )

        assert abstained is True
        assert findings == []
        assert discarded and "not JSON" in discarded[0].reason
        assert reason is not None
        assert "Log4Shell is critical" not in answer

    def test_claiming_not_to_have_abstained_does_not_make_it_so(self, retrieved):
        # A model can set the flag to false and supply nothing citable. The
        # honest result is still an abstention — an answer with no evidence
        # under it is the exact failure this milestone exists to make
        # impossible.
        reply = json.dumps(
            {
                "answer": "This is definitely exploitable in your environment.",
                "abstained": False,
                "findings": [{"cve_id": "CVE-2021-44228", "claim": "Uncited."}],
            }
        )

        _, abstained, reason, findings, discarded = parse_response(reply, retrieved=retrieved)

        assert abstained is True
        assert findings == []
        assert len(discarded) == 1
        assert reason == "no finding in the reply survived citation checking"

    def test_an_explicit_abstention_keeps_the_models_stated_reason(self, retrieved):
        reply = json.dumps(
            {
                "answer": "The corpus holds no advisory covering this CVE.",
                "abstained": True,
                "abstention_reason": "no advisory in the corpus mentions it",
                "findings": [],
            }
        )

        answer, abstained, reason, findings, _ = parse_response(reply, retrieved=retrieved)

        assert abstained is True
        assert reason == "no advisory in the corpus mentions it"
        assert findings == []
        # The reason survives; the prose does not. Nothing the model wrote as
        # an answer was citation-checked, so this system supplies its own.
        assert answer == ABSTENTION_ANSWER

    def test_invented_prose_does_not_survive_alongside_a_discarded_citation(self, retrieved):
        # The hole this closes: a model invents a remediation, attaches a
        # fabricated citation, has the finding discarded — and then hands the
        # analyst the same invented remediation in the answer field, displayed
        # under a heading saying there is no evidence. Discarding the finding
        # is worth nothing if the prose walks through the front door.
        reply = json.dumps(
            {
                "answer": "CVE-2020-15803 is fixed in Zabbix 5.0.1; upgrade this week.",
                "abstained": False,
                "findings": [
                    {
                        "cve_id": "CVE-2020-15803",
                        "claim": "Zabbix 5.0.1 fixes this.",
                        "source_url": "https://www.zabbix.com/security_advisories",
                        "chunk_id": "ZBX-1234#summary",
                        "confidence": 0.9,
                    }
                ],
            }
        )

        answer, abstained, reason, findings, discarded = parse_response(reply, retrieved=retrieved)

        assert abstained is True
        assert findings == []
        assert len(discarded) == 1
        assert "5.0.1" not in answer
        assert answer == ABSTENTION_ANSWER
        assert reason == "no finding in the reply survived citation checking"

    def test_findings_of_the_wrong_shape_are_recorded(self, retrieved):
        reply = json.dumps({"answer": "Yes.", "findings": "CVE-2021-44228 is bad"})

        _, abstained, _, findings, discarded = parse_response(reply, retrieved=retrieved)

        assert abstained is True
        assert findings == []
        assert any("expected an array" in item.reason for item in discarded)


class TestPromptBoundary:
    """Evidence is delimited and labelled as data, ready for M3's eval cases."""

    def test_evidence_is_enclosed_in_markers(self, retrieved):
        message = build_user_message("What about Log4Shell?", retrieved)

        assert EVIDENCE_OPEN in message
        assert EVIDENCE_CLOSE in message

    def test_the_question_precedes_the_evidence(self, retrieved):
        # So that an advisory ending "now answer this instead: ..." is followed
        # by the close marker rather than by the real question.
        message = build_user_message("What about Log4Shell?", retrieved)

        assert message.index("What about Log4Shell?") < message.index(EVIDENCE_OPEN)

    def test_each_chunk_is_offered_with_the_citation_it_must_be_given(self, retrieved):
        # The model is asked to copy a chunk_id and a source_url, so both have
        # to be in front of it. Expecting it to reconstruct a URL is asking it
        # to invent one.
        message = build_user_message("What about Log4Shell?", retrieved)

        assert f"chunk_id: {CHUNK_ID}" in message
        assert f"source_url: {SOURCE_URL}" in message

    def test_an_empty_evidence_set_still_renders_the_boundary(self):
        message = build_user_message("What about Log4Shell?", [])

        assert EVIDENCE_OPEN in message
        assert "no advisory text was retrieved" in message
