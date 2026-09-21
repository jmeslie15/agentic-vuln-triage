"""Hybrid retrieval against a real pgvector store.

Real Postgres, real SQL, real indexes. A retrieval path that has only ever run
against a mock has not been tested — the interesting failures here are in the
SQL and the extension, not in the Python around them.

The embedder is a deterministic fake. Which chunks the real model prefers is a
measurement, and it lives in ``docs/evaluation.md``; these tests assert on the
plumbing, which must not depend on a 33 MB download.
"""

from __future__ import annotations

import pytest

from bulwark.config import Settings
from bulwark.rag.retrieve import identifiers_in_query, reciprocal_rank_fusion, retrieve
from bulwark.rag.store import AdvisoryStore, RetrievedChunk, StoreError

from tests.integration.conftest import UNCOVERED_CVE


class TestSchema:
    def test_the_corpus_starts_empty_and_counts_honestly(self, store: AdvisoryStore):
        assert store.count() == 0

    def test_ensure_schema_is_idempotent(self, store: AdvisoryStore):
        store.ensure_schema()
        store.ensure_schema()

        assert store.count() == 0

    def test_a_dimension_mismatch_refuses_to_run(self, settings: Settings, store: AdvisoryStore):
        # Changing the embedding model without rebuilding leaves 384-wide
        # vectors being compared against 768-wide queries, which Postgres
        # reports as an error only if you are lucky.
        with (
            AdvisoryStore(settings.model_copy(update={"embedding_dimensions": 768})) as other,
            pytest.raises(StoreError, match="must be rebuilt"),
        ):
            other.verify_dimensions()


class TestUpserts:
    def test_re_seeding_updates_in_place_rather_than_duplicating(
        self, store: AdvisoryStore, corpus, embedder
    ):
        vectors = embedder.embed_documents([chunk.text for chunk in corpus])

        store.upsert_chunks(corpus, vectors)
        first = store.count()
        store.upsert_chunks(corpus, vectors)

        assert first == len(corpus)
        assert store.count() == first

    def test_an_amended_chunk_keeps_its_identifier_and_updates_its_text(
        self, store: AdvisoryStore, corpus, embedder
    ):
        # This is what makes a citation issued last week still resolve today.
        store.upsert_chunks(corpus, embedder.embed_documents([c.text for c in corpus]))
        original = corpus[0]
        amended = original.model_copy(update={"text": f"{original.text}\n\nAmended upstream."})

        store.upsert_chunks([amended], embedder.embed_documents([amended.text]))
        stored = store.get(original.chunk_id)

        assert store.count() == len(corpus)
        assert stored is not None
        assert "Amended upstream." in stored.text

    def test_mismatched_chunk_and_vector_counts_are_refused(self, store: AdvisoryStore, corpus):
        with pytest.raises(ValueError, match="embeddings"):
            store.upsert_chunks(corpus, [[0.0] * 384])


class TestArms:
    def test_identifier_search_is_exact_and_finds_the_right_log4j_cve(
        self, seeded_store: AdvisoryStore
    ):
        # The reason the third arm exists. CVE-2021-44228 and CVE-2021-45046
        # are both Log4j CVEs from the same year and sit almost on top of each
        # other in embedding space; only one of them is Log4Shell.
        hits = seeded_store.identifier_search(["CVE-2021-45046"], limit=10)

        assert hits
        assert {cve for hit in hits for cve in hit.chunk.cve_ids} == {"CVE-2021-45046"}

    def test_identifier_search_matches_case_insensitively(self, seeded_store: AdvisoryStore):
        assert seeded_store.identifier_search(["cve-2021-44228"], limit=10)

    def test_identifier_search_on_an_uncovered_cve_returns_nothing(
        self, seeded_store: AdvisoryStore
    ):
        assert seeded_store.identifier_search([UNCOVERED_CVE], limit=10) == []

    def test_lexical_search_finds_prose(self, seeded_store: AdvisoryStore):
        hits = seeded_store.lexical_search("message lookup behaviour", limit=10)

        assert hits
        assert any("lookup" in hit.chunk.text for hit in hits)

    def test_lexical_search_tolerates_analyst_punctuation(self, seeded_store: AdvisoryStore):
        # websearch_to_tsquery rather than plainto_tsquery, so quotes and
        # operators do not raise on input a human actually types.
        assert seeded_store.lexical_search('"remote code" -unrelated', limit=10) is not None

    def test_vector_search_returns_ranked_neighbours(self, seeded_store: AdvisoryStore, embedder):
        hits = seeded_store.vector_search(embedder.embed_query("log4j lookup"), limit=3)

        assert len(hits) == 3
        assert hits == sorted(hits, key=lambda hit: -hit.score)


class TestFusion:
    def test_a_chunk_found_by_several_arms_outranks_one_found_by_a_single_arm(
        self, seeded_store: AdvisoryStore
    ):
        chunks = seeded_store.all_chunks()
        shared, alone = chunks[0], chunks[1]

        fused = reciprocal_rank_fusion(
            [
                [RetrievedChunk(chunk=shared, score=1.0, retrieved_by="vector")],
                [
                    RetrievedChunk(chunk=alone, score=1.0, retrieved_by="lexical"),
                    RetrievedChunk(chunk=shared, score=0.5, retrieved_by="lexical"),
                ],
            ],
            k=60,
            limit=10,
        )

        assert fused[0].chunk_id == shared.chunk_id
        assert fused[0].retrieved_by == "lexical+vector"

    def test_fusion_is_deterministic_on_ties(self, seeded_store: AdvisoryStore):
        chunks = seeded_store.all_chunks()
        arm = [RetrievedChunk(chunk=chunk, score=1.0, retrieved_by="vector") for chunk in chunks]

        first = reciprocal_rank_fusion([arm], k=60, limit=10)
        second = reciprocal_rank_fusion([arm], k=60, limit=10)

        assert [hit.chunk_id for hit in first] == [hit.chunk_id for hit in second]


class TestEndToEndRetrieval:
    def test_an_identifier_question_retrieves_that_cve(
        self, seeded_store: AdvisoryStore, embedder, settings
    ):
        hits, trace = retrieve(
            "What should we do about CVE-2021-44228?",
            store=seeded_store,
            embedder=embedder,
            settings=settings,
        )

        assert trace.identifiers == ("CVE-2021-44228",)
        assert trace.identifier_hits > 0
        assert any("CVE-2021-44228" in hit.chunk.cve_ids for hit in hits)

    def test_the_trace_reports_every_arm(self, seeded_store: AdvisoryStore, embedder, settings):
        _, trace = retrieve(
            "log4j remote code execution",
            store=seeded_store,
            embedder=embedder,
            settings=settings,
        )

        assert trace.vector_hits > 0
        assert trace.fused_hits > 0
        assert trace.reranked is False

    def test_a_question_with_no_identifier_skips_the_exact_arm(
        self, seeded_store: AdvisoryStore, embedder, settings
    ):
        _, trace = retrieve(
            "what should we patch first",
            store=seeded_store,
            embedder=embedder,
            settings=settings,
        )

        assert trace.identifiers == ()
        assert trace.identifier_hits == 0

    def test_retrieval_against_an_empty_corpus_returns_nothing(
        self, store: AdvisoryStore, embedder, settings
    ):
        hits, trace = retrieve(
            "What about CVE-2021-44228?", store=store, embedder=embedder, settings=settings
        )

        assert hits == []
        assert trace.returned == 0


class TestTheAdvisoryAboutANamedCveComesFirst:
    """A neighbouring advisory that names a CVE must not displace the one about it.

    Against the committed snapshot, offline. The question is the one the graph
    asks about every Log4Shell item. Fusion ranked four of CVE-2021-44228's
    five chunks in its top five; the reranker then put CVE-2021-45046's
    sections first — that record opens by naming CVE-2021-44228 — and the
    description, severity and affected versions of the record the question was
    about fell out of the six the researcher reads. The model then cited the
    only substantive text it had, which was about the wrong vulnerability, in
    every whole-estate eval run.
    """

    QUESTION = (
        "What is known about CVE-2021-44228 affecting log4j 2.14.1, and what does the "
        "published advisory say about its severity and remediation?"
    )

    @staticmethod
    def _about(hits: list[RetrievedChunk]) -> list[RetrievedChunk]:
        return [hit for hit in hits if "CVE-2021-44228" in hit.chunk.subject_cve_ids]

    def test_the_record_about_the_named_cve_reaches_the_researcher(self, golden_snapshot):
        hits, trace = retrieve(self.QUESTION, store=golden_snapshot.store())
        sections = {hit.chunk.section for hit in self._about(hits)}
        assert {"Description", "Severity", "Affected versions"} <= sections
        assert trace.about_named == len(self._about(hits))

    def test_without_it_the_neighbouring_advisory_crowds_the_record_out(self, golden_snapshot):
        """The defect, kept reproducible: the reranker alone returns this."""
        hits, trace = retrieve(self.QUESTION, store=golden_snapshot.store(), subject_first=False)
        assert {hit.chunk.section for hit in self._about(hits)} <= {"References"}
        assert trace.about_named <= 1

    def test_the_reranker_still_orders_the_sections_of_the_right_advisory(self, golden_snapshot):
        """The job rerank was kept for is choosing between sections, and that survives."""
        store = golden_snapshot.store()
        first, _ = retrieve(self.QUESTION, store=store)
        reranked, _ = retrieve(self.QUESTION, store=store, subject_first=False, limit=20)
        kept = [hit.chunk_id for hit in self._about(first)]
        assert kept == [hit.chunk_id for hit in self._about(reranked)][: len(kept)]


class TestQueryIdentifierExtraction:
    @pytest.mark.parametrize(
        ("query", "expected"),
        [
            ("what about CVE-2021-44228?", ("CVE-2021-44228",)),
            ("RHSA-2026:54752 severity", ("RHSA-2026:54752",)),
            ("tell me about GHSA-jfh8-c2jp-5v3q", ("GHSA-jfh8-c2jp-5v3q",)),
            ("what should we patch first", ()),
        ],
    )
    def test_identifiers_are_recognised(self, query, expected):
        assert identifiers_in_query(query) == expected
