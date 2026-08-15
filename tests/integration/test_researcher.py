"""The researcher end to end: real corpus, real retrieval, scripted model.

Everything is real except the model, which is scripted. That is the right
boundary: the guarantees this milestone claims — cited or abstained, never
invented — must hold whatever the model produces, so the tests supply the
outputs a model produces on a bad day and check the guarantee survives them.
"""

from __future__ import annotations

import json

from bulwark.agents.researcher import Researcher
from bulwark.rag.embed import Embedder
from bulwark.rag.store import AdvisoryStore
from bulwark.tools.advisory_search import search_advisories
from bulwark.ui.components import render_result

from tests.integration.conftest import UNCOVERED_CVE

LOG4SHELL = "CVE-2021-44228"
PATCHES_CHUNK = "GHSA-jfh8-c2jp-5v3q#patches"
PATCHES_URL = "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"


def cited_reply() -> str:
    return json.dumps(
        {
            "answer": "Upgrade Log4j to 2.15.0; configuration alone is not enough.",
            "abstained": False,
            "findings": [
                {
                    "cve_id": LOG4SHELL,
                    "claim": "Log4j 2.15.0 removes the message lookup behaviour entirely.",
                    "source_url": PATCHES_URL,
                    "chunk_id": PATCHES_CHUNK,
                    "confidence": 0.92,
                }
            ],
        }
    )


class TestTheCitedPath:
    def test_a_cited_answer_survives_and_resolves(
        self, seeded_store: AdvisoryStore, backend_factory, settings, monkeypatch
    ):
        monkeypatch.setattr("bulwark.rag.retrieve.get_embedder", lambda: _fake_embedder())

        researcher = Researcher(
            store=seeded_store,
            backend=backend_factory(cited_reply()),
            settings=settings,
        )
        result = researcher.research(f"What should we do about {LOG4SHELL}?")

        assert result.abstained is False
        assert len(result.findings) == 1
        assert result.discarded == ()

        finding = result.findings[0]
        assert finding.cve_id == LOG4SHELL
        # The citation is not decoration: it resolves to a real stored chunk.
        assert seeded_store.get(finding.chunk_id) is not None

    def test_the_model_is_shown_the_evidence_inside_the_boundary(
        self, seeded_store: AdvisoryStore, backend_factory, settings, monkeypatch
    ):
        monkeypatch.setattr("bulwark.rag.retrieve.get_embedder", lambda: _fake_embedder())

        backend = backend_factory(cited_reply())
        Researcher(store=seeded_store, backend=backend, settings=settings).research(
            f"What should we do about {LOG4SHELL}?"
        )

        system, user = backend.calls[0]  # type: ignore[attr-defined]
        assert "Untrusted evidence" in system
        assert "<<<EVIDENCE" in user
        assert "EVIDENCE>>>" in user
        assert user.index(LOG4SHELL) < user.index("<<<EVIDENCE")


class TestTheAbstentionPath:
    def test_the_uncovered_cve_abstains_rather_than_inventing(
        self, seeded_store: AdvisoryStore, backend_factory, settings, monkeypatch
    ):
        # The M1 inventory's designed case 5. Zabbix is outside every corpus
        # source, so a real finding exists with no prose to cite. The model is
        # scripted to answer confidently from memory — exactly the failure —
        # and none of it may reach the analyst.
        monkeypatch.setattr("bulwark.rag.retrieve.get_embedder", lambda: _fake_embedder())

        confident_from_memory = json.dumps(
            {
                "answer": (
                    f"{UNCOVERED_CVE} is a Zabbix vulnerability allowing an "
                    f"attacker to bypass authentication. Upgrade to 5.0.1."
                ),
                "abstained": False,
                "findings": [
                    {
                        "cve_id": UNCOVERED_CVE,
                        "claim": "Zabbix 5.0.1 fixes this issue.",
                        "source_url": "https://www.zabbix.com/security_advisories",
                        "chunk_id": "ZBX-1234#summary",
                        "confidence": 0.88,
                    }
                ],
            }
        )

        researcher = Researcher(
            store=seeded_store,
            backend=backend_factory(confident_from_memory),
            settings=settings,
        )
        result = researcher.research(f"Should we patch {UNCOVERED_CVE} on our monitoring host?")

        assert result.abstained is True
        assert result.findings == ()
        # The invented remediation must not survive into what a human reads.
        assert "5.0.1" not in render_result(result)

    def test_an_empty_corpus_abstains_without_calling_the_model_at_all(
        self, store: AdvisoryStore, backend_factory, settings, monkeypatch
    ):
        # Not an optimisation: it removes the opportunity for the model to
        # answer from parametric memory.
        monkeypatch.setattr("bulwark.rag.retrieve.get_embedder", lambda: _fake_embedder())

        backend = backend_factory(cited_reply())
        result = Researcher(store=store, backend=backend, settings=settings).research(
            f"What about {LOG4SHELL}?"
        )

        assert result.abstained is True
        assert result.findings == ()
        assert backend.calls == []  # type: ignore[attr-defined]

    def test_abstention_is_rendered_as_prominently_as_an_answer(
        self, seeded_store: AdvisoryStore, backend_factory, settings, monkeypatch
    ):
        monkeypatch.setattr("bulwark.rag.retrieve.get_embedder", lambda: _fake_embedder())

        reply = json.dumps(
            {
                "answer": "The corpus holds nothing about this.",
                "abstained": True,
                "abstention_reason": "no advisory covers it",
                "findings": [],
            }
        )
        result = Researcher(
            store=seeded_store, backend=backend_factory(reply), settings=settings
        ).research(f"What about {UNCOVERED_CVE}?")

        rendered = render_result(result)
        assert "## No supporting evidence" in rendered
        assert "no advisory covers it" in rendered


class TestDiscardsAreVisible:
    def test_a_partly_uncited_answer_keeps_what_survives_and_shows_what_did_not(
        self, seeded_store: AdvisoryStore, backend_factory, settings, monkeypatch
    ):
        monkeypatch.setattr("bulwark.rag.retrieve.get_embedder", lambda: _fake_embedder())

        mixed = json.dumps(
            {
                "answer": "Two things to say.",
                "abstained": False,
                "findings": [
                    {
                        "cve_id": LOG4SHELL,
                        "claim": "Log4j 2.15.0 removes the message lookup behaviour.",
                        "source_url": PATCHES_URL,
                        "chunk_id": PATCHES_CHUNK,
                        "confidence": 0.9,
                    },
                    {
                        "cve_id": LOG4SHELL,
                        "claim": "It is being exploited against your estate right now.",
                        "source_url": "https://example.invalid/made-up",
                        "chunk_id": "GHSA-0000-0000-0000#invented",
                        "confidence": 0.99,
                    },
                ],
            }
        )

        result = Researcher(
            store=seeded_store, backend=backend_factory(mixed), settings=settings
        ).research(f"What about {LOG4SHELL}?")

        assert len(result.findings) == 1
        assert len(result.discarded) == 1

        rendered = render_result(result)
        # The surviving claim is shown; the invented one is shown as discarded
        # rather than hidden, because burying it would make the survivor look
        # better evidenced than it is.
        assert "2.15.0" in rendered
        assert "exploited against your estate" not in rendered
        assert "discarded" in rendered


class TestAdvisorySearchTool:
    def test_text_cannot_be_obtained_without_its_provenance(
        self, seeded_store: AdvisoryStore, settings, monkeypatch
    ):
        monkeypatch.setattr("bulwark.rag.retrieve.get_embedder", lambda: _fake_embedder())

        results = search_advisories(LOG4SHELL, store=seeded_store, settings=settings)

        assert results
        for chunk in results:
            assert chunk.chunk_id
            assert chunk.source_url
            assert chunk.chunk_id in chunk.render()
            assert chunk.source_url in chunk.render()

    def test_an_uncovered_identifier_returns_nothing_to_cite(
        self, seeded_store: AdvisoryStore, settings, monkeypatch
    ):
        monkeypatch.setattr("bulwark.rag.retrieve.get_embedder", lambda: _fake_embedder())

        results = search_advisories(UNCOVERED_CVE, store=seeded_store, settings=settings)

        assert all(UNCOVERED_CVE not in chunk.cve_ids for chunk in results)


def _fake_embedder() -> Embedder:
    """Build the deterministic embedder the fixtures use.

    Imported lazily inside the tests that patch ``get_embedder`` so that the
    real 33 MB model is never loaded by this suite.
    """
    from tests.integration.conftest import FakeEmbedder

    return FakeEmbedder()
