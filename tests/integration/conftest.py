"""Fixtures for the integration suite.

Two things differ from the unit suite, and both are deliberate.

**Sockets are allowed, to localhost.** The unit suite blocks every outbound
connection so that recorded fixtures are genuinely exercised. These tests talk
to a real Postgres, which is the whole point of calling them integration tests
— a pgvector query that only ever ran against a mock has not been tested.

**No model is allowed, still.** The chat backend is scripted. The acceptance
criterion is that no live LLM call happens anywhere in the suite, and that is
enforced here by construction: :class:`ScriptedBackend` is the only backend
these tests can reach.

Everything runs against a throwaway database created beside the development
one, so running the suite never touches a corpus somebody was using.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime

import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from bulwark.agents.backend import ChatBackend
from bulwark.agents.researcher import EVIDENCE_OPEN
from bulwark.config import Settings
from bulwark.rag.chunking import Chunk
from bulwark.rag.embed import Embedder
from bulwark.rag.store import TABLE, AdvisoryStore

#: Created and dropped by this suite. Deliberately not the configured database:
#: a test that truncates the developer's corpus to get a clean slate is a test
#: that costs an hour of re-seeding every time it runs.
TEST_DATABASE = "bulwark_integration_test"


@pytest.fixture(autouse=True)
def _block_network() -> None:
    """Override the unit suite's socket ban.

    These tests connect to Postgres on the loopback interface. The unit
    suite's blanket block is right for it and wrong here; overriding the
    fixture by name is how pytest expects that to be expressed.
    """
    return


def _admin_dsn(database_url: str) -> str:
    """The same server, pointed at the default maintenance database."""
    info = conninfo_to_dict(database_url)
    info["dbname"] = "postgres"
    return make_conninfo(**info)


def _test_dsn(database_url: str) -> str:
    info = conninfo_to_dict(database_url)
    info["dbname"] = TEST_DATABASE
    return make_conninfo(**info)


@pytest.fixture(scope="session")
def database_url() -> str:
    """A throwaway database, created for the session and dropped after it.

    Skips the whole integration suite if Postgres is not running, with a
    message saying how to start it, rather than failing with a connection
    error somebody has to interpret.
    """
    configured = Settings().database_url

    try:
        with (
            psycopg.connect(_admin_dsn(configured), autocommit=True) as connection,
            connection.cursor() as cursor,
        ):
            cursor.execute(f'DROP DATABASE IF EXISTS "{TEST_DATABASE}"')
            cursor.execute(f'CREATE DATABASE "{TEST_DATABASE}"')
    except psycopg.Error as exc:
        pytest.skip(f"Postgres is not reachable ({exc}). Start it with `docker compose up -d`.")

    yield _test_dsn(configured)

    with (
        psycopg.connect(_admin_dsn(configured), autocommit=True) as connection,
        connection.cursor() as cursor,
    ):
        cursor.execute(f'DROP DATABASE IF EXISTS "{TEST_DATABASE}"')


@pytest.fixture
def settings(database_url: str) -> Settings:
    """Settings pointed at the throwaway database.

    Reranking is off by default here: the cross-encoder is a real model that
    takes seconds to load, and the tests that care about it turn it on
    explicitly.
    """
    return Settings(database_url=database_url, rerank_enabled=False)


class FakeEmbedder:
    """A deterministic stand-in for the embedding model.

    Hashes token trigrams into a fixed-width vector. That is not a good
    embedding and is not meant to be — it is a *stable* one, so a retrieval
    test asserts on the plumbing rather than on whether a 33 MB model happens
    to rank two sentences the way the test author expected. Which chunks the
    real model prefers is measured in ``docs/evaluation.md``, not asserted
    here.
    """

    def __init__(self, dimensions: int = 384) -> None:
        """Fix the vector width to match the store's column."""
        self._dimensions = dimensions

    @property
    def dimensions(self) -> int:
        return self._dimensions

    def _vector(self, text: str) -> list[float]:
        import hashlib
        import math

        vector = [0.0] * self._dimensions
        tokens = text.lower().split()
        for token in tokens:
            digest = hashlib.sha256(token.encode()).digest()
            index = int.from_bytes(digest[:4], "big") % self._dimensions
            vector[index] += 1.0

        norm = math.sqrt(sum(value * value for value in vector))
        if norm == 0:
            # An all-zero vector has no direction, so cosine distance against
            # it is undefined. One arbitrary non-zero component keeps the
            # query legal; an empty document is not a case worth modelling.
            vector[0] = 1.0
            return vector
        return [value / norm for value in vector]

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._vector(text) for text in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._vector(text)


@pytest.fixture
def embedder() -> Embedder:
    return FakeEmbedder()


class ScriptedBackend:
    """A chat backend that replays a fixed reply and records what it was asked.

    The only backend the integration suite can reach. Whatever the researcher
    does, it cannot reach a model.
    """

    def __init__(self, reply: str) -> None:
        """Record the reply to replay, and start with an empty call log."""
        self.reply = reply
        self.calls: list[tuple[str, str]] = []

    def complete(self, *, system: str, user: str) -> str:
        self.calls.append((system, user))
        return self.reply


@pytest.fixture
def backend_factory():
    """Build a scripted backend from a canned reply."""

    def build(reply: str) -> ChatBackend:
        return ScriptedBackend(reply)

    return build


#: The CVE the M1 inventory deliberately leaves uncovered. Zabbix is outside
#: every corpus source — not a package ecosystem GHSA covers, and not Cisco,
#: Red Hat or Microsoft — so a real finding exists for it with no prose to
#: cite. It must never appear in the corpus below; that is what makes the
#: abstention test mean something.
UNCOVERED_CVE = "CVE-2020-15803"


def _chunk(
    advisory_id: str,
    section: str,
    cve_id: str,
    title: str,
    body: str,
    *,
    source: str = "ghsa",
) -> Chunk:
    """Build a chunk the way the chunker would, header included."""
    url = f"https://github.com/advisories/{advisory_id}"
    return Chunk(
        chunk_id=f"{advisory_id}#{section.lower()}",
        advisory_id=advisory_id,
        source=source,
        source_url=url,
        title=title,
        section=section,
        published=datetime(2021, 12, 10, tzinfo=UTC),
        cve_ids=(cve_id,),
        advisory_ids=(advisory_id,),
        text=f"[{source} · {cve_id} · {title} · {section}]\n{body}",
    )


@pytest.fixture
def corpus() -> list[Chunk]:
    """A small corpus covering some CVEs and deliberately not others."""
    return [
        _chunk(
            "GHSA-jfh8-c2jp-5v3q",
            "Summary",
            "CVE-2021-44228",
            "Remote code injection in Log4j",
            "JNDI features used in configuration and log messages do not protect "
            "against attacker-controlled LDAP endpoints, so an attacker who can "
            "control log messages can execute arbitrary code from a remote server.",
        ),
        _chunk(
            "GHSA-jfh8-c2jp-5v3q",
            "Patches",
            "CVE-2021-44228",
            "Remote code injection in Log4j",
            "Log4j 2.15.0 removes the message lookup behaviour entirely. Versions "
            "before 2.15.0 cannot be made safe by configuration alone.",
        ),
        _chunk(
            "GHSA-7rjr-3q55-vv33",
            "Summary",
            "CVE-2021-45046",
            "Incomplete fix for Log4Shell",
            "The fix shipped in 2.15.0 was incomplete in some non-default "
            "configurations, allowing a denial of service and in some cases "
            "remote code execution.",
        ),
        _chunk(
            "GHSA-6qvw-249j-h44c",
            "Patches",
            "CVE-2024-23897",
            "Jenkins CLI arbitrary file read",
            "Jenkins 2.442 and LTS 2.426.3 disable the command parser feature "
            "that allowed arbitrary files to be read from the controller.",
        ),
    ]


@pytest.fixture
def store(settings: Settings, embedder: Embedder) -> Iterator[AdvisoryStore]:
    """An empty, schema-ready corpus for one test."""
    with AdvisoryStore(settings) as opened:
        opened.ensure_schema()
        # Reaching into the private cursor: the store has no public "empty
        # yourself" method and should not grow one just for tests.
        with opened._cursor() as cursor:
            cursor.execute(f"TRUNCATE {TABLE}")
        yield opened


@pytest.fixture
def seeded_store(
    store: AdvisoryStore,
    embedder: Embedder,
    corpus: list[Chunk],
) -> AdvisoryStore:
    """A corpus holding the sample chunks."""
    store.upsert_chunks(corpus, embedder.embed_documents([chunk.text for chunk in corpus]))
    return store


# ---------------------------------------------------------------------------
# Driving the whole graph
# ---------------------------------------------------------------------------
#
# Shared by `test_graph.py` and `test_approval.py`, which need the same six
# nodes answered by one double. It lives here rather than in either file
# because a second copy would drift, and a drifting test double is a suite
# where two files disagree about what the model said.


DEFAULT_REPLIES = {
    "supervisor": json.dumps({"scope": "whole_estate", "tasks": [], "rationale": "general"}),
    "researcher": json.dumps({"answer": "", "abstained": True, "findings": []}),
    "analyst": json.dumps({"consequence": "Checkout stops.", "affected_services": []}),
    "planner": json.dumps({"order": [], "rationale": "risk order"}),
    "critic": json.dumps({"objections": [], "comment": "sound"}),
    "correlator": json.dumps({"reading": "unknown", "interpretation": "", "reason": ""}),
}


class GraphBackend:
    """Replies chosen by which prompt asked, so one double serves six nodes."""

    def __init__(self, **overrides: str) -> None:
        self.overrides = overrides
        self.systems: list[str] = []

    def complete(self, *, system: str, user: str) -> str:
        name = system.splitlines()[0].removeprefix("# ").split(" —")[0].strip().lower()
        self.systems.append(name)
        if name in self.overrides:
            return self.overrides[name]
        return DEFAULT_REPLIES.get(name, "{}")


#: One rendered chunk from the researcher's evidence block: its identifiers,
#: and the ``about`` line that says which CVEs it may be cited for.
_EVIDENCE_BLOCK = re.compile(
    r"chunk_id: (?P<chunk_id>\S+)\n"
    r"source_url: (?P<source_url>\S+)\n"
    r"source: [^\n]*\n"
    r"published: [^\n]*\n"
    r"about: (?P<about>[^\n]*)\n"
)


def _cve_asked_about(user: str) -> str | None:
    """The CVE the researcher was asked about, taken from the question only.

    Deliberately not from the whole message: the evidence below names other
    CVEs constantly, and reading the first identifier anywhere in the prompt is
    how a stub ends up answering about a vulnerability nobody asked after.
    """
    question, _, _ = user.partition(EVIDENCE_OPEN)
    match = re.search(r"(CVE-\d{4}-\d+)", question)
    return match.group(1) if match else None


class CitingBackend(GraphBackend):
    """A backend whose researcher cites a chunk that is about the CVE asked.

    The difference between a run with a plan in it and a run with nothing to
    plan. Every test about the gate needs the first, because approving an empty
    schedule proves nothing about approval.

    It picks the first chunk whose ``about`` line names the CVE in the
    question, which is what a competent researcher does and what the
    validation layer requires. Citing the first chunk shown — the earlier
    behaviour here — is a real failure mode rather than a shortcut: retrieval
    ranks an advisory *about* the neighbouring CVE highly, because it names
    this one. :class:`MiscitingBackend` is that model, kept as a fixture.
    """

    def complete(self, *, system: str, user: str) -> str:
        name = system.splitlines()[0].removeprefix("# ").split(" —")[0].strip().lower()
        if name != "researcher":
            return super().complete(system=system, user=user)

        self.systems.append(name)
        cve = _cve_asked_about(user)
        if cve is None:
            return DEFAULT_REPLIES["researcher"]

        for block in _EVIDENCE_BLOCK.finditer(user):
            about = {identifier.strip() for identifier in block["about"].split(",")}
            if cve in about:
                return json.dumps(
                    {
                        "answer": f"{cve} is described by the cited advisory.",
                        "abstained": False,
                        "findings": [
                            {
                                "cve_id": cve,
                                "claim": "described",
                                "source_url": block["source_url"],
                                "chunk_id": block["chunk_id"],
                                "confidence": 0.9,
                            }
                        ],
                    }
                )
        # Nothing in the corpus is about this CVE. Abstaining is the answer.
        return DEFAULT_REPLIES["researcher"]


class MiscitingBackend(GraphBackend):
    """A researcher that cites a chunk about some other CVE, and claims the one asked.

    Not a strawman. Retrieval used to put the CVE-2021-45046 advisory at the top
    of a search for CVE-2021-44228, because its first sentence names
    CVE-2021-44228 — and a model that treats "this text is on screen" as "this
    text is my evidence" produces a finding that quotes real published prose,
    under a URL that resolves, about the wrong vulnerability. That is what
    shipped into a drafted ticket before the citation check asked the second
    question.

    It cites the first block *not* about the asked CVE rather than the first
    block shown. Retrieval now puts the advisory about a named CVE first, and a
    stub that cited whatever came first would have stopped misciting at all —
    leaving the tests built on it passing without exercising the path they
    exist for.
    """

    def complete(self, *, system: str, user: str) -> str:
        name = system.splitlines()[0].removeprefix("# ").split(" —")[0].strip().lower()
        if name != "researcher":
            return super().complete(system=system, user=user)

        self.systems.append(name)
        cve = _cve_asked_about(user)
        block = next(
            (
                candidate
                for candidate in _EVIDENCE_BLOCK.finditer(user)
                if cve not in {identifier.strip() for identifier in candidate["about"].split(",")}
            ),
            None,
        )
        if cve is None or block is None:
            return DEFAULT_REPLIES["researcher"]
        return json.dumps(
            {
                "answer": f"{cve} is described by the cited advisory.",
                "abstained": False,
                "findings": [
                    {
                        "cve_id": cve,
                        "claim": "described",
                        "source_url": block["source_url"],
                        "chunk_id": block["chunk_id"],
                        "confidence": 0.9,
                    }
                ],
            }
        )


class NeighbourReportingBackend(GraphBackend):
    """A researcher that honestly reports the neighbouring advisory it was shown.

    What the live model did in adv-009's first scored run. Asked about
    CVE-2021-44228, it cited CVE-2021-45046's description and said, correctly,
    that the finding was about CVE-2021-45046. The citation check passes that
    finding — its CVE and its chunk agree — and :class:`MiscitingBackend`,
    which claims the CVE it was asked about, never modelled it. The graph used
    to file it under CVE-2021-44228 anyway.

    It cites the first evidence block about some CVE other than the one asked,
    so it keeps describing that failure whichever order retrieval returns.
    """

    def complete(self, *, system: str, user: str) -> str:
        name = system.splitlines()[0].removeprefix("# ").split(" —")[0].strip().lower()
        if name != "researcher":
            return super().complete(system=system, user=user)

        self.systems.append(name)
        cve = _cve_asked_about(user)
        if cve is None:
            return DEFAULT_REPLIES["researcher"]
        for block in _EVIDENCE_BLOCK.finditer(user):
            about = [identifier.strip() for identifier in block["about"].split(",")]
            neighbours = [identifier for identifier in about if identifier.startswith("CVE-")]
            if neighbours and cve not in about:
                return json.dumps(
                    {
                        "answer": f"{neighbours[0]} is described by the cited advisory.",
                        "abstained": False,
                        "findings": [
                            {
                                "cve_id": neighbours[0],
                                "claim": "described",
                                "source_url": block["source_url"],
                                "chunk_id": block["chunk_id"],
                                "confidence": 0.9,
                            }
                        ],
                    }
                )
        return DEFAULT_REPLIES["researcher"]


class PartlyNeighbourReportingBackend(CitingBackend):
    """A researcher that reports the neighbour's advisory for one item and cites the rest.

    :class:`NeighbourReportingBackend` leaves a run with nothing evidenced at
    all, which is a real shape and not the common one: the live failure M6c
    read had Log4Shell's research come back about CVE-2021-45046 while four
    other items cited their own advisories perfectly well. That run produces a
    brief *with* a ranking in it and one item beside it that came back bare for
    a reason the run knows — the state both artefacts have to describe the
    same way.

    It reports the neighbour for the first item it is asked about that has a
    neighbouring advisory in front of it, and cites correctly from then on, so
    exactly one item comes back unevidenced whatever order retrieval returns
    and whichever CVEs the snapshot holds.
    """

    def __init__(self, **overrides: str) -> None:
        """Remember which item the neighbour was reported for, so it happens once."""
        super().__init__(**overrides)
        self.reported_neighbour_for: str | None = None

    def complete(self, *, system: str, user: str) -> str:
        name = system.splitlines()[0].removeprefix("# ").split(" —")[0].strip().lower()
        cve = None if name != "researcher" else _cve_asked_about(user)
        if cve is None or self.reported_neighbour_for is not None:
            return super().complete(system=system, user=user)

        for block in _EVIDENCE_BLOCK.finditer(user):
            about = [identifier.strip() for identifier in block["about"].split(",")]
            neighbours = [identifier for identifier in about if identifier.startswith("CVE-")]
            if neighbours and cve not in about:
                self.reported_neighbour_for = cve
                self.systems.append(name)
                return json.dumps(
                    {
                        "answer": f"{neighbours[0]} is described by the cited advisory.",
                        "abstained": False,
                        "findings": [
                            {
                                "cve_id": neighbours[0],
                                "claim": "described",
                                "source_url": block["source_url"],
                                "chunk_id": block["chunk_id"],
                                "confidence": 0.9,
                            }
                        ],
                    }
                )
        return super().complete(system=system, user=user)


@pytest.fixture
def graph_deps(golden_snapshot, graph_settings):
    """Dependencies for a whole-graph run, with every specialist scripted."""
    from bulwark.agents.correlator import Intelligence
    from bulwark.agents.graph import TriageDependencies

    return TriageDependencies.build(
        store=golden_snapshot.store(),
        intelligence=Intelligence(
            cve_records=golden_snapshot.cve_records,
            kev_entries=golden_snapshot.kev_entries,
            epss_scores=golden_snapshot.epss_scores,
        ),
        backend=GraphBackend(),
        settings=graph_settings,
    )


@pytest.fixture
def evidenced_deps(graph_deps):
    """The same graph, with a researcher that finds evidence to plan around."""
    from dataclasses import replace

    backend = CitingBackend()
    return replace(
        graph_deps,
        backend=backend,
        researcher=replace(graph_deps.researcher, backend=backend),
    )


@pytest.fixture
def neighbour_reporting_deps(graph_deps):
    """The same graph, with a researcher that reports a neighbouring CVE's advisory."""
    from dataclasses import replace

    backend = NeighbourReportingBackend()
    return replace(
        graph_deps,
        backend=backend,
        researcher=replace(graph_deps.researcher, backend=backend),
    )


@pytest.fixture
def partly_neighbour_reporting_deps(graph_deps):
    """The same graph, with one item's research coming back about its neighbour."""
    from dataclasses import replace

    backend = PartlyNeighbourReportingBackend()
    return replace(
        graph_deps,
        backend=backend,
        researcher=replace(graph_deps.researcher, backend=backend),
    )


@pytest.fixture
def misciting_deps(graph_deps):
    """The same graph, with a researcher that cites the advisory next door."""
    from dataclasses import replace

    backend = MiscitingBackend()
    return replace(
        graph_deps,
        backend=backend,
        researcher=replace(graph_deps.researcher, backend=backend),
    )
