"""The advisory corpus, in Postgres with pgvector.

One table. Each row is a chunk, its provenance, its embedding, and a generated
full-text vector, because the two halves of hybrid retrieval have to agree
about what they are ranking and the cheapest way to guarantee that is to keep
them in the same row.

Two decisions here are load-bearing.

**Upserts are keyed on ``chunk_id``.** Re-seeding an amended advisory updates
rows in place. Combined with the stable identifiers the chunker produces, this
is what makes a citation issued last week still resolve today — and a citation
that stops resolving is worse than no citation, because the finding still looks
sourced.

**The vector column's width is checked against configuration on every
connection.** Changing ``embedding_model_name`` without rebuilding the store
would leave 384-wide vectors being compared against 768-wide queries, which
Postgres reports as an error only if you are lucky and as nonsense if you are
not.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from types import TracebackType
from typing import Any, Protocol, Self

import psycopg
from pgvector.psycopg import register_vector
from psycopg.conninfo import conninfo_to_dict
from psycopg.rows import dict_row

from bulwark.config import Settings, get_settings
from bulwark.rag.chunking import Chunk

#: The one table. Named for what it holds rather than for the technology under
#: it, so that swapping the vector implementation does not require a migration
#: whose only purpose is to rename things.
TABLE = "advisory_chunks"

#: Postgres text-search configuration. ``english`` rather than ``simple``:
#: advisory prose is English and stemming genuinely helps ("exploited" matching
#: "exploitation"). Identifiers are handled separately by array containment,
#: precisely because stemming must never touch them.
TEXT_SEARCH_CONFIG = "english"


class StoreError(RuntimeError):
    """The corpus store is unreachable, unbuilt, or inconsistent with config."""


@dataclass(frozen=True)
class RetrievedChunk:
    """A chunk as it comes back from a search, with the score that found it.

    ``chunk`` is the full stored chunk including its provenance. There is no
    code path that returns the text without it — the tools layer depends on
    that, because an agent that can obtain advisory text without its source is
    an agent that can make an uncited claim.
    """

    chunk: Chunk
    score: float
    #: Which arm found it: ``vector``, ``lexical``, ``identifier``, or
    #: ``fused``/``rerank`` once the stages downstream have combined them.
    retrieved_by: str

    @property
    def chunk_id(self) -> str:
        """Convenience accessor used throughout fusion and reranking."""
        return self.chunk.chunk_id


class ChunkStore(Protocol):
    """The five operations retrieval needs from a corpus.

    Extracted as a protocol so the evaluation harness can supply a corpus that
    is a committed file rather than a container. That is not a testing
    convenience: reproducibility is an acceptance criterion, and an eval whose
    results depend on a Postgres being up — on its locale, its text-search
    dictionary, its pgvector build — cannot claim to give identical results on
    any machine. :class:`AdvisoryStore` is the production implementation and
    satisfies this protocol without being told about it.

    Deliberately narrow. Seeding, schema management and dimension checks are
    :class:`AdvisoryStore`'s business and appear nowhere here, so that a
    read-only corpus is a legitimate thing to be.
    """

    def vector_search(self, embedding: Sequence[float], limit: int) -> list[RetrievedChunk]:
        """Nearest chunks by embedding distance."""
        ...

    def lexical_search(self, query: str, limit: int) -> list[RetrievedChunk]:
        """Best chunks by full-text relevance."""
        ...

    def identifier_search(self, identifiers: Sequence[str], limit: int) -> list[RetrievedChunk]:
        """Chunks naming any of these advisory or CVE identifiers exactly."""
        ...

    def get(self, chunk_id: str) -> Chunk | None:
        """One chunk by identifier, or ``None``."""
        ...

    def exists(self, chunk_id: str) -> bool:
        """Whether a chunk identifier names anything in the corpus."""
        ...


def _row_to_chunk(row: dict[str, Any]) -> Chunk:
    """Rebuild a :class:`Chunk` from a database row."""
    return Chunk(
        chunk_id=row["chunk_id"],
        advisory_id=row["advisory_id"],
        source=row["source"],
        source_url=row["source_url"],
        title=row["title"],
        section=row["section"],
        published=row["published"],
        cve_ids=tuple(row["cve_ids"] or ()),
        # ``.get``: a row written before this column existed has no key here,
        # and the model derives a subject from the advisory identifier rather
        # than leaving it empty. See ``chunking.subject_cve_ids_for``.
        subject_cve_ids=tuple(row.get("subject_cve_ids") or ()),
        advisory_ids=tuple(row["advisory_ids"] or ()),
        text=row["text"],
    )


class AdvisoryStore:
    """Read and write access to the advisory corpus.

    Used as a context manager so the connection is always closed::

        with AdvisoryStore() as store:
            store.ensure_schema()
    """

    def __init__(self, settings: Settings | None = None) -> None:
        """Open a connection to the configured database."""
        self._settings = settings or get_settings()
        try:
            self._connection = psycopg.connect(
                self._settings.database_url,
                row_factory=dict_row,
                autocommit=True,
            )
        except psycopg.Error as exc:
            message = (
                f"could not connect to the advisory corpus at "
                f"{self._redacted_dsn()}: {exc}. Is `docker compose up -d` running?"
            )
            raise StoreError(message) from exc

        with self._connection.cursor() as cursor:
            cursor.execute("CREATE EXTENSION IF NOT EXISTS vector")
            # `SET` takes no bind parameters, so the value goes through
            # `set_config`, which does. Interpolating it into the statement
            # would work too and would be the first place someone later
            # interpolates something less trustworthy.
            cursor.execute(
                "SELECT set_config('statement_timeout', %s, false)",
                (str(int(self._settings.database_statement_timeout_seconds * 1000)),),
            )
        register_vector(self._connection)

    def _redacted_dsn(self) -> str:
        """The DSN with any password removed, for use in error messages.

        The local-development password is committed and harmless, but this
        string ends up in logs and tracebacks and the next person to set
        ``BULWARK_DATABASE_URL`` will not be using a harmless one.
        """
        try:
            info = conninfo_to_dict(self._settings.database_url)
        except psycopg.Error:
            return "<unparseable database url>"
        host = info.get("host", "localhost")
        port = info.get("port", "5432")
        dbname = info.get("dbname", "?")
        return f"{host}:{port}/{dbname}"

    # -- lifecycle --------------------------------------------------------

    def __enter__(self) -> Self:
        """Return self, so the store can be used as a context manager."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close the connection."""
        self.close()

    def close(self) -> None:
        """Close the underlying connection."""
        self._connection.close()

    @contextmanager
    def _cursor(self) -> Iterator[psycopg.Cursor[dict[str, Any]]]:
        with self._connection.cursor() as cursor:
            yield cursor

    # -- schema -----------------------------------------------------------

    def ensure_schema(self) -> None:
        """Create the table and its indexes if they are not already there.

        Idempotent, so ``seed_db.py`` can be run repeatedly.
        """
        dimensions = self._settings.embedding_dimensions
        with self._cursor() as cursor:
            cursor.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {TABLE} (
                    chunk_id     TEXT PRIMARY KEY,
                    advisory_id  TEXT NOT NULL,
                    source       TEXT NOT NULL,
                    source_url   TEXT NOT NULL,
                    title        TEXT NOT NULL,
                    section      TEXT NOT NULL,
                    published    TIMESTAMPTZ NOT NULL,
                    cve_ids      TEXT[] NOT NULL DEFAULT '{{}}',
                    subject_cve_ids TEXT[] NOT NULL DEFAULT '{{}}',
                    advisory_ids TEXT[] NOT NULL DEFAULT '{{}}',
                    text         TEXT NOT NULL,
                    embedding    VECTOR({dimensions}) NOT NULL,
                    search_vector TSVECTOR GENERATED ALWAYS AS (
                        to_tsvector('{TEXT_SEARCH_CONFIG}', text)
                    ) STORED
                )
                """
            )
            # A corpus seeded before subjects were distinguished from mentions
            # has the table but not this column, and CREATE TABLE IF NOT EXISTS
            # will not add it. Rows keep their default until they are re-seeded;
            # the empty array is what tells the model to derive one.
            cursor.execute(
                f"ALTER TABLE {TABLE} "
                f"ADD COLUMN IF NOT EXISTS subject_cve_ids TEXT[] NOT NULL DEFAULT '{{}}'"
            )
            # HNSW rather than IVFFlat: it needs no training pass, so an empty
            # store and a full one behave the same way, and recall does not
            # quietly depend on how much data happened to exist at build time.
            cursor.execute(
                f"CREATE INDEX IF NOT EXISTS {TABLE}_embedding_idx "
                f"ON {TABLE} USING hnsw (embedding vector_cosine_ops)"
            )
            cursor.execute(
                f"CREATE INDEX IF NOT EXISTS {TABLE}_search_idx "
                f"ON {TABLE} USING gin (search_vector)"
            )
            # Identifier lookup is array containment, which needs its own GIN
            # index. This is the path that answers "tell me about CVE-X".
            cursor.execute(
                f"CREATE INDEX IF NOT EXISTS {TABLE}_cve_idx ON {TABLE} USING gin (cve_ids)"
            )
            cursor.execute(
                f"CREATE INDEX IF NOT EXISTS {TABLE}_advisory_idx "
                f"ON {TABLE} USING gin (advisory_ids)"
            )

        self.verify_dimensions()

    def verify_dimensions(self) -> None:
        """Fail if the stored vector width disagrees with configuration.

        Raises:
            StoreError: naming both widths and what to do about it. Silently
                comparing vectors of different widths is the failure this
                exists to prevent.
        """
        with self._cursor() as cursor:
            cursor.execute(
                """
                SELECT atttypmod AS dimensions
                FROM pg_attribute
                WHERE attrelid = %s::regclass AND attname = 'embedding'
                """,
                (TABLE,),
            )
            row = cursor.fetchone()

        if row is None:
            message = f"the {TABLE} table has no embedding column; run scripts/seed_db.py"
            raise StoreError(message)

        stored = int(row["dimensions"])
        configured = self._settings.embedding_dimensions
        if stored != configured:
            message = (
                f"the corpus stores {stored}-dimensional vectors but "
                f"embedding_dimensions is {configured}. The embedding model has "
                f"changed; the store must be rebuilt, not merely re-seeded. Drop "
                f"the {TABLE} table and run scripts/seed_db.py again."
            )
            raise StoreError(message)

    # -- writing ----------------------------------------------------------

    def upsert_chunks(self, chunks: Sequence[Chunk], embeddings: Sequence[list[float]]) -> int:
        """Insert or update chunks, keyed on ``chunk_id``.

        Args:
            chunks: The chunks to store.
            embeddings: One vector per chunk, in the same order.

        Returns:
            How many rows were written.

        Raises:
            ValueError: if the two sequences are different lengths, which would
                otherwise pair text with somebody else's vector.
        """
        if len(chunks) != len(embeddings):
            message = f"got {len(chunks)} chunks and {len(embeddings)} embeddings"
            raise ValueError(message)
        if not chunks:
            return 0

        rows = [
            (
                chunk.chunk_id,
                chunk.advisory_id,
                chunk.source,
                chunk.source_url,
                chunk.title,
                chunk.section,
                chunk.published,
                list(chunk.cve_ids),
                list(chunk.subject_cve_ids),
                list(chunk.advisory_ids),
                chunk.text,
                embedding,
            )
            for chunk, embedding in zip(chunks, embeddings, strict=True)
        ]

        with self._cursor() as cursor:
            cursor.executemany(
                f"""
                INSERT INTO {TABLE} (
                    chunk_id, advisory_id, source, source_url, title, section,
                    published, cve_ids, subject_cve_ids, advisory_ids, text,
                    embedding
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (chunk_id) DO UPDATE SET
                    advisory_id  = EXCLUDED.advisory_id,
                    source       = EXCLUDED.source,
                    source_url   = EXCLUDED.source_url,
                    title        = EXCLUDED.title,
                    section      = EXCLUDED.section,
                    published    = EXCLUDED.published,
                    cve_ids      = EXCLUDED.cve_ids,
                    subject_cve_ids = EXCLUDED.subject_cve_ids,
                    advisory_ids = EXCLUDED.advisory_ids,
                    text         = EXCLUDED.text,
                    embedding    = EXCLUDED.embedding
                """,  # noqa: S608 — identifier is a module constant
                rows,
            )
        return len(rows)

    # -- reading ----------------------------------------------------------

    def count(self) -> int:
        """How many chunks the corpus holds."""
        with self._cursor() as cursor:
            cursor.execute(f"SELECT COUNT(*) AS n FROM {TABLE}")  # noqa: S608
            row = cursor.fetchone()
        return int(row["n"]) if row else 0

    def sources(self) -> dict[str, int]:
        """Chunk count per source, for the seed script's summary."""
        with self._cursor() as cursor:
            cursor.execute(
                f"SELECT source, COUNT(*) AS n FROM {TABLE} GROUP BY source ORDER BY source"  # noqa: S608
            )
            return {row["source"]: int(row["n"]) for row in cursor.fetchall()}

    def get(self, chunk_id: str) -> Chunk | None:
        """Return one chunk by identifier, or ``None`` if it is not there.

        This is what makes the cite-or-abstain rule enforceable rather than
        aspirational: a model can emit any string it likes as a ``chunk_id``,
        and this is the lookup that decides whether the string names a real
        piece of evidence.
        """
        with self._cursor() as cursor:
            cursor.execute(f"SELECT * FROM {TABLE} WHERE chunk_id = %s", (chunk_id,))  # noqa: S608
            row = cursor.fetchone()
        return _row_to_chunk(row) if row else None

    def exists(self, chunk_id: str) -> bool:
        """Whether a chunk identifier names something in the corpus."""
        with self._cursor() as cursor:
            cursor.execute(
                f"SELECT 1 AS present FROM {TABLE} WHERE chunk_id = %s",  # noqa: S608
                (chunk_id,),
            )
            return cursor.fetchone() is not None

    def vector_search(self, embedding: Sequence[float], limit: int) -> list[RetrievedChunk]:
        """Nearest neighbours by cosine distance.

        The score is similarity rather than distance — ``1 - distance`` — so
        that every arm of the hybrid search agrees that larger is better.
        """
        with self._cursor() as cursor:
            cursor.execute(
                f"""
                SELECT *, 1 - (embedding <=> %s::vector) AS similarity
                FROM {TABLE}
                ORDER BY embedding <=> %s::vector
                LIMIT %s
                """,  # noqa: S608 — identifier is a module constant
                (list(embedding), list(embedding), limit),
            )
            rows = cursor.fetchall()

        return [
            RetrievedChunk(
                chunk=_row_to_chunk(row),
                score=float(row["similarity"]),
                retrieved_by="vector",
            )
            for row in rows
        ]

    def lexical_search(self, query: str, limit: int) -> list[RetrievedChunk]:
        """Full-text ranking over advisory prose.

        ``websearch_to_tsquery`` rather than ``plainto_tsquery`` because it
        tolerates the punctuation an analyst actually types — quotes, ``OR``,
        a leading minus — instead of erroring on it.
        """
        with self._cursor() as cursor:
            cursor.execute(
                f"""
                SELECT *, ts_rank(search_vector, query) AS rank
                FROM {TABLE}, websearch_to_tsquery('{TEXT_SEARCH_CONFIG}', %s) AS query
                WHERE search_vector @@ query
                ORDER BY rank DESC
                LIMIT %s
                """,  # noqa: S608 — identifiers are module constants
                (query, limit),
            )
            rows = cursor.fetchall()

        return [
            RetrievedChunk(
                chunk=_row_to_chunk(row),
                score=float(row["rank"]),
                retrieved_by="lexical",
            )
            for row in rows
        ]

    def identifier_search(self, identifiers: Sequence[str], limit: int) -> list[RetrievedChunk]:
        """Exact matches on CVE or vendor advisory identifiers.

        Deliberately exact and deliberately unstemmed. This is the arm that
        makes "what do we know about CVE-2021-44228" work: embedding search
        puts that identifier a hair away from CVE-2021-44832, which is a
        different vulnerability with a different fix, and full-text stemming is
        no help either. Nothing but exact matching is correct here.
        """
        if not identifiers:
            return []

        wanted = [identifier.upper() for identifier in identifiers]
        with self._cursor() as cursor:
            cursor.execute(
                f"""
                SELECT * FROM {TABLE}
                WHERE cve_ids && %s::text[] OR advisory_ids && %s::text[]
                ORDER BY published DESC
                LIMIT %s
                """,  # noqa: S608 — identifier is a module constant
                (wanted, list(identifiers), limit),
            )
            rows = cursor.fetchall()

        return [
            RetrievedChunk(
                chunk=_row_to_chunk(row),
                # Exact identifier matches are not ranked against each other:
                # either the advisory names the CVE or it does not. A uniform
                # score keeps fusion honest about that, letting rank order —
                # which is recency here — carry the only signal there is.
                score=1.0,
                retrieved_by="identifier",
            )
            for row in rows
        ]

    def all_chunks(self) -> list[Chunk]:
        """Every chunk in the corpus, ordered by identifier.

        Used by the retrieval evaluation, which needs the whole corpus to build
        a labelled set from. Not a query any request path should make.
        """
        with self._cursor() as cursor:
            cursor.execute(f"SELECT * FROM {TABLE} ORDER BY chunk_id")  # noqa: S608
            return [_row_to_chunk(row) for row in cursor.fetchall()]

    def covered_cve_ids(self) -> set[str]:
        """Every CVE identifier the corpus has prose for.

        The abstention path asks this question: not "is this a real CVE" but
        "do we hold anything we could cite about it".
        """
        with self._cursor() as cursor:
            cursor.execute(
                f"SELECT DISTINCT unnest(cve_ids) AS cve_id FROM {TABLE}"  # noqa: S608
            )
            return {row["cve_id"] for row in cursor.fetchall()}


def dump_chunks(chunks: Sequence[Chunk]) -> str:
    """Serialise chunks as JSON, for inspection and for fixture capture."""
    return json.dumps(
        [chunk.model_dump(mode="json") for chunk in chunks],
        indent=2,
        sort_keys=True,
    )


def load_chunks(payload: str) -> list[Chunk]:
    """Rebuild chunks from the JSON :func:`dump_chunks` writes."""
    decoded: list[dict[str, Any]] = json.loads(payload)
    return [Chunk.model_validate(item) for item in decoded]
