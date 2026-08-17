"""The frozen advisory snapshot, and a corpus that needs no container.

``golden/<date>/`` holds a pinned copy of everything a triage run reads from the
outside world: the CVE records, the KEV catalogue entries, the EPSS scores, and
the advisory chunks with their embeddings. Committed, so that a run of the
harness on any machine on any day is looking at exactly the same evidence.

**Why the corpus is a file and not Postgres.** Reproducibility is an acceptance
criterion, and results that depend on a running database depend on its locale,
its text-search dictionary and its pgvector build. Three machines, three
answers, and the harness would be measuring the database. :class:`GoldenStore`
implements :class:`~bulwark.rag.store.ChunkStore` over the frozen file instead,
so ``python -m evals.harness`` runs with nothing else up at all — which is also
what lets CI run it at M7.

**Embeddings are committed rather than recomputed.** Recomputing them from the
pinned model would be *nearly* deterministic, and nearly is the problem: the
same sentence-transformers model on CPU and on MPS, or across torch releases,
differs in the last few decimal places, which is enough to swap two chunks that
sit close together and change a retrieval-dependent answer. Committing the
vectors removes the machine from the equation.

**One honest divergence, recorded here and in ``docs/evaluation.md``.** The
lexical arm below is BM25 in Python, not Postgres ``ts_rank``. It cannot be
identical — Postgres stems with a dictionary this does not have. The harness is
therefore measuring the triage decision over a fixed corpus, not reproducing
production retrieval ranking exactly. Production retrieval quality is measured
separately, against real Postgres, in the M2 retrieval evaluation.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from functools import cached_property
from pathlib import Path

from bulwark.ingest.models import CVERecord, EPSSScore, KEVEntry
from bulwark.rag.chunking import Chunk
from bulwark.rag.store import RetrievedChunk

#: Where snapshots live, one directory per pinned date.
GOLDEN_DIR = Path(__file__).parent / "golden"

#: Word characters and the punctuation that appears inside identifiers, so that
#: ``CVE-2021-44228`` survives tokenisation as one token rather than three.
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]*")

#: A short stop list. Deliberately short: advisory prose is technical, and an
#: aggressive list starts removing words like "no" and "not" that change the
#: meaning of a mitigation sentence.
_STOPWORDS = frozenset(
    [
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "has",
        "have",
        "in",
        "is",
        "it",
        "its",
        "of",
        "on",
        "or",
        "that",
        "the",
        "this",
        "to",
        "was",
        "were",
        "will",
        "with",
    ]
)

#: BM25 parameters, from Robertson and Zaragoza (2009). The field defaults;
#: tuning them against twenty cases would be fitting noise.
_BM25_K1 = 1.5
_BM25_B = 0.75


def tokenise(text: str) -> list[str]:
    """Lower-case tokens, with identifiers kept whole."""
    return [
        token
        for token in (match.group(0).lower() for match in _TOKEN.finditer(text))
        if token not in _STOPWORDS
    ]


class SnapshotError(RuntimeError):
    """A snapshot is missing, malformed, or inconsistent with itself."""


@dataclass(frozen=True)
class GoldenSnapshot:
    """One pinned view of the outside world.

    Everything a triage run would otherwise fetch: the published CVE records,
    CISA's exploited catalogue, FIRST's probabilities, and the advisory prose
    with its embeddings.
    """

    snapshot_id: str
    cve_records: tuple[CVERecord, ...]
    kev_entries: tuple[KEVEntry, ...]
    epss_scores: tuple[EPSSScore, ...]
    chunks: tuple[Chunk, ...]
    #: Chunk identifier to committed embedding. Parallel to ``chunks`` rather
    #: than inside :class:`~bulwark.rag.chunking.Chunk`, because an embedding
    #: is a property of a model applied to a chunk, not of the chunk.
    embeddings: dict[str, tuple[float, ...]]

    @classmethod
    def load(cls, snapshot_id: str, *, root: Path | None = None) -> GoldenSnapshot:
        """Read a snapshot directory.

        Args:
            snapshot_id: Directory name under ``golden/``, e.g. ``2026-08-01``.
            root: Override the snapshot root, for tests.

        Raises:
            SnapshotError: The directory is missing or a file does not parse.
        """
        base = (root or GOLDEN_DIR) / snapshot_id
        if not base.is_dir():
            available = sorted(p.name for p in (root or GOLDEN_DIR).glob("*") if p.is_dir())
            msg = (
                f"no advisory snapshot named {snapshot_id!r} under {root or GOLDEN_DIR}. "
                f"Available: {', '.join(available) or 'none'}. Snapshots are committed; "
                f"rebuild with scripts/build_golden_snapshot.py."
            )
            raise SnapshotError(msg)

        def read(name: str) -> list[dict[str, object]]:
            path = base / name
            if not path.is_file():
                msg = f"snapshot {snapshot_id!r} is missing {name}"
                raise SnapshotError(msg)
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                msg = f"snapshot {snapshot_id!r} has malformed {name}: {exc}"
                raise SnapshotError(msg) from exc
            if not isinstance(payload, list):
                msg = f"snapshot {snapshot_id!r}: {name} should hold a list"
                raise SnapshotError(msg)
            return payload

        chunk_rows = read("advisories.json")
        chunks = tuple(
            Chunk(
                chunk_id=str(row["chunk_id"]),
                advisory_id=str(row["advisory_id"]),
                source=str(row["source"]),
                source_url=str(row["source_url"]),
                title=str(row["title"]),
                section=str(row["section"]),
                published=datetime.fromisoformat(str(row["published"])),
                cve_ids=tuple(row.get("cve_ids") or ()),  # type: ignore[arg-type]
                advisory_ids=tuple(row.get("advisory_ids") or ()),  # type: ignore[arg-type]
                text=str(row["text"]),
            )
            for row in chunk_rows
        )

        embedding_rows = json.loads((base / "embeddings.json").read_text(encoding="utf-8"))
        embeddings = {
            str(chunk_id): tuple(float(value) for value in vector)
            for chunk_id, vector in embedding_rows.items()
        }

        missing = [chunk.chunk_id for chunk in chunks if chunk.chunk_id not in embeddings]
        if missing:
            # A chunk with no vector is invisible to the dense arm and visible
            # to the other two, which produces a corpus that answers identifier
            # questions and silently fails prose ones.
            msg = (
                f"snapshot {snapshot_id!r}: {len(missing)} chunk(s) have no committed "
                f"embedding, e.g. {missing[0]!r}"
            )
            raise SnapshotError(msg)

        return cls(
            snapshot_id=snapshot_id,
            cve_records=tuple(CVERecord.model_validate(row) for row in read("cves.json")),
            kev_entries=tuple(KEVEntry.model_validate(row) for row in read("kev.json")),
            epss_scores=tuple(EPSSScore.model_validate(row) for row in read("epss.json")),
            chunks=chunks,
            embeddings=embeddings,
        )

    def store(self) -> GoldenStore:
        """A corpus over this snapshot's chunks."""
        return GoldenStore(self.chunks, self.embeddings)


class GoldenStore:
    """An in-memory :class:`~bulwark.rag.store.ChunkStore` over frozen chunks.

    The three arms mirror :class:`~bulwark.rag.store.AdvisoryStore`: cosine
    similarity over committed embeddings, BM25 over tokenised text, and exact
    containment on identifiers. Every arm breaks ties on ``chunk_id`` so that
    the order two equally-scoring chunks come back in is fixed rather than
    incidental — without that, a run is reproducible only until two scores
    collide.
    """

    def __init__(
        self,
        chunks: Sequence[Chunk],
        embeddings: dict[str, tuple[float, ...]],
    ) -> None:
        """Index a frozen chunk set."""
        self._chunks = {chunk.chunk_id: chunk for chunk in chunks}
        self._embeddings = embeddings
        self._tokens = {chunk.chunk_id: tokenise(chunk.text) for chunk in chunks}

    @cached_property
    def _document_frequency(self) -> Counter[str]:
        frequency: Counter[str] = Counter()
        for tokens in self._tokens.values():
            frequency.update(set(tokens))
        return frequency

    @cached_property
    def _mean_length(self) -> float:
        if not self._tokens:
            return 0.0
        return sum(len(tokens) for tokens in self._tokens.values()) / len(self._tokens)

    def __len__(self) -> int:
        """How many chunks the corpus holds."""
        return len(self._chunks)

    # -- ChunkStore -------------------------------------------------------

    def vector_search(self, embedding: Sequence[float], limit: int) -> list[RetrievedChunk]:
        """Nearest chunks by cosine similarity over the committed vectors."""
        query = tuple(float(value) for value in embedding)
        query_norm = math.sqrt(sum(value * value for value in query)) or 1.0

        scored: list[tuple[float, str]] = []
        for chunk_id, vector in self._embeddings.items():
            if chunk_id not in self._chunks:
                continue
            norm = math.sqrt(sum(value * value for value in vector)) or 1.0
            dot = sum(a * b for a, b in zip(query, vector, strict=False))
            scored.append((dot / (query_norm * norm), chunk_id))

        return self._top(scored, limit, "vector")

    def lexical_search(self, query: str, limit: int) -> list[RetrievedChunk]:
        """Best chunks by BM25 over tokenised text."""
        terms = tokenise(query)
        if not terms:
            return []

        total = len(self._tokens) or 1
        scored: list[tuple[float, str]] = []

        for chunk_id, tokens in self._tokens.items():
            if not tokens:
                continue
            counts = Counter(tokens)
            length = len(tokens)
            score = 0.0
            for term in terms:
                frequency = counts.get(term, 0)
                if not frequency:
                    continue
                documents = self._document_frequency.get(term, 0)
                # Robertson/Sparck Jones IDF with the +0.5 smoothing, which
                # keeps a term appearing in most documents from going negative.
                idf = math.log(1 + (total - documents + 0.5) / (documents + 0.5))
                denominator = frequency + _BM25_K1 * (
                    1 - _BM25_B + _BM25_B * length / (self._mean_length or 1.0)
                )
                score += idf * (frequency * (_BM25_K1 + 1)) / denominator
            if score > 0:
                scored.append((score, chunk_id))

        return self._top(scored, limit, "lexical")

    def identifier_search(self, identifiers: Sequence[str], limit: int) -> list[RetrievedChunk]:
        """Chunks naming any of these identifiers exactly.

        A constant score, matching the production store: an exact identifier
        match either holds or it does not, and inventing a magnitude for it
        would give the fusion step a number that means nothing.
        """
        if not identifiers:
            return []

        wanted = {identifier.upper() for identifier in identifiers}
        scored = [
            (1.0, chunk.chunk_id)
            for chunk in self._chunks.values()
            if wanted & {value.upper() for value in (*chunk.cve_ids, *chunk.advisory_ids)}
        ]
        return self._top(scored, limit, "identifier")

    def get(self, chunk_id: str) -> Chunk | None:
        """One chunk by identifier, or ``None``."""
        return self._chunks.get(chunk_id)

    def exists(self, chunk_id: str) -> bool:
        """Whether the corpus holds this chunk."""
        return chunk_id in self._chunks

    # -- internals --------------------------------------------------------

    def _top(
        self,
        scored: list[tuple[float, str]],
        limit: int,
        arm: str,
    ) -> list[RetrievedChunk]:
        """Best ``limit`` results, ties broken on identifier."""
        scored.sort(key=lambda pair: (-pair[0], pair[1]))
        return [
            RetrievedChunk(chunk=self._chunks[chunk_id], score=score, retrieved_by=arm)
            for score, chunk_id in scored[:limit]
        ]
