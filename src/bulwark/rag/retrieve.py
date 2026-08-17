"""Hybrid retrieval: dense similarity, full text, and exact identifiers.

Three arms, fused by reciprocal rank. The third arm is the one that earns its
place and the reason this is not simply a vector search.

Embedding models are trained to put similar *meanings* close together, and
``CVE-2021-44228`` and ``CVE-2021-44832`` mean almost exactly the same thing to
an embedding model: both are Log4j CVE identifiers from the same year with the
same shape. They are not the same vulnerability, they do not have the same fix,
and one of them is Log4Shell. Ranking them by cosine distance puts the wrong
one first often enough to matter, and the failure is invisible in testing
unless you deliberately ask identifier questions.

Full-text search does not fix this either, because stemming and normalisation
are actively unhelpful on identifiers. What fixes it is exact matching on an
identifier column, which is the third arm.

Fusion is Reciprocal Rank Fusion (Cormack, Clarke and Buettcher, 2009): each
arm contributes ``1 / (k + rank)`` to a document's score. RRF is used rather
than a weighted sum of the raw scores because the three arms produce numbers on
incomparable scales — a cosine similarity, a ``ts_rank``, and a constant — and
any weighting of those is an invented number pretending to be a measurement.
Rank is the only thing the three agree on.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from bulwark.config import Settings, get_settings
from bulwark.observability.tracing import SpanKind, span
from bulwark.rag.embed import Embedder, get_embedder
from bulwark.rag.store import ChunkStore, RetrievedChunk

#: Identifiers worth pulling out of a question and matching exactly. Kept
#: deliberately close to the patterns the chunker indexes, because an
#: identifier the query recognises but the corpus does not is a dead arm.
_QUERY_IDENTIFIER = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,}"
    r"|RH[SBE]A-\d{4}:\d+"
    r"|GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}"
    r"|cisco-sa-[a-zA-Z0-9\-]+"
    r"|MS\d{2}-\d{3})\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class RetrievalTrace:
    """What each arm contributed, so the UI can show the work.

    The milestone asks for retrieval steps to be visible rather than a
    black-box answer, and "visible" has to mean more than a spinner. This is
    the structure the UI renders.
    """

    query: str
    identifiers: tuple[str, ...]
    vector_hits: int
    lexical_hits: int
    identifier_hits: int
    fused_hits: int
    reranked: bool
    returned: int


def identifiers_in_query(query: str) -> tuple[str, ...]:
    """Every advisory or CVE identifier named in a question.

    Upper-cased for CVE and RHSA, which are conventionally upper-case, but the
    store matches both cases so a lower-cased ``cisco-sa-`` identifier still
    lands.
    """
    found = {match.group(0) for match in _QUERY_IDENTIFIER.finditer(query)}
    return tuple(sorted(found))


def reciprocal_rank_fusion(
    arms: list[list[RetrievedChunk]],
    *,
    k: int,
    limit: int,
) -> list[RetrievedChunk]:
    """Fuse ranked lists into one, by reciprocal rank.

    Args:
        arms: One ranked list per retrieval arm, best first.
        k: The RRF constant. Larger values flatten the contribution of rank,
            so a document has to appear in several arms to climb.
        limit: How many results to keep.

    Returns:
        Fused results, best first. The score is the RRF score, which is not
        comparable to any individual arm's score and is not meant to be.
    """
    scores: dict[str, float] = {}
    best: dict[str, RetrievedChunk] = {}
    arms_hit: dict[str, set[str]] = {}

    for arm in arms:
        for rank, hit in enumerate(arm, start=1):
            scores[hit.chunk_id] = scores.get(hit.chunk_id, 0.0) + 1.0 / (k + rank)
            arms_hit.setdefault(hit.chunk_id, set()).add(hit.retrieved_by)
            # Keep the first chunk object seen for an id; they are identical
            # rows, so which arm supplied the object does not matter.
            best.setdefault(hit.chunk_id, hit)

    ordered = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
    return [
        RetrievedChunk(
            chunk=best[chunk_id].chunk,
            score=score,
            retrieved_by="+".join(sorted(arms_hit[chunk_id])),
        )
        for chunk_id, score in ordered[:limit]
    ]


def retrieve(
    query: str,
    *,
    store: ChunkStore,
    embedder: Embedder | None = None,
    settings: Settings | None = None,
    limit: int | None = None,
    use_rerank: bool | None = None,
) -> tuple[list[RetrievedChunk], RetrievalTrace]:
    """Retrieve the chunks most likely to answer a question.

    Args:
        query: The analyst's question, verbatim.
        store: The corpus.
        embedder: Override the process embedder, for tests.
        settings: Override the process settings, for tests.
        limit: How many chunks to return. Defaults to ``retrieval_final_k``.
        use_rerank: Override the configured rerank setting. Used by the
            retrieval evaluation to measure both paths in one run.

    Returns:
        The chunks, best first, and a trace of what each arm contributed.
    """
    resolved = settings or get_settings()
    model = embedder or get_embedder()
    final_k = limit if limit is not None else resolved.retrieval_final_k
    rerank_on = resolved.rerank_enabled if use_rerank is None else use_rerank

    identifiers = identifiers_in_query(query)

    # One span per arm rather than one for the whole search. The three arms
    # fail in completely different ways — a dead embedding model, a Postgres
    # full-text configuration that stopped matching, an identifier arm that
    # recognises a pattern the corpus does not index — and a single
    # "retrieval" span reports all three as the same slow, empty step.
    with span("retrieval.hybrid", kind=SpanKind.RETRIEVAL) as hybrid:
        hybrid.annotate(query=query, identifiers=list(identifiers), final_k=final_k)

        with span("retrieval.embed_query", kind=SpanKind.RETRIEVAL):
            embedding = model.embed_query(query)

        with span("retrieval.vector", kind=SpanKind.RETRIEVAL) as arm:
            vector_hits = store.vector_search(embedding, resolved.retrieval_vector_candidates)
            arm.annotate(hits=len(vector_hits))

        with span("retrieval.lexical", kind=SpanKind.RETRIEVAL) as arm:
            lexical_hits = store.lexical_search(query, resolved.retrieval_lexical_candidates)
            arm.annotate(hits=len(lexical_hits))

        with span("retrieval.identifier", kind=SpanKind.RETRIEVAL) as arm:
            identifier_hits = store.identifier_search(
                identifiers,
                resolved.retrieval_lexical_candidates,
            )
            arm.annotate(hits=len(identifier_hits), identifiers=list(identifiers))

        with span("retrieval.fusion", kind=SpanKind.RETRIEVAL) as fusion:
            fused = reciprocal_rank_fusion(
                [vector_hits, lexical_hits, identifier_hits],
                k=resolved.retrieval_fusion_k,
                limit=resolved.retrieval_rerank_candidates,
            )
            fusion.annotate(hits=len(fused), k=resolved.retrieval_fusion_k)

        results = fused
        if rerank_on and fused:
            # Imported here rather than at module scope so that a caller who
            # has turned reranking off never pays for loading the cross-encoder.
            from bulwark.rag.rerank import rerank

            with span("retrieval.rerank", kind=SpanKind.RETRIEVAL) as reranking:
                results = rerank(query, fused, settings=resolved)
                reranking.annotate(candidates=len(fused), model=resolved.rerank_model_name)

        results = results[:final_k]
        hybrid.annotate(returned=len(results), reranked=bool(rerank_on and fused))

    trace = RetrievalTrace(
        query=query,
        identifiers=identifiers,
        vector_hits=len(vector_hits),
        lexical_hits=len(lexical_hits),
        identifier_hits=len(identifier_hits),
        fused_hits=len(fused),
        reranked=bool(rerank_on and fused),
        returned=len(results),
    )
    return results, trace
