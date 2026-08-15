"""Cross-encoder reranking of the fused candidate set.

The difference between this and the retrieval that precedes it is that a
cross-encoder reads the query and the candidate *together*. A bi-encoder — the
embedding model — has to compress a chunk into a vector before it has any idea
what will be asked of it, which is what makes it fast enough to search the
whole corpus and also what makes it blunt. A cross-encoder cannot search a
corpus, but it can re-read twenty candidates properly.

Whether that is worth its latency is a question with a number attached, and the
number is recorded in ``docs/evaluation.md`` under "Retrieval". The measurement
governs: the stage is kept because it improves accuracy, and per the priority
contract it stays even though it is the slowest thing in the request path. It
would be dropped only if the numbers said it does not help — which would be a
finding, not a failure.

Model loading is lazy and cached, for the same reason as in :mod:`embed`.
"""

from __future__ import annotations

from functools import lru_cache
from typing import TYPE_CHECKING, Any, cast

from bulwark.config import Settings, get_settings
from bulwark.rag.store import RetrievedChunk

if TYPE_CHECKING:
    from sentence_transformers import CrossEncoder


@lru_cache(maxsize=1)
def get_cross_encoder(model_name: str) -> CrossEncoder:
    """Load and cache the cross-encoder named in configuration."""
    from sentence_transformers import CrossEncoder

    # sentence-transformers annotates the constructor as returning `Any`.
    return cast("CrossEncoder", CrossEncoder(model_name))


def rerank(
    query: str,
    candidates: list[RetrievedChunk],
    *,
    settings: Settings | None = None,
    limit: int | None = None,
) -> list[RetrievedChunk]:
    """Reorder candidates by cross-encoder relevance to the query.

    Args:
        query: The analyst's question, verbatim.
        candidates: The fused candidate set, in fusion order.
        settings: Override the process settings, for tests.
        limit: Truncate the result. Defaults to keeping every candidate, since
            the caller does its own final truncation.

    Returns:
        The same chunks, reordered, carrying the cross-encoder score. The score
        is a logit rather than a probability and is not comparable to the
        fusion score it replaces — which is fine, because nothing downstream
        compares them; the ordering is what is consumed.
    """
    resolved = settings or get_settings()
    if not candidates:
        return []

    model = get_cross_encoder(resolved.rerank_model_name)
    # `predict` is annotated against sentence-transformers' full multimodal
    # input union, which an invariant `list[tuple[str, str]]` does not satisfy
    # even though a list of text pairs is exactly what it documents. The cast
    # narrows to the call, not to the data.
    pairs = [(query, candidate.chunk.text) for candidate in candidates]
    scores = model.predict(cast("Any", pairs), show_progress_bar=False)

    ranked = sorted(
        (
            RetrievedChunk(
                chunk=candidate.chunk,
                score=float(score),
                # The arms that found it are preserved, with the rerank stage
                # appended, so a trace can still show why a chunk was a
                # candidate at all rather than only how it finished.
                retrieved_by=f"{candidate.retrieved_by}+rerank",
            )
            for candidate, score in zip(candidates, scores, strict=True)
        ),
        key=lambda hit: (-hit.score, hit.chunk_id),
    )

    return ranked[:limit] if limit is not None else ranked
