"""Turning text into vectors.

Runs locally. No API key, no per-query cost, and — the property that actually
matters — the same input produces the same vector on any machine, which is what
lets an evaluation number measured here mean the same thing measured somewhere
else. A hosted embedding endpoint that silently reversions its model
invalidates every stored vector without telling anyone.

The model is loaded lazily and cached. Importing this module must stay cheap:
it is imported by the tools layer, which is imported by the UI, and a 130 MB
model load on import would make the Chainlit process take half a minute to
start for a question that might never be asked.

Everything here is written against the :class:`Embedder` protocol rather than
against sentence-transformers directly, so tests inject a deterministic fake
and never touch the model or the network.
"""

from __future__ import annotations

from functools import lru_cache
from typing import TYPE_CHECKING, Protocol, runtime_checkable

from bulwark.config import Settings, get_settings

if TYPE_CHECKING:
    from sentence_transformers import SentenceTransformer


@runtime_checkable
class Embedder(Protocol):
    """What the rest of the system needs from an embedding model.

    Two methods rather than one, because BGE-family models are trained
    asymmetrically: a query carries an instruction prefix and a document does
    not. Collapsing them into a single ``embed`` would quietly cost several
    points of recall, and it is the most commonly missed detail with this
    family of models.
    """

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        """Embed passages for storage."""
        ...

    def embed_query(self, text: str) -> list[float]:
        """Embed a search query."""
        ...

    @property
    def dimensions(self) -> int:
        """Width of the vectors this embedder produces."""
        ...


class LocalEmbedder:
    """A sentence-transformers model running on this machine.

    Vectors are L2-normalised, which makes cosine similarity and inner product
    the same operation. pgvector's ``<=>`` cosine operator is used regardless,
    so this is about numerical tidiness rather than correctness.
    """

    def __init__(self, settings: Settings | None = None) -> None:
        """Record settings; the model itself is loaded on first use."""
        self._settings = settings or get_settings()
        self._model: SentenceTransformer | None = None

    @property
    def model(self) -> SentenceTransformer:
        """The loaded model, downloaded and cached on first access."""
        if self._model is None:
            from sentence_transformers import SentenceTransformer

            self._model = SentenceTransformer(self._settings.embedding_model_name)
        return self._model

    @property
    def dimensions(self) -> int:
        """Configured vector width.

        Read from settings rather than from the model, so that the check in
        :mod:`bulwark.rag.store` compares the column width against what the
        configuration claims and catches a mismatch before it writes anything.
        """
        return self._settings.embedding_dimensions

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        """Embed passages for storage, in batches."""
        if not texts:
            return []
        vectors = self.model.encode(
            texts,
            batch_size=self._settings.embedding_batch_size,
            normalize_embeddings=True,
            show_progress_bar=False,
        )
        return [[float(value) for value in vector] for vector in vectors]

    def embed_query(self, text: str) -> list[float]:
        """Embed a search query, with the instruction prefix this family wants."""
        prefixed = f"{self._settings.embedding_query_instruction}{text}"
        vector = self.model.encode(
            [prefixed],
            normalize_embeddings=True,
            show_progress_bar=False,
        )[0]
        return [float(value) for value in vector]


@lru_cache(maxsize=1)
def get_embedder() -> LocalEmbedder:
    """Return the process-wide embedder.

    Cached because loading the model takes seconds and holding one copy in
    memory is the difference between a UI that answers and one that reloads a
    model per question.
    """
    return LocalEmbedder()
