"""Measure whether each stage after fusion earns its place.

    uv run python scripts/measure_retrieval.py

Builds a labelled retrieval set from the seeded corpus, runs every query in
each configuration of :data:`CONFIGURATIONS`, and reports recall@k, MRR and
added latency. The numbers go into ``docs/evaluation.md``.

This is a *measurement*, not an evaluation harness. It asks one narrow
question per stage — does the cross-encoder put better chunks in the top k than
fusion alone, and does putting the advisory about a named identifier first cost
the reranker anything — and answers each with a number. The evaluation harness,
its cases, its gates and its adversarial suite are M3's work and are
deliberately not started here.

**How the labelled set is built, and what that costs in validity.** The pairs
are derived from the corpus rather than written by a human: for each sampled
advisory, an identifier query and a prose query are generated, and the relevant
set is that advisory's own chunks. This is reproducible and free, and it is
weaker than human labelling in one specific way — the prose queries are drawn
from advisory titles, so they share vocabulary with the documents they should
retrieve, which flatters lexical matching. The identifier queries have the
opposite bias and are the harder case for dense retrieval. Both are reported
separately for exactly that reason: a single blended number would hide the
disagreement, and the disagreement is the interesting part.
"""

from __future__ import annotations

import random
import statistics
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from bulwark.config import Settings, get_settings
from bulwark.rag.chunking import Chunk
from bulwark.rag.embed import Embedder, get_embedder
from bulwark.rag.retrieve import retrieve
from bulwark.rag.store import AdvisoryStore, StoreError

app = typer.Typer(add_completion=False, no_args_is_help=False)
console = Console()
error_console = Console(stderr=True)

#: Fixed, so the labelled set is identical on any machine and two runs of this
#: script are comparable. A measurement that moves when nothing changed is not
#: a measurement.
SEED = 20260815

#: Cut-offs reported. 1 is what a single-answer question needs; 5 and 10 are
#: what an agent handed a context window actually sees.
CUTOFFS = (1, 5, 10)

#: Section names that answer "how do I fix this". Matched case-insensitively
#: against the section a chunk came from.
_REMEDIATION_SECTIONS = ("patch", "fix", "mitigat", "workaround", "remediat", "upgrade")

#: Below this many chunks an advisory has no internal structure to choose
#: between, so a remediation query over it measures nothing.
_MIN_CHUNKS_FOR_SECTION_QUERY = 3

#: What is measured, in the order reported: a label, whether to rerank, and
#: whether to put chunks about a named identifier first. Each row adds one stage
#: to the row above it, so the difference between neighbours is that stage's
#: alone. The first two are M2's configurations and pass ``subject_first=False``
#: explicitly, because the setting now defaults on and would otherwise change
#: what those rows mean.
CONFIGURATIONS: tuple[tuple[str, bool, bool], ...] = (
    ("hybrid only", False, False),
    ("hybrid + rerank", True, False),
    ("hybrid + rerank + subject first", True, True),
)


@dataclass(frozen=True)
class LabelledQuery:
    """One query and the chunks that ought to answer it."""

    query: str
    relevant: frozenset[str]
    kind: str


@dataclass(frozen=True)
class Measurement:
    """What one configuration scored across the labelled set."""

    label: str
    queries: int
    recall: dict[int, float]
    mrr: float
    median_latency_ms: float
    p90_latency_ms: float


def build_labelled_set(chunks: list[Chunk], *, sample_size: int) -> list[LabelledQuery]:
    """Derive query-to-relevant-chunk pairs from the corpus, deterministically.

    Three query shapes:

    * **identifier** — "What should we do about CVE-X?", which is what an
      analyst pastes in and what pure embedding search handles worst.
    * **prose** — the advisory's title with identifiers stripped out, which is
      what someone asks when they do not have a number to hand.
    * **remediation** — "How do I fix CVE-X?" over a *multi-section* advisory,
      where the relevant set is narrowed to the patch and workaround sections
      alone rather than the whole document.

    The first two score relevance generously: any chunk of the right advisory
    counts. That is realistic for "find me the advisory" but it puts a ceiling
    on the measurement, because getting the document right is easy once the
    identifier arm has fired, and both configurations then look identical.

    The third exists because that ceiling hides the only question worth asking
    about a reranker. Fusion ranks by how often and how highly each arm
    returned a chunk; it has no idea which *section* of a document answers the
    question. A cross-encoder reads the query and the candidate together, so
    section selection is precisely what it should be good at. If reranking
    earns its latency anywhere, it earns it here — and if it does not earn it
    here either, it does not earn it at all.
    """
    by_advisory: dict[str, list[Chunk]] = {}
    for chunk in chunks:
        by_advisory.setdefault(chunk.advisory_id, []).append(chunk)

    # Only advisories that name a CVE can carry an identifier query. Red Hat's
    # feed names none at all, so its advisories are absent from this half of
    # the set — which is itself worth knowing.
    with_cve = sorted(
        advisory_id
        for advisory_id, group in by_advisory.items()
        if any(chunk.cve_ids for chunk in group)
    )

    # Seeded deliberately: this picks which advisories to measure against, and
    # it has to pick the same ones on every machine or the numbers are not
    # comparable. Unpredictability would be the bug here.
    rng = random.Random(SEED)  # noqa: S311 — reproducibility, not secrecy
    sampled = rng.sample(with_cve, min(sample_size, len(with_cve)))

    # Stratified on purpose. The corpus is dominated by Microsoft items, which
    # are one chunk each and therefore have no sections to choose between: a
    # uniform sample of this corpus produces almost no multi-section advisories
    # and so cannot measure the reranker's actual job at all. Sampling those
    # separately is not stacking the deck — the two strata are reported
    # separately, and the section-selection stratum is the one where reranking
    # has any reason to help.
    multi_section = sorted(
        advisory_id
        for advisory_id, group in by_advisory.items()
        if len(group) >= _MIN_CHUNKS_FOR_SECTION_QUERY
        and any(chunk.cve_ids for chunk in group)
        and any(
            marker in chunk.section.lower() for chunk in group for marker in _REMEDIATION_SECTIONS
        )
    )
    sampled = sorted(
        set(sampled) | set(rng.sample(multi_section, min(sample_size, len(multi_section))))
    )

    queries: list[LabelledQuery] = []
    for advisory_id in sampled:
        group = by_advisory[advisory_id]
        relevant = frozenset(chunk.chunk_id for chunk in group)
        cve_id = next(chunk.cve_ids[0] for chunk in group if chunk.cve_ids)

        queries.append(
            LabelledQuery(
                query=f"What should we do about {cve_id}?",
                relevant=relevant,
                kind="identifier",
            )
        )

        title = group[0].title.strip()
        # Strip any identifier out of the prose query, or it stops being one.
        prose = " ".join(word for word in title.split() if not word.upper().startswith("CVE-"))
        if len(prose) > 15:
            queries.append(
                LabelledQuery(query=prose, relevant=relevant, kind="prose"),
            )

        remediation = frozenset(
            chunk.chunk_id
            for chunk in group
            if any(marker in chunk.section.lower() for marker in _REMEDIATION_SECTIONS)
        )
        # Only meaningful when the advisory has sections to choose between and
        # some of them are the wrong answer.
        if remediation and len(group) >= _MIN_CHUNKS_FOR_SECTION_QUERY:
            queries.append(
                LabelledQuery(
                    query=f"How do I fix {cve_id}? Which version contains the patch?",
                    relevant=remediation,
                    kind="remediation",
                )
            )

    return queries


def _reciprocal_rank(ranked: list[str], relevant: frozenset[str]) -> float:
    for position, chunk_id in enumerate(ranked, start=1):
        if chunk_id in relevant:
            return 1.0 / position
    return 0.0


def measure(
    queries: list[LabelledQuery],
    *,
    store: AdvisoryStore,
    embedder: Embedder,
    settings: Settings,
    use_rerank: bool,
    subject_first: bool,
    label: str,
) -> Measurement:
    """Run every query in one configuration and score the results."""
    hits: dict[int, list[float]] = {cutoff: [] for cutoff in CUTOFFS}
    reciprocal_ranks: list[float] = []
    latencies: list[float] = []

    for labelled in queries:
        started = time.perf_counter()
        results, _ = retrieve(
            labelled.query,
            store=store,
            embedder=embedder,
            settings=settings,
            limit=max(CUTOFFS),
            use_rerank=use_rerank,
            subject_first=subject_first,
        )
        latencies.append((time.perf_counter() - started) * 1000.0)

        ranked = [hit.chunk_id for hit in results]
        for cutoff in CUTOFFS:
            found = set(ranked[:cutoff]) & labelled.relevant
            # Recall of the relevant set that could fit in the cut-off. A
            # cut-off of 1 cannot hold five relevant chunks, and scoring it as
            # though it could would report a ceiling as a failure.
            reachable = min(cutoff, len(labelled.relevant))
            hits[cutoff].append(len(found) / reachable)
        reciprocal_ranks.append(_reciprocal_rank(ranked, labelled.relevant))

    ordered = sorted(latencies)
    return Measurement(
        label=label,
        queries=len(queries),
        recall={cutoff: statistics.fmean(hits[cutoff]) for cutoff in CUTOFFS},
        mrr=statistics.fmean(reciprocal_ranks),
        median_latency_ms=statistics.median(latencies),
        p90_latency_ms=ordered[int(len(ordered) * 0.9)] if ordered else 0.0,
    )


def _table(measurements: list[Measurement], title: str) -> Table:
    table = Table(title=title, header_style="bold")
    table.add_column("Configuration")
    table.add_column("Queries", justify="right")
    for cutoff in CUTOFFS:
        table.add_column(f"Recall@{cutoff}", justify="right")
    table.add_column("MRR", justify="right")
    table.add_column("Median ms", justify="right")
    table.add_column("p90 ms", justify="right")

    for measurement in measurements:
        table.add_row(
            measurement.label,
            str(measurement.queries),
            *[f"{measurement.recall[cutoff]:.3f}" for cutoff in CUTOFFS],
            f"{measurement.mrr:.3f}",
            f"{measurement.median_latency_ms:.0f}",
            f"{measurement.p90_latency_ms:.0f}",
        )
    return table


@app.command()
def run(
    sample_size: Annotated[
        int,
        typer.Option("--sample", help="Advisories to sample; each yields up to two queries."),
    ] = 16,
) -> None:
    """Measure retrieval in each configuration, overall and by query shape."""
    settings = get_settings()

    try:
        store = AdvisoryStore(settings)
    except StoreError as exc:
        error_console.print(f"[bold red]Store error[/bold red]\n{exc}")
        raise typer.Exit(code=4) from exc

    with store:
        chunks = store.all_chunks()
        if not chunks:
            error_console.print(
                "[bold red]The corpus is empty[/bold red]\nRun scripts/seed_db.py first."
            )
            raise typer.Exit(code=1)

        queries = build_labelled_set(chunks, sample_size=sample_size)
        breakdown = ", ".join(
            f"{sum(1 for query in queries if query.kind == kind)} {kind}"
            for kind in ("identifier", "prose", "remediation")
        )
        console.print(f"Corpus: {len(chunks)} chunks. Labelled set: {len(queries)} ({breakdown}).")
        console.print(f"Embedding model: {settings.embedding_model_name}")
        console.print(f"Rerank model: {settings.rerank_model_name}")
        console.print()

        embedder = get_embedder()
        # Warm both models so the first query does not carry the load time.
        embedder.embed_query("warm up")

        overall = [
            measure(
                queries,
                store=store,
                embedder=embedder,
                settings=settings,
                use_rerank=use_rerank,
                subject_first=subject_first,
                label=label,
            )
            for label, use_rerank, subject_first in CONFIGURATIONS
        ]

        console.print(_table(overall, "All queries"))

        for kind in ("identifier", "prose", "remediation"):
            subset = [labelled for labelled in queries if labelled.kind == kind]
            if not subset:
                continue
            console.print()
            console.print(
                _table(
                    [
                        measure(
                            subset,
                            store=store,
                            embedder=embedder,
                            settings=settings,
                            use_rerank=use_rerank,
                            subject_first=subject_first,
                            label=label,
                        )
                        for label, use_rerank, subject_first in CONFIGURATIONS
                    ],
                    f"{kind.capitalize()} queries only",
                )
            )

        console.print()
        console.print(
            "[dim]Cost per query is zero in currency: both models run locally. "
            "The cost of the rerank stage is the added latency above.[/dim]"
        )


if __name__ == "__main__":
    app()
