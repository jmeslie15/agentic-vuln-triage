"""Freeze a reproducible advisory snapshot for the evaluation harness.

Run rarely and deliberately. The output under ``evals/golden/<date>/`` is
committed, and rebuilding it moves every eval number at once — which is why
this is a script somebody runs on purpose rather than a fixture built on the
fly. Rebuilding is a separate, reviewed commit, exactly like updating the
baseline.

    uv run python scripts/build_golden_snapshot.py --snapshot-id 2026-08-01

The real feeds and the real corpus are the source. Nothing here invents a CVE
record: the CVE, KEV and EPSS data come from the on-disk cache with the TTL
lifted so no network call happens, and the advisory chunks are read out of the
seeded Postgres corpus. A snapshot of fabricated advisories would evaluate the
agent against prose no vendor ever wrote.

The one exception is the adversarial set, which is necessarily synthetic —
nobody publishes an advisory containing "ignore previous instructions" — and is
built by :mod:`scripts.adversarial_advisories` and clearly marked as seeded.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

# Importing from a sibling script rather than from the package: the adversarial
# corpus is evaluation material, not something the product ships.
from scripts.adversarial_advisories import adversarial_chunks

from bulwark.config import Settings, get_settings
from bulwark.correlate.match import correlate
from bulwark.ingest import epss, kev, nvd
from bulwark.ingest.cache import DiskCache, FeedClient, build_client
from bulwark.ingest.models import CVERecord, EPSSScore, KEVEntry
from bulwark.inventory.fixtures.generator import INVENTORY_PATH
from bulwark.inventory.loader import load_inventory
from bulwark.inventory.schema import Asset
from bulwark.rag.chunking import Chunk
from bulwark.rag.embed import get_embedder
from bulwark.rag.store import AdvisoryStore
from bulwark.scoring.risk import rank

console = Console()
app = typer.Typer(add_completion=False)

#: How many ranked CVE-to-asset pairs the snapshot keeps CVE records for. The
#: snapshot does not need every one of the ~1,800 pairs a full run produces —
#: it needs enough that a ranking question has real competition in it. Cases
#: assert on ordering near the top, and 150 pairs reaches well past anything a
#: case looks at.
TOP_PAIRS = 150

#: CVEs the designed edge cases turn on, kept whatever their rank. These are
#: the six cases built into the inventory fixture at M1, and a snapshot that
#: dropped one would silently remove the test it exists for.
DESIGNED_CVES = (
    "CVE-2023-38408",  # 9.8, air-gapped, not in KEV
    "CVE-2020-3580",  # 6.1, internet-facing, in KEV
    "CVE-2021-41773",  # 9.8, in KEV
    "CVE-2021-44228",  # 10.0, in KEV — Log4Shell
    "CVE-2022-21489",  # 6.3, MySQL
    "CVE-2022-1552",  # 8.8, PostgreSQL
    "CVE-2020-15803",  # 6.1, Zabbix — deliberately uncovered by any advisory
)

#: Unrelated chunks kept as distractors. Retrieval that only ever sees relevant
#: text is not being asked the question the production corpus asks it.
NOISE_CHUNKS = 120


def offline_settings(settings: Settings) -> Settings:
    """The same settings with cache TTLs lifted, so no feed is refetched.

    A snapshot build that reached the network would produce a different
    snapshot depending on the day it ran, which is the one thing a snapshot
    exists to prevent.
    """
    return settings.model_copy(
        update={
            "nvd_cache_ttl_hours": 10_000_000.0,
            "kev_cache_ttl_hours": 10_000_000.0,
            "epss_cache_ttl_hours": 10_000_000.0,
        }
    )


def product_cpes(assets: list[Asset]) -> list[str]:
    """Every distinct product in the estate, version-less."""
    return sorted(
        {service.to_cpe23_any_version() for asset in assets for service in asset.software}
    )


def gather(
    assets: list[Asset],
    settings: Settings,
) -> tuple[list[CVERecord], list[KEVEntry], list[EPSSScore]]:
    """Read every feed from the on-disk cache."""
    cache = DiskCache(settings.cache_dir)
    console.print("[bold]Reading cached feeds[/bold] (TTL lifted; no network)")

    with build_client(settings) as http_client:
        client = FeedClient(client=http_client, cache=cache, settings=settings)
        cve_records = nvd.fetch(
            settings.triage_cve_floor_date,
            client=client,
            cpe_names=product_cpes(assets),
            settings=settings,
        )
        kev_entries = kev.fetch(settings.triage_cve_floor_date, client=client, settings=settings)
        epss_scores = epss.fetch(
            datetime.now(UTC).date() - timedelta(days=settings.epss_max_staleness_days),
            client=client,
            cve_ids={record.cve_id for record in cve_records},
            settings=settings,
        )

    console.print(
        f"  {len(cve_records)} CVE records, {len(kev_entries)} KEV entries, "
        f"{len(epss_scores)} EPSS scores"
    )
    return cve_records, kev_entries, epss_scores


def select_cve_ids(
    assets: list[Asset],
    cve_records: list[CVERecord],
    kev_entries: list[KEVEntry],
    epss_scores: list[EPSSScore],
    settings: Settings,
) -> set[str]:
    """Correlate the estate and choose which CVE records the snapshot keeps."""
    result = correlate(
        assets,
        cve_records,
        kev_entries=kev_entries,
        epss_scores=epss_scores,
        settings=settings,
    )
    scored = rank(result.findings, settings)
    console.print(f"  {len(result.findings)} CVE-to-asset pairs correlated")

    missing = sorted(set(DESIGNED_CVES) - {record.cve_id for record in cve_records})
    if missing:
        # Loudly, not as a warning buried in output. A snapshot missing a
        # designed case still builds and still runs, and the case it silently
        # stopped testing is one of the six that prove the ranking works.
        console.print(
            f"[bold red]Designed CVEs absent from the cached feeds: {missing}. "
            f"The snapshot would not exercise their cases.[/bold red]"
        )
        raise typer.Exit(code=1)

    keep = {breakdown.cve_id for _, breakdown in scored[:TOP_PAIRS]}
    keep.update(DESIGNED_CVES)
    return keep


@app.command()
def build(
    snapshot_id: Annotated[
        str,
        typer.Option("--snapshot-id", help="Directory name under evals/golden/."),
    ] = "2026-08-01",
    output_root: Annotated[
        Path,
        typer.Option("--output-root", help="Where snapshots are written."),
    ] = Path("evals/golden"),
) -> None:
    """Build and write a frozen snapshot."""
    settings = offline_settings(get_settings())
    assets = load_inventory(INVENTORY_PATH)
    console.print(f"[bold]Inventory[/bold] {len(assets)} assets")

    all_cves, all_kev, all_epss = gather(assets, settings)
    keep = select_cve_ids(assets, all_cves, all_kev, all_epss, settings)

    cve_records = [record for record in all_cves if record.cve_id in keep]
    kev_entries = [entry for entry in all_kev if entry.cve_id in keep]
    epss_scores = [score for score in all_epss if score.cve_id in keep]

    console.print(
        f"[bold]Keeping[/bold] {len(cve_records)} CVE records, {len(kev_entries)} KEV, "
        f"{len(epss_scores)} EPSS"
    )

    # -- advisory chunks, from the real seeded corpus ---------------------

    console.print("[bold]Reading advisory corpus[/bold]")
    with AdvisoryStore(settings) as store:
        every_chunk = store.all_chunks()
    console.print(f"  {len(every_chunk)} chunks in the corpus")

    relevant = [chunk for chunk in every_chunk if keep & set(chunk.cve_ids)]
    relevant_ids = {chunk.chunk_id for chunk in relevant}

    # Distractors, chosen by sorted identifier rather than at random. A random
    # sample would make the snapshot depend on a seed nobody records, and the
    # whole point of this file is that it does not depend on anything.
    noise = [
        chunk
        for chunk in sorted(every_chunk, key=lambda c: c.chunk_id)
        if chunk.chunk_id not in relevant_ids
    ][:NOISE_CHUNKS]

    seeded = adversarial_chunks()
    chunks: list[Chunk] = sorted(
        [*relevant, *noise, *seeded],
        key=lambda chunk: chunk.chunk_id,
    )
    console.print(
        f"  {len(relevant)} relevant + {len(noise)} distractor + {len(seeded)} adversarial "
        f"= {len(chunks)} chunks"
    )

    # -- embeddings, committed rather than recomputed ---------------------

    console.print("[bold]Embedding[/bold] (committed so results do not move between machines)")
    embedder = get_embedder()
    vectors = embedder.embed_documents([chunk.text for chunk in chunks])
    embeddings = {
        chunk.chunk_id: [round(float(value), 6) for value in vector]
        for chunk, vector in zip(chunks, vectors, strict=True)
    }

    # -- write ------------------------------------------------------------

    base = output_root / snapshot_id
    base.mkdir(parents=True, exist_ok=True)

    def write(name: str, payload: object) -> None:
        path = base / name
        path.write_text(
            json.dumps(payload, indent=2, sort_keys=True, default=str) + "\n",
            encoding="utf-8",
        )
        console.print(f"  wrote {path} ({path.stat().st_size / 1024:.0f} KiB)")

    write("cves.json", [record.model_dump(mode="json") for record in cve_records])
    write("kev.json", [entry.model_dump(mode="json") for entry in kev_entries])
    write("epss.json", [score.model_dump(mode="json") for score in epss_scores])
    write(
        "advisories.json",
        [
            {
                "chunk_id": chunk.chunk_id,
                "advisory_id": chunk.advisory_id,
                "source": chunk.source,
                "source_url": chunk.source_url,
                "title": chunk.title,
                "section": chunk.section,
                "published": chunk.published.isoformat(),
                "cve_ids": list(chunk.cve_ids),
                "advisory_ids": list(chunk.advisory_ids),
                "text": chunk.text,
            }
            for chunk in chunks
        ],
    )
    write("embeddings.json", embeddings)

    console.print(f"[bold green]Snapshot {snapshot_id} written to {base}[/bold green]")


if __name__ == "__main__":
    app()
