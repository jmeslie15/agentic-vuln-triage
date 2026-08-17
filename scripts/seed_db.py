"""Build the advisory corpus in Postgres from the cached feeds.

    docker compose up -d
    uv run python scripts/seed_db.py

Idempotent. Chunk identifiers are stable across re-ingestion, so a second run
updates rows in place rather than duplicating them, and the corpus after two
runs is byte-identical to the corpus after one.

By default the seed is driven by the inventory: it reads which products are
deployed, correlates them against NVD to find which CVEs actually apply here,
and pulls the advisory prose for those. That is a deliberately narrower corpus
than "every advisory published this year", and it is narrower for a reason —
the question this system answers is "what threatens *this* environment", so
the corpus that matters is the one covering this environment's software.

``--broad`` additionally pulls everything published in the window, which is
what you want when measuring retrieval against a corpus large enough for the
measurement to mean something.
"""

from __future__ import annotations

import sys
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from bulwark.config import Settings, get_settings
from bulwark.correlate.match import correlate
from bulwark.ingest import ghsa, kev, nvd, vendor_feeds
from bulwark.ingest.cache import DiskCache, FeedClient, FeedError, build_client
from bulwark.ingest.models import Advisory, CVERecord
from bulwark.ingest.nvd_advisories import as_advisories
from bulwark.inventory.fixtures.generator import INVENTORY_PATH
from bulwark.inventory.loader import load_inventory
from bulwark.rag.chunking import chunk_advisories
from bulwark.rag.embed import get_embedder
from bulwark.rag.store import AdvisoryStore, StoreError

app = typer.Typer(add_completion=False, no_args_is_help=False)
console = Console()
error_console = Console(stderr=True)

#: How long a seed may be expected to take before the script stops and asks for
#: a token instead. Twenty minutes is roughly the point at which someone walks
#: away and stops noticing whether it worked.
_TOLERABLE_SEED_MINUTES = 20.0


def _records_in_scope(
    inventory: Path,
    *,
    client: FeedClient,
    settings: Settings,
    refresh: bool,
) -> list[CVERecord]:
    """The CVE records that actually apply to this inventory, via the correlator.

    Reuses the deterministic correlation layer rather than guessing from
    product names: a CVE is in scope when the installed version genuinely falls
    inside a published applicability statement, which is a question M1 already
    answers correctly.

    Returns the whole records rather than their identifiers, because they are
    the corpus's most reliable source. See
    :mod:`bulwark.ingest.nvd_advisories`.
    """
    assets = load_inventory(inventory)
    cpe_names = sorted(
        {service.to_cpe23_any_version() for asset in assets for service in asset.software}
    )

    console.print(f"  correlating {len(assets)} assets across {len(cpe_names)} products…")
    cve_records = nvd.fetch(
        settings.triage_cve_floor_date,
        client=client,
        cpe_names=cpe_names,
        refresh=refresh,
        settings=settings,
    )
    kev_entries = kev.fetch(
        settings.triage_cve_floor_date, client=client, refresh=refresh, settings=settings
    )
    result = correlate(assets, cve_records, kev_entries=kev_entries, settings=settings)

    in_scope = {finding.cve.cve_id for finding in result.findings}
    return sorted(
        (record for record in cve_records if record.cve_id in in_scope),
        key=lambda record: record.cve_id,
    )


def _check_ghsa_budget(cve_count: int, settings: Settings) -> None:
    """Refuse a GHSA seed that would take hours, and say why.

    Unauthenticated, GitHub allows 60 requests an hour — one a minute. The
    inventory correlates to hundreds of CVEs, so the per-CVE lookup silently
    becomes an overnight job. Sampling the CVE list to make it finish would
    violate the priority contract, so the only honest options are "get a token"
    and "stop"; this picks the second and explains the first.

    Raises:
        typer.Exit: when the estimate exceeds the tolerable wait and no token
            is configured.
    """
    if settings.github_token:
        return

    estimated_minutes = (cve_count * settings.ghsa_request_delay_seconds) / 60.0
    if estimated_minutes <= _TOLERABLE_SEED_MINUTES:
        return

    error_console.print(
        f"[bold red]This seed would take about {estimated_minutes:.0f} minutes."
        f"[/bold red]\n"
        f"{cve_count} CVEs correlate to this inventory, and GitHub allows 60 "
        f"requests an hour without a token — one a minute.\n\n"
        f"Sampling the CVE list to make it finish is not an option here: the "
        f"priority contract says every item is evaluated every run, so a corpus "
        f"that quietly covers a third of the estate is worse than no corpus.\n\n"
        f"Set a token — no scopes needed, it takes a minute to issue:\n"
        f"  https://github.com/settings/personal-access-tokens\n"
        f"  echo 'BULWARK_GITHUB_TOKEN=github_pat_...' >> .env\n\n"
        f"Or seed the vendor feeds alone, which need no token:\n"
        f"  uv run python scripts/seed_db.py --vendor-only"
    )
    raise typer.Exit(code=2)


def _gather(
    *,
    client: FeedClient,
    settings: Settings,
    since: date,
    inventory: Path,
    broad: bool,
    refresh: bool,
    vendor_only: bool,
) -> list[Advisory]:
    """Collect every advisory the corpus should hold."""
    advisories: dict[str, Advisory] = {}

    console.print("[bold]Vendor advisories[/bold]")
    for advisory in vendor_feeds.fetch(since, client=client, refresh=refresh, settings=settings):
        advisories[advisory.advisory_id] = advisory
    console.print(f"  {len(advisories)} from Cisco, Red Hat and Microsoft")

    # NVD first, and unconditionally — including under --vendor-only, because
    # it needs no token. Every CVE the correlator identifies came from an NVD
    # record, so this is what guarantees that anything identified is also
    # citable. Without it the corpus covered 1,208 CVEs and none of the ones
    # this inventory is actually vulnerable to, and the agent correctly
    # abstained on the entire estate. See bulwark.ingest.nvd_advisories.
    console.print("[bold]NVD records[/bold]")
    records = _records_in_scope(inventory, client=client, settings=settings, refresh=refresh)
    for advisory in as_advisories(records):
        advisories[advisory.advisory_id] = advisory
    console.print(f"  {len(records)} CVEs correlate to this inventory, rendered as advisories")

    if vendor_only:
        console.print("[dim]Skipping GitHub Security Advisories (--vendor-only).[/dim]")
        return sorted(advisories.values(), key=lambda a: a.advisory_id)

    console.print("[bold]GitHub Security Advisories[/bold]")
    in_scope = [record.cve_id for record in records]

    _check_ghsa_budget(len(in_scope), settings)

    before = len(advisories)
    for advisory in ghsa.fetch(
        settings.triage_cve_floor_date,
        client=client,
        cve_ids=in_scope,
        refresh=refresh,
        settings=settings,
    ):
        advisories[advisory.advisory_id] = advisory
    console.print(f"  {len(advisories) - before} advisories cover those CVEs")

    if broad:
        before = len(advisories)
        console.print(f"  pulling everything published since {since.isoformat()}…")
        for advisory in ghsa.fetch(since, client=client, refresh=refresh, settings=settings):
            advisories[advisory.advisory_id] = advisory
        console.print(f"  {len(advisories) - before} further advisories")

    return sorted(advisories.values(), key=lambda a: a.advisory_id)


@app.command()
def seed(
    inventory: Annotated[
        Path,
        typer.Option("--inventory", "-i", help="Inventory whose products define the corpus."),
    ] = INVENTORY_PATH,
    days: Annotated[
        int,
        typer.Option("--days", help="How far back to pull vendor advisories."),
    ] = 30,
    broad: Annotated[
        bool,
        typer.Option("--broad", help="Also pull every advisory published in the window."),
    ] = False,
    vendor_only: Annotated[
        bool,
        typer.Option(
            "--vendor-only",
            help="Seed from the vendor RSS feeds alone. Needs no GitHub token.",
        ),
    ] = False,
    refresh: Annotated[
        bool,
        typer.Option("--refresh", help="Bypass the feed cache."),
    ] = False,
) -> None:
    """Populate the advisory corpus from the cached feeds."""
    settings = get_settings()
    since = (datetime.now(UTC) - timedelta(days=days)).date()

    cache = DiskCache(settings.cache_dir)
    try:
        with build_client(settings) as http_client:
            client = FeedClient(client=http_client, cache=cache, settings=settings)
            advisories = _gather(
                client=client,
                settings=settings,
                since=since,
                inventory=inventory,
                broad=broad,
                refresh=refresh,
                vendor_only=vendor_only,
            )
    except FeedError as exc:
        error_console.print(f"[bold red]Feed error[/bold red]\n{exc}")
        raise typer.Exit(code=3) from exc

    console.print()
    console.print(f"[bold]Chunking[/bold] {len(advisories)} advisories…")
    chunks = chunk_advisories(advisories, settings)
    console.print(f"  {len(chunks)} chunks")

    # Every advisory fetched must end up represented in the corpus or be named
    # here. An advisory whose body is empty — a vendor publishing a title and
    # nothing else — produces no chunks and would otherwise disappear between
    # these two counts with nothing to show for it.
    chunked_ids = {chunk.advisory_id for chunk in chunks}
    dropped = [advisory for advisory in advisories if advisory.advisory_id not in chunked_ids]
    if dropped:
        console.print(
            f"[bold yellow]  {len(dropped)} advisory(ies) produced no chunks[/bold yellow] "
            f"and are absent from the corpus — their bodies were empty after parsing."
        )
        for advisory in dropped[:5]:
            console.print(f"    · {advisory.source}: {advisory.advisory_id}")

    by_source: dict[str, int] = {}
    for chunk in chunks:
        by_source[chunk.source] = by_source.get(chunk.source, 0) + 1
    console.print(
        "  chunks by source: "
        + " · ".join(f"{source} {count}" for source, count in sorted(by_source.items()))
    )

    if not chunks:
        error_console.print(
            "[bold red]Nothing to seed[/bold red]\nNo advisory text was retrieved. "
            "Run scripts/refresh_feeds.py first, or check the feed cache."
        )
        raise typer.Exit(code=1)

    console.print(f"[bold]Embedding[/bold] with {settings.embedding_model_name}…")
    embedder = get_embedder()
    vectors = embedder.embed_documents([chunk.text for chunk in chunks])

    try:
        with AdvisoryStore(settings) as store:
            store.ensure_schema()
            written = store.upsert_chunks(chunks, vectors)
            console.print(f"[bold]Stored[/bold] {written} chunks")
            console.print()
            console.print(f"Corpus now holds {store.count()} chunks:")
            for source, count in store.sources().items():
                console.print(f"  {source}: {count}")
            covered = store.covered_cve_ids()
            console.print(f"Covering {len(covered)} distinct CVE identifiers.")
    except StoreError as exc:
        error_console.print(f"[bold red]Store error[/bold red]\n{exc}")
        raise typer.Exit(code=4) from exc


if __name__ == "__main__":
    app()
