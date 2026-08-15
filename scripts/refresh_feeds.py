"""Update the on-disk feed cache, politely.

    uv run python scripts/refresh_feeds.py

Idempotent. Running it twice in a row does the same amount of work as running
it once — the second run is served from the cache written by the first, because
every fetch goes through the same cache-first client the triage path uses.

The rate limits below are not ours to negotiate. GHSA without a token allows 60
requests an hour, and the script says so loudly rather than discovering it
halfway through a seed.
"""

from __future__ import annotations

import sys
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

# Running this file directly puts `scripts/` on the path rather than the
# project root, so the package has to be found explicitly.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from bulwark.config import get_settings
from bulwark.ingest import ghsa, vendor_feeds
from bulwark.ingest.cache import DiskCache, FeedClient, FeedError, build_client

app = typer.Typer(add_completion=False, no_args_is_help=False)
console = Console()
error_console = Console(stderr=True)


@app.command()
def refresh(
    days: Annotated[
        int,
        typer.Option("--days", help="How far back to pull advisories."),
    ] = 30,
    force: Annotated[
        bool,
        typer.Option("--force", help="Bypass the cache and refetch everything."),
    ] = False,
    cve_ids: Annotated[
        list[str] | None,
        typer.Option(
            "--cve",
            help="Fetch GHSA entries for these CVEs specifically. Repeatable.",
        ),
    ] = None,
) -> None:
    """Refresh the advisory feed cache."""
    settings = get_settings()
    since = (datetime.now(UTC) - timedelta(days=days)).date()

    if not settings.github_token:
        console.print(
            "[yellow]No BULWARK_GITHUB_TOKEN set.[/yellow] GitHub allows 60 requests "
            "an hour unauthenticated, so this will crawl. A token with no scopes at "
            "all raises it to 5000."
        )

    cache = DiskCache(settings.cache_dir)
    with build_client(settings) as http_client:
        client = FeedClient(client=http_client, cache=cache, settings=settings)

        try:
            console.print(f"Fetching vendor advisories since {since.isoformat()}…")
            vendor = vendor_feeds.fetch(since, client=client, refresh=force, settings=settings)
            by_source: dict[str, int] = {}
            for advisory in vendor:
                by_source[advisory.source] = by_source.get(advisory.source, 0) + 1
            for source, count in sorted(by_source.items()):
                console.print(f"  {source}: {count} advisories")

            console.print("Fetching GitHub Security Advisories…")
            advisories = ghsa.fetch(
                since,
                client=client,
                cve_ids=cve_ids or None,
                refresh=force,
                settings=settings,
            )
            console.print(f"  ghsa: {len(advisories)} advisories")
        except FeedError as exc:
            error_console.print(f"[bold red]Feed error[/bold red]\n{exc}")
            raise typer.Exit(code=3) from exc

    _report_snapshots(cache, settings.cache_dir)


def _report_snapshots(cache: DiskCache, cache_dir: Path) -> None:
    """State how fresh each cached feed now is."""
    console.print()
    console.print(f"[bold]Cache[/bold] {cache_dir}")
    for source in ("ghsa", "vendor-cisco", "vendor-redhat", "vendor-microsoft"):
        fetched: datetime | date | None = cache.last_fetched(source)
        stamp = fetched.isoformat(timespec="seconds") if fetched else "not cached"
        console.print(f"  {source}: {stamp}")


if __name__ == "__main__":
    app()
