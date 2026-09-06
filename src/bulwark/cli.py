"""Command-line entry point.

    uv run python -m bulwark.cli triage --inventory <path>

Two commands, and the difference between them is the whole shape of the
project.

``triage`` ranks the estate. There is no model in that code path at all:
everything it prints is arithmetic over public data and a local file, and it is
the answer to "what is worst here" that nothing can hallucinate.

``brief`` runs the multi-agent graph over the same ranking and produces the
answer to "what should we do about it" — cited evidence, business consequence,
a schedule, and an adversarial review of that schedule. It needs the advisory
corpus and a model endpoint, and it says so plainly when either is missing.

``brief`` stops at the approval gate and cannot go past it. The graph suspends
before anything is drafted, and resolving that suspension is a person choosing
approve, edit or reject — which happens in the Chainlit interface, where the
plan can actually be edited. A flag here that approved a plan without a person
would be the gate with a command-line hole in it, so there is not one.

The output of both is designed so that a reader can disagree with it. Every row
shows the factors that produced its position, not just the number they
produced, and both commands end by stating what the run was working from and
what it deliberately set aside. A ranking that cannot be argued with is a
ranking that cannot be trusted.
"""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.markdown import Markdown
from rich.table import Table

from bulwark.agents.backend import EndpointError
from bulwark.agents.correlator import Intelligence
from bulwark.agents.graph import TriageDependencies, TriageGraph
from bulwark.agents.state import TriageState
from bulwark.brief.render import publish as publish_brief_page
from bulwark.config import Settings, get_settings
from bulwark.correlate.match import CorrelatedFinding, CorrelationResult, correlate
from bulwark.ingest import epss, kev, nvd
from bulwark.ingest.cache import DiskCache, FeedClient, FeedError, build_client
from bulwark.ingest.models import CVERecord
from bulwark.inventory.fixtures.generator import INVENTORY_PATH
from bulwark.inventory.loader import InventoryError, load_environment, load_inventory
from bulwark.inventory.schema import Asset
from bulwark.rag.store import AdvisoryStore, StoreError
from bulwark.reachability.annotate import annotate_findings
from bulwark.scoring.effort import EffortEstimate, estimate_effort
from bulwark.scoring.risk import RiskBreakdown, rank

app = typer.Typer(
    name="bulwark",
    help="Identify, assess and prioritize known vulnerabilities for a supplied environment.",
    add_completion=False,
    no_args_is_help=True,
)

#: Width used when output is not going to a terminal. Rich falls back to 80
#: columns when it cannot measure the destination, which silently crushes the
#: ranking table into unreadable slivers the moment anyone pipes the output into
#: a file or a code review. The ranking is the artefact; it has to survive being
#: redirected.
_NON_TERMINAL_WIDTH = 190

console = Console(width=None if sys.stdout.isatty() else _NON_TERMINAL_WIDTH)
error_console = Console(stderr=True)

#: Rows that would otherwise print as "0.00" get this instead, so that
#: "vanishingly small" is visually distinct from "we have no number".
_NEGLIGIBLE = "<0.01"


def _distinct_product_cpes(assets: list[Asset]) -> list[str]:
    """Every distinct product in the estate, as a version-less CPE string.

    Version-less on purpose. The request asks NVD for a product's whole
    published history; deciding whether the installed version falls inside any
    given CVE's affected range is done locally, by the correlation layer, from
    each record's own applicability statements. NVD narrows what it sends us,
    it does not decide what we report.
    """
    return sorted(
        {service.to_cpe23_any_version() for asset in assets for service in asset.software}
    )


def gather_intelligence(
    assets: list[Asset],
    *,
    client: FeedClient,
    settings: Settings,
    refresh: bool,
) -> tuple[list[CVERecord], list[Any], list[Any]]:
    """Retrieve every feed the run needs, cache-first."""
    cve_records = nvd.fetch(
        settings.triage_cve_floor_date,
        client=client,
        cpe_names=_distinct_product_cpes(assets),
        refresh=refresh,
        settings=settings,
    )
    kev_entries = kev.fetch(
        settings.triage_cve_floor_date,
        client=client,
        refresh=refresh,
        settings=settings,
    )
    epss_scores = epss.fetch(
        datetime.now(UTC).date() - timedelta(days=settings.epss_max_staleness_days),
        client=client,
        cve_ids={record.cve_id for record in cve_records},
        refresh=refresh,
        settings=settings,
    )
    return cve_records, kev_entries, epss_scores


def _effort_by_cve(
    scored: list[tuple[CorrelatedFinding, RiskBreakdown]],
    settings: Settings,
) -> dict[str, EffortEstimate]:
    """Estimate remediation effort once per CVE, across every host it touches.

    Per CVE rather than per row: upgrading a package is one piece of work
    whether it lands on one host or nine, and charging the full cost to every
    row would make widely deployed software look untouchable.
    """
    assets_by_cve: dict[str, list[Asset]] = defaultdict(list)
    cve_by_id: dict[str, CVERecord] = {}
    for finding, _ in scored:
        assets_by_cve[finding.cve.cve_id].append(finding.asset)
        cve_by_id[finding.cve.cve_id] = finding.cve

    return {
        cve_id: estimate_effort(cve_by_id[cve_id], assets, settings)
        for cve_id, assets in assets_by_cve.items()
    }


def _format_small(value: float) -> str:
    """Render a factor, distinguishing "tiny" from "zero"."""
    if value == 0.0:
        return "0"
    return _NEGLIGIBLE if value < 0.01 else f"{value:.2f}"


def _build_table(
    rows: list[tuple[CorrelatedFinding, RiskBreakdown]],
    efforts: dict[str, EffortEstimate],
) -> Table:
    """Render the ranking, with every factor that produced it beside it."""
    table = Table(
        title="Triage ranking — CVE to asset pairs, highest priority first",
        title_style="bold",
        header_style="bold",
        row_styles=["", "dim"],
        expand=False,
    )
    table.add_column("#", justify="right", no_wrap=True)
    table.add_column("CVE", no_wrap=True)
    table.add_column("Asset", no_wrap=True)
    table.add_column("Service", no_wrap=True)
    table.add_column("Exposure", no_wrap=True)
    table.add_column("CVSS", justify="right", no_wrap=True)
    table.add_column("EPSS", justify="right", no_wrap=True)
    table.add_column("KEV", justify="center", no_wrap=True)
    table.add_column("Reach", justify="right", no_wrap=True)
    table.add_column("Biz", justify="right", no_wrap=True)
    table.add_column("Risk", justify="right", no_wrap=True)
    table.add_column("Fix", no_wrap=True)
    table.add_column("Hrs", justify="right", no_wrap=True)

    for position, (finding, breakdown) in enumerate(rows, start=1):
        effort = efforts[breakdown.cve_id]
        business = breakdown.business_weight * breakdown.compliance_multiplier
        table.add_row(
            str(position),
            breakdown.cve_id,
            breakdown.hostname,
            f"{finding.service.name} {finding.service.version}",
            breakdown.exposure,
            f"{breakdown.cvss_base_score:.1f}",
            _format_small(breakdown.epss_probability),
            "yes" if breakdown.in_kev else "-",
            f"{breakdown.network_reachability:.2f}",
            f"{business:.2f}",
            f"{breakdown.composite:.2f}",
            effort.remediation_type.value.replace("_", " "),
            f"{effort.total_hours:.1f}",
        )
    return table


def _snapshot_line(cache: DiskCache) -> str:
    """State how old each feed's data is, rather than implying it is fresh."""
    parts: list[str] = []
    for source in ("nvd", "kev", "epss"):
        fetched = cache.last_fetched(source)
        parts.append(f"{source.upper()} {fetched.date().isoformat() if fetched else 'not cached'}")
    return "  ·  ".join(parts)


def _print_footer(
    result: CorrelationResult,
    *,
    shown: int,
    total: int,
    cache: DiskCache,
    settings: Settings,
) -> None:
    """Say what the run was working from, and what it set aside."""
    console.print()
    console.print(f"[bold]Feed snapshots[/bold]  {_snapshot_line(cache)}")
    console.print(
        f"[bold]Coverage[/bold]  {result.assets_considered} assets assessed  ·  "
        f"{total} CVE-to-asset pairs identified  ·  showing top {shown}"
    )

    if result.excluded_assets:
        console.print()
        console.print("[bold yellow]Held out as a data-quality question[/bold yellow]")
        for excluded in result.excluded_assets:
            console.print(f"  · {excluded.hostname}: {excluded.reason}")

    if result.ambiguous:
        console.print()
        hosts = sorted({entry.hostname for entry in result.ambiguous})
        offenders = Counter(entry.offending_version for entry in result.ambiguous)
        console.print(
            f"[bold yellow]Version comparisons declined[/bold yellow]  "
            f"{len(result.ambiguous)} across {len(hosts)} host(s). The parser refused to order "
            f"these version strings rather than guess, so these pairs are unresolved, not safe."
        )
        for offending, count in offenders.most_common(5):
            console.print(f"  · {offending!r} ({count})")

    if result.unscored_cve_ids:
        console.print()
        console.print(
            f"[bold yellow]Unscored by NVD[/bold yellow]  {len(result.unscored_cve_ids)} CVE(s) "
            f"carry no CVSS v3.1 metrics and rank at the bottom on severity 0.0. "
            f"That is missing data, not evidence of harmlessness."
        )

    if result.unreadable_statements:
        console.print()
        affected_cves = sorted({s.cve_id for s in result.unreadable_statements})
        console.print(
            f"[bold yellow]Applicability statements unread[/bold yellow]  "
            f"{len(result.unreadable_statements)} statement(s) across {len(affected_cves)} CVE(s) "
            f"could not be parsed as CPE 2.3, so those CVEs were never compared against any "
            f"installed version. This is missing coverage, not a clean result."
        )
        for statement in result.unreadable_statements[:5]:
            console.print(f"  · {statement.cve_id}: {statement.cpe_criteria!r}")

    if result.unmatched_products:
        console.print()
        console.print(
            f"[bold yellow]Products with no CVE records retrieved[/bold yellow]  "
            f"{len(result.unmatched_products)} installed product(s) matched nothing in the "
            f"retrieved intelligence. Usually that means no published vulnerabilities; it looks "
            f"identical to a misspelled cpe_vendor or cpe_product, so check before trusting it."
        )
        for product in result.unmatched_products[:5]:
            console.print(
                f"  · {product.hostname}: {product.service_name} "
                f"{product.installed_version} ({product.product_key})"
            )

    console.print()
    console.print(
        "[dim]Scores are an ordering heuristic, not an estimate of loss. "
        "No language model was involved in producing this ranking. "
        f"Assessed as of {settings.inventory_as_of_date.isoformat()}.[/dim]"
    )


def _as_json(
    rows: list[tuple[CorrelatedFinding, RiskBreakdown]],
    efforts: dict[str, EffortEstimate],
    result: CorrelationResult,
    cache: DiskCache,
) -> str:
    """Render the same run as JSON, for anything downstream of the terminal."""
    payload: dict[str, Any] = {
        "feed_snapshots": {
            source: (lambda f: f.isoformat() if f else None)(cache.last_fetched(source))
            for source in ("nvd", "kev", "epss")
        },
        "assets_assessed": result.assets_considered,
        "pairs_identified": len(result.findings),
        "excluded_assets": [
            {"hostname": e.hostname, "reason": e.reason} for e in result.excluded_assets
        ],
        "ambiguous_versions": [
            {
                "hostname": a.hostname,
                "service": a.service_name,
                "installed_version": a.installed_version,
                "cve_id": a.cve_id,
                "offending_version": a.offending_version,
                "reason": a.reason,
            }
            for a in result.ambiguous
        ],
        "unscored_cve_ids": list(result.unscored_cve_ids),
        "unreadable_statements": [
            {"cve_id": s.cve_id, "cpe_criteria": s.cpe_criteria}
            for s in result.unreadable_statements
        ],
        "unmatched_products": [
            {
                "hostname": p.hostname,
                "service": p.service_name,
                "installed_version": p.installed_version,
                "product_key": p.product_key,
            }
            for p in result.unmatched_products
        ],
        "ranking": [
            {
                "rank": position,
                "cve_id": breakdown.cve_id,
                "hostname": breakdown.hostname,
                "service": f"{finding.service.name} {finding.service.version}",
                "exposure": breakdown.exposure,
                "business_tier": breakdown.business_tier,
                "cvss_base_score": breakdown.cvss_base_score,
                "epss_probability": breakdown.epss_probability,
                "in_kev": breakdown.in_kev,
                "exploitation_probability": breakdown.exploitation_probability,
                "network_reachability": breakdown.network_reachability,
                "business_weight": breakdown.business_weight,
                "compliance_multiplier": breakdown.compliance_multiplier,
                "composite_risk": breakdown.composite,
                "remediation_type": efforts[breakdown.cve_id].remediation_type.value,
                "effort_hours": efforts[breakdown.cve_id].total_hours,
                "evidence": {
                    "cpe_criteria": finding.evidence.cpe_criteria,
                    "reason": finding.evidence.reason,
                },
            }
            for position, (finding, breakdown) in enumerate(rows, start=1)
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True)


@app.command()
def triage(
    inventory: Annotated[
        Path,
        typer.Option(
            "--inventory",
            "-i",
            help="Path to a local inventory JSON file. Local paths only.",
            exists=False,
        ),
    ],
    top: Annotated[
        int | None,
        typer.Option("--top", "-n", help="Rows to print. Omit for the configured default."),
    ] = None,
    refresh: Annotated[
        bool,
        typer.Option("--refresh", help="Bypass the cache and refetch every feed."),
    ] = False,
    output_json: Annotated[
        bool,
        typer.Option("--json", help="Emit JSON instead of a table."),
    ] = False,
) -> None:
    """Rank the CVE-to-asset pairs in an inventory by composite risk."""
    settings = get_settings()
    row_limit = top if top is not None else settings.triage_default_row_limit

    try:
        environment = load_environment(inventory)
    except InventoryError as exc:
        error_console.print(f"[bold red]Inventory error[/bold red]\n{exc}")
        raise typer.Exit(code=2) from exc
    assets = list(environment.assets)

    cache = DiskCache(settings.cache_dir)
    with build_client(settings) as http_client:
        client = FeedClient(client=http_client, cache=cache, settings=settings)
        try:
            cve_records, kev_entries, epss_scores = gather_intelligence(
                assets, client=client, settings=settings, refresh=refresh
            )
        except FeedError as exc:
            error_console.print(f"[bold red]Feed error[/bold red]\n{exc}")
            raise typer.Exit(code=3) from exc

    result = correlate(
        assets,
        cve_records,
        repositories=environment.repositories,
        kev_entries=kev_entries,
        epss_scores=epss_scores,
        settings=settings,
    )
    result = annotate_findings(
        result,
        environment.repositories,
        inventory_root=environment.root,
        settings=settings,
    )
    scored = rank(result.findings, settings)
    efforts = _effort_by_cve(scored, settings)
    rows = scored[:row_limit]

    if output_json:
        console.print_json(_as_json(rows, efforts, result, cache))
        return

    console.print(_build_table(rows, efforts))
    _print_footer(
        result,
        shown=len(rows),
        total=len(scored),
        cache=cache,
        settings=settings,
    )


def _feed_snapshot_date(cache: DiskCache) -> date | None:
    """How old this run's intelligence is, taken from its stalest feed.

    The oldest rather than the newest, because a brief is only as current as
    the least current thing behind it, and a page that quoted the freshest
    feed would overstate how recent its own conclusions are. ``None`` when
    nothing has been fetched at all, which the page prints as "not recorded"
    rather than filling in with today.
    """
    fetched = [
        moment
        for moment in (cache.last_fetched(source) for source in ("nvd", "kev", "epss"))
        if moment is not None
    ]
    return min(fetched).date() if fetched else None


def _unresolved(state: TriageState) -> list[dict[str, Any]]:
    """The objections still standing at the gate, JSON-shaped."""
    request = state.get("approval_request")
    if request is None:
        return []
    return [objection.as_dict() for objection in request.unresolved]


def _print_gate(state: TriageState) -> None:
    """Report what is waiting at the approval gate, and that nothing was filed.

    Printed rather than acted on. A command that could approve its own plan
    would make the gate a formality, and the one thing this milestone is about
    is that it is not one.
    """
    request = state.get("approval_request")
    if not state.get("awaiting_approval") or request is None:
        console.print(
            "[bold yellow]This run never reached the approval gate[/bold yellow]  "
            "so there was nothing to approve and nothing was drafted. The gaps above "
            "say why."
        )
        console.print()
        return

    console.print(
        f"[bold]Waiting for a person[/bold]  {len(request.scheduled)} scheduled item(s), "
        f"{request.effort_hours:.1f} engineer-hours, "
        f"{len(request.unresolved)} unresolved objection(s). "
        f"[bold]Nothing has been drafted.[/bold]"
    )
    for objection in request.unresolved:
        console.print(f"  [yellow]•[/yellow] {objection.kind} — {objection.detail}")
    console.print(
        "[dim]Approve, edit or reject it in the interface: "
        "uv run chainlit run src/bulwark/ui/app.py[/dim]"
    )
    console.print()


@app.command()
def brief(
    request: Annotated[
        str,
        typer.Option(
            "--request",
            "-r",
            help="What to ask. The supervisor decides what shape of question it is.",
        ),
    ] = "What should we patch this week?",
    inventory: Annotated[
        Path,
        typer.Option("--inventory", "-i", help="Path to a local inventory JSON file."),
    ] = INVENTORY_PATH,
    refresh: Annotated[
        bool,
        typer.Option("--refresh", help="Bypass the cache and refetch every feed."),
    ] = False,
    output_json: Annotated[
        bool,
        typer.Option("--json", help="Emit the run's state as JSON instead of the brief."),
    ] = False,
    html: Annotated[
        bool,
        typer.Option(
            "--html",
            help="Also write the executive brief page under the configured output directory.",
        ),
    ] = False,
) -> None:
    """Run the multi-agent graph and print the stakeholder brief.

    One request in, the full pipeline, a brief out, every node traced — and
    then a stop. Unlike ``triage`` this needs the advisory corpus running and a
    model endpoint reachable, because the whole point of it is that every claim
    is cited and every claim needs a corpus to cite.

    Nothing is drafted here. The run comes back suspended at the approval gate,
    and this command reports what is waiting there; deciding is a person's job
    and the interface that lets them do it is ``chainlit run``.
    """
    settings = get_settings()

    try:
        assets = load_inventory(inventory)
    except InventoryError as exc:
        error_console.print(f"[bold red]Inventory error[/bold red]\n{exc}")
        raise typer.Exit(code=2) from exc

    cache = DiskCache(settings.cache_dir)
    with build_client(settings) as http_client:
        client = FeedClient(client=http_client, cache=cache, settings=settings)
        try:
            cve_records, kev_entries, epss_scores = gather_intelligence(
                assets, client=client, settings=settings, refresh=refresh
            )
        except FeedError as exc:
            error_console.print(f"[bold red]Feed error[/bold red]\n{exc}")
            raise typer.Exit(code=3) from exc

    try:
        store = AdvisoryStore(settings)
    except StoreError as exc:
        # Reported here rather than as a failure four nodes in. A corpus that
        # is not up is a setup problem with a two-line fix, and finding that
        # out after twenty minutes of model calls would be unkind.
        error_console.print(
            f"[bold red]The advisory corpus is not available[/bold red]\n{exc}\n\n"
            f"Start it and seed it:\n"
            f"  docker compose up -d\n"
            f"  uv run python scripts/seed_db.py --vendor-only"
        )
        raise typer.Exit(code=4) from exc

    with store:
        graph = TriageGraph(
            TriageDependencies.build(
                store=store,
                intelligence=Intelligence(
                    cve_records=tuple(cve_records),
                    kev_entries=tuple(kev_entries),
                    epss_scores=tuple(epss_scores),
                ),
                settings=settings,
                inventory_path=inventory,
            )
        )
        console.print(
            f"[dim]Running the graph over {len(assets)} assets and {len(cve_records)} CVE "
            f"records against {settings.llm_model}. Per-item calls are slow by design — "
            f"see docs/adr/0002-per-cve-calls-vs-batched-context.md.[/dim]"
        )
        try:
            state, metrics = graph.run(request)
        except EndpointError as exc:
            # Not a degraded run. Nothing downstream of a broken endpoint
            # produced an answer, and printing a brief assembled from nothing
            # would be the failure this project treats as most dangerous: an
            # empty estate that reads as a clean one.
            error_console.print(
                f"[bold red]The model endpoint could not serve this run[/bold red]\n{exc}"
            )
            raise typer.Exit(code=5) from exc

    # Written after the run and before either output mode returns, so that
    # asking for JSON does not silently skip the page. It formats the state
    # that was just produced and calls nothing — no model, no network.
    pages: tuple[Path, Path] | None = (
        publish_brief_page(
            state,
            metrics=metrics,
            settings=settings,
            feed_snapshot_date=_feed_snapshot_date(cache),
        )
        if html
        else None
    )

    if output_json:
        console.print_json(
            json.dumps(
                {
                    "request": request,
                    "brief": state.get("brief", ""),
                    "brief_page": None if pages is None else str(pages[0]),
                    "gaps": list(state.get("gaps", [])),
                    "revisions": state.get("revisions", 0),
                    "escalated": state.get("escalated", False),
                    "awaiting_approval": state.get("awaiting_approval", False),
                    "unresolved_objections": _unresolved(state),
                    "metrics": metrics.as_dict(),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return

    console.print()
    console.print(Markdown(state.get("brief", "")))
    console.print()

    if pages is not None:
        current, archived = pages
        console.print(
            f"[bold]Executive brief page[/bold]  {current}  ·  archived as {archived}\n"
            f"[dim]A single self-contained file. Open it directly; it needs no server "
            f"and no network.[/dim]"
        )
        console.print()

    _print_gate(state)

    correlation = state.get("correlation")
    if correlation is not None and correlation.ambiguous_count:
        # The escalation queue, in the run summary rather than only in the log
        # file. Its size is a real measurement of how much of this estate the
        # deterministic parser covers, and a number nobody sees is a number
        # nobody acts on.
        counts = correlation.metrics()
        console.print(
            f"[bold yellow]Version comparisons declined[/bold yellow]  "
            f"{counts['ambiguous']} across this estate; the model was asked to read "
            f"{counts['consulted']} of them and read {counts['consultations_probably_applicable']} "
            f"as probably applicable. All of them remain unresolved — a reading is a lead, "
            f"not a finding. Full log in {settings.consultation_log_dir}."
        )
        console.print()

    console.print(
        f"[dim]{metrics.model_calls} model call(s), {metrics.total_tokens:,} tokens, "
        f"${metrics.cost_usd:.4f}, {metrics.wall_clock_seconds:.0f}s across "
        f"{metrics.span_count} spans. "
        f"Scores are an ordering heuristic, not an estimate of loss.[/dim]"
    )


@app.command()
def inventory_summary(
    inventory: Annotated[
        Path,
        typer.Option("--inventory", "-i", help="Path to a local inventory JSON file."),
    ],
) -> None:
    """Describe an inventory without touching any feed.

    Useful on its own, and useful as the first thing to run when a triage
    result looks wrong: most surprising rankings turn out to be a surprising
    inventory.
    """
    settings = get_settings()
    try:
        assets = load_inventory(inventory)
    except InventoryError as exc:
        error_console.print(f"[bold red]Inventory error[/bold red]\n{exc}")
        raise typer.Exit(code=2) from exc

    as_of: date = settings.inventory_as_of_date
    table = Table(title=f"{inventory.name} — {len(assets)} assets", header_style="bold")
    table.add_column("Exposure")
    table.add_column("Assets", justify="right")
    table.add_column("Regulated", justify="right")
    table.add_column("Past decommission", justify="right")

    for tier in ("internet", "dmz", "internal", "airgapped"):
        in_tier = [a for a in assets if a.exposure == tier]
        table.add_row(
            tier,
            str(len(in_tier)),
            str(sum(1 for a in in_tier if a.is_regulated)),
            str(sum(1 for a in in_tier if a.is_decommissioned(as_of))),
        )

    console.print(table)
    console.print(
        f"[dim]Distinct products: {len(_distinct_product_cpes(assets))}  ·  "
        f"as of {as_of.isoformat()}[/dim]"
    )


if __name__ == "__main__":
    app()
