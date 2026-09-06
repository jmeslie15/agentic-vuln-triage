r"""Add named CVEs to an existing golden snapshot, without rebuilding it.

Distinct from :mod:`scripts.build_golden_snapshot`, which rebuilds a snapshot
from the live feeds and the seeded corpus and therefore moves every eval number
at once. This is additive: it fetches the named records from NVD and FIRST,
renders them as advisories exactly as the ingest path does, embeds the chunks
with the pinned local model, and merges the result into the snapshot's files.

**It is only safe because the addition is inert for everything already there.**
A CVE reaches the ranking by correlating against a product in the inventory, so
adding records for products no inventory entry names changes no existing
finding, no existing score and no existing case. The script refuses when that
is not true — see :func:`assert_inert` — rather than leaving the caller to
notice afterwards that the baseline moved.

    uv run python scripts/extend_golden_snapshot.py --snapshot-id 2026-08-01 \\
        --cve CVE-2020-14343 --cve CVE-2023-37920

Nothing here invents a record. Both feeds are the published source, and a CVE
the API does not return is an error rather than a stub.
"""

from __future__ import annotations

import json
import time
import urllib.request
from datetime import date
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console

from bulwark.config import get_settings
from bulwark.ingest.models import CVERecord, EPSSScore
from bulwark.ingest.nvd import cve_record_from_nvd
from bulwark.ingest.nvd_advisories import as_advisories
from bulwark.inventory.fixtures.generator import INVENTORY_PATH
from bulwark.inventory.loader import load_inventory
from bulwark.rag.chunking import chunk_advisories
from bulwark.rag.embed import get_embedder

console = Console()
app = typer.Typer(add_completion=False)

GOLDEN_DIR = Path(__file__).resolve().parent.parent / "evals" / "golden"

#: NVD asks for five seconds between unauthenticated requests. Six is used
#: elsewhere in this codebase for the same reason and is kept identical here.
_NVD_DELAY_SECONDS = 6.0

_EPSS_URL = "https://api.first.org/data/v1/epss"


def _get_json(url: str) -> dict[str, Any]:
    """Fetch and decode one JSON document."""
    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310
        payload = json.load(response)
    if not isinstance(payload, dict):
        msg = f"{url} returned a {type(payload).__name__}, expected an object"
        raise RuntimeError(msg)
    return payload


def fetch_records(cve_ids: list[str]) -> list[CVERecord]:
    """Fetch published CVE records from NVD, one identifier at a time.

    Raises:
        RuntimeError: if NVD returns no record for an identifier. A missing
            record must stop the run: a snapshot containing a fabricated stub
            would evaluate the agent against a CVE nobody published.
    """
    records: list[CVERecord] = []
    for index, cve_id in enumerate(cve_ids):
        if index:
            time.sleep(_NVD_DELAY_SECONDS)
        settings = get_settings()
        payload = _get_json(f"{settings.nvd_api_url}?cveId={cve_id}")
        vulnerabilities = payload.get("vulnerabilities") or []
        if not vulnerabilities:
            msg = f"NVD returned no record for {cve_id}; nothing is stubbed in"
            raise RuntimeError(msg)
        records.append(cve_record_from_nvd(vulnerabilities[0]["cve"]))
        console.print(f"  fetched {cve_id}")
    return records


def fetch_epss(cve_ids: list[str]) -> list[EPSSScore]:
    """Fetch current EPSS probabilities for the named CVEs.

    A CVE with no EPSS score is not an error — the model does not cover every
    identifier — and is simply absent, which the scoring layer already treats
    as 0.0 and reports.

    ``score_date`` is the date FIRST itself returns, which is the day the
    probability was published rather than the snapshot's own identifier. That
    matches what the existing entries carry: a snapshot records when each
    figure was measured, and back-dating a forecast to the snapshot's name
    would put a date on it that FIRST never published.
    """
    payload = _get_json(f"{_EPSS_URL}?cve={','.join(cve_ids)}")
    scores: list[EPSSScore] = []
    for row in payload.get("data") or []:
        scores.append(
            EPSSScore(
                cve_id=str(row["cve"]),
                probability=float(row["epss"]),
                percentile=float(row["percentile"]),
                score_date=date.fromisoformat(str(row["date"])),
            )
        )
        console.print(f"  EPSS {row['cve']}: {row['epss']}")
    return scores


def assert_inert(records: list[CVERecord]) -> None:
    """Refuse to extend a snapshot with records that touch the existing estate.

    The whole justification for an additive extension is that it cannot move an
    existing number. That holds only while none of the added records correlate
    against a product the committed host inventory already runs, so it is
    checked rather than assumed.

    Raises:
        RuntimeError: naming the product that overlaps.
    """
    assets = load_inventory(INVENTORY_PATH)
    installed = {
        (service.cpe_vendor.lower(), service.cpe_product.lower())
        for asset in assets
        for service in asset.software
    }
    for record in records:
        for match in record.cpe_matches:
            parts = match.criteria.split(":")
            if len(parts) < 6:
                continue
            key = (parts[3].lower(), parts[4].lower())
            if key in installed:
                msg = (
                    f"{record.cve_id} names {key[0]}:{key[1]}, which the committed host "
                    f"inventory already runs. Adding it would change existing findings, "
                    f"which makes this an eval-baseline rebuild rather than an additive "
                    f"extension. Rebuild the snapshot deliberately instead."
                )
                raise RuntimeError(msg)


@app.command()
def main(
    snapshot_id: Annotated[str, typer.Option(help="Snapshot directory under evals/golden/.")],
    cve: Annotated[list[str], typer.Option(help="CVE identifier to add. Repeatable.")],
) -> None:
    """Merge the named CVEs into an existing snapshot."""
    base = GOLDEN_DIR / snapshot_id
    if not base.is_dir():
        raise typer.BadParameter(f"no snapshot at {base}")

    console.print(f"[bold]Fetching {len(cve)} record(s) from NVD[/bold]")
    records = fetch_records(cve)
    assert_inert(records)
    console.print("[green]checked: none of these products is in the host inventory[/green]")

    scores = fetch_epss(cve)
    chunks = chunk_advisories(as_advisories(records))
    console.print(f"  {len(chunks)} chunk(s) to embed")
    embedder = get_embedder()
    vectors = embedder.embed_documents([chunk.text for chunk in chunks])

    def read(name: str) -> Any:  # noqa: ANN401
        return json.loads((base / name).read_text(encoding="utf-8"))

    def write(name: str, payload: object) -> None:
        (base / name).write_text(
            json.dumps(payload, indent=2, sort_keys=True, default=str) + "\n",
            encoding="utf-8",
        )
        console.print(f"  wrote {name}")

    existing_cves = read("cves.json")
    known = {row["cve_id"] for row in existing_cves}
    added = [r.model_dump(mode="json") for r in records if r.cve_id not in known]
    write("cves.json", sorted([*existing_cves, *added], key=lambda row: str(row["cve_id"])))

    existing_epss = read("epss.json")
    known_epss = {row["cve_id"] for row in existing_epss}
    write(
        "epss.json",
        sorted(
            [
                *existing_epss,
                *(
                    score.model_dump(mode="json")
                    for score in scores
                    if score.cve_id not in known_epss
                ),
            ],
            key=lambda row: str(row["cve_id"]),
        ),
    )

    existing_chunks = read("advisories.json")
    known_chunks = {row["chunk_id"] for row in existing_chunks}
    new_rows = [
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
        if chunk.chunk_id not in known_chunks
    ]
    write(
        "advisories.json",
        sorted([*existing_chunks, *new_rows], key=lambda row: str(row["chunk_id"])),
    )

    embeddings = read("embeddings.json")
    for chunk, vector in zip(chunks, vectors, strict=True):
        embeddings[chunk.chunk_id] = [float(value) for value in vector]
    write("embeddings.json", embeddings)

    console.print(
        f"[bold green]Added {len(added)} record(s) and {len(new_rows)} chunk(s) "
        f"to snapshot {snapshot_id}[/bold green]"
    )


if __name__ == "__main__":
    app()
