"""NVD 2.0 CVE API — published CVE records, CVSS vectors and applicability data.

NVD is the slowest of the three feeds and the one with the tightest published
rate limit, so it is cached hardest and queried as narrowly as the question
allows.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, date, datetime, timedelta

from bulwark.config import Settings, get_settings
from bulwark.ingest.cache import FeedClient
from bulwark.ingest.models import CVERecord, cve_record_from_nvd

SOURCE = "nvd"


def _request_delay(settings: Settings) -> float:
    """Minimum seconds between NVD requests, given whether we hold an API key."""
    if settings.nvd_api_key:
        return settings.nvd_request_delay_seconds_with_key
    return settings.nvd_request_delay_seconds


def _auth_headers(settings: Settings) -> dict[str, str]:
    return {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}


def _paged(
    client: FeedClient,
    settings: Settings,
    base_params: dict[str, str | int],
    *,
    refresh: bool,
) -> list[CVERecord]:
    """Walk every page of one NVD query, returning the parsed records."""
    records: list[CVERecord] = []
    start_index = 0

    while True:
        params: dict[str, str | int] = {
            **base_params,
            "resultsPerPage": settings.nvd_results_per_page,
            "startIndex": start_index,
        }
        cache_key = "&".join(f"{k}={params[k]}" for k in sorted(params))
        payload = client.get_json(
            source=SOURCE,
            url=settings.nvd_api_url,
            cache_key=cache_key,
            ttl=timedelta(hours=settings.nvd_cache_ttl_hours),
            params=params,
            headers=_auth_headers(settings),
            min_interval=_request_delay(settings),
            refresh=refresh,
        )

        for item in payload.get("vulnerabilities", []):
            records.append(cve_record_from_nvd(item["cve"]))

        total = int(payload.get("totalResults", 0))
        start_index += int(payload.get("resultsPerPage", 0)) or settings.nvd_results_per_page
        if start_index >= total or not payload.get("vulnerabilities"):
            return records


def fetch(
    since: date,
    *,
    client: FeedClient,
    cpe_names: Sequence[str] | None = None,
    refresh: bool = False,
    settings: Settings | None = None,
) -> list[CVERecord]:
    """Retrieve CVE records from NVD.

    Two query shapes, because two different questions are being asked:

    * With ``cpe_names``, one query per product. The whole published history
      for that product is requested and ``since`` is applied locally to the
      results, because NVD caps a server-side date window at 120 days while
      the history that matters for an installed version reaches back years.
    * Without ``cpe_names``, the most recently modified window NVD will serve
      in one range. This is the "what changed lately" query a scheduled
      refresh wants; it is not a substitute for the correlation query.

    The ``cpe_names`` narrowing is a courtesy to NVD, not the correlation
    itself. Whether a specific installed version actually falls inside a CVE's
    affected range is recomputed locally from each record's own applicability
    statements — see the correlation layer. NVD decides what to send us; it
    does not decide what we report.

    Args:
        since: Earliest CVE publication date to return.
        client: The cache-first HTTP client.
        cpe_names: CPE 2.3 strings to narrow the request to.
        refresh: Bypass the cache.
        settings: Override the process settings, for tests.

    Returns:
        Parsed records, de-duplicated by CVE ID and ordered by identifier so
        that two runs over the same data agree exactly.
    """
    resolved = settings or get_settings()
    collected: dict[str, CVERecord] = {}

    if cpe_names:
        for cpe_name in cpe_names:
            for record in _paged(
                client, resolved, {"virtualMatchString": cpe_name}, refresh=refresh
            ):
                collected[record.cve_id] = record
    else:
        end = datetime.now(UTC)
        window = min(
            timedelta(days=resolved.nvd_max_date_window_days),
            max(end - datetime.combine(since, datetime.min.time(), tzinfo=UTC), timedelta(days=1)),
        )
        params: dict[str, str | int] = {
            "lastModStartDate": (end - window).isoformat(timespec="seconds"),
            "lastModEndDate": end.isoformat(timespec="seconds"),
        }
        for record in _paged(client, resolved, params, refresh=refresh):
            collected[record.cve_id] = record

    return sorted(
        (r for r in collected.values() if r.published.date() >= since),
        key=lambda r: r.cve_id,
    )
