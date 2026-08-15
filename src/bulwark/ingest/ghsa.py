"""GitHub Security Advisories — the best prose in the corpus.

GHSA is the only source of the three that is written to be read by an engineer
who has to fix something. Entries carry a summary, a sectioned description with
explicit ``Impact``, ``Patches`` and ``Workarounds`` headings, and concrete
first-patched versions per package. NVD tells you a CVE exists and how severe
it scores; GHSA tells you what to do about it. That is why the retrieval corpus
is built on this feed first.

The endpoint is public. A token is optional and only raises the rate limit.

Pagination is the awkward part. The global advisories endpoint uses cursor
pagination, and the cursor arrives in the ``Link`` response header — which the
M1 feed client deliberately does not expose, because it returns bodies rather
than responses. Rather than reach into that layer, this module paginates on the
``published`` filter instead: it asks for a time range, and if the answer comes
back exactly full it bisects the range and asks again. A full page is
indistinguishable from a truncated one, so it is always treated as truncated.
The result is that every advisory in the window is retrieved or the run fails
saying so, which is what the priority contract requires — never sample, never
truncate.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, date, datetime, timedelta
from typing import Any

from bulwark.config import Settings, get_settings
from bulwark.ingest.cache import FeedClient, FeedError
from bulwark.ingest.models import Advisory, parse_nvd_timestamp

SOURCE = "ghsa"

#: Bisection stops here. Reaching it would mean more than a full page of
#: advisories share one second of publication time, which has never happened;
#: the guard exists so the recursion has a floor rather than because the case
#: is expected. One second is also the finest granularity the endpoint accepts
#: — see :func:`_as_query_timestamp`.
_MIN_WINDOW = timedelta(seconds=1)


def _as_query_timestamp(moment: datetime) -> str:
    """Format a timestamp the way GitHub's ``published`` filter demands.

    Whole seconds and a literal ``Z``. Anything finer is rejected outright:
    ``datetime.isoformat()`` emits microseconds whenever they are non-zero, and
    GitHub answers that with a 422 naming the whole range as invalid — which
    reads like a bad date range rather than a precision problem.
    """
    return moment.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _request_delay(settings: Settings) -> float:
    """Minimum seconds between GHSA requests, given whether we hold a token."""
    if settings.github_token:
        return settings.ghsa_request_delay_seconds_with_token
    return settings.ghsa_request_delay_seconds


def _auth_headers(settings: Settings) -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"
    return headers


def _cve_ids_from(payload: dict[str, Any]) -> tuple[str, ...]:
    """Every CVE identifier the advisory names, not merely its primary one.

    An advisory frequently covers several CVEs, and the correlator will look up
    any of them. Taking only ``cve_id`` loses the rest.
    """
    identifiers = {
        str(item["value"])
        for item in payload.get("identifiers", [])
        if item.get("type") == "CVE" and item.get("value")
    }
    primary = payload.get("cve_id")
    if primary:
        identifiers.add(str(primary))
    return tuple(sorted(identifiers))


def _affected_packages(payload: dict[str, Any]) -> str:
    """Render the affected-package table as prose the retriever can index.

    GHSA keeps this as structured JSON, which is the right shape for a
    correlator and the wrong shape for a text index: an analyst asking "which
    version of log4j-core is safe" is asking about exactly this table. Writing
    it back out as a sentence per package is what makes it retrievable at all.
    """
    lines: list[str] = []
    for entry in payload.get("vulnerabilities", []):
        package = entry.get("package") or {}
        name = package.get("name")
        if not name:
            continue
        ecosystem = package.get("ecosystem", "unknown")
        affected = entry.get("vulnerable_version_range") or "all versions"
        patched = entry.get("first_patched_version")
        fix = f"fixed in {patched}" if patched else "no fixed version published"
        lines.append(f"- {name} ({ecosystem}): affected {affected}; {fix}.")
    return "\n".join(lines)


def advisory_from_ghsa(payload: dict[str, Any]) -> Advisory:
    """Build an :class:`Advisory` from one GHSA record.

    The body is assembled with explicit section headings rather than
    concatenated, because the chunker splits on those headings and a heading
    that is merely implied cannot be split on. GHSA's own description already
    uses ``###`` headings most of the time; the ones added here fill in the
    parts GHSA keeps outside the description.
    """
    sections = [f"## Summary\n{payload.get('summary', '').strip()}"]

    description = str(payload.get("description", "")).strip()
    if description:
        sections.append(f"## Description\n{description}")

    packages = _affected_packages(payload)
    if packages:
        sections.append(f"## Affected packages\n{packages}")

    severity = payload.get("severity")
    if severity:
        sections.append(f"## Severity\nGitHub severity rating: {severity}.")

    references = [
        str(ref) for ref in payload.get("references", []) if isinstance(ref, str) and ref.strip()
    ]
    if references:
        sections.append("## References\n" + "\n".join(f"- {ref}" for ref in references))

    return Advisory(
        advisory_id=str(payload["ghsa_id"]),
        source=SOURCE,
        title=str(payload.get("summary", "")).strip() or str(payload["ghsa_id"]),
        body="\n\n".join(sections),
        url=str(payload.get("html_url") or f"https://github.com/advisories/{payload['ghsa_id']}"),
        published=parse_nvd_timestamp(str(payload["published_at"])),
        cve_ids=_cve_ids_from(payload),
    )


def _get_page(
    client: FeedClient,
    settings: Settings,
    params: dict[str, str | int],
    *,
    refresh: bool,
) -> list[dict[str, Any]]:
    """Issue one advisories request and return the decoded list.

    The endpoint returns a JSON array at the top level, so ``get_json`` — which
    insists on an object — is deliberately not used here.
    """
    cache_key = "&".join(f"{k}={params[k]}" for k in sorted(params))
    raw = client.get(
        source=SOURCE,
        url=settings.ghsa_api_url,
        cache_key=cache_key,
        ttl=timedelta(hours=settings.ghsa_cache_ttl_hours),
        params=params,
        headers=_auth_headers(settings),
        min_interval=_request_delay(settings),
        refresh=refresh,
    )

    try:
        decoded = json.loads(raw)
    except json.JSONDecodeError as exc:
        message = f"{SOURCE} returned a body that is not JSON"
        raise FeedError(settings.ghsa_api_url, message) from exc

    if not isinstance(decoded, list):
        message = f"{SOURCE} returned {type(decoded).__name__}, expected an array of advisories"
        raise FeedError(settings.ghsa_api_url, message)
    return decoded


def _walk_window(
    client: FeedClient,
    settings: Settings,
    start: datetime,
    end: datetime,
    *,
    refresh: bool,
    collected: dict[str, Advisory],
) -> None:
    """Retrieve every advisory published in ``[start, end]``, bisecting if full.

    A response holding exactly ``per_page`` records may or may not have more
    behind it, and without the ``Link`` header there is no way to tell. It is
    therefore assumed to be truncated and the window is halved, which converts
    "we might have missed some" into "we did not".
    """
    page = _get_page(
        client,
        settings,
        {
            "per_page": settings.ghsa_results_per_page,
            "published": f"{_as_query_timestamp(start)}..{_as_query_timestamp(end)}",
        },
        refresh=refresh,
    )

    if len(page) < settings.ghsa_results_per_page:
        for item in page:
            advisory = advisory_from_ghsa(item)
            collected[advisory.advisory_id] = advisory
        return

    if end - start <= _MIN_WINDOW:
        message = (
            f"{SOURCE} returned a full page for the single-second window "
            f"{start.isoformat()}..{end.isoformat()}, so the window cannot be "
            f"narrowed further and some advisories would be silently dropped"
        )
        raise FeedError(settings.ghsa_api_url, message)

    midpoint = start + (end - start) / 2
    _walk_window(client, settings, start, midpoint, refresh=refresh, collected=collected)
    _walk_window(
        client,
        settings,
        midpoint + _MIN_WINDOW,
        end,
        refresh=refresh,
        collected=collected,
    )


def fetch(
    since: date,
    *,
    client: FeedClient,
    cve_ids: Sequence[str] | None = None,
    refresh: bool = False,
    settings: Settings | None = None,
    now: datetime | None = None,
) -> list[Advisory]:
    """Retrieve GitHub Security Advisories.

    Two query shapes, for the same reason NVD has two:

    * With ``cve_ids``, one request per identifier. This is the query the
      corpus seed wants — the inventory has already said which CVEs are in
      play, and asking for those directly is both faster and kinder than
      pulling a year of advisories to keep nine of them.
    * Without, every advisory published since ``since``, retrieved by bisecting
      the publication window until each request comes back unsaturated.

    Args:
        since: Earliest publication date to return.
        client: The cache-first HTTP client.
        cve_ids: CVE identifiers to request directly.
        refresh: Bypass the cache.
        settings: Override the process settings, for tests.
        now: Upper bound of the publication window. Injected by tests so a
            recorded fixture does not depend on the day it is replayed.

    Returns:
        Advisories ordered by identifier, so two runs agree exactly.
    """
    resolved = settings or get_settings()
    collected: dict[str, Advisory] = {}

    if cve_ids:
        for cve_id in cve_ids:
            for item in _get_page(
                client,
                resolved,
                {"cve_id": cve_id, "per_page": resolved.ghsa_results_per_page},
                refresh=refresh,
            ):
                advisory = advisory_from_ghsa(item)
                collected[advisory.advisory_id] = advisory
    else:
        end = now or datetime.now(UTC)
        start = datetime.combine(since, datetime.min.time(), tzinfo=UTC)
        if start < end:
            _walk_window(client, resolved, start, end, refresh=refresh, collected=collected)

    return sorted(
        (a for a in collected.values() if a.published.date() >= since),
        key=lambda a: a.advisory_id,
    )
