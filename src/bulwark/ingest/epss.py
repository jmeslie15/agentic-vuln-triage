"""FIRST EPSS — modelled probability of exploitation in the next 30 days.

The single best signal most vulnerability tools ignore. CVSS describes how bad
a flaw would be if exploited; EPSS estimates whether anyone is going to. Ranking
on the first without the second is how a team ends up patching a theoretical
9.8 while a 6.1 is actively being used against them.

The published file is a full daily snapshot of every scored CVE — around 350,000
rows — so it is fetched once per day and filtered locally.
"""

from __future__ import annotations

import csv
import gzip
import io
from collections.abc import Collection
from datetime import date, datetime, timedelta

from bulwark.config import Settings, get_settings
from bulwark.ingest.cache import FeedClient
from bulwark.ingest.models import EPSSScore

SOURCE = "epss"

#: First two bytes of any gzip member. The endpoint serves a ``.gz`` file
#: without a ``Content-Encoding`` header, so whether the HTTP layer has already
#: decompressed it depends on the server's mood. Sniffing is more reliable than
#: trusting either answer.
_GZIP_MAGIC = b"\x1f\x8b"

#: The file opens with a comment line carrying the model version and the date
#: the scores were computed, e.g.
#: ``#model_version:v2026.06.15,score_date:2026-08-13T12:03:51Z``
_METADATA_PREFIX = "#"
_SCORE_DATE_FIELD = "score_date:"


class MalformedFeedError(ValueError):
    """Raised when the EPSS snapshot does not have the documented shape."""


def _decompress(payload: bytes) -> str:
    if payload.startswith(_GZIP_MAGIC):
        payload = gzip.decompress(payload)
    return payload.decode("utf-8")


def _parse_score_date(header_line: str) -> date:
    """Extract the snapshot date from the leading metadata comment.

    Raises:
        MalformedFeedError: if the comment is absent or carries no score date.
            Guessing "today" here would silently mislabel a cached snapshot as
            fresh, which is exactly the kind of quiet inaccuracy the footer of
            the triage output exists to prevent.
    """
    if not header_line.startswith(_METADATA_PREFIX):
        msg = "EPSS snapshot is missing its leading metadata comment"
        raise MalformedFeedError(msg)

    for field in header_line.lstrip(_METADATA_PREFIX).split(","):
        if field.startswith(_SCORE_DATE_FIELD):
            raw = field.removeprefix(_SCORE_DATE_FIELD).strip()
            return datetime.fromisoformat(raw.replace("Z", "+00:00")).date()

    msg = f"EPSS metadata comment carries no score date: {header_line!r}"
    raise MalformedFeedError(msg)


def fetch(
    since: date,
    *,
    client: FeedClient,
    cve_ids: Collection[str] | None = None,
    refresh: bool = False,
    settings: Settings | None = None,
) -> list[EPSSScore]:
    """Retrieve the current EPSS snapshot.

    Args:
        since: Oldest acceptable snapshot date. EPSS publishes one snapshot per
            day with no history in the file, so this is a freshness assertion
            rather than a filter: if the available snapshot predates ``since``,
            nothing is returned and the caller is left visibly without EPSS
            data rather than quietly reasoning over stale probabilities.
        client: The cache-first HTTP client.
        cve_ids: Restrict the result to these identifiers. A triage run cares
            about a few hundred CVEs out of 350,000; parsing all of them into
            models to discard them is waste with no upside.
        refresh: Bypass the cache.
        settings: Override the process settings, for tests.

    Returns:
        Scores ordered by CVE identifier, so two runs agree exactly.
    """
    resolved = settings or get_settings()
    payload = client.get(
        source=SOURCE,
        url=resolved.epss_csv_url,
        cache_key="epss_scores_current",
        ttl=timedelta(hours=resolved.epss_cache_ttl_hours),
        refresh=refresh,
    )

    text = _decompress(payload)
    handle = io.StringIO(text)
    score_date = _parse_score_date(handle.readline().strip())
    if score_date < since:
        return []

    wanted = set(cve_ids) if cve_ids is not None else None
    scores: list[EPSSScore] = []
    for row in csv.DictReader(handle):
        cve_id = row.get("cve", "")
        if wanted is not None and cve_id not in wanted:
            continue
        scores.append(
            EPSSScore(
                cve_id=cve_id,
                probability=float(row["epss"]),
                percentile=float(row["percentile"]),
                score_date=score_date,
            )
        )

    return sorted(scores, key=lambda s: s.cve_id)
