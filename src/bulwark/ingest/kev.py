"""CISA Known Exploited Vulnerabilities catalogue.

The most valuable feed of the three and the cheapest to consume: one JSON
document, no authentication, and an editorial standard that means inclusion is
evidence rather than prediction. CISA adds a vulnerability only after
exploitation has been observed in the wild, which makes this the nearest thing
to ground truth for "actually urgent" that exists publicly.
"""

from __future__ import annotations

from datetime import date, timedelta
from typing import Any

from bulwark.config import Settings, get_settings
from bulwark.ingest.cache import FeedClient
from bulwark.ingest.models import KEVEntry

SOURCE = "kev"

#: CISA writes this field as the string "Known" or "Unknown" rather than a
#: boolean. Anything that is not an explicit "Known" is treated as unknown.
_RANSOMWARE_KNOWN = "known"


def _parse_optional_date(raw: str | None) -> date | None:
    if not raw:
        return None
    return date.fromisoformat(raw)


def _entry_from_catalog(payload: dict[str, Any]) -> KEVEntry:
    return KEVEntry(
        cve_id=payload["cveID"],
        vendor_project=payload.get("vendorProject", ""),
        product=payload.get("product", ""),
        vulnerability_name=payload.get("vulnerabilityName", ""),
        date_added=date.fromisoformat(payload["dateAdded"]),
        short_description=payload.get("shortDescription", ""),
        required_action=payload.get("requiredAction", ""),
        due_date=_parse_optional_date(payload.get("dueDate")),
        known_ransomware_campaign_use=(
            str(payload.get("knownRansomwareCampaignUse", "")).strip().lower() == _RANSOMWARE_KNOWN
        ),
    )


def fetch(
    since: date,
    *,
    client: FeedClient,
    refresh: bool = False,
    settings: Settings | None = None,
) -> list[KEVEntry]:
    """Retrieve the KEV catalogue, keeping entries added on or after ``since``.

    Args:
        since: Earliest ``dateAdded`` to return. Pass an early date to get the
            whole catalogue; a triage run wants all of it, because a
            vulnerability listed in 2021 is no less exploited today.
        client: The cache-first HTTP client.
        refresh: Bypass the cache.
        settings: Override the process settings, for tests.

    Returns:
        Entries ordered by CVE identifier, so two runs agree exactly.
    """
    resolved = settings or get_settings()
    payload = client.get_json(
        source=SOURCE,
        url=resolved.kev_catalog_url,
        cache_key="known_exploited_vulnerabilities",
        ttl=timedelta(hours=resolved.kev_cache_ttl_hours),
        refresh=refresh,
    )

    entries = [_entry_from_catalog(item) for item in payload.get("vulnerabilities", [])]
    return sorted((e for e in entries if e.date_added >= since), key=lambda e: e.cve_id)
