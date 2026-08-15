"""Cisco, Red Hat and Microsoft advisory RSS.

Three vendors, three houses of style, and no agreement between them about what
an advisory feed is for:

* **Cisco** publishes RSS 2.0 with the advisory body in ``description`` and a
  great deal of incidental whitespace and markup around it. Titles carry the
  product and the vulnerability class. CVE identifiers appear in the body when
  they appear at all.
* **Red Hat** publishes RSS 2.0 covering only the last three days of errata.
  Titles are ``RHSA-YYYY:NNNNN: Severity: package security update``. The body
  is boilerplate that refers the reader to "the CVE link(s) in the References
  section" — a section the feed does not contain. Red Hat items therefore name
  **no CVE at all**, which is measured rather than assumed: across a recorded
  76-entry snapshot, zero entries yielded a CVE identifier, against 49 of 50
  for Cisco and 40 of 40 for Microsoft. The consequence is real and is not
  worked around here: a Red Hat chunk is retrievable by its RHSA identifier,
  its package name and its prose, but not by CVE. Recovering the mapping means
  fetching each errata page or querying Red Hat's Security Data API, and
  neither is an RSS feed, which is what this module is specified to read.
* **Microsoft** publishes RSS 2.0 where the CVE *is* the item: the ``guid`` is
  the identifier, the description is HTML-escaped, and each item carries a
  non-standard ``Revision`` attribute.

This module does not reconcile any of that. Vendor text is messy and
inconsistent, and normalising it into a house style here would hide the
retrieval problem instead of solving it — the corpus an analyst actually has to
search looks exactly like this. What the module does do is give every advisory
the same *envelope* (identifier, source, title, body, url, published, CVE
identifiers) so the chunker has somewhere to stand. The prose inside is left
alone.

One thing is unavoidably normalised: HTML. Descriptions arrive as escaped
markup, and storing ``&lt;p&gt;`` in a retrieval corpus would mean embedding
the entity encoding rather than the sentence. Tags are unwrapped to their text
and entities are decoded; no wording is changed.
"""

from __future__ import annotations

import html
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, date, datetime, timedelta
from typing import Any

import feedparser

from bulwark.config import Settings, get_settings
from bulwark.ingest.cache import FeedClient, FeedError
from bulwark.ingest.models import CVE_ID_PATTERN, Advisory

#: What feedparser hands back for one item. It is really a ``FeedParserDict``,
#: which is a dict with attribute access and no type information published, so
#: the mapping interface is the honest description: it is what this module
#: actually uses, and naming a richer type would be claiming a guarantee
#: feedparser does not make.
FeedEntry = Mapping[str, Any]

#: CVE identifiers as they appear inside prose. Deliberately looser than
#: :data:`bulwark.ingest.models.CVE_ID_PATTERN`, which anchors to a whole
#: string; each candidate found here is validated against that anchored pattern
#: before being kept.
_CVE_IN_PROSE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

#: Matches an HTML tag so it can be unwrapped to its text content.
_HTML_TAG = re.compile(r"<[^>]+>")

#: Three or more consecutive blank lines, which Cisco's feed produces in
#: quantity. Collapsed to two so that section splitting later has a meaningful
#: paragraph boundary to work with.
_EXCESS_BLANK_LINES = re.compile(r"\n{3,}")

#: Runs of spaces and tabs left behind once tags are removed.
_EXCESS_SPACES = re.compile(r"[ \t]{2,}")


def strip_html(raw: str) -> str:
    """Unwrap HTML markup to its text, leaving the wording untouched.

    Entities are decoded twice on purpose. Microsoft double-escapes: the RSS
    body contains ``&lt;p&gt;``, which decodes to ``<p>``, which is markup that
    then has to be removed. A single pass leaves visible tags in the corpus.
    """
    decoded = html.unescape(html.unescape(raw))
    # Block-level tags become paragraph breaks rather than vanishing, so that
    # sentences either side of a </p> do not run together into one word.
    with_breaks = re.sub(r"(?i)</(p|div|li|tr|h[1-6])>", "\n\n", decoded)
    with_breaks = re.sub(r"(?i)<br\s*/?>", "\n", with_breaks)
    text = _HTML_TAG.sub("", with_breaks)
    text = _EXCESS_SPACES.sub(" ", text)
    return _EXCESS_BLANK_LINES.sub("\n\n", text).strip()


def cve_ids_in(text: str) -> tuple[str, ...]:
    """Every well-formed CVE identifier named anywhere in a block of text.

    This is the only way to get identifiers out of the Cisco and Red Hat feeds,
    neither of which carries them in a structured field. Upper-cased on the way
    out, because vendors are inconsistent about that too and a corpus with both
    ``cve-2021-44228`` and ``CVE-2021-44228`` in it splits the lexical index.
    """
    found = {match.group(0).upper() for match in _CVE_IN_PROSE.finditer(text)}
    return tuple(sorted(cve for cve in found if CVE_ID_PATTERN.match(cve)))


def _published_at(entry: FeedEntry) -> datetime:
    """Best available publication timestamp for a feed entry.

    Falls back to the update time, then to the epoch. The epoch is deliberately
    conspicuous: an advisory dated 1970 in the corpus is a parsing bug that
    should be noticed, not a plausible-looking wrong date that should not.
    """
    for key in ("published_parsed", "updated_parsed"):
        parsed = entry.get(key)
        if parsed:
            # feedparser returns a nine-field struct_time; the first six are
            # year through second. Indexed explicitly rather than unpacked, so
            # a short tuple raises here instead of silently building a date
            # from whatever happened to be in the first few slots.
            year, month, day, hour, minute, second = parsed[:6]
            return datetime(year, month, day, hour, minute, second, tzinfo=UTC)
    return datetime(1970, 1, 1, tzinfo=UTC)


def _entry_identifier(entry: FeedEntry, vendor: str, index: int) -> str:
    """A stable identifier for a feed entry.

    Prefers the feed's own ``guid``, then the link, then the vendor and the
    entry's position. The last of those is a poor identifier and is only
    reached when a feed supplies neither — recording it as such is better than
    inventing a hash that looks authoritative.
    """
    for key in ("id", "link"):
        value = entry.get(key)
        if value:
            return str(value)
    return f"{vendor}-entry-{index}"


def advisory_from_entry(entry: FeedEntry, *, vendor: str, index: int = 0) -> Advisory:
    """Build an :class:`Advisory` from one parsed feed entry.

    The body keeps the vendor's own prose. The only structure imposed is a
    ``## Description`` heading, so the chunker has a section boundary to
    respect even in feeds that publish one undifferentiated paragraph.
    """
    title = strip_html(str(entry.get("title", ""))).strip()
    summary = strip_html(str(entry.get("summary", ""))).strip()
    link = str(entry.get("link", "")).strip()

    body = f"## Description\n{summary}" if summary else f"## Description\n{title}"

    return Advisory(
        advisory_id=_entry_identifier(entry, vendor, index),
        source=vendor,
        title=title or _entry_identifier(entry, vendor, index),
        body=body,
        url=link,
        published=_published_at(entry),
        # Both the title and the body are searched: Microsoft names the CVE in
        # the title, Red Hat names it in the body, and Cisco does either.
        cve_ids=cve_ids_in(f"{title}\n{summary}"),
    )


def fetch(
    since: date,
    *,
    client: FeedClient,
    vendors: Sequence[str] | None = None,
    refresh: bool = False,
    settings: Settings | None = None,
) -> list[Advisory]:
    """Retrieve vendor advisories published on or after ``since``.

    Args:
        since: Earliest publication date to return. Note that Red Hat's feed
            only covers three days regardless, so an early ``since`` widens
            what is kept, not what is available.
        client: The cache-first HTTP client.
        vendors: Which configured feeds to read. Defaults to all of them.
        refresh: Bypass the cache.
        settings: Override the process settings, for tests.

    Returns:
        Advisories ordered by source then identifier, so two runs agree
        exactly.

    Raises:
        KeyError: if a name in ``vendors`` has no configured feed URL. Failing
            here beats quietly returning a corpus missing a whole vendor.
    """
    resolved = settings or get_settings()
    selected = list(vendors) if vendors is not None else sorted(resolved.vendor_feed_urls)

    advisories: list[Advisory] = []
    for vendor in selected:
        url = resolved.vendor_feed_urls[vendor]
        payload = client.get(
            source=f"vendor-{vendor}",
            url=url,
            cache_key=vendor,
            ttl=timedelta(hours=resolved.vendor_feed_cache_ttl_hours),
            min_interval=resolved.vendor_feed_request_delay_seconds,
            refresh=refresh,
        )

        # feedparser never raises: a document it cannot understand comes back
        # with `bozo` set and whatever entries it managed to salvage. That is
        # the right behaviour for this corpus — a vendor shipping malformed XML
        # for one item should cost us that item, not the whole feed — so the
        # flag is deliberately not treated as fatal.
        parsed = feedparser.parse(payload)

        # Zero entries is fatal, though, and it is the failure this check
        # exists for. feedparser hands back an empty entry list with `bozo`
        # unset for anything that is not a feed at all — an HTML maintenance
        # page served with a 200, a login redirect, a truncated body. The
        # corpus then quietly loses an entire vendor, and every question about
        # that vendor's products abstains for what looks like a good reason.
        # There is no legitimate case for one of these feeds being empty: all
        # three publish continuously.
        if not parsed.entries:
            preview = payload[:120].decode("utf-8", errors="replace").strip()
            message = (
                f"{vendor} returned a document containing no feed entries "
                f"({len(payload)} bytes, starts {preview!r}). This is not an "
                f"empty feed — these publish continuously — so it is a "
                f"maintenance page, a redirect, or a truncated body. Seeding "
                f"would silently drop {vendor} from the corpus"
            )
            raise FeedError(url, message)

        for index, entry in enumerate(parsed.entries):
            advisories.append(advisory_from_entry(entry, vendor=vendor, index=index))

    return sorted(
        (a for a in advisories if a.published.date() >= since),
        key=lambda a: (a.source, a.advisory_id),
    )
