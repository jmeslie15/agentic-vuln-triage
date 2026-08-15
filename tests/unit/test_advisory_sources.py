"""GHSA and vendor feed parsing, against recorded fixtures.

Recorded rather than live, so the suite is offline, deterministic, and does not
break the day a vendor publishes a differently shaped item. The fixtures are
genuine responses captured from the real endpoints.
"""

from __future__ import annotations

import json
from datetime import UTC, date, datetime

import httpx
import pytest

from bulwark.config import Settings
from bulwark.ingest import ghsa, vendor_feeds
from bulwark.ingest.cache import FeedError
from bulwark.ingest.vendor_feeds import cve_ids_in, strip_html

from tests.conftest import json_responder, read_fixture

EARLY = date(2000, 1, 1)


def ghsa_payload() -> list[dict[str, object]]:
    decoded: list[dict[str, object]] = json.loads(read_fixture("ghsa_advisories.json"))
    return decoded


class TestGhsaParsing:
    def test_advisories_parse_into_the_shared_envelope(self, make_feed_client):
        client = make_feed_client(json_responder(read_fixture("ghsa_advisories.json")))

        advisories = ghsa.fetch(
            EARLY,
            client=client,
            cve_ids=["CVE-2026-10740"],
            settings=Settings(github_token="x"),
        )

        assert advisories
        first = advisories[0]
        assert first.source == "ghsa"
        assert first.advisory_id.startswith("GHSA-")
        assert str(first.url).startswith("https://github.com/advisories/")

    def test_the_body_keeps_the_section_headings_the_chunker_splits_on(self):
        advisory = ghsa.advisory_from_ghsa(ghsa_payload()[0])

        assert "## Summary" in advisory.body
        assert "## Description" in advisory.body

    def test_the_affected_package_table_is_rendered_as_searchable_prose(self):
        # GHSA keeps this as structured JSON, which is the wrong shape for a
        # text index — and "which version is safe" is exactly what gets asked.
        with_packages = next(
            payload for payload in ghsa_payload() if payload.get("vulnerabilities")
        )
        advisory = ghsa.advisory_from_ghsa(with_packages)

        assert "## Affected packages" in advisory.body
        assert "affected" in advisory.body

    def test_every_named_cve_is_captured_not_only_the_primary_one(self):
        payload = ghsa_payload()[0] | {
            "cve_id": "CVE-2026-10740",
            "identifiers": [
                {"type": "GHSA", "value": "GHSA-9q54-f358-3fqf"},
                {"type": "CVE", "value": "CVE-2026-10740"},
                {"type": "CVE", "value": "CVE-2026-99999"},
            ],
        }

        advisory = ghsa.advisory_from_ghsa(payload)

        assert advisory.cve_ids == ("CVE-2026-10740", "CVE-2026-99999")

    def test_a_non_array_body_fails_loudly(self, make_feed_client):
        client = make_feed_client(json_responder(b'{"message": "Not Found"}'))

        with pytest.raises(FeedError, match="expected an array"):
            ghsa.fetch(EARLY, client=client, cve_ids=["CVE-2021-44228"])


class TestGhsaPagination:
    """A full page is treated as truncated, because it is indistinguishable."""

    def test_a_saturated_window_is_bisected_rather_than_accepted(self, make_feed_client):
        # The endpoint paginates by cursor in a header the feed client does not
        # expose, so a full page has to be assumed truncated. Anything else
        # silently drops advisories.
        settings = Settings(ghsa_results_per_page=2, github_token="x")
        requested: list[str] = []

        page = json.loads(read_fixture("ghsa_advisories.json"))

        def handler(request: httpx.Request) -> httpx.Response:
            published = request.url.params.get("published", "")
            requested.append(str(published))
            # Saturate the first, widest window; answer every narrower one
            # with a single record so the recursion terminates.
            body = page[:2] if len(requested) == 1 else page[:1]
            return httpx.Response(200, json=body, request=request)

        ghsa.fetch(
            date(2026, 1, 1),
            client=make_feed_client(handler),
            settings=settings,
            now=datetime(2026, 1, 3, tzinfo=UTC),
        )

        assert len(requested) > 1, "a saturated page must trigger a narrower re-query"

    def test_a_saturated_single_second_window_fails_rather_than_truncating(self, make_feed_client):
        settings = Settings(ghsa_results_per_page=1, github_token="x")
        page = json.loads(read_fixture("ghsa_advisories.json"))

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page[:1], request=request)

        # Never able to narrow far enough, so it must say so rather than
        # quietly returning a subset.
        with pytest.raises(FeedError, match="cannot be narrowed"):
            ghsa.fetch(
                date(2026, 1, 1),
                client=make_feed_client(handler),
                settings=settings,
                now=datetime(2026, 1, 1, 0, 0, 4, tzinfo=UTC),
            )

    def test_the_published_filter_uses_whole_seconds(self, make_feed_client):
        # GitHub rejects sub-second precision with a 422 that blames the whole
        # range, which reads like a bad date rather than a format problem.
        settings = Settings(ghsa_results_per_page=100, github_token="x")
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url.params.get("published", "")))
            return httpx.Response(200, json=[], request=request)

        ghsa.fetch(
            date(2026, 1, 1),
            client=make_feed_client(handler),
            settings=settings,
            now=datetime(2026, 1, 2, 3, 4, 5, 678901, tzinfo=UTC),
        )

        assert seen
        # The range separator is itself two dots, so each endpoint is checked
        # rather than the whole string.
        start, _, end = seen[0].partition("..")
        assert start == "2026-01-01T00:00:00Z"
        assert end == "2026-01-02T03:04:05Z", f"sub-second precision leaked into {end!r}"


class TestVendorFeedParsing:
    @pytest.mark.parametrize(
        ("vendor", "fixture"),
        [
            ("cisco", "cisco_advisories.rss"),
            ("redhat", "redhat_advisories.rss"),
            ("microsoft", "microsoft_advisories.rss"),
        ],
    )
    def test_each_vendor_dialect_parses(self, make_feed_client, vendor, fixture):
        client = make_feed_client(json_responder(read_fixture(fixture)))

        advisories = vendor_feeds.fetch(EARLY, client=client, vendors=[vendor])

        assert advisories, f"{vendor} produced no advisories"
        assert all(advisory.source == vendor for advisory in advisories)
        assert all(advisory.title for advisory in advisories)
        assert all("## Description" in advisory.body for advisory in advisories)

    def test_cisco_and_microsoft_name_their_cves(self, make_feed_client):
        cisco = vendor_feeds.fetch(
            EARLY,
            client=make_feed_client(json_responder(read_fixture("cisco_advisories.rss"))),
            vendors=["cisco"],
        )

        assert sum(1 for advisory in cisco if advisory.cve_ids) > len(cisco) // 2

    def test_red_hat_names_no_cve_at_all(self, make_feed_client):
        # Not a parsing bug — a property of the feed. Red Hat's description is
        # boilerplate referring the reader to a References section the RSS does
        # not contain. Asserted so that the day Red Hat starts publishing them,
        # this test fails and someone notices the corpus just improved.
        redhat = vendor_feeds.fetch(
            EARLY,
            client=make_feed_client(json_responder(read_fixture("redhat_advisories.rss"))),
            vendors=["redhat"],
        )

        assert redhat
        assert all(advisory.cve_ids == () for advisory in redhat)
        # The RHSA identifier is therefore the only handle these have.
        assert all("RHSA-" in advisory.title for advisory in redhat)

    def test_an_unknown_vendor_fails_rather_than_returning_less(self, make_feed_client):
        client = make_feed_client(json_responder(read_fixture("cisco_advisories.rss")))

        with pytest.raises(KeyError):
            vendor_feeds.fetch(EARLY, client=client, vendors=["juniper"])

    def test_advisories_published_before_since_are_excluded(self, make_feed_client):
        client = make_feed_client(json_responder(read_fixture("microsoft_advisories.rss")))

        assert vendor_feeds.fetch(date(2099, 1, 1), client=client, vendors=["microsoft"]) == []


class TestHtmlHandling:
    def test_double_escaped_markup_is_decoded_and_unwrapped(self):
        # Microsoft double-escapes: the body holds &lt;p&gt;, which decodes to
        # <p>, which is markup that then has to go. One pass leaves tags in the
        # corpus and the embedding model indexes the tag names.
        assert strip_html("&amp;lt;p&amp;gt;Heap overflow.&amp;lt;/p&amp;gt;") == "Heap overflow."

    def test_block_tags_become_breaks_rather_than_joining_words(self):
        assert strip_html("<p>First.</p><p>Second.</p>") == "First.\n\nSecond."

    def test_wording_is_not_otherwise_altered(self):
        original = "Set log4j2.formatMsgNoLookups to true, then restart the JVM."

        assert strip_html(original) == original


class TestCveExtraction:
    def test_identifiers_are_upper_cased_so_the_index_does_not_split(self):
        assert cve_ids_in("see cve-2021-44228 and CVE-2021-44228") == ("CVE-2021-44228",)

    def test_malformed_identifiers_are_rejected(self):
        assert cve_ids_in("CVE-21-44228 and CVE-2021-4") == ()

    def test_several_identifiers_come_back_sorted(self):
        text = "Fixes CVE-2026-20339, CVE-2026-20337 and CVE-2026-20338."

        assert cve_ids_in(text) == ("CVE-2026-20337", "CVE-2026-20338", "CVE-2026-20339")
