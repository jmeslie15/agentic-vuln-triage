"""Nothing is dropped without being named.

Every test here covers a path where the system could previously produce a
smaller, cleaner-looking answer than the truth, and say nothing about it. That
is the worst failure this project has, because the output is indistinguishable
from a correct one: fewer findings reads as a healthier estate, and a missing
vendor reads as an abstention with a good reason.

The rule these tests enforce is that identification coverage is *accounted
for*. A CVE record, an applicability statement, an installed product or an
advisory either reaches the output, or appears in a list of what did not and
why. There is no third option.
"""

from __future__ import annotations

import json
from datetime import UTC, date, datetime

import httpx
import pytest

from bulwark.config import Settings
from bulwark.correlate.cpe import MalformedCpeError, parse_cpe23, split_cpe_components
from bulwark.correlate.match import correlate
from bulwark.ingest import nvd, vendor_feeds
from bulwark.ingest.cache import FeedError
from bulwark.ingest.models import CpeMatch, CVERecord
from bulwark.inventory.schema import Asset, Service, escape_cpe_component

from tests.conftest import json_responder, read_fixture

#: Published by NVD, and the string that exposed the parser gap: the product
#: name contains a colon, escaped per CPE 2.3.
CISCO_ESCAPED_CPE = r"cpe:2.3:a:cisco:dna_spaces\:_connector:*:*:*:*:*:*:*:*"


def make_asset(service: Service, hostname: str = "acme-test-01") -> Asset:
    return Asset(
        hostname=hostname,
        ip="203.0.113.10",
        exposure="internet",
        os="Ubuntu 22.04",
        software=(service,),
        business_tier="standard",
        owner_team="platform",
        maintenance_window="unscheduled",
    )


def make_record(cve_id: str, criteria: str) -> CVERecord:
    return CVERecord(
        cve_id=cve_id,
        published=datetime(2024, 1, 1, tzinfo=UTC),
        last_modified=datetime(2024, 1, 1, tzinfo=UTC),
        description="A flaw.",
        cpe_matches=(CpeMatch(criteria=criteria, version_end_excluding="9.9"),),
    )


class TestEscapedCpeComponents:
    """A colon inside a product name is data, not a separator."""

    def test_an_escaped_colon_does_not_split_the_string(self):
        components = split_cpe_components(CISCO_ESCAPED_CPE)

        assert len(components) == 13
        assert components[4] == "dna_spaces:_connector"

    def test_the_real_nvd_string_parses(self):
        parsed = parse_cpe23(CISCO_ESCAPED_CPE)

        assert parsed.vendor == "cisco"
        assert parsed.product == "dna_spaces:_connector"

    def test_an_escaped_backslash_is_one_literal_character(self):
        assert split_cpe_components(r"cpe:2.3:a:v:a\\b:*:*:*:*:*:*:*:*")[4] == "a\\b"

    def test_ordinary_strings_are_unaffected(self):
        parsed = parse_cpe23("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")

        assert parsed.product == "http_server"
        assert parsed.version == "2.4.49"

    def test_a_genuinely_malformed_string_is_still_refused(self):
        # The fix must not turn the parser permissive: too few components is
        # still not a CPE 2.3 formatted string.
        with pytest.raises(MalformedCpeError):
            parse_cpe23("cpe:2.3:a:apache:http_server")

    def test_generating_and_parsing_round_trip(self):
        # Without the escaping half, an inventory naming this product emits a
        # 14-component string that NVD rejects, so the product is never queried
        # and the host silently appears clean.
        service = Service(
            name="DNA Spaces Connector",
            version="2.3",
            cpe_vendor="cisco",
            cpe_product="dna_spaces:_connector",
        )

        assert parse_cpe23(service.to_cpe23_any_version()).product == "dna_spaces:_connector"
        assert parse_cpe23(service.to_cpe23()).version == "2.3"

    def test_a_wildcard_in_a_component_is_escaped_not_left_to_widen_the_query(self):
        # An unescaped asterisk would be read as "any", silently broadening
        # what the query matches — worse than a parse failure, because it
        # succeeds.
        assert escape_cpe_component("a*b") == r"a\*b"

    def test_a_product_with_a_colon_correlates_end_to_end(self):
        service = Service(
            name="DNA Spaces Connector",
            version="2.3",
            cpe_vendor="cisco",
            cpe_product="dna_spaces:_connector",
        )
        record = make_record("CVE-2024-00001", CISCO_ESCAPED_CPE)

        result = correlate([make_asset(service)], [record])

        assert len(result.findings) == 1
        assert result.unreadable_statements == ()


class TestUnreadableStatementsAreReported:
    """A statement the parser cannot read is missing coverage, not a clean run."""

    def test_an_unparseable_statement_reaches_the_result(self):
        service = Service(
            name="Apache HTTP Server",
            version="2.4.49",
            cpe_vendor="apache",
            cpe_product="http_server",
        )
        record = make_record("CVE-2024-00002", "not-a-cpe-string-at-all")

        result = correlate([make_asset(service)], [record])

        assert len(result.unreadable_statements) == 1
        assert result.unreadable_statements[0].cve_id == "CVE-2024-00002"
        assert result.unreadable_statements[0].cpe_criteria == "not-a-cpe-string-at-all"

    def test_the_cve_it_belongs_to_is_named(self):
        # Without the CVE identifier the report says "something was dropped"
        # and gives nobody a way to find out what.
        service = Service(
            name="Apache HTTP Server",
            version="2.4.49",
            cpe_vendor="apache",
            cpe_product="http_server",
        )
        records = [
            make_record("CVE-2024-00003", "broken-one"),
            make_record("CVE-2024-00004", "broken-two"),
        ]

        result = correlate([make_asset(service)], records)

        assert {s.cve_id for s in result.unreadable_statements} == {
            "CVE-2024-00003",
            "CVE-2024-00004",
        }

    def test_a_clean_run_reports_none(self):
        service = Service(
            name="Apache HTTP Server",
            version="2.4.49",
            cpe_vendor="apache",
            cpe_product="http_server",
        )
        record = make_record("CVE-2024-00005", "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")

        assert correlate([make_asset(service)], [record]).unreadable_statements == ()


class TestUnmatchedProductsAreReported:
    """A misspelled product and a product with no CVEs look identical."""

    def test_a_product_matching_no_record_is_named(self):
        typo = Service(
            name="Apache HTTP Server",
            version="2.4.49",
            cpe_vendor="apache",
            cpe_product="http_sevrer",  # transposed, as a real inventory would be
        )
        record = make_record("CVE-2024-00006", "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")

        result = correlate([make_asset(typo)], [record])

        assert result.findings == ()
        assert len(result.unmatched_products) == 1
        reported = result.unmatched_products[0]
        assert reported.service_name == "Apache HTTP Server"
        assert "http_sevrer" in reported.product_key

    def test_a_matched_product_is_not_reported(self):
        service = Service(
            name="Apache HTTP Server",
            version="2.4.49",
            cpe_vendor="apache",
            cpe_product="http_server",
        )
        record = make_record("CVE-2024-00007", "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")

        assert correlate([make_asset(service)], [record]).unmatched_products == ()

    def test_every_installed_service_is_accounted_for(self):
        # The guarantee in one assertion: a service either produced findings,
        # produced an escalation, or is named as unmatched. Never nothing.
        matched = Service(
            name="Apache HTTP Server",
            version="2.4.49",
            cpe_vendor="apache",
            cpe_product="http_server",
        )
        unmatched = Service(
            name="Bespoke Daemon",
            version="1.0",
            cpe_vendor="acme",
            cpe_product="bespoke_daemon",
        )
        asset = make_asset(matched).model_copy(update={"software": (matched, unmatched)})
        record = make_record("CVE-2024-00008", "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")

        result = correlate([asset], [record])

        accounted = (
            {f.service.name for f in result.findings}
            | {a.service_name for a in result.ambiguous}
            | {p.service_name for p in result.unmatched_products}
        )
        assert accounted == {"Apache HTTP Server", "Bespoke Daemon"}


class TestNvdShortReadFails:
    """A partial CVE set reads as a healthy environment."""

    def _one_vulnerability(self) -> dict[str, object]:
        payload = json.loads(read_fixture("nvd_cve_response.json"))
        first: dict[str, object] = payload["vulnerabilities"][0]
        return first

    def test_retrieving_fewer_records_than_reported_raises(self, make_feed_client):
        item = self._one_vulnerability()

        def handler(request: httpx.Request) -> httpx.Response:
            # NVD claims five results and hands back one, then says the page
            # is full. Previously this returned quietly.
            return httpx.Response(
                200,
                json={"totalResults": 5, "resultsPerPage": 5, "vulnerabilities": [item]},
                request=request,
            )

        with pytest.raises(FeedError, match="only 1 were retrieved"):
            nvd.fetch(
                date(2000, 1, 1),
                client=make_feed_client(handler),
                cpe_names=["cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"],
            )

    def test_the_error_says_why_a_partial_set_is_dangerous(self, make_feed_client):
        item = self._one_vulnerability()

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={"totalResults": 9, "resultsPerPage": 9, "vulnerabilities": [item]},
                request=request,
            )

        with pytest.raises(FeedError, match="indistinguishable from a clean environment"):
            nvd.fetch(
                date(2000, 1, 1),
                client=make_feed_client(handler),
                cpe_names=["cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"],
            )

    def test_a_complete_read_succeeds(self, make_feed_client):
        client = make_feed_client(json_responder(read_fixture("nvd_cve_response.json")))

        records = nvd.fetch(
            date(2000, 1, 1),
            client=client,
            cpe_names=["cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"],
        )

        assert records


class TestAVendorCannotVanishSilently:
    """An empty feed removes a whole source from the corpus."""

    def test_a_document_with_no_entries_is_fatal(self, make_feed_client):
        # feedparser returns zero entries and bozo=False for an HTML
        # maintenance page served with a 200, so nothing downstream noticed.
        html = b"<html><body><h1>503 Service Unavailable</h1></body></html>"
        client = make_feed_client(json_responder(html))

        with pytest.raises(FeedError, match="no feed entries"):
            vendor_feeds.fetch(date(2000, 1, 1), client=client, vendors=["cisco"])

    def test_the_error_shows_what_arrived_instead(self, make_feed_client):
        client = make_feed_client(json_responder(b"<html><body>Login required</body></html>"))

        with pytest.raises(FeedError, match="Login required"):
            vendor_feeds.fetch(date(2000, 1, 1), client=client, vendors=["redhat"])

    def test_a_real_feed_still_parses(self, make_feed_client):
        client = make_feed_client(json_responder(read_fixture("cisco_advisories.rss")))

        assert vendor_feeds.fetch(date(2000, 1, 1), client=client, vendors=["cisco"])

    def test_an_out_of_window_filter_is_not_mistaken_for_an_empty_feed(self, make_feed_client):
        # The feed parsed fine and simply has nothing recent enough. That is a
        # legitimate empty result and must not raise.
        client = make_feed_client(json_responder(read_fixture("cisco_advisories.rss")))

        assert vendor_feeds.fetch(date(2099, 1, 1), client=client, vendors=["cisco"]) == []


class TestDesignedCasesStillHold:
    """The hardening must not have moved the M1 answers."""

    def test_the_committed_inventory_still_correlates_identically(self, make_feed_client):
        from bulwark.ingest import epss, kev
        from bulwark.inventory.fixtures.generator import INVENTORY_PATH
        from bulwark.inventory.loader import load_inventory

        early = date(2010, 1, 1)
        records = nvd.fetch(
            early,
            client=make_feed_client(json_responder(read_fixture("nvd_cve_response.json"))),
            cpe_names=["cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"],
        )
        kev_entries = kev.fetch(
            early, client=make_feed_client(json_responder(read_fixture("kev_catalog.json")))
        )
        epss_scores = epss.fetch(
            early, client=make_feed_client(json_responder(read_fixture("epss_scores.csv.gz")))
        )

        result = correlate(
            load_inventory(INVENTORY_PATH),
            records,
            kev_entries=kev_entries,
            epss_scores=epss_scores,
            settings=Settings(inventory_as_of_date=date(2026, 8, 1)),
        )

        # Same accounting identity M1 asserted, now with the two new buckets
        # in the picture.
        assert result.assets_considered + len(result.excluded_assets) == len(
            load_inventory(INVENTORY_PATH)
        )
        assert result.findings
