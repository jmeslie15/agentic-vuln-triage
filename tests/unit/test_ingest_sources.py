"""Each source module round-trips its recorded fixture, with no network.

One test class per feed, each driving the real ``fetch`` against real recorded
bytes. This is the acceptance criterion that says the ingest layer is provably
independent of the live services.
"""

from __future__ import annotations

from datetime import date

import httpx
import pytest

from bulwark.ingest import epss, kev, nvd
from bulwark.ingest.epss import MalformedFeedError

from tests.conftest import json_responder, read_fixture

EARLY = date(2010, 1, 1)

#: The fixture snapshot was recorded on this date; see its metadata comment.
EPSS_SNAPSHOT_DATE = date(2026, 8, 13)


class TestNvd:
    def test_round_trips_the_recorded_response(self, make_feed_client):
        client = make_feed_client(json_responder(read_fixture("nvd_cve_response.json")))

        records = nvd.fetch(
            EARLY, client=client, cpe_names=["cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*"]
        )

        assert len(records) == 8
        by_id = {record.cve_id: record for record in records}
        assert by_id["CVE-2021-44228"].base_score == 10.0
        assert by_id["CVE-2020-3580"].base_score == 6.1
        assert by_id["CVE-2023-38408"].base_score == 9.8

    def test_returns_records_ordered_by_identifier(self, make_feed_client):
        client = make_feed_client(json_responder(read_fixture("nvd_cve_response.json")))
        records = nvd.fetch(EARLY, client=client, cpe_names=["cpe:2.3:a:x:y:*:*:*:*:*:*:*:*"])

        ids = [record.cve_id for record in records]
        assert ids == sorted(ids)

    def test_deduplicates_across_several_product_queries(self, make_feed_client):
        # Two products, one response each, same eight CVEs. A CVE that affects
        # more than one product in the estate must still be one record.
        client = make_feed_client(json_responder(read_fixture("nvd_cve_response.json")))
        records = nvd.fetch(
            EARLY,
            client=client,
            cpe_names=[
                "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
                "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
            ],
        )
        assert len(records) == 8

    def test_applies_the_publication_floor_locally(self, make_feed_client):
        client = make_feed_client(json_responder(read_fixture("nvd_cve_response.json")))

        records = nvd.fetch(
            date(2023, 1, 1), client=client, cpe_names=["cpe:2.3:a:x:y:*:*:*:*:*:*:*:*"]
        )

        assert [r.cve_id for r in records] == ["CVE-2023-38408"]

    def test_walks_every_page(self, make_feed_client):
        # Two pages of one record each, so the paging loop has to iterate.
        pages = [
            b'{"totalResults": 2, "resultsPerPage": 1, "vulnerabilities": ['
            b'{"cve": {"id": "CVE-2021-0001", "published": "2021-01-01T00:00:00.000",'
            b' "lastModified": "2021-01-02T00:00:00.000", "descriptions": []}}]}',
            b'{"totalResults": 2, "resultsPerPage": 1, "vulnerabilities": ['
            b'{"cve": {"id": "CVE-2021-0002", "published": "2021-01-01T00:00:00.000",'
            b' "lastModified": "2021-01-02T00:00:00.000", "descriptions": []}}]}',
        ]

        def handler(request: httpx.Request) -> httpx.Response:
            index = int(request.url.params.get("startIndex", "0"))
            return httpx.Response(200, content=pages[1 if index else 0], request=request)

        client = make_feed_client(handler, overrides={"nvd_results_per_page": 1})
        records = nvd.fetch(EARLY, client=client, cpe_names=["cpe:2.3:a:x:y:*:*:*:*:*:*:*:*"])

        assert [r.cve_id for r in records] == ["CVE-2021-0001", "CVE-2021-0002"]

    def test_narrows_the_request_by_cpe(self, make_feed_client):
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.url.params.get("virtualMatchString", ""))
            return httpx.Response(
                200, content=b'{"totalResults": 0, "vulnerabilities": []}', request=request
            )

        client = make_feed_client(handler)
        nvd.fetch(EARLY, client=client, cpe_names=["cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"])

        assert seen == ["cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"]

    def test_falls_back_to_a_recency_window_without_cpe_names(self, make_feed_client):
        seen: list[httpx.URL] = []

        recent = (
            b'{"totalResults": 1, "resultsPerPage": 1, "vulnerabilities": ['
            b'{"cve": {"id": "CVE-2026-0001", "published": "2026-08-01T00:00:00.000",'
            b' "lastModified": "2026-08-02T00:00:00.000", "descriptions": []}}]}'
        )

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.url)
            return httpx.Response(200, content=recent, request=request)

        client = make_feed_client(handler)
        records = nvd.fetch(EARLY, client=client)

        assert len(seen) == 1
        params = seen[0].params
        assert "lastModStartDate" in params
        assert "lastModEndDate" in params
        assert "virtualMatchString" not in params
        assert [r.cve_id for r in records] == ["CVE-2026-0001"]

    def test_sends_the_api_key_header_when_one_is_configured(self, make_feed_client):
        seen: list[httpx.Headers] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.headers)
            return httpx.Response(
                200, content=b'{"totalResults": 0, "vulnerabilities": []}', request=request
            )

        client = make_feed_client(handler, overrides={"nvd_api_key": "not-a-real-key"})
        nvd.fetch(
            EARLY,
            client=client,
            cpe_names=["cpe:2.3:a:x:y:*:*:*:*:*:*:*:*"],
            settings=client.settings,
        )

        assert seen[0]["apiKey"] == "not-a-real-key"

    def test_waits_longer_without_an_api_key(self, make_feed_client, sleeper):
        client = make_feed_client(json_responder(b'{"totalResults": 0, "vulnerabilities": []}'))
        nvd.fetch(
            EARLY,
            client=client,
            cpe_names=["cpe:2.3:a:a:a:*:*:*:*:*:*:*:*", "cpe:2.3:a:b:b:*:*:*:*:*:*:*:*"],
            settings=client.settings,
        )

        assert sleeper.delays == [6.0]  # nvd_request_delay_seconds


class TestKev:
    def test_round_trips_the_recorded_catalogue(self, make_feed_client):
        client = make_feed_client(json_responder(read_fixture("kev_catalog.json")))

        entries = kev.fetch(EARLY, client=client)

        assert [e.cve_id for e in entries] == [
            "CVE-2020-3580",
            "CVE-2021-41773",
            "CVE-2021-44228",
            "CVE-2022-26134",
        ]

    def test_parses_the_fields_that_matter_downstream(self, make_feed_client):
        client = make_feed_client(json_responder(read_fixture("kev_catalog.json")))
        entries = {e.cve_id: e for e in kev.fetch(EARLY, client=client)}

        log4shell = entries["CVE-2021-44228"]
        assert log4shell.date_added == date(2021, 12, 10)
        assert log4shell.vendor_project == "Apache"
        assert log4shell.due_date is not None
        assert log4shell.known_ransomware_campaign_use is True

    def test_filters_on_date_added(self, make_feed_client):
        client = make_feed_client(json_responder(read_fixture("kev_catalog.json")))

        entries = kev.fetch(date(2022, 1, 1), client=client)

        assert [e.cve_id for e in entries] == ["CVE-2022-26134"]

    def test_tolerates_a_missing_due_date(self, make_feed_client):
        payload = (
            b'{"vulnerabilities": [{"cveID": "CVE-2021-44228", "vendorProject": "Apache",'
            b' "product": "Log4j2", "vulnerabilityName": "n", "dateAdded": "2021-12-10"}]}'
        )
        client = make_feed_client(json_responder(payload))

        entries = kev.fetch(EARLY, client=client)

        assert entries[0].due_date is None
        assert entries[0].known_ransomware_campaign_use is False


class TestEpss:
    def test_round_trips_the_recorded_snapshot(self, make_feed_client):
        client = make_feed_client(json_responder(read_fixture("epss_scores.csv.gz")))

        scores = epss.fetch(EARLY, client=client)

        assert len(scores) == 8
        by_id = {s.cve_id: s for s in scores}
        assert by_id["CVE-2021-44228"].probability == pytest.approx(0.99999)
        assert by_id["CVE-2022-1552"].probability == pytest.approx(0.12462)
        assert by_id["CVE-2020-3580"].percentile == pytest.approx(0.99704)

    def test_reads_the_snapshot_date_from_the_metadata_comment(self, make_feed_client):
        client = make_feed_client(json_responder(read_fixture("epss_scores.csv.gz")))
        scores = epss.fetch(EARLY, client=client)

        assert {s.score_date for s in scores} == {EPSS_SNAPSHOT_DATE}

    def test_filters_to_the_requested_identifiers(self, make_feed_client):
        client = make_feed_client(json_responder(read_fixture("epss_scores.csv.gz")))

        scores = epss.fetch(EARLY, client=client, cve_ids={"CVE-2021-44228", "CVE-9999-99999"})

        assert [s.cve_id for s in scores] == ["CVE-2021-44228"]

    def test_returns_nothing_when_the_snapshot_is_too_stale(self, make_feed_client):
        client = make_feed_client(json_responder(read_fixture("epss_scores.csv.gz")))

        # A snapshot older than the caller will accept leaves them visibly
        # without EPSS data, rather than quietly reasoning over stale numbers.
        scores = epss.fetch(date(2026, 8, 14), client=client)

        assert scores == []

    def test_accepts_an_already_decompressed_body(self, make_feed_client):
        plain = (
            b"#model_version:v2026.06.15,score_date:2026-08-13T12:03:51Z\n"
            b"cve,epss,percentile\n"
            b"CVE-2021-44228,0.99999,1.0\n"
        )
        client = make_feed_client(json_responder(plain))

        scores = epss.fetch(EARLY, client=client)

        assert scores[0].probability == pytest.approx(0.99999)

    def test_rejects_a_snapshot_with_no_metadata_comment(self, make_feed_client):
        client = make_feed_client(json_responder(b"cve,epss,percentile\nCVE-2021-44228,0.5,0.9\n"))

        with pytest.raises(MalformedFeedError, match="missing its leading metadata comment"):
            epss.fetch(EARLY, client=client)

    def test_rejects_a_metadata_comment_with_no_score_date(self, make_feed_client):
        client = make_feed_client(
            json_responder(b"#model_version:v1\ncve,epss,percentile\nCVE-2021-44228,0.5,0.9\n")
        )

        with pytest.raises(MalformedFeedError, match="no score date"):
            epss.fetch(EARLY, client=client)
