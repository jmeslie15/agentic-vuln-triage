"""Pairing assets with CVEs, and reporting everything that was set aside."""

from __future__ import annotations

from datetime import UTC, date, datetime

import pytest

from bulwark.config import Settings
from bulwark.correlate.match import correlate
from bulwark.ingest.models import CpeMatch, CVERecord, CvssV31, EPSSScore, KEVEntry
from bulwark.inventory.schema import Service

from tests.unit.test_inventory import make_asset

HTTPD_ANY = "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
ASA_ANY = "cpe:2.3:o:cisco:adaptive_security_appliance_software:*:*:*:*:*:*:*:*"

HTTPD = Service(
    name="Apache HTTP Server", version="2.4.49", cpe_vendor="apache", cpe_product="http_server"
)
ASA = Service(
    name="Cisco ASA Software",
    version="9.12.4",
    cpe_vendor="cisco",
    cpe_product="adaptive_security_appliance_software",
    cpe_part="o",
)


def make_cve(
    cve_id: str,
    *,
    matches: tuple[CpeMatch, ...] = (),
    base_score: float | None = 7.5,
    tags: frozenset[str] = frozenset(),
) -> CVERecord:
    """A CVE record with only the fields correlation cares about."""
    cvss = None
    if base_score is not None:
        cvss = CvssV31.from_vector_string(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", base_score, "HIGH"
        )
    return CVERecord(
        cve_id=cve_id,
        published=datetime(2021, 1, 1, tzinfo=UTC),
        last_modified=datetime(2021, 1, 2, tzinfo=UTC),
        description="test record",
        cvss=cvss,
        cpe_matches=matches,
        reference_tags=tags,
    )


class TestBasicCorrelation:
    def test_pairs_an_asset_with_a_matching_cve(self):
        asset = make_asset(software=(HTTPD,))
        cve = make_cve("CVE-2021-41773", matches=(CpeMatch(criteria=HTTPD_ANY),))

        result = correlate([asset], [cve])

        assert len(result.findings) == 1
        finding = result.findings[0]
        assert finding.cve.cve_id == "CVE-2021-41773"
        assert finding.asset.hostname == asset.hostname
        assert finding.service == HTTPD

    def test_ignores_a_cve_for_software_the_asset_does_not_run(self):
        asset = make_asset(software=(HTTPD,))
        cve = make_cve(
            "CVE-2021-44228", matches=(CpeMatch(criteria="cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*"),)
        )

        assert correlate([asset], [cve]).findings == ()

    def test_distinguishes_products_by_cpe_part(self):
        # ASA Software is part "o". A correlation that ignored the part would
        # match it against an application of the same name.
        asset = make_asset(software=(ASA,))
        as_application = ASA_ANY.replace("cpe:2.3:o:", "cpe:2.3:a:")
        cve = make_cve("CVE-2020-3580", matches=(CpeMatch(criteria=as_application),))

        assert correlate([asset], [cve]).findings == ()

    def test_carries_the_evidence_that_produced_the_match(self):
        asset = make_asset(software=(HTTPD,))
        cve = make_cve(
            "CVE-2021-41773",
            matches=(
                CpeMatch(
                    criteria=HTTPD_ANY,
                    version_start_including="2.4.49",
                    version_end_excluding="2.4.52",
                ),
            ),
        )

        finding = correlate([asset], [cve]).findings[0]

        assert finding.evidence.cpe_criteria == HTTPD_ANY
        assert "2.4.49" in finding.evidence.reason

    def test_attaches_kev_and_epss_when_available(self):
        asset = make_asset(software=(HTTPD,))
        cve = make_cve("CVE-2021-41773", matches=(CpeMatch(criteria=HTTPD_ANY),))
        kev = KEVEntry(
            cve_id="CVE-2021-41773",
            vendor_project="Apache",
            product="HTTP Server",
            vulnerability_name="Path Traversal",
            date_added=date(2021, 11, 3),
        )
        epss = EPSSScore(
            cve_id="CVE-2021-41773",
            probability=0.99992,
            percentile=0.99986,
            score_date=date(2026, 8, 13),
        )

        finding = correlate([asset], [cve], kev_entries=[kev], epss_scores=[epss]).findings[0]

        assert finding.in_kev
        assert finding.kev_entry is not None
        assert finding.epss_probability == pytest.approx(0.99992)

    def test_treats_a_missing_epss_score_as_zero_rather_than_guessing(self):
        asset = make_asset(software=(HTTPD,))
        cve = make_cve("CVE-2021-41773", matches=(CpeMatch(criteria=HTTPD_ANY),))

        finding = correlate([asset], [cve]).findings[0]

        assert finding.epss is None
        assert finding.epss_probability == 0.0

    def test_orders_findings_deterministically(self):
        assets = [make_asset(hostname=f"acme-h-{n:02d}", software=(HTTPD,)) for n in (3, 1, 2)]
        cves = [
            make_cve(cve_id, matches=(CpeMatch(criteria=HTTPD_ANY),))
            for cve_id in ("CVE-2021-0003", "CVE-2021-0001", "CVE-2021-0002")
        ]

        result = correlate(assets, cves)

        assert [f.pair_id for f in result.findings] == sorted(f.pair_id for f in result.findings)


class TestSeveralStatementsPerCve:
    def test_evaluates_every_range_published_under_one_criteria_string(self):
        # Regression. CVE-2020-3580 publishes six affected ASA ranges under one
        # identical criteria string. Keying the index on the criteria rather
        # than the statement collapsed them to whichever came first, and every
        # range but that one went missing — this exact case cost 97% of the
        # findings on a full run before it was caught.
        asset = make_asset(software=(ASA,))
        cve = make_cve(
            "CVE-2020-3580",
            matches=(
                CpeMatch(criteria=ASA_ANY, version_end_excluding="9.8.4.34"),
                CpeMatch(
                    criteria=ASA_ANY,
                    version_start_including="9.9",
                    version_end_excluding="9.9.2.85",
                ),
                CpeMatch(
                    criteria=ASA_ANY,
                    version_start_including="9.10",
                    version_end_excluding="9.12.4.13",
                ),
            ),
        )

        result = correlate([asset], [cve])

        assert len(result.findings) == 1
        assert ">= 9.10" in result.findings[0].evidence.reason

    def test_records_one_finding_even_when_several_ranges_match(self):
        asset = make_asset(software=(HTTPD,))
        cve = make_cve(
            "CVE-2021-41773",
            matches=(
                CpeMatch(criteria=HTTPD_ANY, version_end_excluding="3.0"),
                CpeMatch(criteria=HTTPD_ANY, version_end_excluding="4.0"),
            ),
        )

        assert len(correlate([asset], [cve]).findings) == 1

    def test_does_not_escalate_when_another_range_settled_the_question(self):
        asset = make_asset(software=(ASA,))
        cve = make_cve(
            "CVE-2020-3580",
            matches=(
                CpeMatch(criteria=ASA_ANY, version_end_excluding=r"8.2\(2\)"),
                CpeMatch(criteria=ASA_ANY, version_end_excluding="9.13"),
            ),
        )

        result = correlate([asset], [cve])

        assert len(result.findings) == 1
        assert result.ambiguous == ()


class TestAmbiguity:
    def test_escalates_a_version_it_cannot_order(self):
        asset = make_asset(software=(ASA,))
        cve = make_cve(
            "CVE-2020-3580",
            matches=(CpeMatch(criteria=ASA_ANY, version_end_excluding=r"8.2\(2\)"),),
        )

        result = correlate([asset], [cve])

        assert result.findings == ()
        assert len(result.ambiguous) == 1
        entry = result.ambiguous[0]
        assert entry.cve_id == "CVE-2020-3580"
        assert entry.installed_version == "9.12.4"
        assert entry.offending_version == r"8.2\(2\)"

    def test_blames_the_bound_rather_than_the_installed_version(self):
        # The installed version here is perfectly orderable; the vendor's bound
        # is not. Reporting the wrong one sends somebody to fix the wrong data.
        asset = make_asset(software=(ASA,))
        cve = make_cve(
            "CVE-2020-3580", matches=(CpeMatch(criteria=ASA_ANY, version_end_excluding="xcp3070"),)
        )

        entry = correlate([asset], [cve]).ambiguous[0]

        assert entry.installed_version == "9.12.4"
        assert entry.offending_version == "xcp3070"

    def test_deduplicates_the_escalation_queue(self):
        asset = make_asset(software=(ASA,))
        cve = make_cve(
            "CVE-2020-3580",
            matches=(
                CpeMatch(criteria=ASA_ANY, version_end_excluding=r"8.2\(2\)"),
                CpeMatch(criteria=ASA_ANY, version_end_excluding=r"8.3\(1\)"),
            ),
        )

        assert len(correlate([asset], [cve]).ambiguous) == 1

    def test_ignores_a_malformed_cpe_criteria_without_dying(self):
        asset = make_asset(software=(HTTPD,))
        cve = make_cve("CVE-2021-41773", matches=(CpeMatch(criteria="cpe:/a:apache:http_server"),))

        assert correlate([asset], [cve]).findings == ()


class TestDataQuality:
    def test_holds_out_a_decommissioned_asset_and_says_why(self):
        live = make_asset(hostname="acme-live-01", software=(HTTPD,))
        dead = make_asset(
            hostname="acme-legacy-01", software=(HTTPD,), decommission_date=date(2026, 6, 17)
        )
        cve = make_cve("CVE-2021-41773", matches=(CpeMatch(criteria=HTTPD_ANY),))

        result = correlate([live, dead], [cve], as_of=date(2026, 8, 1))

        assert result.affected_hostnames == {"acme-live-01"}
        assert [e.hostname for e in result.excluded_assets] == ["acme-legacy-01"]
        assert "2026-06-17" in result.excluded_assets[0].reason
        assert result.assets_considered == 1

    def test_includes_decommissioned_assets_when_configured_to(self):
        dead = make_asset(software=(HTTPD,), decommission_date=date(2026, 6, 17))
        cve = make_cve("CVE-2021-41773", matches=(CpeMatch(criteria=HTTPD_ANY),))

        result = correlate(
            [dead],
            [cve],
            as_of=date(2026, 8, 1),
            settings=Settings(include_decommissioned_assets=True),
        )

        assert len(result.findings) == 1
        assert result.excluded_assets == ()

    def test_a_future_decommission_date_is_not_an_exclusion(self):
        asset = make_asset(software=(HTTPD,), decommission_date=date(2027, 1, 1))
        cve = make_cve("CVE-2021-41773", matches=(CpeMatch(criteria=HTTPD_ANY),))

        result = correlate([asset], [cve], as_of=date(2026, 8, 1))

        assert len(result.findings) == 1
        assert result.excluded_assets == ()

    def test_reports_cves_nvd_has_not_scored(self):
        asset = make_asset(software=(HTTPD,))
        unscored = make_cve(
            "CVE-2026-9999", matches=(CpeMatch(criteria=HTTPD_ANY),), base_score=None
        )

        result = correlate([asset], [unscored])

        assert result.unscored_cve_ids == ("CVE-2026-9999",)
        assert result.findings[0].cve.base_score == 0.0

    def test_evaluates_every_asset_rather_than_sampling(self):
        assets = [make_asset(hostname=f"acme-h-{n:03d}", software=(HTTPD,)) for n in range(120)]
        cve = make_cve("CVE-2021-41773", matches=(CpeMatch(criteria=HTTPD_ANY),))

        result = correlate(assets, [cve])

        assert result.assets_considered == 120
        assert len(result.findings) == 120


class TestDeduplication:
    def test_collapses_the_same_cve_reached_through_two_services(self):
        # A package and a bundled copy of the same product are one problem and
        # one fix, not two rows in somebody's week.
        bundled = Service(
            name="Apache HTTP Server (bundled)",
            version="2.4.49",
            cpe_vendor="apache",
            cpe_product="http_server",
        )
        asset = make_asset(software=(HTTPD, bundled))
        cve = make_cve("CVE-2021-41773", matches=(CpeMatch(criteria=HTTPD_ANY),))

        assert len(correlate([asset], [cve]).findings) == 1
