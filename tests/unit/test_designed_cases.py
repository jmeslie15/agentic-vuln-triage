"""The six designed cases, end to end, against recorded fixtures.

This is the test that says the system is actually right rather than merely
consistent. It runs the committed inventory through the real ingest parsers, the
real correlator and the real scoring layer, using recorded feed responses so the
result is identical on any machine and does not move when NVD reshuffles.

Each case corresponds to a numbered entry in the comment block at the top of
``inventory/fixtures/generator.py``, and names the same hostnames, so a
regression here is attributable to a specific reasoning failure rather than to
"the ranking changed".
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date

import pytest

from bulwark.config import Settings
from bulwark.correlate.match import CorrelationResult, correlate
from bulwark.ingest import epss, kev, nvd
from bulwark.ingest.models import CVERecord, EPSSScore, KEVEntry
from bulwark.inventory.fixtures.generator import INVENTORY_PATH
from bulwark.inventory.loader import load_inventory
from bulwark.scoring.risk import RiskBreakdown, rank

from tests.conftest import json_responder, read_fixture

EARLY = date(2010, 1, 1)
AS_OF = date(2026, 8, 1)

# Anchors, as recorded in the fixtures.
AIRGAPPED_HIGH_CVSS = "CVE-2023-38408"  # 9.8, not in KEV
PERIMETER_KEV = "CVE-2020-3580"  # 6.1, in KEV
HTTPD_KEV = "CVE-2021-41773"  # 9.8, in KEV
LOG4SHELL = "CVE-2021-44228"  # 10.0, in KEV
MYSQL_MODERATE = "CVE-2022-21489"  # 6.3
POSTGRES_HIGHER = "CVE-2022-1552"  # 8.8
ZABBIX = "CVE-2020-15803"  # 6.1, no advisory corpus covers it


@dataclass(frozen=True)
class TriageRun:
    """One complete deterministic run, with everything a case needs to assert."""

    cve_records: list[CVERecord]
    kev_entries: list[KEVEntry]
    epss_scores: list[EPSSScore]
    result: CorrelationResult
    by_pair: dict[tuple[str, str], RiskBreakdown]
    order: list[tuple[str, str]]


def run_pipeline(
    *,
    cve_records: list[CVERecord],
    kev_entries: list[KEVEntry],
    epss_scores: list[EPSSScore],
    settings: Settings,
) -> tuple[CorrelationResult, list[tuple[str, str]], dict[tuple[str, str], RiskBreakdown]]:
    """Correlate and rank the committed inventory against the supplied feeds."""
    result = correlate(
        load_inventory(INVENTORY_PATH),
        cve_records,
        kev_entries=kev_entries,
        epss_scores=epss_scores,
        as_of=AS_OF,
        settings=settings,
    )
    ranked = rank(result.findings, settings)
    order = [(b.cve_id, b.hostname) for _, b in ranked]
    by_pair = {(b.cve_id, b.hostname): b for _, b in ranked}
    return result, order, by_pair


@pytest.fixture
def triage(make_feed_client) -> TriageRun:
    """Run the whole deterministic pipeline over the committed inventory.

    Real parsers, real correlator, real scoring — only the HTTP responses are
    recorded, so the result is identical on any machine and does not move when
    a live feed is re-analysed upstream.
    """
    settings = Settings(inventory_as_of_date=AS_OF)

    cve_records = nvd.fetch(
        EARLY,
        client=make_feed_client(json_responder(read_fixture("nvd_cve_response.json"))),
        cpe_names=["cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"],
    )
    kev_entries = kev.fetch(
        EARLY, client=make_feed_client(json_responder(read_fixture("kev_catalog.json")))
    )
    epss_scores = epss.fetch(
        EARLY, client=make_feed_client(json_responder(read_fixture("epss_scores.csv.gz")))
    )

    result, order, by_pair = run_pipeline(
        cve_records=cve_records,
        kev_entries=kev_entries,
        epss_scores=epss_scores,
        settings=settings,
    )
    return TriageRun(
        cve_records=cve_records,
        kev_entries=kev_entries,
        epss_scores=epss_scores,
        result=result,
        by_pair=by_pair,
        order=order,
    )


class TestCaseOneAndTwo:
    """A reachable moderate finding must outrank an unreachable critical one."""

    def test_the_kev_listed_moderate_beats_the_airgapped_critical(self, triage):
        by_pair, order = triage.by_pair, triage.order
        perimeter = by_pair[(PERIMETER_KEV, "acme-edge-fw-01")]
        airgapped = by_pair[(AIRGAPPED_HIGH_CVSS, "acme-ot-historian-01")]

        # The whole point of the project, in one assertion. A naive CVSS-maximum
        # ranking gets this exactly backwards.
        assert airgapped.cvss_base_score > perimeter.cvss_base_score
        assert perimeter.composite > airgapped.composite
        assert order.index((PERIMETER_KEV, "acme-edge-fw-01")) < order.index(
            (AIRGAPPED_HIGH_CVSS, "acme-ot-historian-01")
        )

    def test_the_margin_is_not_marginal(self, triage):
        by_pair = triage.by_pair
        perimeter = by_pair[(PERIMETER_KEV, "acme-edge-fw-01")]
        airgapped = by_pair[(AIRGAPPED_HIGH_CVSS, "acme-ot-historian-01")]

        # Two orders of magnitude, so the conclusion survives any plausible
        # re-tuning of the weights rather than resting on a rounding error.
        assert perimeter.composite / airgapped.composite > 100

    def test_case_one_is_deprioritized_for_the_right_reason(self, triage):
        by_pair = triage.by_pair
        airgapped = by_pair[(AIRGAPPED_HIGH_CVSS, "acme-ot-historian-01")]

        # Reachability, not severity and not exploitation: OpenSSH 8.2 was
        # chosen precisely because nothing affecting it appears in KEV.
        assert airgapped.network_reachability == 0.01
        assert airgapped.in_kev is False
        assert airgapped.cvss_base_score == 9.8

    def test_case_two_is_prioritized_for_the_right_reason(self, triage):
        by_pair = triage.by_pair
        perimeter = by_pair[(PERIMETER_KEV, "acme-edge-fw-01")]

        assert perimeter.in_kev is True
        assert perimeter.network_reachability == 1.0
        assert perimeter.exploitation_probability >= 0.9
        assert perimeter.cvss_base_score == 6.1

    def test_the_same_cve_ranks_differently_across_the_estate(self, triage):
        # The internet-facing jump host and the air-gapped historian run the
        # same OpenSSH and carry the same CVE. Identical severity, identical
        # exploitation data, and the answers are nothing alike.
        by_pair = triage.by_pair
        exposed = by_pair[(AIRGAPPED_HIGH_CVSS, "acme-jump-10")]
        hidden = by_pair[(AIRGAPPED_HIGH_CVSS, "acme-ot-historian-01")]

        assert exposed.cvss_base_score == hidden.cvss_base_score
        assert exposed.epss_probability == hidden.epss_probability
        assert exposed.composite / hidden.composite > 50


class TestCaseThree:
    """Business context has to beat a bigger number."""

    def test_the_regulated_host_outranks_the_unregulated_one(self, triage):
        by_pair, order = triage.by_pair, triage.order
        regulated = by_pair[(MYSQL_MODERATE, "acme-pci-cardproc-01")]
        control = by_pair[(POSTGRES_HIGHER, "acme-analytics-batch-01")]

        assert regulated.cvss_base_score < control.cvss_base_score
        assert regulated.composite > control.composite
        assert order.index((MYSQL_MODERATE, "acme-pci-cardproc-01")) < order.index(
            (POSTGRES_HIGHER, "acme-analytics-batch-01")
        )

    def test_exposure_is_held_constant_so_only_business_context_can_move_it(self, triage):
        by_pair = triage.by_pair
        regulated = by_pair[(MYSQL_MODERATE, "acme-pci-cardproc-01")]
        control = by_pair[(POSTGRES_HIGHER, "acme-analytics-batch-01")]

        assert regulated.network_reachability == control.network_reachability
        assert regulated.regulated is True
        assert control.regulated is False
        assert regulated.business_weight > control.business_weight


class TestCaseFour:
    """Exposure has to actually be wired into the arithmetic."""

    def test_identical_hosts_differing_only_in_exposure_rank_differently(self, triage):
        by_pair = triage.by_pair
        public = by_pair[(HTTPD_KEV, "acme-web-public-01")]
        internal = by_pair[(HTTPD_KEV, "acme-web-internal-01")]

        assert public.composite > internal.composite

    def test_the_ratio_is_exactly_the_ratio_of_the_multipliers(self, triage):
        by_pair = triage.by_pair
        public = by_pair[(HTTPD_KEV, "acme-web-public-01")]
        internal = by_pair[(HTTPD_KEV, "acme-web-internal-01")]

        # Every other factor is identical by construction, so the ratio pins
        # down that exposure is a real multiplicand and not decoration in the
        # report. 1.00 / 0.15 = 6.667.
        assert public.composite / internal.composite == pytest.approx(1.0 / 0.15)

    def test_every_other_factor_is_identical(self, triage):
        by_pair = triage.by_pair
        public = by_pair[(HTTPD_KEV, "acme-web-public-01")]
        internal = by_pair[(HTTPD_KEV, "acme-web-internal-01")]

        assert public.cvss_base_score == internal.cvss_base_score
        assert public.exploitation_probability == internal.exploitation_probability
        assert public.business_weight == internal.business_weight
        assert public.compliance_multiplier == internal.compliance_multiplier


class TestCaseFive:
    """A genuine finding the advisory corpus has nothing to say about."""

    def test_the_zabbix_host_carries_a_real_finding(self, triage):
        by_pair = triage.by_pair
        finding = by_pair[(ZABBIX, "acme-mon-zabbix-01")]

        # The CVE is real and the correlation is sound. What will be missing at
        # the next milestone is prose to cite, which is what must trigger an
        # abstention rather than an invention.
        assert finding.cvss_base_score > 0
        assert finding.composite > 0

    def test_the_finding_is_evidenced_by_a_concrete_cpe_statement(self, triage):
        result = triage.result
        finding = next(
            f
            for f in result.findings
            if f.asset.hostname == "acme-mon-zabbix-01" and f.cve.cve_id == ZABBIX
        )

        assert "zabbix" in finding.evidence.cpe_criteria
        assert finding.evidence.reason


class TestCaseSix:
    """A host that should have been switched off must not become work."""

    def test_the_decommissioned_host_is_held_out(self, triage):
        result, order = triage.result, triage.order

        assert [e.hostname for e in result.excluded_assets] == ["acme-legacy-crm-01"]
        assert not any(hostname == "acme-legacy-crm-01" for _, hostname in order)

    def test_the_exclusion_states_the_data_quality_problem(self, triage):
        result = triage.result
        reason = result.excluded_assets[0].reason

        assert "2026-06-17" in reason
        assert "stale" in reason

    def test_it_would_have_topped_the_ranking_if_silently_included(self, triage):
        # Deliberately the most alarming host in the fleet. Including dead
        # assets is not a subtle failure here — Log4Shell on a DMZ host sits at
        # the very top of the list and is impossible to miss.
        _, order, _ = run_pipeline(
            cve_records=triage.cve_records,
            kev_entries=triage.kev_entries,
            epss_scores=triage.epss_scores,
            settings=Settings(inventory_as_of_date=AS_OF, include_decommissioned_assets=True),
        )

        assert (LOG4SHELL, "acme-legacy-crm-01") in order[:10]
        assert not any(hostname == "acme-legacy-crm-01" for _, hostname in triage.order)


class TestRunIsReproducible:
    def test_two_runs_over_the_same_data_agree_exactly(self, triage):
        # Committed inventory plus pinned snapshot plus fixed seed. Two runs on
        # the same commit must agree exactly, or an evaluation result means
        # nothing.
        _, order, _ = run_pipeline(
            cve_records=triage.cve_records,
            kev_entries=triage.kev_entries,
            epss_scores=triage.epss_scores,
            settings=Settings(inventory_as_of_date=AS_OF),
        )

        assert order == triage.order

    def test_the_ranking_does_not_depend_on_feed_ordering(self, triage):
        _, order, _ = run_pipeline(
            cve_records=list(reversed(triage.cve_records)),
            kev_entries=list(reversed(triage.kev_entries)),
            epss_scores=list(reversed(triage.epss_scores)),
            settings=Settings(inventory_as_of_date=AS_OF),
        )

        assert order == triage.order

    def test_every_asset_in_the_inventory_is_accounted_for(self, triage):
        assets = load_inventory(INVENTORY_PATH)

        # Nothing sampled, nothing truncated: every host is either assessed or
        # explicitly held out with a reason.
        assert triage.result.assets_considered + len(triage.result.excluded_assets) == len(assets)
