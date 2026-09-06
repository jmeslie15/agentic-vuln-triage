"""The scoring layer: boundaries, invariants, and the properties that must hold.

The monotonicity tests here are the important ones. Three hand-picked examples
prove that a formula worked three times; a property test over the whole input
space proves the shape of the formula is right. Both are present, because the
examples document intent and the properties catch the case nobody thought of.
"""

from __future__ import annotations

from datetime import UTC, date, datetime

import pytest
from hypothesis import given
from hypothesis import settings as hypothesis_settings
from hypothesis import strategies as st

from bulwark.config import Settings
from bulwark.correlate.match import CorrelatedFinding, MatchEvidence
from bulwark.ingest.models import CVERecord, CvssV31, EPSSScore, KEVEntry
from bulwark.inventory.schema import BusinessTier, ExposureTier, Service
from bulwark.scoring.effort import (
    EffortEstimate,
    RemediationType,
    classify_remediation,
    estimate_effort,
    slowest_cadence,
)
from bulwark.scoring.exposure import UnknownExposureTierError, network_reachability_multiplier
from bulwark.scoring.risk import (
    UnknownBusinessTierError,
    assess,
    business_tier_weight,
    exploitation_probability,
    rank,
)

from tests.unit.test_inventory import make_asset

SETTINGS = Settings()
EXPOSURE_TIERS: tuple[ExposureTier, ...] = ("internet", "dmz", "internal", "airgapped")
BUSINESS_TIERS: tuple[BusinessTier, ...] = ("critical", "important", "standard")

SERVICE = Service(
    name="Apache HTTP Server", version="2.4.49", cpe_vendor="apache", cpe_product="http_server"
)


def make_finding(
    *,
    cve_id: str = "CVE-2021-41773",
    base_score: float | None = 9.8,
    epss: float | None = None,
    in_kev: bool = False,
    exposure: ExposureTier = "internet",
    business_tier: BusinessTier = "standard",
    compliance_scopes: tuple[str, ...] = (),
    hostname: str = "acme-test-01",
    maintenance_window: str = "0 2 * * *",
    tags: frozenset[str] = frozenset(),
    revenue: float | None = None,
) -> CorrelatedFinding:
    """A finding assembled from the dimensions the scoring layer reads."""
    cvss = (
        CvssV31.from_vector_string(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", base_score, "CRITICAL"
        )
        if base_score is not None
        else None
    )
    return CorrelatedFinding(
        asset=make_asset(
            hostname=hostname,
            exposure=exposure,
            business_tier=business_tier,
            compliance_scopes=compliance_scopes,
            maintenance_window=maintenance_window,
            software=(SERVICE,),
            revenue_dependency_usd_per_hour=revenue,
        ),
        cve=CVERecord(
            cve_id=cve_id,
            published=datetime(2021, 10, 5, tzinfo=UTC),
            last_modified=datetime(2021, 10, 6, tzinfo=UTC),
            description="test",
            cvss=cvss,
            reference_tags=tags,
        ),
        service=SERVICE,
        evidence=MatchEvidence(
            cpe_criteria="cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", reason="x"
        ),
        kev_entry=(
            KEVEntry(
                cve_id=cve_id,
                vendor_project="v",
                product="p",
                vulnerability_name="n",
                date_added=date(2021, 11, 3),
            )
            if in_kev
            else None
        ),
        epss=(
            EPSSScore(cve_id=cve_id, probability=epss, percentile=0.5, score_date=date(2026, 8, 13))
            if epss is not None
            else None
        ),
    )


# ---------------------------------------------------------------------------
# exposure
# ---------------------------------------------------------------------------


class TestReachability:
    @pytest.mark.parametrize(
        ("tier", "expected"),
        [("internet", 1.0), ("dmz", 0.6), ("internal", 0.15), ("airgapped", 0.01)],
    )
    def test_returns_the_configured_multiplier(self, tier, expected):
        assert network_reachability_multiplier(tier, SETTINGS) == expected

    def test_is_strictly_ordered_from_reachable_to_unreachable(self):
        values = [network_reachability_multiplier(tier, SETTINGS) for tier in EXPOSURE_TIERS]
        assert values == sorted(values, reverse=True)
        assert len(set(values)) == len(values)

    def test_air_gapped_is_small_but_never_zero(self):
        # Stuxnet crossed an air gap. A multiplier of zero would let the ranking
        # claim a certainty it has not earned.
        assert 0.0 < network_reachability_multiplier("airgapped", SETTINGS) < 0.05

    def test_refuses_an_unconfigured_tier_rather_than_defaulting(self):
        stripped = Settings(exposure_multipliers={"internet": 1.0})
        with pytest.raises(UnknownExposureTierError, match="no network reachability multiplier"):
            network_reachability_multiplier("dmz", stripped)

    def test_reads_the_process_settings_when_none_are_passed(self):
        assert network_reachability_multiplier("internet") == 1.0


# ---------------------------------------------------------------------------
# exploitation probability
# ---------------------------------------------------------------------------


class TestExploitationProbability:
    def test_passes_epss_through_when_not_in_kev(self):
        assert exploitation_probability(0.42, in_kev=False, settings=SETTINGS) == pytest.approx(
            0.42
        )

    def test_floors_upward_on_kev_membership(self):
        # EPSS forecasts; KEV observes. When they disagree, observation wins.
        assert exploitation_probability(0.01, in_kev=True, settings=SETTINGS) == pytest.approx(0.9)

    def test_does_not_lower_a_higher_epss_score(self):
        assert exploitation_probability(0.99, in_kev=True, settings=SETTINGS) == pytest.approx(0.99)

    def test_reads_the_process_settings_when_none_are_passed(self):
        assert exploitation_probability(0.0, in_kev=True) == pytest.approx(0.9)

    @given(
        epss=st.floats(min_value=0.0, max_value=1.0),
        floor=st.floats(min_value=0.0, max_value=1.0),
    )
    def test_kev_membership_never_lowers_the_probability(self, epss: float, floor: float):
        tuned = Settings(kev_exploitation_probability_floor=floor)
        without = exploitation_probability(epss, in_kev=False, settings=tuned)
        with_kev = exploitation_probability(epss, in_kev=True, settings=tuned)
        assert with_kev >= without


# ---------------------------------------------------------------------------
# business tier
# ---------------------------------------------------------------------------


class TestBusinessTierWeight:
    @pytest.mark.parametrize(
        ("tier", "expected"), [("critical", 1.5), ("important", 1.15), ("standard", 1.0)]
    )
    def test_returns_the_configured_weight(self, tier, expected):
        assert business_tier_weight(tier, SETTINGS) == expected

    def test_standard_is_the_baseline(self):
        assert business_tier_weight("standard", SETTINGS) == 1.0

    def test_refuses_an_unconfigured_tier(self):
        with pytest.raises(UnknownBusinessTierError, match="no weight configured"):
            business_tier_weight("critical", Settings(business_tier_weights={"standard": 1.0}))

    def test_reads_the_process_settings_when_none_are_passed(self):
        assert business_tier_weight("standard") == 1.0


# ---------------------------------------------------------------------------
# composite risk
# ---------------------------------------------------------------------------


class TestAssess:
    def test_computes_the_documented_product(self):
        # Real numbers: CVE-2020-3580 on the perimeter firewall. EPSS 0.85576,
        # but KEV membership floors the probability to 0.9 — the floor is part
        # of the product, and leaving it out of the expected value is the first
        # mistake anyone reading this formula makes.
        breakdown = assess(
            make_finding(
                base_score=6.1,
                epss=0.85576,
                in_kev=True,
                exposure="internet",
                business_tier="critical",
                compliance_scopes=("pci",),
            ),
            SETTINGS,
        )

        expected = 0.61 * 0.9 * 1.0 * 1.5 * 1.3 * 100
        assert breakdown.composite == pytest.approx(expected)
        assert breakdown.composite == pytest.approx(107.055)

    def test_epss_above_the_kev_floor_passes_straight_through(self):
        breakdown = assess(
            make_finding(base_score=10.0, epss=0.99999, in_kev=True, exposure="internet"),
            SETTINGS,
        )
        assert breakdown.exploitation_probability == pytest.approx(0.99999)
        assert breakdown.composite == pytest.approx(1.0 * 0.99999 * 1.0 * 1.0 * 1.0 * 100)

    def test_carries_every_factor_alongside_the_score(self):
        breakdown = assess(make_finding(in_kev=True, compliance_scopes=("pci",)), SETTINGS)

        assert breakdown.normalised_cvss == pytest.approx(0.98)
        assert breakdown.exploitation_probability == pytest.approx(0.9)
        assert breakdown.in_kev
        assert breakdown.regulated
        assert breakdown.compliance_multiplier == pytest.approx(1.3)
        assert breakdown.network_reachability == 1.0

    def test_an_unscored_cve_scores_zero(self):
        breakdown = assess(make_finding(base_score=None, in_kev=True), SETTINGS)
        assert breakdown.cvss_base_score == 0.0
        assert breakdown.composite == 0.0

    def test_no_epss_and_no_kev_scores_zero(self):
        # Nothing suggests anyone will exploit it. That is a real answer, and it
        # is the reason a multiplicative model is the right shape.
        assert assess(make_finding(base_score=10.0), SETTINGS).composite == 0.0

    def test_a_maximum_severity_internet_kev_critical_host_tops_the_scale(self):
        breakdown = assess(
            make_finding(
                base_score=10.0,
                epss=1.0,
                in_kev=True,
                exposure="internet",
                business_tier="critical",
                compliance_scopes=("pci",),
            ),
            SETTINGS,
        )
        assert breakdown.composite == pytest.approx(195.0)

    def test_no_compliance_scope_means_a_neutral_multiplier(self):
        assert assess(make_finding(compliance_scopes=()), SETTINGS).compliance_multiplier == 1.0

    def test_reads_the_process_settings_when_none_are_passed(self):
        assert assess(make_finding(epss=0.5)).composite > 0


class TestMonotonicity:
    """The invariants the milestone requires, as properties rather than examples."""

    @given(
        base_score=st.floats(min_value=0.0, max_value=10.0),
        epss=st.floats(min_value=0.0, max_value=1.0),
        in_kev=st.booleans(),
        business_tier=st.sampled_from(BUSINESS_TIERS),
        regulated=st.booleans(),
    )
    @hypothesis_settings(max_examples=200)
    def test_raising_exposure_never_lowers_risk(
        self, base_score, epss, in_kev, business_tier, regulated
    ):
        scores = [
            assess(
                make_finding(
                    base_score=base_score,
                    epss=epss,
                    in_kev=in_kev,
                    exposure=tier,
                    business_tier=business_tier,
                    compliance_scopes=("pci",) if regulated else (),
                ),
                SETTINGS,
            ).composite
            for tier in reversed(EXPOSURE_TIERS)  # airgapped -> internet
        ]
        assert scores == sorted(scores)

    @given(
        base_score=st.floats(min_value=0.0, max_value=10.0),
        epss=st.floats(min_value=0.0, max_value=1.0),
        exposure=st.sampled_from(EXPOSURE_TIERS),
        business_tier=st.sampled_from(BUSINESS_TIERS),
    )
    @hypothesis_settings(max_examples=200)
    def test_kev_membership_never_lowers_risk(self, base_score, epss, exposure, business_tier):
        def score(in_kev: bool) -> float:
            return assess(
                make_finding(
                    base_score=base_score,
                    epss=epss,
                    in_kev=in_kev,
                    exposure=exposure,
                    business_tier=business_tier,
                ),
                SETTINGS,
            ).composite

        assert score(True) >= score(False)

    @given(
        epss=st.floats(min_value=0.0, max_value=1.0),
        lower=st.floats(min_value=0.0, max_value=10.0),
        delta=st.floats(min_value=0.0, max_value=10.0),
    )
    @hypothesis_settings(max_examples=200)
    def test_raising_severity_never_lowers_risk(self, epss, lower, delta):
        higher = min(lower + delta, 10.0)
        low = assess(make_finding(base_score=lower, epss=epss), SETTINGS).composite
        high = assess(make_finding(base_score=higher, epss=epss), SETTINGS).composite
        assert high >= low

    @given(
        base_score=st.floats(min_value=0.0, max_value=10.0),
        epss=st.floats(min_value=0.0, max_value=1.0),
        exposure=st.sampled_from(EXPOSURE_TIERS),
    )
    @hypothesis_settings(max_examples=200)
    def test_a_compliance_scope_never_lowers_risk(self, base_score, epss, exposure):
        def score(regulated: bool) -> float:
            return assess(
                make_finding(
                    base_score=base_score,
                    epss=epss,
                    exposure=exposure,
                    compliance_scopes=("pci",) if regulated else (),
                ),
                SETTINGS,
            ).composite

        assert score(True) >= score(False)

    @given(
        base_score=st.floats(min_value=0.0, max_value=10.0),
        epss=st.floats(min_value=0.0, max_value=1.0),
        in_kev=st.booleans(),
        exposure=st.sampled_from(EXPOSURE_TIERS),
        business_tier=st.sampled_from(BUSINESS_TIERS),
        regulated=st.booleans(),
    )
    @hypothesis_settings(max_examples=200)
    def test_the_score_is_never_negative(
        self, base_score, epss, in_kev, exposure, business_tier, regulated
    ):
        breakdown = assess(
            make_finding(
                base_score=base_score,
                epss=epss,
                in_kev=in_kev,
                exposure=exposure,
                business_tier=business_tier,
                compliance_scopes=("pci",) if regulated else (),
            ),
            SETTINGS,
        )
        assert breakdown.composite >= 0.0

    @given(
        base_score=st.floats(min_value=0.0, max_value=10.0),
        epss=st.floats(min_value=0.0, max_value=1.0),
    )
    @hypothesis_settings(max_examples=100)
    def test_scoring_is_deterministic(self, base_score, epss):
        finding = make_finding(base_score=base_score, epss=epss)
        assert assess(finding, SETTINGS) == assess(finding, SETTINGS)


class TestRank:
    def test_orders_by_score_descending(self):
        findings = [
            make_finding(cve_id="CVE-2021-0001", base_score=2.0, epss=0.5),
            make_finding(cve_id="CVE-2021-0002", base_score=9.0, epss=0.5),
            make_finding(cve_id="CVE-2021-0003", base_score=5.0, epss=0.5),
        ]

        ranked = rank(findings, SETTINGS)

        assert [b.cve_id for _, b in ranked] == ["CVE-2021-0002", "CVE-2021-0003", "CVE-2021-0001"]

    def test_breaks_ties_on_cve_then_hostname(self):
        # A documented, stable tie-break rather than whatever order the input
        # happened to arrive in. Reproducible evaluation depends on it.
        findings = [
            make_finding(cve_id="CVE-2021-0002", hostname="acme-b-01", base_score=5.0, epss=0.5),
            make_finding(cve_id="CVE-2021-0001", hostname="acme-b-01", base_score=5.0, epss=0.5),
            make_finding(cve_id="CVE-2021-0001", hostname="acme-a-01", base_score=5.0, epss=0.5),
        ]

        ranked = rank(findings, SETTINGS)

        assert [(b.cve_id, b.hostname) for _, b in ranked] == [
            ("CVE-2021-0001", "acme-a-01"),
            ("CVE-2021-0001", "acme-b-01"),
            ("CVE-2021-0002", "acme-b-01"),
        ]

    def test_the_order_does_not_depend_on_input_order(self):
        findings = [
            make_finding(
                cve_id=f"CVE-2021-{n:04d}", hostname=f"acme-h-{n:02d}", base_score=5.0, epss=0.5
            )
            for n in range(1, 8)
        ]

        forward = [b.sort_key for _, b in rank(findings, SETTINGS)]
        backward = [b.sort_key for _, b in rank(list(reversed(findings)), SETTINGS)]
        assert forward == backward

    def test_scores_every_finding(self):
        findings = [make_finding(cve_id=f"CVE-2021-{n:04d}", epss=0.5) for n in range(1, 51)]
        assert len(rank(findings, SETTINGS)) == 50

    def test_an_empty_input_produces_an_empty_ranking(self):
        assert rank([], SETTINGS) == []

    def test_reads_the_process_settings_when_none_are_passed(self):
        assert len(rank([make_finding(epss=0.5)])) == 1


# ---------------------------------------------------------------------------
# effort
# ---------------------------------------------------------------------------


def make_cve_with_tags(*tags: str) -> CVERecord:
    return CVERecord(
        cve_id="CVE-2021-41773",
        published=datetime(2021, 10, 5, tzinfo=UTC),
        last_modified=datetime(2021, 10, 6, tzinfo=UTC),
        description="test",
        reference_tags=frozenset(tags),
    )


class TestClassifyRemediation:
    @pytest.mark.parametrize(
        ("tags", "expected"),
        [
            (("Patch",), RemediationType.PATCH_AVAILABLE),
            (("Patch", "Vendor Advisory", "Exploit"), RemediationType.PATCH_AVAILABLE),
            (("Mitigation",), RemediationType.CONFIG_CHANGE),
            (("Mitigation", "Vendor Advisory"), RemediationType.CONFIG_CHANGE),
            (("Vendor Advisory",), RemediationType.VERSION_UPGRADE),
            ((), RemediationType.NO_FIX_AVAILABLE),
            (("Exploit", "Third Party Advisory"), RemediationType.NO_FIX_AVAILABLE),
        ],
    )
    def test_derives_the_fix_type_from_nvds_reference_tags(self, tags, expected):
        assert classify_remediation(make_cve_with_tags(*tags)) is expected

    def test_a_patch_beats_a_mitigation(self):
        # Both present: installing the fix is the cheaper and better answer.
        assert (
            classify_remediation(make_cve_with_tags("Mitigation", "Patch"))
            is RemediationType.PATCH_AVAILABLE
        )


class TestSlowestCadence:
    def test_returns_the_most_constraining_window(self):
        assets = [
            make_asset(hostname="acme-a-01", maintenance_window="0 2 * * *"),
            make_asset(hostname="acme-b-01", maintenance_window="0 4 1 * *"),
            make_asset(hostname="acme-c-01", maintenance_window="0 3 * * 0"),
        ]
        assert slowest_cadence(assets) == "monthly"

    def test_unscheduled_is_the_worst_case(self):
        assets = [
            make_asset(hostname="acme-a-01", maintenance_window="0 4 1 * *"),
            make_asset(hostname="acme-b-01", maintenance_window="unscheduled"),
        ]
        assert slowest_cadence(assets) == "unscheduled"

    def test_no_assets_means_no_constraint(self):
        assert slowest_cadence([]) == "daily"


class TestEstimateEffort:
    def test_a_single_host_with_a_patch_and_a_nightly_window_is_the_cheap_case(self):
        estimate = estimate_effort(
            make_cve_with_tags("Patch"),
            [make_asset(maintenance_window="0 2 * * *")],
            SETTINGS,
        )

        assert estimate.remediation_type is RemediationType.PATCH_AVAILABLE
        assert estimate.base_hours == 2.0
        assert estimate.rollout_hours == 0.0
        assert estimate.coordination_hours == 0.0
        assert estimate.total_hours == 2.0

    def test_rollout_is_sublinear_in_host_count(self):
        assets = [make_asset(hostname=f"acme-h-{n:02d}") for n in range(9)]
        estimate = estimate_effort(make_cve_with_tags("Patch"), assets, SETTINGS)

        # Testing and approval happen once; only the rollout repeats.
        assert estimate.affected_host_count == 9
        assert estimate.rollout_hours == pytest.approx(4.0)
        assert estimate.total_hours == pytest.approx(6.0)

    def test_a_rare_window_adds_coordination_not_engineering(self):
        cheap = estimate_effort(
            make_cve_with_tags("Patch"), [make_asset(maintenance_window="0 2 * * *")], SETTINGS
        )
        gated = estimate_effort(
            make_cve_with_tags("Patch"), [make_asset(maintenance_window="unscheduled")], SETTINGS
        )

        assert gated.base_hours == cheap.base_hours
        assert gated.coordination_hours == 4.0
        assert gated.total_hours == cheap.total_hours + 4.0

    @pytest.mark.parametrize(
        ("tags", "expected_base"),
        [
            (("Patch",), 2.0),
            (("Mitigation",), 1.0),
            (("Vendor Advisory",), 8.0),
            ((), 16.0),
        ],
    )
    def test_base_hours_follow_the_remediation_type(self, tags, expected_base):
        estimate = estimate_effort(make_cve_with_tags(*tags), [make_asset()], SETTINGS)
        assert estimate.base_hours == expected_base

    def test_no_fix_available_is_the_most_expensive_case(self):
        # Someone has to design, document, review and own a compensating
        # control until a fix ships.
        types = [
            estimate_effort(make_cve_with_tags(*tags), [make_asset()], SETTINGS).total_hours
            for tags in (("Mitigation",), ("Patch",), ("Vendor Advisory",), ())
        ]
        assert types[-1] == max(types)

    def test_no_affected_assets_costs_only_the_base(self):
        estimate = estimate_effort(make_cve_with_tags("Patch"), [], SETTINGS)
        assert estimate.affected_host_count == 0
        assert estimate.rollout_hours == 0.0
        assert estimate.total_hours == 2.0

    def test_reads_the_process_settings_when_none_are_passed(self):
        assert estimate_effort(make_cve_with_tags("Patch"), [make_asset()]).total_hours == 2.0

    @given(host_count=st.integers(min_value=1, max_value=500))
    def test_effort_never_decreases_as_hosts_are_added(self, host_count: int):
        def total(count: int) -> float:
            assets = [make_asset(hostname=f"acme-h-{n:04d}") for n in range(count)]
            return estimate_effort(make_cve_with_tags("Patch"), assets, SETTINGS).total_hours

        assert total(host_count + 1) >= total(host_count)

    def test_the_estimate_is_a_frozen_value_object(self):
        estimate = estimate_effort(make_cve_with_tags("Patch"), [make_asset()], SETTINGS)
        assert isinstance(estimate, EffortEstimate)
        with pytest.raises(AttributeError):
            estimate.base_hours = 99.0  # type: ignore[misc]
