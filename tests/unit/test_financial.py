"""The financial model: boundaries, the two kinds of zero, and the ratio.

Three things here are worth more than the rest.

The **boundary tests** on the severity bands, because a band read one-tenth of
a point wrong silently reprices every critical vulnerability in the estate.

The **two-kinds-of-zero tests**, because ``revenue_dependency_usd_per_hour``
being ``None`` and being ``0.0`` produce the same dollar figure and mean
completely different things — "nobody has costed this host" against "this host
costs nothing when it is down" — and a brief that conflates them is telling a
stakeholder something nobody checked.

The **effort-moves-the-ranking test**, because that is the whole claim of this
milestone reduced to one assertion.
"""

from __future__ import annotations

from dataclasses import replace

import pytest
from hypothesis import given
from hypothesis import settings as hypothesis_settings
from hypothesis import strategies as st

from bulwark.config import Settings
from bulwark.inventory.schema import BusinessTier, ExposureTier
from bulwark.reachability.verdict import (
    ReachabilityAssessment,
    ReachabilityEvidence,
    ReachabilityVerdict,
)
from bulwark.scoring.effort import EffortEstimate, RemediationType
from bulwark.scoring.financial import (
    UnknownRemediationTypeError,
    UnknownSeverityBandError,
    annualise,
    data_exposure_cost,
    downtime_hours,
    estimate_loss,
    loss_reduction_fraction,
    portfolio_loss,
    severity_band,
)

from tests.unit.test_inventory import make_asset
from tests.unit.test_scoring import make_finding

SETTINGS = Settings()
EXPOSURE_TIERS: tuple[ExposureTier, ...] = ("internet", "dmz", "internal", "airgapped")
BUSINESS_TIERS: tuple[BusinessTier, ...] = ("critical", "important", "standard")


def make_effort(
    *,
    remediation_type: RemediationType = RemediationType.PATCH_AVAILABLE,
    base_hours: float = 2.0,
    rollout_hours: float = 0.0,
    coordination_hours: float = 0.0,
    host_count: int = 1,
) -> EffortEstimate:
    """An effort estimate with the total controllable directly."""
    return EffortEstimate(
        remediation_type=remediation_type,
        affected_host_count=host_count,
        slowest_cadence="daily",
        base_hours=base_hours,
        rollout_hours=rollout_hours,
        coordination_hours=coordination_hours,
    )


# ---------------------------------------------------------------------------
# severity bands
# ---------------------------------------------------------------------------


class TestSeverityBand:
    @pytest.mark.parametrize(
        ("score", "expected"),
        [
            (10.0, "critical"),
            (9.1, "critical"),
            (9.0, "critical"),
            (8.9, "high"),
            (7.0, "high"),
            (6.9, "medium"),
            (4.0, "medium"),
            (3.9, "low"),
            (0.1, "low"),
            (0.0, "low"),
        ],
    )
    def test_bands_are_inclusive_at_the_lower_bound(self, score: float, expected: str):
        # FIRST publishes the bands as inclusive lower bounds, and a 9.0 is a
        # critical. Reading this boundary the other way would quietly reprice
        # every 9.0 in the estate one band down.
        assert severity_band(score, SETTINGS) == expected

    def test_an_unscored_cve_takes_the_lowest_band(self):
        # `CVERecord.base_score` returns 0.0 when NVD published no v3.1
        # metrics, and that is a "we do not know" rather than a "harmless".
        # The band is the bottom one so it cannot inflate a loss estimate;
        # the fact that it is unscored is reported elsewhere.
        assert severity_band(0.0, SETTINGS) == "low"

    def test_a_band_with_no_configured_downtime_is_refused(self):
        settings = Settings(
            cvss_severity_bands={"apocalyptic": 9.0, "low": 0.0},
            downtime_hours_by_severity={"low": 0.5},
        )
        with pytest.raises(UnknownSeverityBandError, match="apocalyptic"):
            downtime_hours(9.8, settings)


class TestDowntimeHours:
    @pytest.mark.parametrize(("score", "hours"), [(9.8, 8.0), (7.5, 4.0), (5.0, 2.0), (2.0, 0.5)])
    def test_reads_the_configured_hours_for_the_band(self, score: float, hours: float):
        assert downtime_hours(score, SETTINGS) == hours

    def test_downtime_is_incident_duration_not_remediation_effort(self):
        # A one-hour patch can still cost eight hours of outage once somebody
        # has used the flaw. The two figures are independent by construction,
        # and this test exists so that a later refactor cannot quietly make
        # one derive from the other.
        assert downtime_hours(9.8, SETTINGS) == 8.0
        effort = make_effort(base_hours=1.0)
        assert effort.total_hours == 1.0


# ---------------------------------------------------------------------------
# data exposure
# ---------------------------------------------------------------------------


class TestDataExposureCost:
    def test_an_unregulated_host_costs_nothing_here(self):
        asset = make_asset(business_tier="critical", compliance_scopes=())
        assert data_exposure_cost(asset, SETTINGS) == 0.0

    def test_prices_a_pci_host_by_tier_record_assumption(self):
        asset = make_asset(business_tier="critical", compliance_scopes=("pci",))
        expected = (
            SETTINGS.breach_cost_per_record_usd["pci"]
            * (SETTINGS.records_at_risk_by_business_tier["critical"])
        )
        assert data_exposure_cost(asset, SETTINGS) == expected

    def test_overlapping_regimes_take_the_most_expensive_not_the_sum(self):
        # A record disclosed once is disclosed once. Summing the regimes would
        # charge the business twice for a single breach, which is the first
        # thing anybody checking this model would catch.
        asset = make_asset(business_tier="critical", compliance_scopes=("pci", "hipaa"))
        both = data_exposure_cost(asset, SETTINGS)
        hipaa_only = data_exposure_cost(
            make_asset(business_tier="critical", compliance_scopes=("hipaa",)), SETTINGS
        )
        pci_only = data_exposure_cost(
            make_asset(business_tier="critical", compliance_scopes=("pci",)), SETTINGS
        )
        assert both == max(hipaa_only, pci_only)
        assert both < hipaa_only + pci_only

    def test_sox_carries_no_per_record_cost(self):
        # Sarbanes-Oxley governs the integrity of financial reporting, not the
        # disclosure of personal data. Pricing it per record would be a
        # category error; its pressure is the compliance multiplier in the
        # risk ranking instead.
        asset = make_asset(business_tier="critical", compliance_scopes=("sox",))
        assert data_exposure_cost(asset, SETTINGS) == 0.0
        assert "sox" not in SETTINGS.breach_cost_per_record_usd

    def test_a_scope_with_no_configured_cost_does_not_erase_one_that_has(self):
        asset = make_asset(business_tier="standard", compliance_scopes=("sox", "pci"))
        expected = (
            SETTINGS.breach_cost_per_record_usd["pci"]
            * (SETTINGS.records_at_risk_by_business_tier["standard"])
        )
        assert data_exposure_cost(asset, SETTINGS) == expected

    def test_an_unconfigured_business_tier_is_refused_rather_than_defaulted(self):
        settings = Settings(records_at_risk_by_business_tier={"standard": 1_000.0})
        asset = make_asset(business_tier="critical", compliance_scopes=("pci",))
        with pytest.raises(KeyError, match="critical"):
            data_exposure_cost(asset, settings)


class TestLossReductionFraction:
    @pytest.mark.parametrize("remediation_type", list(RemediationType))
    def test_every_remediation_type_is_configured(self, remediation_type: RemediationType):
        fraction = loss_reduction_fraction(remediation_type, SETTINGS)
        assert 0.0 < fraction <= 1.0

    def test_a_compensating_control_removes_less_than_a_patch(self):
        patch = loss_reduction_fraction(RemediationType.PATCH_AVAILABLE, SETTINGS)
        none_available = loss_reduction_fraction(RemediationType.NO_FIX_AVAILABLE, SETTINGS)
        assert none_available < patch

    def test_an_unconfigured_type_is_refused(self):
        settings = Settings(remediation_loss_reduction={"patch_available": 1.0})
        with pytest.raises(UnknownRemediationTypeError, match="config_change"):
            loss_reduction_fraction(RemediationType.CONFIG_CHANGE, settings)


# ---------------------------------------------------------------------------
# the estimate
# ---------------------------------------------------------------------------


class TestEstimateLoss:
    def test_composes_the_model_as_documented(self):
        finding = make_finding(
            base_score=9.8,
            epss=0.5,
            exposure="internet",
            business_tier="critical",
            compliance_scopes=(),
            revenue=1_000.0,
        )
        estimate = estimate_loss(finding, make_effort(base_hours=4.0), SETTINGS)

        # 8 hours down at $1,000/hour, no regulated scope.
        assert estimate.downtime_hours == 8.0
        assert estimate.downtime_cost_usd == 8_000.0
        assert estimate.data_exposure_cost_usd == 0.0
        assert estimate.impact_usd == 8_000.0

        # EPSS publishes 0.5 over thirty days. Annualised over 365/30 windows
        # that is 1 - 0.5 ** 12.1667, near certainty — which is the point of
        # the conversion: a coin-flip every month is not a coin-flip a year.
        assert estimate.window_exploitation_probability == 0.5
        annual = 1.0 - 0.5 ** (365.0 / 30.0)
        assert estimate.exploitation_probability == pytest.approx(annual)

        # annual exploitation x 1.0 network reachability x $8,000.
        assert estimate.expected_annual_loss_usd == pytest.approx(annual * 8_000.0)
        # A patch removes 95% of it, over four engineer-hours.
        assert estimate.loss_removed_usd == pytest.approx(annual * 8_000.0 * 0.95)
        assert estimate.risk_reduction_per_engineer_hour == pytest.approx(
            annual * 8_000.0 * 0.95 / 4.0
        )

    def test_code_that_does_not_ship_prices_at_the_development_ceiling(self):
        # Imported, but only by tests, and grouped for development: priced at
        # the ceiling rather than at IMPORTED's 0.9, with the flag beside the
        # verdict so that `imported` at 0.1 is a figure a reader can follow.
        assessment = ReachabilityAssessment(
            repository="acme-reporting",
            package="py",
            ecosystem="pypi",
            verdict=ReachabilityVerdict.IMPORTED,
            evidence=(ReachabilityEvidence(path="tests/test_render.py", line=3, excerpt="x"),),
            development_scope_evidence=(
                ReachabilityEvidence(path="pyproject.toml", line=14, excerpt="y"),
            ),
            development_only=True,
        )
        finding = replace(
            make_finding(base_score=9.8, epss=0.5, revenue=1_000.0),
            code_reachability=assessment,
        )
        estimate = estimate_loss(finding, make_effort(), SETTINGS)
        shipped = estimate_loss(
            finding,
            make_effort(),
            SETTINGS,
            code_reachability_verdict=ReachabilityVerdict.IMPORTED,
        )

        assert estimate.code_reachability == SETTINGS.development_scope_code_reachability_ceiling
        assert estimate.code_reachability_verdict == "imported"
        assert estimate.code_reachability_development_only is True
        assert estimate.expected_annual_loss_usd == pytest.approx(
            shipped.expected_annual_loss_usd
            * SETTINGS.development_scope_code_reachability_ceiling
            / shipped.code_reachability
        )

    def test_a_verdict_override_prices_the_verdict_alone(self):
        # The override asks what the pair would cost at that reading. The
        # assessment's grouping belongs to the reading being replaced.
        assessment = ReachabilityAssessment(
            repository="acme-reporting",
            package="py",
            ecosystem="pypi",
            verdict=ReachabilityVerdict.DECLARED,
            evidence=(ReachabilityEvidence(path="poetry.lock", line=14, excerpt="x"),),
            development_scope_evidence=(
                ReachabilityEvidence(path="pyproject.toml", line=14, excerpt="y"),
            ),
            development_only=True,
        )
        finding = replace(make_finding(revenue=1_000.0), code_reachability=assessment)
        unassessed = estimate_loss(
            finding,
            make_effort(),
            SETTINGS,
            code_reachability_verdict=ReachabilityVerdict.UNDETERMINED,
        )
        assert unassessed.code_reachability == 1.0
        assert unassessed.code_reachability_development_only is False

    def test_an_uncosted_host_is_not_a_free_host(self):
        # `None` means nobody has attributed a revenue figure. The dollar
        # contribution is zero because there is nothing to multiply, and
        # `revenue_attributed` is what lets the brief say which of the two
        # zeros this is rather than implying the host does not matter.
        finding = make_finding(base_score=9.8, epss=0.9, revenue=None)
        estimate = estimate_loss(finding, make_effort(), SETTINGS)
        assert estimate.revenue_dependency_usd_per_hour is None
        assert estimate.revenue_attributed is False
        assert estimate.downtime_cost_usd == 0.0

    def test_a_host_costed_at_zero_is_a_different_statement(self):
        # Somebody looked and said this host carries no revenue. That is a
        # measurement, and it reads differently in a brief from an absence.
        finding = make_finding(base_score=9.8, epss=0.9, revenue=0.0)
        estimate = estimate_loss(finding, make_effort(), SETTINGS)
        assert estimate.revenue_dependency_usd_per_hour == 0.0
        assert estimate.revenue_attributed is True
        assert estimate.downtime_cost_usd == 0.0

    def test_a_regulated_host_with_no_revenue_still_carries_loss(self):
        # The two impact terms are independent. A host nobody has costed can
        # still hold records whose disclosure is expensive, and a model that
        # zeroed the whole impact on a missing revenue figure would rank it
        # last.
        finding = make_finding(
            base_score=9.8,
            epss=0.5,
            exposure="internet",
            business_tier="critical",
            compliance_scopes=("hipaa",),
            revenue=None,
        )
        estimate = estimate_loss(finding, make_effort(), SETTINGS)
        assert estimate.downtime_cost_usd == 0.0
        assert estimate.data_exposure_cost_usd > 0.0
        assert estimate.expected_annual_loss_usd > 0.0

    def test_air_gapping_crushes_the_loss_without_zeroing_it(self):
        kwargs = {
            "base_score": 9.8,
            "epss": 0.797,
            "business_tier": "important",
            "revenue": 7_200.0,
        }
        internet = estimate_loss(
            make_finding(exposure="internet", **kwargs), make_effort(), SETTINGS
        )
        airgapped = estimate_loss(
            make_finding(exposure="airgapped", **kwargs), make_effort(), SETTINGS
        )
        assert airgapped.expected_annual_loss_usd < internet.expected_annual_loss_usd / 50
        # Deliberately not zero: a multiplier of zero would claim a certainty
        # the model has not earned, and Stuxnet crossed an air gap.
        assert airgapped.expected_annual_loss_usd > 0.0

    def test_kev_membership_floors_the_exploitation_probability(self):
        quiet = estimate_loss(
            make_finding(epss=0.01, in_kev=False, revenue=1_000.0), make_effort(), SETTINGS
        )
        observed = estimate_loss(
            make_finding(epss=0.01, in_kev=True, revenue=1_000.0), make_effort(), SETTINGS
        )
        # The floor applies to the published thirty-day figure, before the
        # annual conversion. Both figures are kept so the arithmetic can be
        # followed from what FIRST published to what multiplied.
        assert observed.window_exploitation_probability == (
            SETTINGS.kev_exploitation_probability_floor
        )
        assert quiet.window_exploitation_probability == 0.01
        assert observed.exploitation_probability > quiet.exploitation_probability

    def test_the_effort_floor_guards_the_divisor(self):
        # No configured remediation costs zero hours, and the guard is here
        # anyway. An infinite ratio sorts to the top of the ranking by
        # arithmetic accident, which is the one way a divide-by-zero must
        # never be resolved.
        finding = make_finding(base_score=9.8, epss=0.9, revenue=1_000.0)
        estimate = estimate_loss(
            finding, make_effort(base_hours=0.0, coordination_hours=0.0), SETTINGS
        )
        assert estimate.effort_hours == 0.0
        assert estimate.risk_reduction_per_engineer_hour == pytest.approx(
            estimate.loss_removed_usd / SETTINGS.minimum_effort_hours
        )

    def test_reported_effort_is_the_real_figure_not_the_floored_one(self):
        # The floor exists for the division and nowhere else. A brief that
        # reported 0.25 hours for work estimated at zero would be inventing
        # an estimate to protect an arithmetic guard.
        finding = make_finding(revenue=1_000.0)
        estimate = estimate_loss(finding, make_effort(base_hours=0.0), SETTINGS)
        assert estimate.effort_hours == 0.0


class TestEffortDrivesTheRanking:
    """The milestone's central claim, as an assertion.

    Two items with identical risk and identical loss rank differently when one
    of them takes longer. Composite risk cannot express this, which is the
    whole reason the ratio exists.
    """

    def test_cheaper_work_of_equal_value_ranks_higher(self):
        finding = make_finding(base_score=9.8, epss=0.9, revenue=10_000.0)
        cheap = estimate_loss(finding, make_effort(base_hours=2.0), SETTINGS)
        dear = estimate_loss(finding, make_effort(base_hours=9.0), SETTINGS)

        assert cheap.expected_annual_loss_usd == dear.expected_annual_loss_usd
        assert cheap.risk_reduction_per_engineer_hour > dear.risk_reduction_per_engineer_hour
        assert sorted([dear, cheap], key=lambda e: e.sort_key)[0] is cheap

    def test_changing_effort_alone_moves_an_item_past_another(self):
        # The acceptance criterion, verbatim: changing `effort_hours` on one
        # item provably moves it.
        big = make_finding(cve_id="CVE-2025-20333", base_score=9.8, epss=0.9, revenue=20_000.0)
        small = make_finding(cve_id="CVE-2021-44228", base_score=9.8, epss=0.9, revenue=8_000.0)

        before = sorted(
            [
                estimate_loss(big, make_effort(base_hours=2.0), SETTINGS),
                estimate_loss(small, make_effort(base_hours=2.0), SETTINGS),
            ],
            key=lambda e: e.sort_key,
        )
        assert before[0].cve_id == "CVE-2025-20333"

        after = sorted(
            [
                estimate_loss(big, make_effort(base_hours=40.0), SETTINGS),
                estimate_loss(small, make_effort(base_hours=2.0), SETTINGS),
            ],
            key=lambda e: e.sort_key,
        )
        assert after[0].cve_id == "CVE-2021-44228"

    def test_the_tie_break_is_stable_and_documented(self):
        one = estimate_loss(
            make_finding(cve_id="CVE-2021-44228", base_score=9.8, epss=0.9, revenue=1_000.0),
            make_effort(),
            SETTINGS,
        )
        two = estimate_loss(
            make_finding(cve_id="CVE-2020-1472", base_score=9.8, epss=0.9, revenue=1_000.0),
            make_effort(),
            SETTINGS,
        )
        assert one.risk_reduction_per_engineer_hour == two.risk_reduction_per_engineer_hour
        assert sorted([one, two], key=lambda e: e.sort_key)[0].cve_id == "CVE-2020-1472"


class TestMonotonicity:
    """Properties over the whole input space, not three hand-picked examples.

    These are the same invariants the composite risk carries, restated in
    dollars. They hold structurally — every factor is non-negative and monotone
    in its input — so a property test is the honest way to assert them.
    """

    @given(
        epss=st.floats(min_value=0.0, max_value=1.0),
        revenue=st.floats(min_value=0.0, max_value=250_000.0),
        base_score=st.floats(min_value=0.1, max_value=10.0),
    )
    @hypothesis_settings(max_examples=150, deadline=None)
    def test_raising_exposure_never_lowers_the_expected_loss(
        self, epss: float, revenue: float, base_score: float
    ):
        losses = [
            estimate_loss(
                make_finding(exposure=tier, epss=epss, revenue=revenue, base_score=base_score),
                make_effort(),
                SETTINGS,
            ).expected_annual_loss_usd
            for tier in ("airgapped", "internal", "dmz", "internet")
        ]
        assert losses == sorted(losses)

    @given(
        epss=st.floats(min_value=0.0, max_value=1.0),
        revenue=st.floats(min_value=0.0, max_value=250_000.0),
    )
    @hypothesis_settings(max_examples=150, deadline=None)
    def test_kev_membership_never_lowers_the_expected_loss(self, epss: float, revenue: float):
        quiet = estimate_loss(
            make_finding(epss=epss, in_kev=False, revenue=revenue), make_effort(), SETTINGS
        )
        observed = estimate_loss(
            make_finding(epss=epss, in_kev=True, revenue=revenue), make_effort(), SETTINGS
        )
        assert observed.expected_annual_loss_usd >= quiet.expected_annual_loss_usd

    @given(
        hours=st.floats(min_value=0.25, max_value=200.0),
        extra=st.floats(min_value=0.0, max_value=200.0),
    )
    @hypothesis_settings(max_examples=150, deadline=None)
    def test_more_effort_never_raises_the_ratio(self, hours: float, extra: float):
        finding = make_finding(base_score=9.8, epss=0.9, revenue=10_000.0)
        cheaper = estimate_loss(finding, make_effort(base_hours=hours), SETTINGS)
        dearer = estimate_loss(finding, make_effort(base_hours=hours + extra), SETTINGS)
        assert dearer.risk_reduction_per_engineer_hour <= (
            cheaper.risk_reduction_per_engineer_hour + 1e-9
        )

    @given(
        epss=st.floats(min_value=0.0, max_value=1.0),
        revenue=st.floats(min_value=0.0, max_value=250_000.0),
        base_score=st.floats(min_value=0.0, max_value=10.0),
        tier=st.sampled_from(BUSINESS_TIERS),
        exposure=st.sampled_from(EXPOSURE_TIERS),
    )
    @hypothesis_settings(max_examples=200, deadline=None)
    def test_no_input_produces_a_negative_loss(
        self,
        epss: float,
        revenue: float,
        base_score: float,
        tier: BusinessTier,
        exposure: ExposureTier,
    ):
        estimate = estimate_loss(
            make_finding(
                epss=epss,
                revenue=revenue,
                base_score=base_score,
                business_tier=tier,
                exposure=exposure,
                compliance_scopes=("pci",),
            ),
            make_effort(),
            SETTINGS,
        )
        assert estimate.expected_annual_loss_usd >= 0.0
        assert estimate.loss_removed_usd >= 0.0
        assert estimate.risk_reduction_per_engineer_hour >= 0.0


class TestAnnualise:
    """The conversion that makes the words "expected annual loss" true.

    EPSS forecasts over thirty days. Multiplying that by an impact and calling
    the result annual would be a mislabelling rather than a rounding error, and
    the whole credibility of the dollar figures rests on not doing it.
    """

    def test_a_thirty_day_probability_becomes_a_larger_annual_one(self):
        assert annualise(0.1, SETTINGS) > 0.1

    def test_the_conversion_matches_the_documented_formula(self):
        assert annualise(0.1, SETTINGS) == pytest.approx(1.0 - 0.9 ** (365.0 / 30.0))

    @pytest.mark.parametrize("probability", [0.0, 1.0])
    def test_the_endpoints_are_fixed(self, probability: float):
        # Something certain over thirty days is certain over a year, and
        # something impossible stays impossible. Both are boundary cases the
        # power form would otherwise have to be trusted on.
        assert annualise(probability, SETTINGS) == probability

    def test_a_negative_probability_cannot_produce_a_negative_loss(self):
        assert annualise(-0.5, SETTINGS) == 0.0

    @given(probability=st.floats(min_value=0.0, max_value=1.0))
    @hypothesis_settings(max_examples=200, deadline=None)
    def test_the_conversion_never_decreases_a_probability(self, probability: float):
        # Monotone and non-decreasing is what lets this run underneath the
        # ranking without reordering anything. If this property broke, every
        # invariant above it would break silently.
        assert annualise(probability, SETTINGS) >= probability - 1e-12

    @given(
        low=st.floats(min_value=0.0, max_value=1.0),
        high=st.floats(min_value=0.0, max_value=1.0),
    )
    @hypothesis_settings(max_examples=200, deadline=None)
    def test_the_conversion_preserves_order(self, low: float, high: float):
        if low > high:
            low, high = high, low
        assert annualise(low, SETTINGS) <= annualise(high, SETTINGS) + 1e-12

    def test_a_wider_window_yields_a_lower_annual_probability(self):
        monthly = Settings(epss_forecast_window_days=30.0)
        yearly = Settings(epss_forecast_window_days=365.0)
        assert annualise(0.2, yearly) < annualise(0.2, monthly)
        # A window of a whole year needs no conversion at all.
        assert annualise(0.2, yearly) == pytest.approx(0.2)


class TestPortfolioLoss:
    """The headline figure, and the double-count it exists to prevent."""

    def _estimate(self, cve_id: str, hostname: str, *, revenue: float | None = 10_000.0):
        return estimate_loss(
            make_finding(
                cve_id=cve_id,
                hostname=hostname,
                base_score=9.8,
                epss=0.5,
                exposure="internet",
                revenue=revenue,
            ),
            make_effort(base_hours=2.0),
            SETTINGS,
        )

    def test_an_empty_portfolio_is_zero_rather_than_an_error(self):
        total = portfolio_loss([], SETTINGS)
        assert total.expected_annual_loss_usd == 0.0
        assert total.host_count == 0

    def test_four_vulnerabilities_on_one_host_do_not_cost_four_hosts(self):
        # The error this class exists to prevent. The estate can lose the
        # firewall once; pricing it four times inflates the headline by
        # however many CVEs happen to share a host.
        one = self._estimate("CVE-2021-44228", "acme-edge-fw-01")
        four = [
            self._estimate(cve, "acme-edge-fw-01")
            for cve in ("CVE-2021-44228", "CVE-2023-20269", "CVE-2024-20353", "CVE-2025-20333")
        ]
        total = portfolio_loss(four, SETTINGS)

        assert total.host_count == 1
        assert total.pair_count == 4
        assert total.expected_annual_loss_usd < 4 * one.expected_annual_loss_usd
        # Bounded by the impact of losing that host outright.
        assert total.expected_annual_loss_usd <= one.impact_usd

    def test_two_different_hosts_really_are_two_losses(self):
        pair = [
            self._estimate("CVE-2021-44228", "acme-edge-fw-01"),
            self._estimate("CVE-2021-44228", "acme-pay-api-01"),
        ]
        total = portfolio_loss(pair, SETTINGS)
        assert total.host_count == 2
        assert total.expected_annual_loss_usd > pair[0].expected_annual_loss_usd

    def test_effort_hours_are_summed_because_hours_really_are_additive(self):
        four = [
            self._estimate(cve, "acme-edge-fw-01")
            for cve in ("CVE-2021-44228", "CVE-2023-20269", "CVE-2024-20353", "CVE-2025-20333")
        ]
        assert portfolio_loss(four, SETTINGS).effort_hours == pytest.approx(8.0)

    def test_removing_loss_never_exceeds_the_loss_there_was(self):
        four = [
            self._estimate(cve, "acme-edge-fw-01")
            for cve in ("CVE-2021-44228", "CVE-2023-20269", "CVE-2024-20353", "CVE-2025-20333")
        ]
        total = portfolio_loss(four, SETTINGS)
        assert 0.0 <= total.loss_removed_usd <= total.expected_annual_loss_usd

    def test_uncosted_hosts_are_named_so_the_total_reads_as_a_floor(self):
        mixed = [
            self._estimate("CVE-2021-44228", "acme-edge-fw-01", revenue=10_000.0),
            self._estimate("CVE-2023-20269", "acme-dark-host-01", revenue=None),
        ]
        total = portfolio_loss(mixed, SETTINGS)
        assert total.uncosted_hostnames == ("acme-dark-host-01",)

    def test_the_portfolio_ratio_is_not_the_sum_of_the_item_ratios(self):
        # A sanity check on the whole design: the headline and the ordering
        # answer different questions, and a reader who added the per-item
        # ratios would get a different and wrong number.
        four = [
            self._estimate(cve, "acme-edge-fw-01")
            for cve in ("CVE-2021-44228", "CVE-2023-20269", "CVE-2024-20353", "CVE-2025-20333")
        ]
        total = portfolio_loss(four, SETTINGS)
        naive = sum(e.risk_reduction_per_engineer_hour for e in four)
        assert total.risk_reduction_per_engineer_hour < naive
