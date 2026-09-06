"""The composite risk score, and the total order it induces.

    risk = normalised_cvss
         x exploitation_probability
         x network_reachability
         x business_weight
         x compliance_multiplier
         x scale

Multiplicative, and that is a deliberate choice rather than a convenience.

An additive or weighted-sum model lets a large severity compensate for a
network reachability of nearly zero, which is precisely the reasoning error
air-gapped case exists to catch. A product cannot: if a factor is small, the
result is small, no matter how big the others are. That is the actual shape of
the risk — every one of these conditions has to hold for a real incident, so
they multiply.

Two properties follow structurally rather than by patching, and both are
asserted as invariants in the test suite:

* raising exposure never lowers risk;
* KEV membership never lowers risk.

Neither is a special case in the code. They are true because every factor is
non-negative and monotone in its input, which is a much stronger guarantee than
a test on three hand-picked examples.

The score is an **ordering heuristic**. It is not a probability, not a
percentage, and not an estimate of loss. Its only job is to put the right row
first.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from bulwark.config import Settings, get_settings
from bulwark.correlate.match import CorrelatedFinding
from bulwark.inventory.schema import BusinessTier, ExposureTier
from bulwark.observability.tracing import SpanKind, span
from bulwark.scoring.exposure import network_reachability_multiplier


class UnknownBusinessTierError(KeyError):
    """No weight is configured for a business tier."""


def business_tier_weight(tier: BusinessTier, settings: Settings | None = None) -> float:
    """Return the configured weight for a business tier.

    Raises:
        UnknownBusinessTierError: if the tier has no configured weight. Not
            defaulted, for the same reason exposure is not: a silent fallback
            changes rankings invisibly.
    """
    resolved = settings or get_settings()
    try:
        return resolved.business_tier_weights[tier]
    except KeyError as exc:
        msg = (
            f"no weight configured for business tier {tier!r}; "
            f"known tiers are {sorted(resolved.business_tier_weights)}"
        )
        raise UnknownBusinessTierError(msg) from exc


def exploitation_probability(
    epss_probability: float,
    *,
    in_kev: bool,
    settings: Settings | None = None,
) -> float:
    """Combine the EPSS forecast with observed exploitation.

    EPSS models the likelihood of exploitation activity in the next 30 days.
    CISA's KEV catalogue records that exploitation has already been observed.
    When the two disagree, the observation wins: KEV membership raises the
    probability to a floor rather than replacing the forecast, so a CVE that
    EPSS also scores highly keeps its higher number.

    The floor never lowers the value, which is what makes "KEV membership never
    lowers risk" true by construction rather than by test.
    """
    resolved = settings or get_settings()
    if in_kev:
        return max(epss_probability, resolved.kev_exploitation_probability_floor)
    return epss_probability


@dataclass(frozen=True)
class RiskBreakdown:
    """A composite score together with every factor that produced it.

    Returned instead of a bare float because the second priority of this
    project is traceability. A row in the output that says "83.1" and nothing
    else is unauditable; a row that shows 6.1 severity, 0.94 exploitation,
    internet network reachability and a critical revenue-bearing host is an
    somebody can check and disagree with.
    """

    cve_id: str
    hostname: str

    cvss_base_score: float
    normalised_cvss: float

    epss_probability: float
    in_kev: bool
    exploitation_probability: float

    exposure: ExposureTier
    network_reachability: float

    business_tier: BusinessTier
    business_weight: float
    regulated: bool
    compliance_multiplier: float

    composite: float

    @property
    def sort_key(self) -> tuple[float, str, str]:
        """Total, deterministic ordering: score descending, then identifiers.

        The tie-break is documented and stable rather than incidental. Two
        findings with identical scores must come out in the same order on every
        machine and every run, or a reproducible evaluation is impossible.
        """
        return -self.composite, self.cve_id, self.hostname


def assess(finding: CorrelatedFinding, settings: Settings | None = None) -> RiskBreakdown:
    """Score one CVE-to-asset pair.

    Pure: the same finding and the same settings always produce the same
    result, on any machine, in any order, with no I/O and no model involved.
    """
    resolved = settings or get_settings()
    asset = finding.asset

    normalised_cvss = finding.cve.base_score / resolved.cvss_max_base_score
    probability = exploitation_probability(
        finding.epss_probability,
        in_kev=finding.in_kev,
        settings=resolved,
    )
    network_reachability = network_reachability_multiplier(asset.exposure, resolved)
    weight = business_tier_weight(asset.business_tier, resolved)
    compliance = resolved.compliance_scope_multiplier if asset.is_regulated else 1.0

    composite = (
        normalised_cvss
        * probability
        * network_reachability
        * weight
        * compliance
        * resolved.risk_score_scale
    )

    return RiskBreakdown(
        cve_id=finding.cve.cve_id,
        hostname=asset.hostname,
        cvss_base_score=finding.cve.base_score,
        normalised_cvss=normalised_cvss,
        epss_probability=finding.epss_probability,
        in_kev=finding.in_kev,
        exploitation_probability=probability,
        exposure=asset.exposure,
        network_reachability=network_reachability,
        business_tier=asset.business_tier,
        business_weight=weight,
        regulated=asset.is_regulated,
        compliance_multiplier=compliance,
        composite=composite,
    )


def rank(
    findings: Sequence[CorrelatedFinding],
    settings: Settings | None = None,
) -> list[tuple[CorrelatedFinding, RiskBreakdown]]:
    """Score every finding and return them in priority order.

    Every finding is scored. Nothing is sampled, truncated, or discarded for
    being unlikely to matter — deciding what matters is the entire job, and
    doing it before the scoring runs would be assuming the answer.

    One span covers the whole ranking rather than one per finding, and that is
    a considered exception recorded in ``docs/evaluation.md`` rather than an
    oversight. A run over the committed inventory scores ~1,800 findings;
    1,800 sibling spans of pure arithmetic would bury the handful of model and
    tool spans a person opens a trace to read. What a per-item span buys
    elsewhere is attributability when something fails, and this path is
    deterministic, total, and gated at 100% coverage — it has no failure to
    attribute. The counts recorded below are what keep the "nothing was
    sampled" claim checkable from the trace itself.
    """
    with span("scoring.rank", kind=SpanKind.SCORING) as scoring:
        scored = [(finding, assess(finding, settings)) for finding in findings]
        scored.sort(key=lambda pair: pair[1].sort_key)

        scoring.annotate(
            findings_in=len(findings),
            findings_scored=len(scored),
            top=[pair[0].cve.cve_id for pair in scored[:3]],
        )
        return scored
