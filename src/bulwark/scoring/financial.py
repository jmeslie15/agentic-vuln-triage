"""Expected annual loss, and the ratio that allocates a week of engineer time.

    expected_annual_loss = P(exploit over a year)
                         x P(attacker reaches the host)
                         x P(the vulnerable code runs here)
                         x impact_usd

    impact_usd = downtime_hours x revenue_dependency_usd_per_hour
               + data_exposure_cost

    risk_reduction_per_engineer_hour = loss_removed / effort_hours

The last line is the one that changes what the system does. Composite risk
answers "which of these is worst"; this answers "where does the next hour go",
and those are different questions with different answers. A nine-hour firewall
upgrade that removes more loss than a two-hour dependency bump can still be the
wrong thing to do first, and a ranking by risk alone cannot say so.

**Every number here is an estimate and the module is arranged to keep that
visible.** :class:`LossEstimate` returns each factor beside the total rather
than a single figure, for the same reason :class:`~bulwark.scoring.risk.
RiskBreakdown` does: a dollar amount with no visible derivation is a number
nobody can argue with, and a number nobody can argue with is worse than no
number at all when it is wrong.

**It is an ordering heuristic, not an actuarial estimate.** It is built to put
the right work first, not to predict a loss, and ``docs/business-model.md``
says so at length along with the source for every constant. The distinction is
not modesty — overclaiming a dollar figure would undercut the parts of this
system that are actually defensible.

Three inputs are borrowed rather than redefined. ``P(exploit)`` is
:func:`~bulwark.scoring.risk.exploitation_probability`, the same EPSS-floored-by-KEV
figure the composite risk uses; the host term is
:func:`~bulwark.scoring.exposure.network_reachability_multiplier`; and the code term is
:func:`~bulwark.scoring.exposure.code_reachability_multiplier`. Declaring any of
them again here would let the money model and the risk ranking drift apart while
both looked correct.

The two reachability terms are separate factors and are never combined into
one. They answer different questions — can an attacker reach the machine, and
does the flawed code run on it — and a single blended figure would be a number
nobody could take apart, which is the thing this module exists not to produce.
An item with no repository evidence takes ``UNDETERMINED`` at a multiplier of
1.0, so an inventory carrying no repositories prices exactly as it did before
any of this existed.

**The one conversion that is not borrowed is the important one.** EPSS forecasts
over thirty days and this model is annual, so the probability is annualised
before it is multiplied by anything — see :func:`annualise`. Skipping that step
costs nothing arithmetically and would put a thirty-day expectation under a
heading reading "expected annual loss", which is a false label rather than an
imprecise one. The composite risk does not need the conversion because it is an
ordering heuristic over a monotone transform; a dollar figure with a time unit
in its name does.

Pure, total, and deterministic: no I/O, no clock, no model, no randomness. The
same finding and the same settings produce the same dollars on every machine.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from bulwark.config import Settings, get_settings
from bulwark.correlate.match import CorrelatedFinding
from bulwark.inventory.schema import Asset, BusinessTier
from bulwark.reachability.verdict import ReachabilityVerdict
from bulwark.scoring.effort import EffortEstimate, RemediationType
from bulwark.scoring.exposure import (
    assessed_code_reachability_multiplier,
    code_reachability_multiplier,
    network_reachability_multiplier,
)
from bulwark.scoring.risk import exploitation_probability

#: Days in a year, for the EPSS window conversion. Named rather than written
#: as ``365`` inside the arithmetic, because a bare number there reads as a
#: magic constant and this one has a meaning worth stating.
_DAYS_PER_YEAR = 365.0


class UnknownSeverityBandError(KeyError):
    """A severity band has no configured downtime figure.

    Raised rather than defaulted, exactly as the exposure and business-tier
    lookups are. A silent fallback would price an unconfigured band at some
    arbitrary number of hours and quietly change every ranking containing it.
    """


class UnknownRemediationTypeError(KeyError):
    """A remediation type has no configured loss-reduction fraction."""


def severity_band(cvss_base_score: float, settings: Settings | None = None) -> str:
    """Return the CVSS v3.1 severity band a base score falls in.

    Bands are read from configuration rather than written as comparisons, so
    that the boundaries and the downtime hours keyed against them cannot drift
    apart. Scores above the highest lower bound take the highest band; a score
    below every bound takes the lowest, which is what a 0.0 deserves.
    """
    resolved = settings or get_settings()
    bands = sorted(resolved.cvss_severity_bands.items(), key=lambda item: -item[1])
    for name, lower_bound in bands:
        if cvss_base_score >= lower_bound:
            return name
    return bands[-1][0]


def downtime_hours(cvss_base_score: float, settings: Settings | None = None) -> float:
    """Hours of outage to expect if this vulnerability is exploited.

    Incident duration, not remediation effort. The two are independent and
    conflating them is a real modelling error: a flaw that takes fifteen
    minutes to patch can still cost a day of outage once someone has used it.

    Raises:
        UnknownSeverityBandError: if the band has no configured figure.
    """
    resolved = settings or get_settings()
    band = severity_band(cvss_base_score, resolved)
    try:
        return resolved.downtime_hours_by_severity[band]
    except KeyError as exc:
        msg = (
            f"no downtime figure configured for severity band {band!r}; "
            f"known bands are {sorted(resolved.downtime_hours_by_severity)}"
        )
        raise UnknownSeverityBandError(msg) from exc


def data_exposure_cost(asset: Asset, settings: Settings | None = None) -> float:
    """What disclosing this host's records would cost, across its regimes.

    Zero for a host in no regulated scope. That is a statement about what this
    model can see rather than a claim that unregulated data is free: the
    inventory records compliance scope and does not record data volume, so a
    host outside every regime has nothing here the model can price.

    Where a host sits in several regimes the most expensive one governs, and
    the costs are not added. A record disclosed once is disclosed once —
    summing PCI and HIPAA would charge the business twice for a single
    breach, which is the kind of arithmetic that makes a model indefensible
    the first time somebody checks it.

    Scopes with no configured per-record cost contribute nothing and are not
    an error: ``sox`` is deliberately absent, because Sarbanes-Oxley governs
    financial reporting rather than personal data.
    """
    resolved = settings or get_settings()
    if not asset.compliance_scopes:
        return 0.0

    records = _records_at_risk(asset.business_tier, resolved)
    costs = [
        resolved.breach_cost_per_record_usd[scope] * records
        for scope in asset.compliance_scopes
        if scope in resolved.breach_cost_per_record_usd
    ]
    return max(costs) if costs else 0.0


def _records_at_risk(tier: BusinessTier, settings: Settings) -> float:
    """Assumed record count for a business tier.

    The weakest input in the model. The inventory does not record data
    volumes, so this stands in for a measurement that does not exist — which
    is why it is a named constant with a warning attached rather than a
    literal inside the arithmetic above.
    """
    try:
        return settings.records_at_risk_by_business_tier[tier]
    except KeyError as exc:
        msg = (
            f"no record-count assumption configured for business tier {tier!r}; "
            f"known tiers are {sorted(settings.records_at_risk_by_business_tier)}"
        )
        raise KeyError(msg) from exc


def annualise(
    probability: float,
    settings: Settings | None = None,
) -> float:
    """Convert an EPSS-window probability into a probability over one year.

    Each forecast window is treated as an independent trial, so the chance of
    at least one exploitation attempt across a year is
    ``1 - (1 - p) ** (365 / window)``.

    Independence is an approximation and a generous one — exploitation
    attempts cluster, so the true annual figure is lower than this. It is
    stated in ``docs/business-model.md`` rather than buried, and it is
    acceptable here for one reason: the transform is **monotone**, so it
    cannot reorder two items relative to each other. It changes what the
    number means, not which item comes first.

    Monotonicity is what keeps every invariant the ranking rests on — raising
    exposure never lowers loss, KEV membership never lowers loss — true after
    the conversion as well as before it.
    """
    resolved = settings or get_settings()
    if probability <= 0.0:
        return 0.0
    if probability >= 1.0:
        return 1.0
    windows_per_year = _DAYS_PER_YEAR / resolved.epss_forecast_window_days
    return float(1.0 - (1.0 - probability) ** windows_per_year)


def loss_reduction_fraction(
    remediation_type: RemediationType,
    settings: Settings | None = None,
) -> float:
    """What fraction of the expected loss this kind of fix actually removes.

    Raises:
        UnknownRemediationTypeError: if the type has no configured fraction.
    """
    resolved = settings or get_settings()
    try:
        return resolved.remediation_loss_reduction[remediation_type.value]
    except KeyError as exc:
        msg = (
            f"no loss-reduction fraction configured for remediation type "
            f"{remediation_type.value!r}; known types are "
            f"{sorted(resolved.remediation_loss_reduction)}"
        )
        raise UnknownRemediationTypeError(msg) from exc


@dataclass(frozen=True)
class LossEstimate:
    """Expected annual loss for one pair, with every factor kept visible.

    Returned instead of a bare float for the same reason
    :class:`~bulwark.scoring.risk.RiskBreakdown` is: a row that says "$41,000"
    and nothing else cannot be checked, and an unbudgeable dollar figure in
    front of a stakeholder is a liability. A row that says 0.94 exploitation,
    1.0 network reachability, eight hours of outage against $62,500 an hour
    $9M record exposure is an argument somebody can take apart.
    """

    cve_id: str
    hostname: str

    #: EPSS floored by KEV, over EPSS's own thirty-day window — the same
    #: figure the composite risk uses.
    window_exploitation_probability: float
    #: The same probability over a year, which is what the loss is expressed
    #: in. Both are kept: the first is the published forecast and the second
    #: is the figure that multiplies, and showing only one of them would make
    #: the arithmetic impossible to follow.
    exploitation_probability: float
    #: The exposure tier's network reachability multiplier: can an attacker
    #: get to this host.
    network_reachability: float
    #: The code reachability multiplier, and the verdict behind it: does the
    #: flawed code run here at all. ``undetermined`` at 1.0 is what a finding
    #: with no repository evidence carries, so nothing is made cheaper by an
    #: absence of analysis.
    code_reachability: float
    code_reachability_verdict: str
    #: Whether the multiplier was lowered because the manifest places the
    #: package in development groups alone and only test code uses it. Carried
    #: beside the verdict because ``imported`` at 0.1 is otherwise a figure no
    #: reader could reconstruct.
    code_reachability_development_only: bool

    #: Outage duration if exploited, and what an hour of it costs. The second
    #: is ``None`` when nobody has attributed a revenue figure to the host,
    #: which is different from zero and is reported rather than assumed away.
    downtime_hours: float
    revenue_dependency_usd_per_hour: float | None
    downtime_cost_usd: float
    data_exposure_cost_usd: float

    #: The two impact terms, and the annualised expectation over them.
    impact_usd: float
    expected_annual_loss_usd: float

    #: What remediation removes: the fraction, and the dollars it stands for.
    remediation_type: str
    loss_reduction_fraction: float
    loss_removed_usd: float

    #: Engineer-hours, and the ratio that ranks the work.
    effort_hours: float
    risk_reduction_per_engineer_hour: float

    @property
    def revenue_attributed(self) -> bool:
        """Whether anybody has put a revenue figure against this host.

        The brief distinguishes "this host costs nothing when it is down"
        from "nobody has said what this host costs", because they license
        completely different decisions.
        """
        return self.revenue_dependency_usd_per_hour is not None

    @property
    def sort_key(self) -> tuple[float, str, str]:
        """Total, deterministic ordering by value per engineer-hour.

        The tie-break is documented and stable rather than incidental, exactly
        as :attr:`~bulwark.scoring.risk.RiskBreakdown.sort_key` is: two items
        with identical ratios must come out in the same order on every machine
        or the evaluation is not reproducible.
        """
        return -self.risk_reduction_per_engineer_hour, self.cve_id, self.hostname


def estimate_loss(
    finding: CorrelatedFinding,
    effort: EffortEstimate,
    settings: Settings | None = None,
    *,
    code_reachability_verdict: ReachabilityVerdict | None = None,
) -> LossEstimate:
    """Price one CVE-to-asset pair, and rate the value of fixing it.

    Args:
        finding: The correlated pair, carrying the CVE, the asset, its EPSS
            probability and its KEV membership.
        effort: The engineer-hours estimated for this remediation, already
            computed by :func:`~bulwark.scoring.effort.estimate_effort`. Passed
            in rather than recomputed, so that the hours in the ranking and
            the hours in the schedule are the same hours.
        settings: Override the process settings, for tests.
        code_reachability_verdict: Override the verdict the finding already
            carries. Normally left unset: the verdict is attached to the
            finding by
            :func:`~bulwark.reachability.annotate.annotate_findings`, so that
            the ranking, the schedule and the brief all price the same pair
            with the same verdict. An unannotated finding is ``UNDETERMINED``
            at a multiplier of 1.0, so an inventory of hosts alone prices
            exactly as it did before code reachability existed. An override
            prices the verdict alone: it asks what the pair would cost at that
            reading, and the assessment's development grouping belongs to the
            reading it replaces.

    Returns:
        The estimate, with every factor beside the total.
    """
    resolved = settings or get_settings()
    asset = finding.asset

    window_probability = exploitation_probability(
        finding.epss_probability,
        in_kev=finding.in_kev,
        settings=resolved,
    )
    probability = annualise(window_probability, resolved)
    network_reachability = network_reachability_multiplier(asset.exposure, resolved)
    if code_reachability_verdict is not None:
        verdict = code_reachability_verdict
        code_reachability = code_reachability_multiplier(verdict, resolved)
        development_only = False
    else:
        verdict = finding.code_reachability_verdict
        code_reachability = assessed_code_reachability_multiplier(
            finding.code_reachability, resolved
        )
        development_only = (
            finding.code_reachability is not None and finding.code_reachability.development_only
        )

    hours_down = downtime_hours(finding.cve.base_score, resolved)
    # A host with no attributed revenue contributes no downtime cost. It is
    # not free — it is unpriced, which `revenue_attributed` keeps visible so
    # the brief can say which of the two it means.
    rate = asset.revenue_dependency_usd_per_hour
    downtime_cost = hours_down * rate if rate is not None else 0.0
    exposure_cost = data_exposure_cost(asset, resolved)

    impact = downtime_cost + exposure_cost
    expected_loss = probability * network_reachability * code_reachability * impact

    fraction = loss_reduction_fraction(effort.remediation_type, resolved)
    removed = expected_loss * fraction

    # Guarded, though no configured remediation costs zero hours. An infinite
    # ratio would sort to the top of the ranking by arithmetic accident, and a
    # ranking must never resolve a divide-by-zero in favour of the item.
    hours = max(effort.total_hours, resolved.minimum_effort_hours)

    return LossEstimate(
        cve_id=finding.cve.cve_id,
        hostname=asset.hostname,
        window_exploitation_probability=window_probability,
        exploitation_probability=probability,
        network_reachability=network_reachability,
        code_reachability=code_reachability,
        code_reachability_verdict=verdict.value,
        code_reachability_development_only=development_only,
        downtime_hours=hours_down,
        revenue_dependency_usd_per_hour=rate,
        downtime_cost_usd=downtime_cost,
        data_exposure_cost_usd=exposure_cost,
        impact_usd=impact,
        expected_annual_loss_usd=expected_loss,
        remediation_type=effort.remediation_type.value,
        loss_reduction_fraction=fraction,
        loss_removed_usd=removed,
        effort_hours=effort.total_hours,
        risk_reduction_per_engineer_hour=removed / hours,
    )


@dataclass(frozen=True)
class PortfolioLoss:
    """What a set of remediations is worth together, without double-counting.

    The headline figure in the brief is a *sum over items*, and a naive sum is
    wrong in a way a reviewer would find immediately. Four vulnerabilities on
    one firewall do not each cost the business the whole firewall: the estate
    can only lose that host once per incident, so adding four per-pair
    estimates prices the same outage four times and inflates the headline by
    however many CVEs happen to share a host.

    This is the correction, and it is the same independence approximation
    :func:`annualise` already makes. Per host, the chance that *at least one*
    of its vulnerabilities is exploited in a year is ``1 - Π(1 - p_i)``, and
    that probability multiplies the host's impact once. Hosts are then summed,
    because losing two different hosts really is two losses.

    Code reachability enters ``p_i`` rather than sitting beside the impact,
    because it is a per-pair quantity: two CVEs on one host can have different
    verdicts, where the network term is a property of the host and is identical
    for all of them.

    The per-item ratio is untouched by any of this. Ordering asks "what is the
    next hour worth", which is a question about one item at a time; the
    headline asks "what does this week buy", which is a question about a set.
    Answering the second with a sum of the first is the error this class
    exists to prevent.
    """

    #: Distinct hosts contributing, and distinct pairs priced.
    host_count: int
    pair_count: int

    #: Expected annual loss across the estate, de-duplicated per host.
    expected_annual_loss_usd: float
    #: The part of it this set of remediations removes.
    loss_removed_usd: float
    #: Engineer-hours to remove it.
    #:
    #: Supplied by the caller rather than summed from ``estimates``, and that
    #: is not a convenience. The estimates are per *host*, and effort is per
    #: *unit of work* — one package upgrade landing on three hosts is one
    #: estimate three times over and one effort figure once. Summing the
    #: estimates' hours would charge that work three times, which is the same
    #: double-count this class exists to prevent, in the other dimension.
    effort_hours: float

    #: Hosts whose loss is understated because nobody has costed them. Carried
    #: so the brief can say the total is a floor rather than a figure.
    uncosted_hostnames: tuple[str, ...] = ()

    @property
    def risk_reduction_per_engineer_hour(self) -> float:
        """What the whole set returns per engineer-hour."""
        return self.loss_removed_usd / self.effort_hours if self.effort_hours else 0.0


def portfolio_loss(
    estimates: Sequence[LossEstimate],
    settings: Settings | None = None,
    *,
    effort_hours: float | None = None,
) -> PortfolioLoss:
    """Aggregate per-pair estimates into one defensible headline figure.

    Args:
        estimates: The per-pair estimates to total. May contain several
            entries for the same host, which is the case this exists to
            handle correctly.
        settings: Override the process settings, for tests.
        effort_hours: Engineer-hours for the whole set. Pass the caller's own
            total whenever the estimates cover a unit of work spanning several
            hosts — the fallback sums the estimates and would then charge one
            piece of work once per host it lands on. The fallback is correct
            only when every estimate is its own unit of work.

    Returns:
        The de-duplicated total, with the hosts nobody has costed named.
    """
    _ = settings or get_settings()
    if not estimates:
        return PortfolioLoss(0, 0, 0.0, 0.0, effort_hours or 0.0)

    by_host: dict[str, list[LossEstimate]] = {}
    for estimate in estimates:
        by_host.setdefault(estimate.hostname, []).append(estimate)

    total_loss = 0.0
    total_removed = 0.0
    for host_estimates in by_host.values():
        # Every pair on one host shares that host's impact, so the impact is
        # taken once and the probabilities are combined rather than the
        # dollars. Impacts agree across a host by construction — they are
        # computed from the same asset — but the maximum is taken rather than
        # the first, so that a future change making them differ degrades into
        # the most conservative reading instead of an arbitrary one.
        impact = max(estimate.impact_usd for estimate in host_estimates)
        network_reachability = max(estimate.network_reachability for estimate in host_estimates)

        survives = 1.0
        removed_survives = 1.0
        for estimate in host_estimates:
            # Code reachability is folded into the per-pair probability rather
            # than hoisted beside the impact, and that is not a shortcut. The
            # network term is a property of the *host* and is identical for
            # every pair on it, so it factors out; whether the flawed code runs
            # is a property of the *pair* and differs from one CVE to the next
            # on the same box. Hoisting it would apply one CVE's verdict to all
            # of them, which is the M6b defect in a new place.
            effective = estimate.exploitation_probability * estimate.code_reachability
            survives *= 1.0 - effective
            # What remains after remediation: the fix removes its configured
            # fraction of this vulnerability's contribution, not all of it.
            residual = effective * (1.0 - estimate.loss_reduction_fraction)
            removed_survives *= 1.0 - residual

        host_loss = (1.0 - survives) * network_reachability * impact
        host_residual_loss = (1.0 - removed_survives) * network_reachability * impact
        total_loss += host_loss
        total_removed += host_loss - host_residual_loss

    uncosted = tuple(
        sorted(
            hostname
            for hostname, host_estimates in by_host.items()
            if not any(estimate.revenue_attributed for estimate in host_estimates)
        )
    )

    return PortfolioLoss(
        host_count=len(by_host),
        pair_count=len(estimates),
        expected_annual_loss_usd=total_loss,
        loss_removed_usd=total_removed,
        effort_hours=(
            effort_hours
            if effort_hours is not None
            else sum(estimate.effort_hours for estimate in estimates)
        ),
        uncosted_hostnames=uncosted,
    )
