"""The arithmetic, handed to an agent as a tool it can read but not perform.

The analyst agent has a job that sounds numerical — "how much does this cost
us, and what does it take to fix" — and is not. The numbers already exist:
:mod:`bulwark.scoring` computed them deterministically before any model was
involved. What the analyst adds is the sentence a stakeholder can act on, and
that sentence has to be built *on* the arithmetic rather than *from* it.

So this tool exists to make the distinction structural rather than
aspirational. It returns computed figures with every factor that produced them
already broken out and already labelled, in a form whose obvious use is to be
quoted. There is no argument here that asks the model for a number, and nothing
it returns needs adding up. A model that wanted to do arithmetic would have to
work at it.

**Why this is a tool at all**, when the graph could pass the same numbers in
directly: because the analyst's prompt then contains a table of figures whose
provenance is a claim in the prompt, and the model has no way to tell a
computed 83.1 from a remembered one. A tool call is a traced event with a
recorded input and output — the span says which pair was priced, what came
back, and when. That is the difference between "the analyst says the score is
83.1" and "the score is 83.1 and here is the call that produced it".

Nothing here is new arithmetic. Every figure comes from :func:`bulwark.scoring.
risk.assess` and :func:`bulwark.scoring.effort.estimate_effort`, both of which
are pure, total and gated at 100% coverage.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Annotated

from pydantic import BaseModel, ConfigDict, Field

from bulwark.config import Settings, get_settings
from bulwark.correlate.match import CorrelatedFinding
from bulwark.inventory.schema import Asset
from bulwark.observability.tracing import SpanKind, span
from bulwark.scoring.effort import EffortEstimate, estimate_effort
from bulwark.scoring.financial import LossEstimate, estimate_loss
from bulwark.scoring.risk import RiskBreakdown, assess

if TYPE_CHECKING:
    from collections.abc import Sequence

    from langchain_core.tools import BaseTool


class ScoreExplanation(BaseModel):
    """One pair's computed risk and effort, with every factor kept visible.

    Every field is a figure some pure function produced. The model reads them
    and writes about what they mean; it does not combine them, and it has
    nothing here to combine — ``composite_risk`` and ``effort_hours`` are the
    only two totals, and both arrive already computed.
    """

    model_config = ConfigDict(frozen=True)

    cve_id: str
    hostname: str

    #: Severity as published, and the same figure on a 0-1 scale.
    cvss_base_score: float
    normalised_cvss: float

    #: Modelled 30-day exploitation probability, whether CISA has observed
    #: exploitation, and the two combined.
    epss_probability: float
    in_kev: bool
    exploitation_probability: float

    #: How reachable the host is, as a tier and as the multiplier it implies.
    exposure: str
    network_reachability: float

    #: Whether the flawed code runs here at all: the verdict, whether the
    #: package was priced as not shipping, and the multiplier the two imply.
    #: The expected annual loss below multiplies this beside the network term,
    #: and a figure built on a factor nobody was shown cannot be checked. The
    #: verdict is ``None`` for a pair the dependency graph was never asked
    #: about — it prices at 1.0 and is not rendered, so an inventory of hosts
    #: alone hands the analyst exactly the figures it always did.
    code_reachability_verdict: str | None
    code_reachability_development_only: bool
    code_reachability: float

    #: What it costs the business when this host is wrong.
    business_tier: str
    business_weight: float
    regulated: bool
    compliance_multiplier: float

    #: The ordering heuristic. Not a probability and not a loss estimate.
    composite_risk: float

    #: What kind of fix exists, and the engineer-hours it is estimated at,
    #: broken into the three parts that produced the total.
    remediation_type: str
    affected_host_count: int
    slowest_maintenance_cadence: str
    base_hours: float
    rollout_hours: float
    coordination_hours: float
    effort_hours: float

    #: The money model. Every one of these is computed by
    #: :mod:`bulwark.scoring.financial` and arrives here already totalled. The
    #: analyst has no field in its reply where a dollar figure could go, so
    #: the only route by which a number reaches a stakeholder is this one.
    downtime_hours: float
    revenue_dependency_usd_per_hour: float | None
    downtime_cost_usd: float
    data_exposure_cost_usd: float
    impact_usd: float
    expected_annual_loss_usd: float
    loss_reduction_fraction: float
    loss_removed_usd: float
    risk_reduction_per_engineer_hour: float

    @property
    def revenue_attributed(self) -> bool:
        """Whether anybody has costed an hour of this host being down."""
        return self.revenue_dependency_usd_per_hour is not None

    def render(self) -> str:
        """Render for a model to read, as labelled figures rather than a table.

        Prose-shaped on purpose. A model handed a grid of numbers tends to
        start manipulating them; a model handed "network reachability 1.00
        because the host faces the internet" tends to explain it, which is the
        job.
        """
        exploited = "yes — CISA has observed exploitation" if self.in_kev else "not observed"
        regulated = "yes" if self.regulated else "no"
        revenue = (
            f"carries ${self.revenue_dependency_usd_per_hour:,.0f} of revenue per hour"
            if self.revenue_dependency_usd_per_hour is not None
            # Not "costs nothing". Nobody has looked, and a brief that says the
            # first when it means the second is making a claim on behalf of a
            # person who never made it.
            else "has no revenue figure attributed to it by anyone"
        )
        code = ""
        if self.code_reachability_verdict is not None:
            reading = self.code_reachability_verdict.replace("_", " ")
            if self.code_reachability_development_only:
                reading = f"{reading}, development dependency that does not ship"
            code = f"  code reachability: {reading} ({self.code_reachability:.2f})\n"
        return (
            f"{self.cve_id} on {self.hostname}\n"
            f"  published severity: CVSS {self.cvss_base_score:.1f} "
            f"({self.normalised_cvss:.2f} normalised)\n"
            f"  exploitation: EPSS {self.epss_probability:.4f}, known exploited: {exploited}, "
            f"combined {self.exploitation_probability:.4f}\n"
            f"  network reachability: {self.exposure} ({self.network_reachability:.2f})\n"
            f"{code}"
            f"  business tier: {self.business_tier} ({self.business_weight:.2f}), "
            f"regulated: {regulated} ({self.compliance_multiplier:.2f})\n"
            f"  composite risk: {self.composite_risk:.2f} — an ordering heuristic, "
            f"not a probability or a sum of money\n"
            f"  remediation: {self.remediation_type.replace('_', ' ')} across "
            f"{self.affected_host_count} host(s), slowest maintenance cadence "
            f"{self.slowest_maintenance_cadence}\n"
            f"  effort: {self.effort_hours:.1f} engineer-hours "
            f"({self.base_hours:.1f} base + {self.rollout_hours:.1f} rollout + "
            f"{self.coordination_hours:.1f} coordination)\n"
            f"  if exploited: about {self.downtime_hours:.1f} hours of outage, "
            f"and this host {revenue}\n"
            f"  estimated exposure: {self._money(self.downtime_cost_usd)} of downtime "
            f"+ {self._money(self.data_exposure_cost_usd)} of record disclosure "
            f"= {self._money(self.impact_usd)} if it happens\n"
            f"  expected annual loss: {self._money(self.expected_annual_loss_usd)} — an "
            f"ordering estimate, not an actuarial one\n"
            f"  fixing it removes: {self._money(self.loss_removed_usd)} "
            f"({self.loss_reduction_fraction:.0%} of the expected loss), which is "
            f"{self._money(self.risk_reduction_per_engineer_hour)} per engineer-hour"
        )

    @staticmethod
    def _money(amount: float) -> str:
        """Render dollars the way a person writes them, not the way a float prints.

        Rounded to whole dollars deliberately. A figure built on an assumed
        record count and an industry-average breach cost has no business
        displaying cents, and a spuriously precise number invites a reader to
        trust it more than the model deserves.
        """
        return f"${amount:,.0f}"


class ScoreCalculatorArgs(BaseModel):
    """Arguments for :func:`explain_score`."""

    cve_id: Annotated[
        str,
        Field(
            description=(
                "The CVE identifier to price, exactly as it appears in the "
                "ranking — 'CVE-2021-44228'."
            ),
        ),
    ]
    hostname: Annotated[
        str,
        Field(
            description=(
                "The host this CVE was identified on. Required, and not "
                "optional by oversight: the same vulnerability on an "
                "internet-facing host and an air-gapped one carries different "
                "risk, and asking about the CVE alone is asking a question "
                "with no single answer."
            ),
        ),
    ]


def explain_score(
    cve_id: str,
    hostname: str,
    *,
    findings: Sequence[CorrelatedFinding],
    settings: Settings | None = None,
) -> ScoreExplanation | None:
    """Return the computed risk and remediation effort for one CVE-to-asset pair.

    Use this before saying anything about how much a vulnerability matters or
    what fixing it costs. Every figure it returns was computed by tested,
    deterministic code from published data and this environment's inventory.
    Quote them; do not recompute them, combine them, or estimate anything they
    do not contain. If you need a number this does not return, the honest
    answer is that the system does not compute it.

    Args:
        cve_id: The CVE identifier.
        hostname: The host it was identified on.
        findings: Every correlated pair this run produced, which is what the
            lookup resolves against.
        settings: Override the process settings, for tests.

    Returns:
        The figures for that pair, or ``None`` when this run identified no such
        pair — which means the question was about something the correlation
        step did not produce, and the honest answer is to say so.
    """
    resolved = settings or get_settings()

    with span("tool.score_calculator", kind=SpanKind.TOOL, subject=f"{cve_id}@{hostname}") as tool:
        tool.annotate(cve_id=cve_id, hostname=hostname, findings_available=len(findings))

        match = next(
            (
                finding
                for finding in findings
                if finding.cve.cve_id == cve_id and finding.asset.hostname == hostname
            ),
            None,
        )
        if match is None:
            # Not an error. A question about a pair this run did not identify
            # has one correct answer, and inventing figures for it would be
            # the exact failure the cite-or-abstain rule forbids, expressed in
            # arithmetic instead of prose.
            tool.warn(f"no correlated pair for {cve_id} on {hostname} in this run")
            return None

        risk = assess(match, resolved)
        # Every host this CVE touches, not just the one asked about: upgrading
        # a package is one piece of work whether it lands on one host or nine,
        # and charging the whole cost to each row would make widely deployed
        # software look untouchable.
        affected = _assets_for(cve_id, findings)
        effort = estimate_effort(match.cve, affected, resolved)
        loss = estimate_loss(match, effort, resolved)

        explanation = _explain(risk, effort, loss, assessed=match.code_reachability is not None)
        tool.annotate(
            composite_risk=round(explanation.composite_risk, 4),
            effort_hours=explanation.effort_hours,
            remediation_type=explanation.remediation_type,
            expected_annual_loss_usd=round(explanation.expected_annual_loss_usd, 2),
            risk_reduction_per_engineer_hour=round(explanation.risk_reduction_per_engineer_hour, 2),
        )
        return explanation


def _assets_for(cve_id: str, findings: Sequence[CorrelatedFinding]) -> list[Asset]:
    """Every distinct host this CVE was identified on, in a stable order."""
    seen: dict[str, Asset] = {}
    for finding in findings:
        if finding.cve.cve_id == cve_id:
            seen.setdefault(finding.asset.hostname, finding.asset)
    return [seen[hostname] for hostname in sorted(seen)]


def _explain(
    risk: RiskBreakdown,
    effort: EffortEstimate,
    loss: LossEstimate,
    *,
    assessed: bool,
) -> ScoreExplanation:
    """Flatten the three computed structures into one readable record.

    ``assessed`` says whether the dependency graph was asked about this pair at
    all, which the loss estimate cannot: an unassessed pair and an
    ``undetermined`` one both price at 1.0, and only the second is a reading.
    """
    return ScoreExplanation(
        cve_id=risk.cve_id,
        hostname=risk.hostname,
        cvss_base_score=risk.cvss_base_score,
        normalised_cvss=risk.normalised_cvss,
        epss_probability=risk.epss_probability,
        in_kev=risk.in_kev,
        exploitation_probability=risk.exploitation_probability,
        exposure=str(risk.exposure),
        network_reachability=risk.network_reachability,
        code_reachability_verdict=loss.code_reachability_verdict if assessed else None,
        code_reachability_development_only=loss.code_reachability_development_only,
        code_reachability=loss.code_reachability,
        business_tier=str(risk.business_tier),
        business_weight=risk.business_weight,
        regulated=risk.regulated,
        compliance_multiplier=risk.compliance_multiplier,
        composite_risk=risk.composite,
        remediation_type=effort.remediation_type.value,
        affected_host_count=effort.affected_host_count,
        slowest_maintenance_cadence=effort.slowest_cadence,
        base_hours=effort.base_hours,
        rollout_hours=effort.rollout_hours,
        coordination_hours=effort.coordination_hours,
        effort_hours=effort.total_hours,
        downtime_hours=loss.downtime_hours,
        revenue_dependency_usd_per_hour=loss.revenue_dependency_usd_per_hour,
        downtime_cost_usd=loss.downtime_cost_usd,
        data_exposure_cost_usd=loss.data_exposure_cost_usd,
        impact_usd=loss.impact_usd,
        expected_annual_loss_usd=loss.expected_annual_loss_usd,
        loss_reduction_fraction=loss.loss_reduction_fraction,
        loss_removed_usd=loss.loss_removed_usd,
        risk_reduction_per_engineer_hour=loss.risk_reduction_per_engineer_hour,
    )


def build_score_calculator_tool(
    findings: Sequence[CorrelatedFinding],
    settings: Settings | None = None,
) -> BaseTool:
    """Build the LangChain tool, bound to one run's correlated pairs.

    A factory rather than a module-level tool, for the same reason the advisory
    search is one: the pairs are this run's output, and a tool that went and
    correlated the estate itself would answer about a different run than the
    one it is embedded in.
    """
    from langchain_core.tools import StructuredTool

    resolved = settings or get_settings()
    pairs = list(findings)

    def _run(cve_id: str, hostname: str) -> str:
        explanation = explain_score(
            cve_id,
            hostname,
            findings=pairs,
            settings=resolved,
        )
        if explanation is None:
            return (
                f"This run identified no {cve_id} on {hostname}, so there are no computed "
                f"figures for that pair. Say so rather than estimating any."
            )
        return explanation.render()

    return StructuredTool.from_function(
        func=_run,
        name="score_calculator",
        description=(explain_score.__doc__ or "").strip(),
        args_schema=ScoreCalculatorArgs,
    )
