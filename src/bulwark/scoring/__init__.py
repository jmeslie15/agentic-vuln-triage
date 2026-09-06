"""Assessment and prioritization: pure arithmetic, no model, no I/O.

Every function in this package is deterministic, total, and unit-tested. None
of them calls a language model, and none of them ever will. A model that is
asked to do arithmetic will sometimes get it wrong, will get it wrong
differently on each run, and cannot be regression-tested — which makes it the
worst possible place to put the numbers a remediation decision rests on.

The division of labour for the rest of the system: this layer computes, and the
model explains what was computed and argues about what it means.
"""

from bulwark.scoring.effort import (
    EffortEstimate,
    RemediationType,
    classify_remediation,
    estimate_effort,
)
from bulwark.scoring.exposure import network_reachability_multiplier
from bulwark.scoring.financial import (
    LossEstimate,
    PortfolioLoss,
    annualise,
    data_exposure_cost,
    downtime_hours,
    estimate_loss,
    loss_reduction_fraction,
    portfolio_loss,
    severity_band,
)
from bulwark.scoring.risk import RiskBreakdown, assess, rank

__all__ = [
    "EffortEstimate",
    "LossEstimate",
    "PortfolioLoss",
    "RemediationType",
    "RiskBreakdown",
    "annualise",
    "assess",
    "classify_remediation",
    "data_exposure_cost",
    "downtime_hours",
    "estimate_effort",
    "estimate_loss",
    "loss_reduction_fraction",
    "network_reachability_multiplier",
    "portfolio_loss",
    "rank",
    "severity_band",
]
