"""The two reachability multipliers, kept side by side and never merged.

This is the smallest module in the project and it does most of the work of
making the output non-obvious. CVSS already describes how bad a flaw is in the
abstract; what it cannot know is whether anyone can get to the machine. A 9.8
that requires physical presence in a locked plant room and a 6.1 exposed to the
open internet are not comparable on severity, and any ranking that treats them
as though they were will send a team to the wrong host.

**Network reachability** asks whether an attacker can reach the host.
**Code reachability** asks whether the flawed code is there to be reached. They
are independent — an internet-facing box running a library it never imports, an
air-gapped box calling the vulnerable function on every request — and they
multiply.

They live in one module deliberately. Two distinct quantities that once shared
the single name ``reachability`` are exactly the defect class this project has
already paid for twice, so both are spelled out in full at every point of use,
and putting them in adjacent functions makes a future conflation visible in the
diff rather than three modules away. See
``docs/adr/0006-code-reachability-as-a-second-factor.md``.
"""

from __future__ import annotations

from bulwark.config import Settings, get_settings
from bulwark.inventory.schema import ExposureTier
from bulwark.reachability.verdict import ReachabilityAssessment, ReachabilityVerdict


class UnknownExposureTierError(KeyError):
    """No multiplier is configured for an exposure tier.

    Raised rather than defaulted. A silent fallback would give an unconfigured
    tier some arbitrary network reachability and quietly change every ranking
    contains it.
    """


def network_reachability_multiplier(
    exposure: ExposureTier,
    settings: Settings | None = None,
) -> float:
    """Return the network reachability multiplier for an exposure tier.

    Args:
        exposure: The asset's network position.
        settings: Override the process settings, for tests.

    Returns:
        A factor in ``(0, 1]``, where 1.0 is directly internet-reachable. The
        values, and the reasoning behind each, live in ``config.py``.

    Raises:
        UnknownExposureTierError: if the tier has no configured multiplier.
    """
    resolved = settings or get_settings()
    try:
        return resolved.exposure_multipliers[exposure]
    except KeyError as exc:
        msg = (
            f"no network reachability multiplier configured for exposure tier {exposure!r}; "
            f"known tiers are {sorted(resolved.exposure_multipliers)}"
        )
        raise UnknownExposureTierError(msg) from exc


class UnknownReachabilityVerdictError(KeyError):
    """No multiplier is configured for a code reachability verdict.

    Raised rather than defaulted, on the same reasoning as the exposure lookup
    above. A silent fallback here would be worse: an unconfigured verdict would
    take some arbitrary discount, and the discount is the mechanism by which
    this milestone makes work disappear.
    """


def code_reachability_multiplier(
    verdict: ReachabilityVerdict,
    settings: Settings | None = None,
) -> float:
    """Return the code reachability multiplier for a verdict.

    Args:
        verdict: How close the vulnerable code is to running, as established by
            :func:`~bulwark.reachability.verdict.assess_reachability`.
        settings: Override the process settings, for tests.

    Returns:
        A factor in ``(0, 1]``, where 1.0 means either that the advisory's own
        symbol is referenced or that nothing could be established. Those two
        share a value on purpose: not knowing must never be cheaper than
        knowing the worst, or the cheapest way to clear the board is to break
        the parser.

    Raises:
        UnknownReachabilityVerdictError: if the verdict has no configured
            multiplier.
    """
    resolved = settings or get_settings()
    try:
        return resolved.code_reachability_multipliers[verdict.value]
    except KeyError as exc:
        msg = (
            f"no code reachability multiplier configured for verdict {verdict.value!r}; "
            f"known verdicts are {sorted(resolved.code_reachability_multipliers)}"
        )
        raise UnknownReachabilityVerdictError(msg) from exc


def assessed_code_reachability_multiplier(
    assessment: ReachabilityAssessment | None,
    settings: Settings | None = None,
) -> float:
    """Return the code reachability multiplier a finding actually prices at.

    The verdict's multiplier, lowered to the development-scope ceiling where the
    assessment established that the code does not ship. One function, called
    by the loss model and by the choice between repositories on one host alike,
    so that the reading chosen as most conservative is the reading that is
    priced — two copies of this rule would be the defect class this module
    exists to prevent.

    Args:
        assessment: The finding's assessment. ``None`` — a finding the
            dependency graph was never asked about — is ``UNDETERMINED``.
        settings: Override the process settings, for tests.

    Returns:
        A factor in ``(0, 1]``. A ceiling never raises a multiplier: a
        development-only package that nothing imports already prices below
        one that is imported.
    """
    resolved = settings or get_settings()
    if assessment is None:
        return code_reachability_multiplier(ReachabilityVerdict.UNDETERMINED, resolved)
    multiplier = code_reachability_multiplier(assessment.verdict, resolved)
    if assessment.development_only:
        return min(multiplier, resolved.development_scope_code_reachability_ceiling)
    return multiplier
