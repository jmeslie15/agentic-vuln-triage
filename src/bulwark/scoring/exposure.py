"""Network reachability as a multiplier.

This is the smallest module in the project and it does most of the work of
making the output non-obvious. CVSS already describes how bad a flaw is in the
abstract; what it cannot know is whether anyone can get to the machine. A 9.8
that requires physical presence in a locked plant room and a 6.1 exposed to the
open internet are not comparable on severity, and any ranking that treats them
as though they were will send a team to the wrong host.
"""

from __future__ import annotations

from bulwark.config import Settings, get_settings
from bulwark.inventory.schema import ExposureTier


class UnknownExposureTierError(KeyError):
    """No multiplier is configured for an exposure tier.

    Raised rather than defaulted. A silent fallback would give an unconfigured
    tier some arbitrary reachability and quietly change every ranking that
    contains it.
    """


def reachability_multiplier(exposure: ExposureTier, settings: Settings | None = None) -> float:
    """Return the reachability multiplier for an exposure tier.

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
            f"no reachability multiplier configured for exposure tier {exposure!r}; "
            f"known tiers are {sorted(resolved.exposure_multipliers)}"
        )
        raise UnknownExposureTierError(msg) from exc
