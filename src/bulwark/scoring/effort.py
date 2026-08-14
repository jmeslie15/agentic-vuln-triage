"""Remediation effort, in engineer-hours.

Engineer-hours are the currency a security team actually spends. A ranking that
ignores them will happily put a fortnight of dependency surgery above four
config changes that between them close more exposure, which is the wrong advice
however good the risk arithmetic behind it was.

Everything here is an estimate and is labelled as one. The estimates exist to
make two items comparable, not to bill anyone. The composition is:

    total = base(remediation type)
          + rollout(additional hosts)
          + coordination(slowest maintenance window)

Base cost comes from what kind of fix exists, which is derived from NVD's own
classification of each reference rather than assumed. Rollout is sub-linear
because the testing and approval work is done once. Coordination is additive
because waiting for a change window costs meetings and out-of-hours attendance,
not more engineering.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from bulwark.config import Settings, get_settings
from bulwark.ingest.models import CVERecord
from bulwark.inventory.schema import Asset, MaintenanceCadence

#: NVD's reference tags, in the order they are consulted. The first one present
#: wins, because they describe progressively worse situations: a patch you can
#: install, a workaround you can configure, an advisory that will tell you to
#: upgrade, or nothing at all.
_PATCH_TAG = "Patch"
_MITIGATION_TAG = "Mitigation"
_VENDOR_ADVISORY_TAG = "Vendor Advisory"

#: Coordination is gated by the slowest window among the affected hosts, so
#: cadences need an order.
_CADENCE_SEVERITY: dict[MaintenanceCadence, int] = {
    "daily": 0,
    "weekly": 1,
    "monthly": 2,
    "unscheduled": 3,
}


class RemediationType(StrEnum):
    """What kind of work closing this vulnerability actually is."""

    PATCH_AVAILABLE = "patch_available"
    CONFIG_CHANGE = "config_change"
    VERSION_UPGRADE = "version_upgrade"
    NO_FIX_AVAILABLE = "no_fix_available"


@dataclass(frozen=True)
class EffortEstimate:
    """Estimated engineer-hours, with each component kept visible."""

    remediation_type: RemediationType
    affected_host_count: int
    slowest_cadence: MaintenanceCadence
    base_hours: float
    rollout_hours: float
    coordination_hours: float

    @property
    def total_hours(self) -> float:
        """Total estimated engineer-hours for this remediation."""
        return self.base_hours + self.rollout_hours + self.coordination_hours


def classify_remediation(cve: CVERecord) -> RemediationType:
    """Work out what kind of fix exists, from NVD's classification of references.

    This is a derivation from published data rather than a guess. NVD tags each
    reference it catalogues, and those tags say something concrete: a ``Patch``
    reference means an artifact exists to install; ``Mitigation`` means there is
    a documented way to reduce exposure without one; a bare ``Vendor Advisory``
    usually means the vendor's answer is "move to a newer release".

    No tags at all is treated as no fix being available, which is the expensive
    case: somebody has to design and own a compensating control. That is
    occasionally pessimistic — NVD's tagging is not exhaustive — and it is
    pessimistic in the safe direction, because over-estimating effort delays a
    fix while under-estimating it strands one half-done.
    """
    tags = cve.reference_tags
    if _PATCH_TAG in tags:
        return RemediationType.PATCH_AVAILABLE
    if _MITIGATION_TAG in tags:
        return RemediationType.CONFIG_CHANGE
    if _VENDOR_ADVISORY_TAG in tags:
        return RemediationType.VERSION_UPGRADE
    return RemediationType.NO_FIX_AVAILABLE


def slowest_cadence(assets: Sequence[Asset]) -> MaintenanceCadence:
    """Return the most constraining maintenance cadence among some assets.

    The whole change is gated by the host that can be touched least often, so
    the worst cadence is the one that sets the coordination cost. An empty
    sequence yields ``daily``: no constraint, because there is nothing to
    schedule.
    """
    if not assets:
        return "daily"
    return max((asset.maintenance_cadence for asset in assets), key=lambda c: _CADENCE_SEVERITY[c])


def estimate_effort(
    cve: CVERecord,
    affected_assets: Sequence[Asset],
    settings: Settings | None = None,
) -> EffortEstimate:
    """Estimate the engineer-hours needed to remediate one CVE across some hosts.

    Args:
        cve: The vulnerability being remediated.
        affected_assets: Every host the CVE was correlated to. All of them —
            an estimate built on a sample of the estate is not an estimate.
        settings: Override the process settings, for tests.

    Returns:
        The estimate, with base, rollout and coordination kept separate so a
        reader can see which of the three is driving the number.
    """
    resolved = settings or get_settings()
    remediation_type = classify_remediation(cve)
    host_count = len(affected_assets)
    cadence = slowest_cadence(affected_assets)

    base_hours = resolved.remediation_base_hours[remediation_type.value]
    additional_hosts = max(host_count - 1, 0)
    rollout_hours = additional_hosts * resolved.remediation_hours_per_additional_host
    coordination_hours = resolved.maintenance_window_coordination_hours[cadence]

    return EffortEstimate(
        remediation_type=remediation_type,
        affected_host_count=host_count,
        slowest_cadence=cadence,
        base_hours=base_hours,
        rollout_hours=rollout_hours,
        coordination_hours=coordination_hours,
    )
