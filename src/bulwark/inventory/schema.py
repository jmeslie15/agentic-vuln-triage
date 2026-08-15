"""The asset schema.

Business context is part of this model rather than something bolted on later.
``revenue_dependency_usd_per_hour``, ``compliance_scopes``, ``owner_team`` and
``maintenance_window`` are what let the system say "this outage costs the
checkout flow" and "this team can only touch the box on the first Sunday of the
month" — which is the difference between a list of CVE identifiers and a plan
somebody can actually execute.
"""

from __future__ import annotations

import re
from datetime import date
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator, model_validator

#: How reachable an asset is, from the perspective of an unauthenticated remote
#: attacker. Ordered most to least reachable.
ExposureTier = Literal["internet", "dmz", "internal", "airgapped"]

#: What it costs the business when this asset is unavailable or compromised.
BusinessTier = Literal["critical", "important", "standard"]

#: CPE 2.3 part: application, operating system, or hardware.
CpePart = Literal["a", "o", "h"]

#: How often the owning team can take an outage on an asset. Derived from the
#: maintenance window, and consumed by the effort estimator.
MaintenanceCadence = Literal["daily", "weekly", "monthly", "unscheduled"]

#: Written in ``maintenance_window`` when a team has no recurring window at all.
#: Distinct from a cron expression on purpose: "nobody has negotiated a window
#: for this box" is a real and expensive state, not a missing value.
UNSCHEDULED = "unscheduled"

#: Standard five-field cron: minute, hour, day-of-month, month, day-of-week.
_CRON_FIELD_COUNT = 5
_CRON_FIELD_PATTERN = re.compile(r"^[\d*/,\-]+$")

#: Lower-cased, so "PCI" and "pci" are the same scope.
_HOSTNAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9.\-]{0,252}[a-z0-9]$")

#: Characters CPE 2.3 reserves inside a component, which must be backslash
#: escaped in a formatted string. The colon is the one that actually bites —
#: Cisco ships products named ``dna_spaces:_connector`` — but an unescaped
#: asterisk would be read as the "any" wildcard, which is worse than a parse
#: failure because it silently widens the query.
_CPE_RESERVED = ":*?"


def escape_cpe_component(value: str) -> str:
    """Escape a single CPE 2.3 component for use in a formatted string.

    The counterpart of :func:`bulwark.correlate.cpe.split_cpe_components`.
    Without this, a product whose name contains a colon generates a string
    with fourteen components, which NVD rejects and the local parser refuses —
    so the product is never queried and never assessed, with nothing to show
    for it.
    """
    escaped = value.replace("\\", "\\\\")
    for character in _CPE_RESERVED:
        escaped = escaped.replace(character, f"\\{character}")
    return escaped


class Service(BaseModel):
    """A piece of software installed on an asset.

    Carries both the name a human would recognise and the vendor/product pair
    needed to build a CPE, because the two are frequently unrelated: "nginx" is
    published under the vendor ``f5``, and Cisco ASA Software is an operating
    system as far as the CPE dictionary is concerned.
    """

    model_config = ConfigDict(frozen=True)

    name: str = Field(min_length=1)
    version: str = Field(min_length=1)
    cpe_vendor: str = Field(min_length=1)
    cpe_product: str = Field(min_length=1)
    cpe_part: CpePart = "a"

    def to_cpe23(self) -> str:
        """Return the CPE 2.3 formatted string naming this exact version."""
        return (
            f"cpe:2.3:{self.cpe_part}:{escape_cpe_component(self.cpe_vendor)}"
            f":{escape_cpe_component(self.cpe_product)}"
            f":{escape_cpe_component(self.version)}:*:*:*:*:*:*:*"
        )

    def to_cpe23_any_version(self) -> str:
        """Return the CPE 2.3 string for this product at any version.

        Used when asking a feed for a product's whole published history, which
        is the right question when the installed version is old.
        """
        return (
            f"cpe:2.3:{self.cpe_part}:{escape_cpe_component(self.cpe_vendor)}"
            f":{escape_cpe_component(self.cpe_product)}:*:*:*:*:*:*:*:*"
        )


def classify_maintenance_cadence(maintenance_window: str) -> MaintenanceCadence:
    """Classify a maintenance window by how often it comes around.

    The estimator does not need to know *when* the window is, only how long a
    fix might sit waiting for one and how much coordination that implies. A
    specific day-of-month means monthly; a specific weekday means weekly;
    anything else recurring means the team can act within a day.
    """
    if maintenance_window.strip() == UNSCHEDULED:
        return "unscheduled"

    _, _, day_of_month, _, day_of_week = maintenance_window.split()
    if day_of_month != "*":
        return "monthly"
    if day_of_week != "*":
        return "weekly"
    return "daily"


class Asset(BaseModel):
    """One host in the environment being triaged."""

    model_config = ConfigDict(frozen=True)

    hostname: str
    ip: IPvAnyAddress
    exposure: ExposureTier
    os: str = Field(min_length=1)
    software: tuple[Service, ...] = ()
    business_tier: BusinessTier
    #: Revenue this host carries per hour of downtime. ``None`` means nobody
    #: has attributed a figure, which is different from zero and is reported as
    #: such rather than being silently treated as free.
    revenue_dependency_usd_per_hour: float | None = Field(default=None, ge=0.0)
    compliance_scopes: tuple[str, ...] = ()
    owner_team: str = Field(min_length=1)
    maintenance_window: str
    decommission_date: date | None = None

    @field_validator("hostname")
    @classmethod
    def _validate_hostname(cls, value: str) -> str:
        if not _HOSTNAME_PATTERN.match(value):
            msg = f"not a usable hostname: {value!r}"
            raise ValueError(msg)
        return value

    @field_validator("compliance_scopes")
    @classmethod
    def _normalise_scopes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        """Lower-case and de-duplicate, so "PCI" and "pci" are one scope."""
        return tuple(sorted({scope.strip().lower() for scope in value if scope.strip()}))

    @model_validator(mode="after")
    def _validate_maintenance_window(self) -> Self:
        window = self.maintenance_window.strip()
        if window == UNSCHEDULED:
            return self

        fields = window.split()
        if len(fields) != _CRON_FIELD_COUNT or not all(
            _CRON_FIELD_PATTERN.match(f) for f in fields
        ):
            msg = (
                f"maintenance_window for {self.hostname!r} must be a five-field cron "
                f"expression or the literal {UNSCHEDULED!r}, got {self.maintenance_window!r}"
            )
            raise ValueError(msg)
        return self

    @property
    def maintenance_cadence(self) -> MaintenanceCadence:
        """How often this asset's owning team can take an outage."""
        return classify_maintenance_cadence(self.maintenance_window)

    @property
    def is_regulated(self) -> bool:
        """Whether the asset sits in any compliance scope."""
        return bool(self.compliance_scopes)

    def is_decommissioned(self, as_of: date) -> bool:
        """Whether this asset was due to be gone by ``as_of``.

        A host past its decommission date and still in the inventory is a
        data-quality problem: either the decommission did not happen, or the
        record is stale. Either way, nobody should spend a maintenance window
        patching it before that question is answered.
        """
        return self.decommission_date is not None and self.decommission_date <= as_of
