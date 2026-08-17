"""Querying the committed asset inventory.

Read-only, local-file-only, and deliberately incapable of sampling. Every
filter here narrows by a property an analyst would name — exposure, business
tier, product, compliance scope — and returns every asset that matches. There
is no "top N assets" parameter, because a triage run that quietly assessed half
the estate would produce a report that is confidently incomplete, which is
worse than one that fails.

The one bound is :data:`MAX_RENDERED_ASSETS`, and it bounds *rendering* rather
than assessment: the count returned is always the true count, and the tool says
plainly when it has shown fewer rows than it found.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

from pydantic import BaseModel, ConfigDict, Field

from bulwark.config import Settings, get_settings
from bulwark.inventory.fixtures.generator import INVENTORY_PATH
from bulwark.inventory.loader import load_inventory
from bulwark.inventory.schema import Asset
from bulwark.observability.tracing import SpanKind, span

if TYPE_CHECKING:
    from langchain_core.tools import BaseTool

#: How many matching assets are rendered into a tool result. A model handed
#: forty full asset records spends its context on them and reasons worse, not
#: better. The *count* is always honest; only the listing is trimmed, and the
#: result says when it has been.
MAX_RENDERED_ASSETS = 15


class AssetSummary(BaseModel):
    """One asset, flattened to what a triage conversation needs."""

    model_config = ConfigDict(frozen=True)

    hostname: str
    exposure: str
    business_tier: str
    os: str
    software: tuple[str, ...]
    compliance_scopes: tuple[str, ...]
    owner_team: str
    maintenance_cadence: str
    decommissioned: bool

    @classmethod
    def from_asset(cls, asset: Asset, *, as_of_date: date | None = None) -> AssetSummary:
        """Flatten an :class:`Asset`, resolving its derived properties."""
        settings_date = as_of_date or get_settings().inventory_as_of_date
        return cls(
            hostname=asset.hostname,
            exposure=asset.exposure,
            business_tier=asset.business_tier,
            os=asset.os,
            software=tuple(f"{s.name} {s.version}" for s in asset.software),
            compliance_scopes=asset.compliance_scopes,
            owner_team=asset.owner_team,
            maintenance_cadence=asset.maintenance_cadence,
            decommissioned=asset.is_decommissioned(settings_date),
        )

    def render(self) -> str:
        """One line per asset, dense enough to scan."""
        scopes = ", ".join(self.compliance_scopes) or "none"
        flag = " [PAST DECOMMISSION DATE]" if self.decommissioned else ""
        return (
            f"{self.hostname} — {self.exposure}, {self.business_tier}, "
            f"owner {self.owner_team}, scopes: {scopes}, "
            f"maintenance: {self.maintenance_cadence}, "
            f"software: {'; '.join(self.software) or 'none recorded'}{flag}"
        )


class InventoryQueryArgs(BaseModel):
    """Arguments for :func:`query_inventory`."""

    product: Annotated[
        str | None,
        Field(
            default=None,
            description=(
                "Match assets running this software, by substring against the "
                "product name — 'log4j', 'Apache', 'OpenSSH'. Case-insensitive."
            ),
        ),
    ] = None
    exposure: Annotated[
        str | None,
        Field(
            default=None,
            description=(
                "Restrict to one exposure tier: 'internet', 'dmz', 'internal' "
                "or 'airgapped'. Exposure is how reachable a host is by an "
                "unauthenticated remote attacker, and it usually matters more "
                "than severity."
            ),
        ),
    ] = None
    business_tier: Annotated[
        str | None,
        Field(
            default=None,
            description="Restrict to 'critical', 'important' or 'standard'.",
        ),
    ] = None
    compliance_scope: Annotated[
        str | None,
        Field(
            default=None,
            description=(
                "Restrict to assets in a regulated scope, such as 'pci' or "
                "'hipaa'. Case-insensitive."
            ),
        ),
    ] = None
    hostname: Annotated[
        str | None,
        Field(
            default=None,
            description="Match one host exactly, when you already know its name.",
        ),
    ] = None


def _matches(
    asset: Asset,
    *,
    product: str | None,
    exposure: str | None,
    business_tier: str | None,
    compliance_scope: str | None,
    hostname: str | None,
) -> bool:
    """Whether one asset satisfies every supplied filter."""
    if hostname and asset.hostname != hostname:
        return False
    if exposure and asset.exposure != exposure:
        return False
    if business_tier and asset.business_tier != business_tier:
        return False
    if compliance_scope and compliance_scope.strip().lower() not in asset.compliance_scopes:
        return False
    if product:
        needle = product.strip().lower()
        haystack = " ".join(
            f"{s.name} {s.cpe_vendor} {s.cpe_product}" for s in asset.software
        ).lower()
        if needle not in haystack and needle not in asset.os.lower():
            return False
    return True


def query_inventory(
    *,
    product: str | None = None,
    exposure: str | None = None,
    business_tier: str | None = None,
    compliance_scope: str | None = None,
    hostname: str | None = None,
    inventory_path: Path | None = None,
    settings: Settings | None = None,
) -> list[AssetSummary]:
    """Look up assets in this environment's committed inventory.

    Use this to find out what is actually deployed here before reasoning about
    whether a vulnerability matters. A CVE only matters if something in this
    inventory runs the affected software, and how much it matters depends on
    that host's exposure and business context, both of which are recorded here.

    Filters combine with AND. Every filter is optional; calling with none
    returns the whole estate. Nothing is sampled — the count returned is the
    real number of matching assets.

    Args:
        product: Substring match against installed software or the OS.
        exposure: One of internet, dmz, internal, airgapped.
        business_tier: One of critical, important, standard.
        compliance_scope: A regulated scope such as pci.
        hostname: Exact hostname.
        inventory_path: Override the inventory file, for tests.
        settings: Override the process settings, for tests.

    Returns:
        Every matching asset, in inventory order.
    """
    resolved = settings or get_settings()

    with span("tool.inventory_query", kind=SpanKind.TOOL) as tool:
        tool.annotate(
            product=product,
            exposure=exposure,
            business_tier=business_tier,
            compliance_scope=compliance_scope,
            hostname=hostname,
        )

        assets = load_inventory(inventory_path or INVENTORY_PATH)

        matched = [
            AssetSummary.from_asset(asset, as_of_date=resolved.inventory_as_of_date)
            for asset in assets
            if _matches(
                asset,
                product=product,
                exposure=exposure,
                business_tier=business_tier,
                compliance_scope=compliance_scope,
                hostname=hostname,
            )
        ]

        # Both numbers, not just the match count. Nothing here samples, and the
        # span is where that claim becomes checkable rather than asserted in a
        # docstring: a matched count that is somehow larger than the estate, or
        # an estate that shrank between two runs, is visible at a glance.
        tool.annotate(matched=len(matched), inventory_size=len(assets))

        return matched


def build_inventory_query_tool(
    inventory_path: Path | None = None,
    settings: Settings | None = None,
) -> BaseTool:
    """Build the LangChain tool, bound to an inventory file."""
    from langchain_core.tools import StructuredTool

    resolved = settings or get_settings()
    path = inventory_path or INVENTORY_PATH

    def _run(
        product: str | None = None,
        exposure: str | None = None,
        business_tier: str | None = None,
        compliance_scope: str | None = None,
        hostname: str | None = None,
    ) -> str:
        matches = query_inventory(
            product=product,
            exposure=exposure,
            business_tier=business_tier,
            compliance_scope=compliance_scope,
            hostname=hostname,
            inventory_path=path,
            settings=resolved,
        )
        if not matches:
            return "No asset in this inventory matches those filters."

        shown = matches[:MAX_RENDERED_ASSETS]
        lines = [f"{len(matches)} matching asset(s):"]
        lines.extend(summary.render() for summary in shown)
        if len(matches) > len(shown):
            lines.append(
                f"({len(matches) - len(shown)} further matching asset(s) not listed "
                f"here — narrow the filters to see them. They are matched, not "
                f"excluded.)"
            )
        return "\n".join(lines)

    return StructuredTool.from_function(
        func=_run,
        name="inventory_query",
        description=(query_inventory.__doc__ or "").strip(),
        args_schema=InventoryQueryArgs,
    )
