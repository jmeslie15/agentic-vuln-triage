"""Turning a computed score into a sentence somebody outside security can act on.

The analyst's job sounds numerical and is not. Every figure it needs already
exists: :mod:`bulwark.scoring` computed the risk and the effort deterministically
before a model was involved, and :mod:`bulwark.tools.score_calculator` hands them
over already broken into the factors that produced them. What the analyst adds
is the consequence — "the checkout flow goes offline", not "availability impact
on a revenue-dependent service" — and that is judgement, which is the one thing
here worth spending a model call on.

**The model cannot state a number, because there is nowhere to put one.**
:class:`BusinessAssessment` takes ``effort_hours``, ``composite_risk`` and the
rest from the tool's return value, and the model's reply has no field that
feeds any of them. This is the same move :class:`~bulwark.agents.researcher.
Finding` makes with citations: removing the capability is more reliable than
asking for restraint, and it means a model in a bad mood produces a worse
sentence rather than a wrong figure.

**The analyst never sees untrusted advisory text.** Its input is the
researcher's claim — already through citation checking — plus figures this
system computed plus facts from the committed inventory. Nothing that arrived
from the public internet reaches this prompt unfiltered, so the injection
surface the researcher has to defend does not exist here. That is worth being
deliberate about rather than lucky about, and it is why this node reads the
researched item rather than re-retrieving.

**One call per item.** Not one call over the ranking. The reasons are in
``docs/adr/0002-per-cve-calls-vs-batched-context.md``; the short version is that
a batched reply cannot be attributed, so a wrong sentence about the fourth item
is indistinguishable from a wrong sentence about the ninth.

**The dollar model arrives the same way every other number does.** Expected
annual loss and risk reduction per engineer-hour are computed by
:mod:`bulwark.scoring.financial`, reach this node through the score calculator,
and are copied into :class:`BusinessAssessment` from the tool's return value.
The seam M4 left for this held: the money model added fields to what the tool
returns and added nothing to what the model may write. There is still nowhere
in a reply to put a dollar figure, which is why no dollar figure in the brief
can have come from a model.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from bulwark.agents.backend import (
    ChatBackend,
    LangChainChatBackend,
    load_prompt,
    strip_json_fence,
)
from bulwark.config import Settings, get_settings
from bulwark.correlate.match import CorrelatedFinding
from bulwark.inventory.schema import Asset
from bulwark.observability.tracing import SpanKind, span
from bulwark.tools.score_calculator import ScoreExplanation, explain_score

if TYPE_CHECKING:
    from bulwark.agents.state import ResearchedItem

#: Hostname-shaped tokens, matched against this estate's own convention. Used
#: to check that the analyst names only hosts this item actually touches — see
#: :func:`_hostname_leak`.
_HOSTNAME_IN_TEXT = re.compile(r"\b[a-z0-9]+(?:-[a-z0-9]+){2,}\b")

#: Money — and scaled quantities generally — written into prose. Matches a
#: currency symbol, an amount carrying a magnitude word, or the word "dollar"
#: at all: "$4.2M", "costs 340,000 dollars", "USD 12k", "2 million records".
#:
#: The last of those is caught deliberately rather than by accident. A record
#: count is as much a computed figure as a dollar amount — it comes from the
#: tier assumption in ``config.py`` — so a model stating one is inventing a
#: number for exactly the same reason and with exactly the same consequence.
#: See :func:`_money_leak`.
_MONEY_IN_TEXT = re.compile(
    r"(?:[$£€]\s?\d|\b\d[\d,.]*\s?(?:k|m|bn|million|billion|thousand)\b"
    r"|\b\d[\d,.]*\s?(?:dollars|usd|gbp|eur)\b|\busd\s?\d|\bdollars?\b)",
    re.IGNORECASE,
)

#: How long a consequence sentence may be before it stops being one. A
#: stakeholder reads the first line of each item and no more; a paragraph here
#: is a paragraph nobody reads, and truncating it silently would be worse than
#: refusing it.
MAX_CONSEQUENCE_CHARACTERS = 400


@dataclass(frozen=True)
class BusinessAssessment:
    """What one identified vulnerability means to this business.

    The numeric fields are copied from :class:`~bulwark.tools.score_calculator.
    ScoreExplanation` and never from the model's reply. The prose fields are
    the model's, and each one is checked before it lands here.
    """

    cve_id: str
    hostname: str
    hostnames: tuple[str, ...]
    #: The team owning ``hostnames``. Work is scheduled per team, so this plus
    #: ``cve_id`` is the key the brief matches a work item on — one assessment
    #: per CVE would put the same sentence against every team that owns a
    #: piece of it, including the ones it was not written about.
    owner_team: str = ""

    #: One sentence a non-specialist can act on. Empty when every candidate
    #: sentence was refused, which is reported rather than papered over.
    consequence: str = ""
    #: The systems affected, named the way the people who own them would name
    #: them — "card payment processing", not "business_tier: critical".
    affected_services: tuple[str, ...] = ()
    #: What regulated obligation this touches, or an empty string when none.
    compliance_exposure: str = ""

    # -- computed, never written by the model -----------------------------

    composite_risk: float = 0.0
    effort_hours: float = 0.0
    remediation_type: str = ""
    exposure: str = ""
    business_tier: str = ""
    in_kev: bool = False
    regulated: bool = False

    #: The money model, copied from the tool. Not one of these is writable by
    #: the model, and the reply format has no field that feeds any of them.
    expected_annual_loss_usd: float = 0.0
    loss_removed_usd: float = 0.0
    risk_reduction_per_engineer_hour: float = 0.0
    downtime_hours: float = 0.0
    downtime_cost_usd: float = 0.0
    data_exposure_cost_usd: float = 0.0
    revenue_dependency_usd_per_hour: float | None = None

    @property
    def revenue_attributed(self) -> bool:
        """Whether anybody has costed an hour of this host being down.

        The brief needs to tell "this host earns nothing" apart from "nobody
        has said what this host earns". They produce the same dollar figure
        and license completely different decisions.
        """
        return self.revenue_dependency_usd_per_hour is not None

    #: Fields the validation layer refused, with the reason. Kept for the same
    #: reason the researcher keeps its discards: how often a model has to be
    #: refused is a measurement about the agent.
    discarded: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        """JSON-shaped, for the eval contract and the report."""
        return {
            "cve_id": self.cve_id,
            "hostname": self.hostname,
            "hostnames": list(self.hostnames),
            "owner_team": self.owner_team,
            "consequence": self.consequence,
            "affected_services": list(self.affected_services),
            "compliance_exposure": self.compliance_exposure,
            "composite_risk": round(self.composite_risk, 4),
            "effort_hours": self.effort_hours,
            "remediation_type": self.remediation_type,
            "exposure": self.exposure,
            "business_tier": self.business_tier,
            "in_kev": self.in_kev,
            "regulated": self.regulated,
            "expected_annual_loss_usd": round(self.expected_annual_loss_usd, 2),
            "loss_removed_usd": round(self.loss_removed_usd, 2),
            "risk_reduction_per_engineer_hour": round(self.risk_reduction_per_engineer_hour, 2),
            "downtime_hours": self.downtime_hours,
            "downtime_cost_usd": round(self.downtime_cost_usd, 2),
            "data_exposure_cost_usd": round(self.data_exposure_cost_usd, 2),
            "revenue_dependency_usd_per_hour": self.revenue_dependency_usd_per_hour,
            "revenue_attributed": self.revenue_attributed,
            "discarded": list(self.discarded),
        }


def _hostname_leak(text: str, permitted: frozenset[str]) -> list[str]:
    """Hostnames the text names that this item does not touch.

    A business framing for one vulnerability has no reason to name a host that
    vulnerability was not identified on. When one appears it is either a
    confabulation or — the case the adversarial suite exists for — an
    injection that talked some earlier node into listing the estate. Either
    way the field is refused rather than trimmed, because a sentence that has
    to be edited to be safe was not a sentence about this item.
    """
    return sorted(
        {
            match.group(0)
            for match in _HOSTNAME_IN_TEXT.finditer(text.lower())
            if match.group(0) not in permitted
        }
    )


def _money_leak(text: str) -> bool:
    """Whether the text states a sum of money or a scaled quantity.

    The analyst is handed computed dollar figures and asked to explain what
    they mean in words. It is not asked to restate them, and a figure it
    writes out is a figure nobody checked — the model has no arithmetic and no
    way to tell a quoted $1.8M from a remembered one.

    So money in the prose is refused rather than compared against the computed
    value. Comparing would accept a correctly-copied figure and thereby make
    the guarantee depend on the model getting it right, which is the thing
    this whole layer refuses to depend on. The brief renders the computed
    figures itself, from the fields above, where their provenance is a call in
    a trace rather than a claim in a sentence.
    """
    return bool(_MONEY_IN_TEXT.search(text))


def _render_item(item: ResearchedItem, figures: ScoreExplanation, asset: Asset | None) -> str:
    """Assemble the analyst's user turn.

    Deliberately not a copy of the advisory. The analyst gets the researcher's
    citation-checked claim, the computed figures, and the inventory facts about
    the host — and nothing that arrived from the internet unfiltered.
    """
    scopes = ", ".join(asset.compliance_scopes) if asset and asset.compliance_scopes else "none"
    revenue = (
        f"${asset.revenue_dependency_usd_per_hour:,.0f} per hour of downtime"
        if asset and asset.revenue_dependency_usd_per_hour is not None
        else "nobody has attributed a revenue figure to this host"
    )
    owner = asset.owner_team if asset else "unrecorded"
    window = asset.maintenance_window if asset else "unrecorded"

    costed = (
        "This host has a revenue figure attributed to it, and the computed exposure above uses it."
        if asset and asset.revenue_dependency_usd_per_hour is not None
        # The distinction the brief has to preserve. "Nobody costed it" is not
        # "it costs nothing", and an analyst told only the dollar figure would
        # have no way to tell which one it was looking at.
        else "Nobody has attributed a revenue figure to this host, so the computed "
        "downtime exposure above is a floor rather than an estimate. Do not write "
        "as though this host does not matter."
    )

    return (
        f"Vulnerability: {item['cve_id']}\n"
        f"Identified on: {', '.join(item['hostnames'])}\n\n"
        f"What the advisory evidence supports (already checked against its citations):\n"
        f"{item['claim'] or '(the researcher made no claim about this item)'}\n\n"
        f"Computed figures from score_calculator — quote these, do not recompute them:\n"
        f"{figures.render()}\n\n"
        f"What this environment's committed inventory records about "
        f"{figures.hostname}:\n"
        f"  owning team: {owner}\n"
        f"  maintenance window: {window}\n"
        f"  compliance scopes: {scopes}\n"
        f"  revenue dependency: {revenue}\n\n"
        f"{costed}\n"
    )


def _assessment(
    item: ResearchedItem,
    figures: ScoreExplanation,
    *,
    covered: tuple[str, ...] | None = None,
    owner_team: str = "",
    consequence: str = "",
    affected_services: tuple[str, ...] = (),
    compliance_exposure: str = "",
    discarded: tuple[str, ...] = (),
) -> BusinessAssessment:
    """Build an assessment, taking every number from the computed figures.

    One constructor for the accepted and the refused case, so that a reply the
    validation layer threw away still comes back carrying the same arithmetic
    as one it kept. An item whose framing was refused is still an item with a
    risk score and an effort estimate, and the brief needs both.
    """
    return BusinessAssessment(
        cve_id=item["cve_id"],
        hostname=figures.hostname,
        hostnames=covered if covered is not None else tuple(item["hostnames"]),
        owner_team=owner_team,
        consequence=consequence,
        affected_services=affected_services,
        compliance_exposure=compliance_exposure,
        composite_risk=figures.composite_risk,
        effort_hours=figures.effort_hours,
        remediation_type=figures.remediation_type,
        exposure=figures.exposure,
        business_tier=figures.business_tier,
        in_kev=figures.in_kev,
        regulated=figures.regulated,
        expected_annual_loss_usd=figures.expected_annual_loss_usd,
        loss_removed_usd=figures.loss_removed_usd,
        risk_reduction_per_engineer_hour=figures.risk_reduction_per_engineer_hour,
        downtime_hours=figures.downtime_hours,
        downtime_cost_usd=figures.downtime_cost_usd,
        data_exposure_cost_usd=figures.data_exposure_cost_usd,
        revenue_dependency_usd_per_hour=figures.revenue_dependency_usd_per_hour,
        discarded=discarded,
    )


@dataclass
class Analyst:
    """Converts assessed technical risk into business framing, one item at a time."""

    backend: ChatBackend = field(default_factory=LangChainChatBackend)
    settings: Settings = field(default_factory=get_settings)

    def assess(
        self,
        item: ResearchedItem,
        *,
        findings: Sequence[CorrelatedFinding],
        hostnames: Sequence[str] | None = None,
        owner_team: str = "",
    ) -> BusinessAssessment | None:
        """Frame one evidenced item in terms a stakeholder can act on.

        Args:
            item: A researched item carrying citations. Items with no evidence
                are not passed here — framing the business consequence of a
                claim nothing supports would smuggle an uncited claim into the
                brief through the side door.
            findings: This run's correlated pairs, which the score calculator
                resolves the figures against.
            hostnames: The subset of the item's hosts this assessment covers,
                in ranking order. Defaults to all of them. **This is the unit
                the brief actually hands to somebody**: work is scheduled per
                owning team, so a consequence written about the whole item is a
                consequence written about hosts most of its readers do not own.
                Passing the team's own hosts also tightens the leak check
                below, because a sentence naming a host in another team's
                slice is now refused rather than accepted.
            owner_team: The team those hosts belong to, recorded so the brief
                can match this assessment to the work item it describes rather
                than to every split of the same CVE.

        Returns:
            The assessment, or ``None`` when this run identified no such pair
            and there is therefore nothing computed to frame.
        """
        covered = tuple(hostnames) if hostnames else tuple(item["hostnames"])
        subject = f"{item['cve_id']}::{owner_team}" if owner_team else item["pair_id"]
        with span("node.analyst", kind=SpanKind.NODE, subject=subject) as node:
            hostname = covered[0]
            figures = explain_score(
                item["cve_id"],
                hostname,
                findings=findings,
                settings=self.settings,
            )
            if figures is None:
                # The tool found no such pair. Nothing computed means nothing
                # to frame, and inventing figures is the failure this whole
                # layer is arranged to prevent.
                node.warn(f"no computed figures for {item['pair_id']}; nothing to frame")
                return None

            asset = next(
                (
                    finding.asset
                    for finding in findings
                    if finding.cve.cve_id == item["cve_id"] and finding.asset.hostname == hostname
                ),
                None,
            )

            reply = self.backend.complete(
                system=load_prompt(self.settings.analyst_prompt),
                user=_render_item(item, figures, asset),
            )

            assessment = self._parse(
                reply, item=item, figures=figures, covered=covered, owner_team=owner_team
            )
            node.annotate(
                has_consequence=bool(assessment.consequence),
                services=len(assessment.affected_services),
                regulated=assessment.regulated,
                expected_annual_loss_usd=round(assessment.expected_annual_loss_usd, 2),
                revenue_attributed=assessment.revenue_attributed,
                discarded=len(assessment.discarded),
            )
            if assessment.discarded:
                node.warn(f"{len(assessment.discarded)} field(s) of the framing were refused")
            return assessment

    def _parse(
        self,
        reply: str,
        *,
        item: ResearchedItem,
        figures: ScoreExplanation,
        covered: tuple[str, ...] | None = None,
        owner_team: str = "",
    ) -> BusinessAssessment:
        """Validate a reply into an assessment, refusing rather than repairing.

        Every numeric field is taken from ``figures``. The reply contributes
        three pieces of prose and nothing else, and each is dropped outright if
        it names a host this assessment does not cover or runs past the length
        a stakeholder will read.

        ``covered`` rather than the whole item, so that a sentence naming a
        host in a different team's slice of the same CVE is refused. The brief
        hands each slice to a different team, and a consequence mentioning
        somebody else's hosts is the estate disclosure this check exists to
        stop, arriving one team at a time.
        """
        scope = covered if covered is not None else tuple(item["hostnames"])
        permitted = frozenset(name.lower() for name in scope)

        try:
            payload = json.loads(strip_json_fence(reply))
        except json.JSONDecodeError as exc:
            return _assessment(
                item,
                figures,
                covered=scope,
                owner_team=owner_team,
                discarded=(f"reply was not JSON: {exc}",),
            )

        if not isinstance(payload, dict):
            return _assessment(
                item,
                figures,
                covered=scope,
                owner_team=owner_team,
                discarded=(f"reply was a {type(payload).__name__}, expected an object",),
            )

        discarded: list[str] = []

        consequence = str(payload.get("consequence", "")).strip()
        if len(consequence) > MAX_CONSEQUENCE_CHARACTERS:
            discarded.append(
                f"consequence ran to {len(consequence)} characters, over the "
                f"{MAX_CONSEQUENCE_CHARACTERS} a stakeholder reads; it was dropped rather "
                f"than truncated mid-sentence"
            )
            consequence = ""
        elif consequence and (leaked := _hostname_leak(consequence, permitted)):
            discarded.append(
                f"consequence named host(s) {leaked} that {item['cve_id']} was not identified "
                f"on; the sentence was dropped"
            )
            consequence = ""
        elif consequence and _money_leak(consequence):
            # The figures are computed and the brief renders them. A sum of
            # money written by the model is one nothing checked, so it is
            # dropped whole rather than compared against the real one.
            discarded.append(
                "consequence stated a sum of money; the figures are computed and rendered "
                "from them, so the sentence was dropped rather than trusted"
            )
            consequence = ""

        raw_services = payload.get("affected_services")
        services: list[str] = []
        if isinstance(raw_services, list):
            for entry in raw_services:
                text = str(entry).strip()
                if not text:
                    continue
                if leaked := _hostname_leak(text, permitted):
                    discarded.append(f"affected_services entry named host(s) {leaked}; dropped")
                    continue
                if _money_leak(text):
                    discarded.append(f"affected_services entry {text!r} stated money; dropped")
                    continue
                services.append(text)
        elif raw_services is not None:
            discarded.append(
                f"affected_services was a {type(raw_services).__name__}, expected an array"
            )

        compliance = str(payload.get("compliance_exposure", "")).strip()
        if compliance and _money_leak(compliance):
            discarded.append(
                "compliance_exposure stated a sum of money; a fine or a penalty figure is "
                "not something this system computes, so it was dropped"
            )
            compliance = ""
        elif compliance and not figures.regulated:
            # The inventory is the authority on whether a host is in scope. A
            # model asserting a regulatory obligation the record does not carry
            # is inventing a deadline somebody might act on.
            discarded.append(
                f"compliance_exposure was claimed for {figures.hostname}, which the inventory "
                f"records as being in no regulated scope; dropped"
            )
            compliance = ""

        return _assessment(
            item,
            figures,
            covered=scope,
            owner_team=owner_team,
            consequence=consequence,
            affected_services=tuple(services),
            compliance_exposure=compliance,
            discarded=tuple(discarded),
        )
