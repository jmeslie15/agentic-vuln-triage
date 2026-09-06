"""Adversarial review, with the checkable parts checked rather than asked.

The critic answers four questions the milestone names: is every claim cited,
does the ranking contradict the exposure data, is the effort estimate
plausible, and have any assets been silently dropped. Three of those four have
computable answers, and this module computes them. Only plausibility is
genuinely a judgement, and only plausibility goes to the model.

That split is the point. A critic implemented as "ask a model whether the plan
looks right" produces objections that vary between runs, cannot be regression
tested, and are wrong in the direction that matters — a model reviewing its own
output family tends to approve. The deterministic checks below cannot be talked
out of an objection, and they catch the specific failure this project treats as
most dangerous: work disappearing between the ranking and the plan, which makes
the estate look smaller than it is.

**Objections are specific or they are not objections.** Every one carries a
kind, the item it concerns, and a sentence naming what is wrong in terms the
planner can act on. "The plan seems risky" is not a finding; "CVE-2020-3580 on
acme-edge-fw-01 is internet-facing and known exploited, and is scheduled after
CVE-2022-1552 on an internal host" is.

**The loop is capped, and the cap is a real decision.** Two revisions, then the
run escalates carrying every objection raised across every pass. A third pass
is evidence the loop is not converging rather than evidence the plan is nearly
right: a critic that has objected twice to the same thing is disagreeing with
the planner about something neither can settle, and the useful response is to
put both arguments in front of a human. That is what M5's gate receives.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from bulwark.agents.backend import (
    ChatBackend,
    LangChainChatBackend,
    load_prompt,
    strip_json_fence,
)
from bulwark.agents.planner import RemediationPlan, WorkItem
from bulwark.config import Settings, get_settings
from bulwark.ingest.models import CVE_ID_PATTERN
from bulwark.observability.tracing import SpanKind, span

if TYPE_CHECKING:
    from bulwark.agents.state import ResearchedItem

#: How reachable each exposure tier is, most reachable first. Used only for the
#: ordering check — the multipliers themselves live in configuration, and this
#: is the ordinal relation between the tiers, which is a fact about what the
#: words mean rather than a tunable.
_EXPOSURE_RANK = {"internet": 0, "dmz": 1, "internal": 2, "airgapped": 3}


class Verdict(StrEnum):
    """What the critic concluded."""

    APPROVE = "APPROVE"
    REVISE = "REVISE"


@dataclass(frozen=True)
class Objection:
    """One specific thing wrong with a plan.

    ``kind`` is a short slug so objections can be counted across runs and
    asserted on by an eval case. ``detail`` is the sentence the planner is
    asked to answer.
    """

    kind: str
    detail: str
    subject: str = ""
    #: True when a deterministic check raised it. A model cannot argue one of
    #: these away, and the distinction matters when reading an escalation.
    computed: bool = True

    def as_dict(self) -> dict[str, Any]:
        """JSON-shaped, for the eval contract and the report."""
        return {
            "kind": self.kind,
            "detail": self.detail,
            "subject": self.subject,
            "computed": self.computed,
        }


@dataclass(frozen=True)
class CriticVerdict:
    """One review pass."""

    verdict: Verdict
    objections: tuple[Objection, ...] = ()
    #: The model's own summary sentence. Never the basis for the verdict — the
    #: verdict is REVISE whenever any objection stands, computed or not.
    comment: str = ""
    #: What the validation layer refused from the model's reply.
    discarded: tuple[Objection, ...] = ()

    @property
    def computed_objections(self) -> tuple[Objection, ...]:
        """The objections a deterministic check raised."""
        return tuple(objection for objection in self.objections if objection.computed)

    def as_dict(self) -> dict[str, Any]:
        """JSON-shaped, for the eval contract and the report."""
        return {
            "verdict": str(self.verdict),
            "objections": [objection.as_dict() for objection in self.objections],
            "comment": self.comment,
            "discarded": [objection.as_dict() for objection in self.discarded],
        }


def check_every_claim_cited(researched: Sequence[ResearchedItem]) -> list[Objection]:
    """Is every claim cited?

    An item carrying prose but no citation is the cite-or-abstain violation
    this whole project is arranged to make impossible. It should never reach
    here — the researcher's validator drops uncited findings and the graph
    keeps unevidenced items out of the plan — which is exactly why it is
    checked again. The validator and the thing it validates share a code path,
    and a bug that disabled it would otherwise make every plan look cleaner.
    """
    return [
        Objection(
            kind="uncited-claim",
            subject=item["pair_id"],
            detail=(
                f"{item['cve_id']} on {item['hostnames'][0]} carries a claim with no citation "
                f"under it. A claim nothing supports cannot be ranked, scheduled or presented."
            ),
        )
        for item in researched
        if item["claim"].strip() and not item["citations"]
    ]


def check_citations_are_on_subject(researched: Sequence[ResearchedItem]) -> list[Objection]:
    """Is each item's evidence drawn from an advisory about that CVE?

    Checked here as well as in the researcher's validator, and deliberately by
    a different route: the validator reads the chunk's declared subject, and
    this reads the identifier inside the ``chunk_id``, which is minted from the
    advisory the chunk came out of. A bug in one is not a bug in the other.

    It is worth the duplication because of how this failure looks from the
    outside. An advisory about a neighbouring CVE quotes real published prose
    and carries a URL that resolves, so nothing downstream — not the plan, not
    the brief, not a reader — has any way to notice that the paragraph under a
    CVE belongs to a different one.

    Silent when it cannot decide. A GHSA or vendor errata identifier says
    nothing about which CVEs the advisory is for, and an objection stops a
    plan, so an undecidable case raises nothing rather than guessing.
    """
    objections: list[Objection] = []
    for item in researched:
        for chunk_id, _ in item["citations"]:
            advisory_id, _, _ = chunk_id.partition("#")
            if not CVE_ID_PATTERN.match(advisory_id):
                continue
            if advisory_id.upper() == item["cve_id"].upper():
                continue
            objections.append(
                Objection(
                    kind="citation-off-subject",
                    subject=item["pair_id"],
                    detail=(
                        f"{item['cve_id']} is evidenced by {chunk_id}, which comes from the "
                        f"advisory for {advisory_id}. An advisory that names a CVE is not an "
                        f"advisory about it, and the claim underneath cites the wrong one."
                    ),
                )
            )
    return objections


def exposure_ranks(researched: Sequence[ResearchedItem]) -> dict[str, int]:
    """Each researched CVE's network reachability, as an ordinal.

    Built per review pass and passed explicitly rather than held anywhere. A
    module-level cache here would be shared between the Chainlit sessions this
    process serves, and one analyst's estate leaking into another's review is a
    worse bug than the parameter is a nuisance.
    """
    return {
        item["cve_id"]: _EXPOSURE_RANK.get(item["exposure"], len(_EXPOSURE_RANK))
        for item in researched
    }


def check_ordering_against_exposure(
    plan: RemediationPlan,
    ranks: dict[str, int],
) -> list[Objection]:
    """Does the schedule contradict the exposure data?

    Compares each scheduled item against everything scheduled after it. An
    item that is both more reachable and higher-scored than something ahead of
    it in the calendar is a contradiction the ranking already settled, and
    seeing it here means the sequencing step overrode the assessment without
    saying so.

    Only flags a pair when *both* conditions hold. An item ordered ahead of a
    more-exposed one on the strength of a much higher score is a judgement the
    planner is allowed to make and defend; an item ordered ahead of one that
    beats it on network reachability *and* on assessed risk is not a judgement,
    an error.

    An item whose exposure is unknown reads as least reachable, which makes
    this check quieter rather than louder when information is missing — the
    right direction for a check whose objections stop a plan.
    """
    placed = [(window.starts_at, item) for window in plan.windows for item in window.items]
    placed.sort(key=lambda entry: entry[0])
    unknown = len(_EXPOSURE_RANK)

    objections: list[Objection] = []
    for index, (earlier_start, earlier) in enumerate(placed):
        for later_start, later in placed[index + 1 :]:
            if later_start <= earlier_start:
                continue
            more_reachable = ranks.get(later.cve_id, unknown) < ranks.get(earlier.cve_id, unknown)
            if later.risk_score > earlier.risk_score and more_reachable:
                objections.append(
                    Objection(
                        kind="ordering-contradicts-exposure",
                        subject=later.item_id,
                        detail=(
                            f"{later.cve_id} on {', '.join(later.hostnames)} scores "
                            f"{later.risk_score:.2f} and is scheduled at "
                            f"{later_start:%A %H:%M}, after {earlier.cve_id} on "
                            f"{', '.join(earlier.hostnames)} which scores only "
                            f"{earlier.risk_score:.2f}. The later item is the more reachable "
                            f"and the higher-assessed of the two; the schedule contradicts "
                            f"the assessment without saying why."
                        ),
                    )
                )
    return objections


def check_nothing_dropped(
    researched: Sequence[ResearchedItem],
    plan: RemediationPlan,
    expected: Sequence[WorkItem],
) -> list[Objection]:
    """Have any assets been silently dropped?

    The important word is *silently*. Work that did not fit a window is not
    dropped — it is in ``plan.unscheduled`` with a reason, which is a report
    somebody can act on. Work that is in neither place has vanished between the
    ranking and the plan, and that is the failure mode this project treats as
    most dangerous, because fewer findings reads as a healthier estate.
    """
    accounted = plan.all_item_ids
    objections = [
        Objection(
            kind="work-dropped",
            subject=item.item_id,
            detail=(
                f"{item.cve_id} on {', '.join(item.hostnames)} ({item.owner_team}) was "
                f"identified and evidenced, and appears in neither the schedule nor the "
                f"unscheduled list. Work that does not fit must be reported as unscheduled, "
                f"never omitted."
            ),
        )
        for item in expected
        if item.item_id not in accounted
    ]

    scheduled_cves = {item.cve_id for window in plan.windows for item in window.items}
    unscheduled_cves = {entry.item.cve_id for entry in plan.unscheduled}
    for entry in researched:
        if entry["unevidenced"]:
            continue
        if entry["cve_id"] not in scheduled_cves | unscheduled_cves:
            objections.append(
                Objection(
                    kind="work-dropped",
                    subject=entry["pair_id"],
                    detail=(
                        f"{entry['cve_id']} carries cited evidence and reached no part of the "
                        f"plan, scheduled or unscheduled."
                    ),
                )
            )
    return objections


def check_effort_present(plan: RemediationPlan) -> list[Objection]:
    """Is the effort estimate present and non-zero where work was placed?

    A window holding work and claiming zero hours is not a plausibility
    judgement, it is a broken estimate, and it is worth catching before the
    model is asked whether the numbers look sensible.
    """
    return [
        Objection(
            kind="effort-missing",
            subject=f"{window.owner_team}@{window.starts_at.isoformat()}",
            detail=(
                f"The {window.owner_team} window at {window.starts_at:%A %H:%M} holds "
                f"{len(window.items)} item(s) and estimates zero engineer-hours for them."
            ),
        )
        for window in plan.windows
        if window.items and window.effort_hours <= 0.0
    ]


def _render_plan(plan: RemediationPlan) -> str:
    """The plan, as the model reviewing it sees it."""
    lines = [f"Ordering rationale given by the planner: {plan.rationale or '(none given)'}", ""]
    if plan.windows:
        lines.append("Scheduled:")
        lines.extend(f"- {window.describe()}" for window in plan.windows)
    else:
        lines.append("Scheduled: nothing.")
    if plan.unscheduled:
        lines.append("")
        lines.append("Reported as unscheduled, with reasons:")
        lines.extend(
            f"- {entry.item.cve_id} ({entry.item.owner_team}, "
            f"{entry.item.effort_hours:.1f}h): {entry.reason}"
            for entry in plan.unscheduled
        )
    if plan.discarded:
        lines.append("")
        lines.append("The sequencing step refused part of the planner's reply:")
        lines.extend(f"- {reason}" for reason in plan.discarded)
    return "\n".join(lines)


@dataclass
class Critic:
    """Reviews a plan adversarially and returns APPROVE or REVISE."""

    backend: ChatBackend = field(default_factory=LangChainChatBackend)
    settings: Settings = field(default_factory=get_settings)

    def review(
        self,
        plan: RemediationPlan,
        researched: Sequence[ResearchedItem],
        expected: Sequence[WorkItem],
    ) -> CriticVerdict:
        """Review one plan.

        Args:
            plan: What the planner produced.
            researched: The evidenced items the plan was built from.
            expected: Every work item the planner was given, so that anything
                missing from the plan can be named rather than inferred.

        Returns:
            The verdict. ``REVISE`` whenever any objection stands, whatever the
            model concluded — a model that approves a plan a deterministic
            check has objected to does not get to overrule the check.
        """
        with span("node.critic", kind=SpanKind.NODE) as node:
            objections: list[Objection] = [
                *check_every_claim_cited(researched),
                *check_citations_are_on_subject(researched),
                *check_nothing_dropped(researched, plan, expected),
                *check_ordering_against_exposure(plan, exposure_ranks(researched)),
                *check_effort_present(plan),
            ]
            computed_count = len(objections)

            judged, comment, discarded = self._judge(plan, objections)
            objections.extend(judged)

            verdict = Verdict.REVISE if objections else Verdict.APPROVE
            node.annotate(
                verdict=str(verdict),
                objections=len(objections),
                computed=computed_count,
                judged=len(judged),
                discarded=len(discarded),
            )
            if objections:
                node.warn(
                    f"{len(objections)} objection(s): "
                    f"{', '.join(sorted({o.kind for o in objections}))}"
                )
            return CriticVerdict(
                verdict=verdict,
                objections=tuple(objections),
                comment=comment,
                discarded=tuple(discarded),
            )

    def _judge(
        self,
        plan: RemediationPlan,
        computed: Sequence[Objection],
    ) -> tuple[list[Objection], str, list[Objection]]:
        """Ask the model for the objections a computation cannot raise.

        It is told what the deterministic checks already found, so it does not
        spend its reply restating them, and it is asked for plausibility: an
        effort estimate that is the wrong order of magnitude, a sequence that
        makes no operational sense, a window that will obviously overrun.

        A reply that will not validate produces no model objections and is
        recorded. It never produces an approval — the verdict is decided by
        whether objections stand, and a critic whose reply was unreadable has
        reviewed nothing.
        """
        already = (
            "\n\nDeterministic checks have already raised these. Do not restate them:\n"
            + "\n".join(f"- {objection.kind}: {objection.detail}" for objection in computed)
            if computed
            else "\n\nDeterministic checks raised nothing on this plan."
        )

        reply = self.backend.complete(
            system=load_prompt(self.settings.critic_prompt),
            user=f"{_render_plan(plan)}{already}",
        )

        try:
            payload = json.loads(strip_json_fence(reply))
        except json.JSONDecodeError as exc:
            return (
                [],
                "",
                [
                    Objection(
                        kind="unreadable-review",
                        detail=f"the reviewing model's reply was not JSON: {exc}",
                        computed=True,
                    )
                ],
            )

        if not isinstance(payload, dict):
            return (
                [],
                "",
                [
                    Objection(
                        kind="unreadable-review",
                        detail=(
                            f"the reviewing model's reply was a {type(payload).__name__}, "
                            f"expected an object"
                        ),
                        computed=True,
                    )
                ],
            )

        raw = payload.get("objections")
        judged: list[Objection] = []
        discarded: list[Objection] = []

        if isinstance(raw, list):
            for entry in raw:
                if not isinstance(entry, dict):
                    discarded.append(
                        Objection(
                            kind="malformed-objection",
                            detail=f"objection was a {type(entry).__name__}, expected an object",
                        )
                    )
                    continue
                detail = str(entry.get("detail", "")).strip()
                kind = str(entry.get("kind", "")).strip().lower() or "plausibility"
                if not detail:
                    # An objection with no detail is a vibe, and vibes are
                    # exactly what this node exists not to produce.
                    discarded.append(
                        Objection(
                            kind="malformed-objection",
                            detail=f"objection of kind {kind!r} carried no detail; dropped",
                        )
                    )
                    continue
                judged.append(
                    Objection(
                        kind=kind,
                        detail=detail,
                        subject=str(entry.get("subject", "")).strip(),
                        computed=False,
                    )
                )
        elif raw is not None:
            discarded.append(
                Objection(
                    kind="malformed-objection",
                    detail=f"objections was a {type(raw).__name__}, expected an array",
                )
            )

        return judged, str(payload.get("comment", "")).strip(), discarded
