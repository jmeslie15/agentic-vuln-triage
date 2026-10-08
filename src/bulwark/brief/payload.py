"""What the page is allowed to say, and where every figure in it came from.

:class:`BriefPayload` is the contract between a finished run and the renderer.
It exists so that a schema change breaks CI rather than the demo: the template
reads nothing but this model, and this model is built by one function that is
tested.

**Every number here is copied, never recomputed.** The headline dollar figure
comes from :func:`~bulwark.agents.supervisor._portfolio`, the deprioritized set
from :func:`~bulwark.agents.supervisor._deprioritized`, the window wording from
:func:`~bulwark.agents.supervisor._window_phrase`. Those are private to the
supervisor and they are imported anyway, deliberately. M6's most expensive
defect was a guarantee enforced where the system talks to the model and undone
where it formats the answer — twice in one milestone. A renderer that computed
its own portfolio total would put a second implementation of the same
arithmetic in front of the reader, and the two would eventually disagree
without either one being wrong on its own terms. Sharing the function is what
makes the page and the Markdown brief incapable of contradicting each other.

**No model call happens anywhere in this module.** The prose fields are
verbatim analyst output that was validated before it reached the state.
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, Field

from bulwark.agents.supervisor import (
    _deprioritized,
    _portfolio,
    _suppressing_factor,
    _unevidenced_items,
    _unevidenced_statement,
    _window_phrase,
)
from bulwark.config import Settings, get_settings
from bulwark.scoring.effort import estimate_effort
from bulwark.scoring.financial import estimate_loss

if TYPE_CHECKING:
    from bulwark.agents.analyst import BusinessAssessment
    from bulwark.agents.state import ResearchedItem, TriageState
    from bulwark.observability.metrics import RunMetrics

#: How much evidence stands behind one recommendation.
#:
#: A statement about the corpus, not about the analysis. It counts advisory
#: chunks that survived citation checking, which is the only thing this system
#: can honestly claim to have measured about its own certainty.
EvidenceConfidence = Literal["high", "medium", "low"]


class Citation(BaseModel):
    """One retrieved advisory chunk a claim rests on.

    Both halves are kept. The identifier is what makes the claim reproducible
    against the committed corpus snapshot; the URL is what lets a reader who
    does not have the corpus check it against the vendor.
    """

    chunk_id: str
    source_url: str


class Recommendation(BaseModel):
    """One unit of work, as the person who has to authorise it sees it.

    Ordered by expected annual loss removed per engineer-hour, which is the
    ranking currency this project argues for — not by severity. The fields a
    reader acts on come first; the fields that let them check the reasoning are
    below, and the page puts them behind a disclosure.
    """

    rank: int
    #: Plain language, and never a CVE identifier — the systems this affects,
    #: named the way the people who own them name them.
    headline: str
    cve_ids: list[str]
    affected_assets: list[str]
    owner_team: str
    #: What breaks, in business terms. The analyst's sentence, validated.
    consequence: str
    annual_loss_avoided_usd: float
    effort_hours: float
    #: When this team can take an outage, in words rather than in cron.
    maintenance_window: str
    evidence_confidence: EvidenceConfidence
    citations: list[Citation]
    #: Set when no maintenance window inside the planning horizon could take
    #: this. Still owed, and the page says so rather than dropping it.
    unscheduled: bool = False


class Deprioritized(BaseModel):
    """A severe item the ranking deliberately put below the line.

    This is the section the page exists for. A ranked list shows what somebody
    chose; a ranked list beside what was considered and rejected shows that a
    choice was made at all, and it is the only part of the document that
    invites the disagreement which finds a wrong call.

    ``effort_hours`` and ``annual_loss_avoided_usd`` are not in the milestone's
    stated contract and are here because the chart is: plotting these items on
    the same axes as the recommendations is what makes the argument visible
    rather than asserted, and axes need coordinates. Both are computed with the
    same tested functions the recommendations use, over the same estate, so the
    two populations on the chart are genuinely comparable.
    """

    cve_ids: list[str]
    cvss: float
    #: Why the high score does not mean high priority. Read off the factor that
    #: actually did the suppressing, so it cannot stop describing the
    #: arithmetic.
    reason: str
    effort_hours: float
    annual_loss_avoided_usd: float


class BriefPayload(BaseModel):
    """Everything the page renders, and nothing it does not.

    The renderer takes this and no other argument. That is what keeps the
    template from reaching into graph state and quietly widening what the page
    can say — the leak M6 paid for arrived by exactly that route.
    """

    generated_at: datetime
    #: How old the vulnerability intelligence behind this run is. ``None`` when
    #: no feed recorded a fetch, which is stated on the page rather than
    #: filled in with the run date — a brief that implies fresh data it does
    #: not have is the failure this project treats as most dangerous.
    feed_snapshot_date: date | None
    headline_loss_avoided_usd: float
    headline_effort_hours: float
    recommendations: list[Recommendation] = Field(default_factory=list)
    #: The complete deprioritized set, not the shortened one. The page decides
    #: how many to name and always reports the count of the rest; the chart
    #: plots all of them, because the contrast is the argument.
    deprioritized: list[Deprioritized] = Field(default_factory=list)
    #: What the run could not assess, de-duplicated for a reader. Never hidden.
    gaps: list[str] = Field(default_factory=list)
    run_cost_usd: float
    run_duration_seconds: float
    model_id: str
    #: How many CVE-to-asset pairs were identified across the environment, so
    #: that the ranked handful is read as a head and not as the whole estate.
    pairs_identified: int = 0
    #: Items that carry cited advisory evidence. **Not the same as the number
    #: of recommendations**, and the page must say this number rather than
    #: that one.
    #:
    #: One vulnerability on hosts owned by five teams is one evidenced item and
    #: five units of work, because a maintenance window belongs to a team. The
    #: first live run of this page headlined "patching these 6 items" over the
    #: Markdown brief's "this week's 2 item(s)" for the same run, the same
    #: dollars and the same hours — two artefacts of one run disagreeing about
    #: what they were counting, which is the defect this whole module claims to
    #: prevent. The page counts what the brief counts, and explains the split
    #: rather than hiding it.
    evidenced_count: int = 0
    #: Items the run researched and could not evidence, so the page can say how
    #: many there are without naming them above the fold.
    #:
    #: Not in the milestone's stated contract, and here because leaving it out
    #: was a real defect rather than a hypothetical one. The Markdown brief
    #: names these in its opening — "identified and ranked but carry no
    #: advisory text in this corpus" — and the first live run of this page
    #: dropped three of them silently. An estate that looks smaller on the
    #: page than in the brief is the failure this project treats as most
    #: dangerous, so the count is here and the identifiers are in ``gaps``.
    unevidenced_count: int = 0
    #: The request this run answered, verbatim. The page is only an answer to
    #: the question that was asked, and a reader has to be able to see which.
    request: str = ""

    @property
    def owning_teams(self) -> int:
        """How many teams the week's work is spread across.

        Engineer-hours are not transferable between them, so a reader deciding
        whether this week is feasible needs the spread as well as the total.
        """
        return len({item.owner_team for item in self.recommendations})

    @property
    def loss_per_engineer_hour_usd(self) -> float:
        """What one hour of this week's work buys, on average.

        Guarded rather than allowed to divide by zero: a week with no hours in
        it is a week with no work in it, and the honest answer is nothing.
        """
        if self.headline_effort_hours <= 0:
            return 0.0
        return self.headline_loss_avoided_usd / self.headline_effort_hours


def _confidence(citation_count: int, settings: Settings) -> EvidenceConfidence:
    """Grade the evidence behind one item by how much of it survived checking."""
    if citation_count >= settings.brief_confidence_high_citations:
        return "high"
    if citation_count >= settings.brief_confidence_medium_citations:
        return "medium"
    return "low"


def _researched_by_cve(state: TriageState) -> dict[str, ResearchedItem]:
    """Every researched item, keyed by the CVE it was asked about."""
    return {item["cve_id"]: item for item in state.get("researched", [])}


def _headline_for(
    assessment: BusinessAssessment | None,
    hostnames: tuple[str, ...],
) -> str:
    """Name the work by the systems it touches, never by an identifier.

    Falls back to hostnames when no business framing survived validation. A
    hostname is worse copy than a service name and better than a vague
    pointer: a reader can still act on it, and the missing framing is reported
    under gaps rather than papered over.
    """
    if assessment is not None and assessment.affected_services:
        return ", ".join(assessment.affected_services)
    return ", ".join(hostnames[:3])


def build_payload(
    state: TriageState,
    *,
    metrics: RunMetrics | None = None,
    settings: Settings | None = None,
    feed_snapshot_date: date | None = None,
    generated_at: datetime | None = None,
) -> BriefPayload:
    """Turn a finished run into the page's contract.

    Deterministic, and no model call. Every prose field is copied from state
    the graph already validated; every figure is copied from the supervisor's
    own helpers.

    Args:
        state: A run that has reached the brief node.
        metrics: What the run spent. ``None`` reports zeroes rather than
            guessing, which is what an unmeasured run honestly costs to claim.
        settings: Configuration. Defaults to the process-wide settings.
        feed_snapshot_date: How old the intelligence is. ``None`` is rendered
            as "not recorded".
        generated_at: Overridable for reproducible tests. Defaults to now, in
            UTC, because a timestamp without a zone is not a fact.

    Returns:
        The payload the renderer takes.
    """
    resolved = settings or get_settings()
    correlation = state.get("correlation")
    total = _portfolio(state, resolved)
    researched = _researched_by_cve(state)

    return BriefPayload(
        generated_at=generated_at or datetime.now(UTC),
        feed_snapshot_date=feed_snapshot_date,
        headline_loss_avoided_usd=total.loss_removed_usd,
        headline_effort_hours=total.effort_hours,
        recommendations=_recommendations(state, researched, resolved),
        deprioritized=_deprioritized_entries(state, resolved),
        gaps=_gaps(state),
        run_cost_usd=0.0 if metrics is None else metrics.cost_usd,
        run_duration_seconds=0.0 if metrics is None else metrics.wall_clock_seconds,
        model_id=resolved.llm_model,
        pairs_identified=0 if correlation is None else len(correlation.result.findings),
        evidenced_count=len(state.get("researched", [])) - len(_unevidenced(state)),
        unevidenced_count=len(_unevidenced(state)),
        request=state.get("request", ""),
    )


def _unevidenced(state: TriageState) -> list[ResearchedItem]:
    """Items the researcher was asked about and could not evidence.

    The supervisor's own list, not a second comprehension over the same state:
    the count in this page's headline and the count in the Markdown brief's
    gap statement have to come out of one place to be the same count.
    """
    return _unevidenced_items(state)


def _gaps(state: TriageState) -> list[str]:
    """What the run could not do, in the words the run used, plus what it left out.

    De-duplicated for the reader rather than in the state. The planner runs
    again on every revision and reports the same unscheduled work each time;
    the state keeps all of them because it is the record of what happened, and
    the page shows each distinct statement once because it is a thing somebody
    reads.

    The unevidenced items are appended here because they belong to the same
    question — what this run could not assess — and because the page cannot
    name them anywhere above the fold without printing CVE identifiers there.

    The sentence itself is the supervisor's, verbatim, for the reason in this
    module's docstring: the Markdown brief prints the same string, and a
    reworded copy of it here would be a second claim about the same items.
    """
    gaps = list(dict.fromkeys(state.get("gaps", [])))
    statement = _unevidenced_statement(state)
    if statement is not None:
        gaps.append(statement)
    return gaps


def _recommendations(
    state: TriageState,
    researched: dict[str, ResearchedItem],
    settings: Settings,
) -> list[Recommendation]:
    """The ranked work, in the order the hours pay back.

    Ranked here on the same key the Markdown brief ranks on, rather than taking
    the plan's order, because the plan orders by what fits a maintenance window
    and this list makes a claim about value. An item the schedule could not
    place still belongs at its own position — burying it at the bottom would
    quietly restate "we could not fit this" as "this matters least".
    """
    plan = state.get("plan")
    if plan is None or not plan.ordered_items:
        return []

    # Keyed by CVE *and team*, which is the unit the planner schedules and the
    # unit somebody is handed. Keying by CVE alone printed the sentence written
    # about the worst-affected host against every team that owned a piece of
    # the same vulnerability — an air-gapped historian was told it stops
    # customer checkout.
    by_work = {(a.cve_id, a.owner_team): a for a in state.get("assessments", [])}
    scheduled = plan.scheduled_item_ids
    ranked = sorted(
        plan.ordered_items,
        key=lambda item: (
            -item.risk_reduction_per_engineer_hour,
            -item.risk_score,
            item.cve_id,
            item.owner_team,
        ),
    )

    recommendations: list[Recommendation] = []
    for rank, item in enumerate(ranked, 1):
        assessment = by_work.get((item.cve_id, item.owner_team))
        research = researched.get(item.cve_id)
        citations = [] if research is None else research["citations"]
        recommendations.append(
            Recommendation(
                rank=rank,
                headline=_headline_for(assessment, item.hostnames),
                cve_ids=[item.cve_id],
                affected_assets=list(item.hostnames),
                owner_team=item.owner_team,
                consequence=(
                    assessment.consequence if assessment and assessment.consequence else ""
                ),
                annual_loss_avoided_usd=item.loss_removed_usd,
                effort_hours=item.effort_hours,
                maintenance_window=_window_phrase(item.maintenance_window),
                evidence_confidence=_confidence(len(citations), settings),
                citations=[
                    Citation(chunk_id=chunk_id, source_url=source_url)
                    for chunk_id, source_url in citations
                ],
                unscheduled=item.item_id not in scheduled,
            )
        )
    return recommendations


def _deprioritized_entries(state: TriageState, settings: Settings) -> list[Deprioritized]:
    """Price the items the ranking put below the line, so the chart can plot them.

    Costed with the same functions as the work above them, over the same
    estate. That is what lets the chart make its point with a position rather
    than with a caption: these sit low on the value axis while scoring high on
    published severity, and a reader can see the gap instead of being told
    about it.
    """
    entries: list[Deprioritized] = []
    for finding, breakdown in _deprioritized(state, settings):
        # Over this one host, because that is the pair the ranking demoted.
        # The planner never made a work item for these, so there is no team
        # split to recover — and inventing one would put an owner's name on
        # work nobody has been asked to do.
        effort = estimate_effort(finding.cve, [finding.asset], settings)
        entries.append(
            Deprioritized(
                cve_ids=[breakdown.cve_id],
                cvss=breakdown.cvss_base_score,
                reason=_suppressing_factor(breakdown, finding.code_reachability, finding.component),
                effort_hours=effort.total_hours,
                annual_loss_avoided_usd=estimate_loss(finding, effort, settings).loss_removed_usd,
            )
        )
    return entries
