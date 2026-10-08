"""The graph's state, versioned from the first commit that has one.

Retrofitting state versioning is where projects like this rot. The shape below
is going to change — M5 adds an approval decision and a drafted ticket, M6 adds
dollar figures — and every one of those changes will land while somewhere there
is a serialised state from an older run: a LangGraph checkpoint, a captured
eval output, a bug report with a state dump attached. Without a version field
those are indistinguishable from a state the current code produced, and the
failure mode is silent: a missing key reads as an empty list, and a run that
lost half its work looks like a run that found nothing.

So :data:`STATE_VERSION` goes in now, at 1, while there is nothing to migrate
and the discipline is free.

**M5 added eight keys and did not bump it**, which is the rule below working
rather than being ignored: every one of them is new and optional, so a state
written before the human gate existed reads correctly under this code — it has
no decision on it, which is exactly what a run that never reached a gate should
look like. The bump is owed when a key is removed, renamed, or changes meaning,
and none of those happened.

**M7 added one key to :class:`ResearchedItem` and did not bump it either.**
``set_aside_cve_ids`` is optional and absent from every state written before
it, which reads correctly as "nothing was set aside for this item" — the thing
such a run is in fact known to have done. Every site that reads it uses
``.get``, because a key that old states lack is not a key the code may index.

**The migration expectation.** Bump :data:`STATE_VERSION` whenever a key is
removed, renamed, or changes meaning — adding an optional key does not need it,
because old states read correctly with the new code. Loading a state whose
version this code does not recognise is an error, not a best-effort read: see
:func:`check_state_version`. There is deliberately no migration function here
yet, because there is nothing to migrate and writing a speculative one would be
scaffolding for a milestone that has not happened.

**Why keys accumulate rather than overwrite.** ``gaps``, ``consultations`` and
``reviews`` carry :func:`operator.add` reducers, so a node appends to them
instead of replacing them. That is not a convenience. A degraded run is one
where several nodes each lost something, and a gap statement that only
remembers the last failure describes the run inaccurately. The same argument
applies to the critic: the escalation at the end of the revision loop has to
carry every objection raised along the way, not only the ones that survived to
the last pass.
"""

from __future__ import annotations

import operator
from typing import Annotated, NotRequired, TypedDict

# Imported for real rather than under ``TYPE_CHECKING``, and that is a
# requirement rather than a style choice: LangGraph reads this schema with
# ``typing.get_type_hints`` when the graph is compiled, which evaluates every
# annotation at runtime. Deferred imports here produce a ``NameError`` at
# compile time — a failure that only appears when the graph is built, never
# when the module is imported, which is the worst place to meet it.
#
# Safe because the dependency runs one way: each specialist imports this module
# only under ``TYPE_CHECKING``, so nothing here can close a cycle.
from bulwark.agents.analyst import BusinessAssessment
from bulwark.agents.approval import ApprovalDecision, ApprovalRequest, PlanDiff
from bulwark.agents.correlator import CorrelationReport, LLMConsultation
from bulwark.agents.critic import CriticVerdict
from bulwark.agents.planner import RemediationPlan
from bulwark.agents.supervisor import TaskList
from bulwark.correlate.match import CorrelatedFinding
from bulwark.scoring.risk import RiskBreakdown
from bulwark.tools.ticket_draft import TicketDraft

#: The state schema this code writes and understands. See the module docstring
#: for when to bump it.
STATE_VERSION = 1


class StateVersionError(ValueError):
    """A state was produced by a schema version this code does not understand.

    Raised rather than tolerated. A best-effort read of an unknown state
    produces a run that looks complete and is not, which is the failure this
    whole module exists to prevent.
    """

    def __init__(self, found: int) -> None:
        """Name the version found and the one this code speaks."""
        self.found = found
        super().__init__(
            f"graph state is version {found}; this build understands version "
            f"{STATE_VERSION}. Re-run rather than reading it — a state from a "
            f"different schema cannot be interpreted safely."
        )


class ResearchedItem(TypedDict):
    """One CVE-to-asset pair the researcher was asked about, and what came back.

    The unit the graph moves around after correlation. It is a *pair* rather
    than a CVE, because the same vulnerability on an internet-facing host and
    on an air-gapped one are two different problems — collapsing them is the
    mistake this project exists to avoid.
    """

    cve_id: str
    #: Every host this CVE was identified on, in ranking order. The pair the
    #: research question was asked about is the first.
    hostnames: list[str]
    #: The pair the model was actually asked about, as ``CVE-ID@hostname``.
    pair_id: str
    #: The researcher's prose, already citation-checked. Empty when it
    #: abstained.
    claim: str
    #: ``(chunk_id, source_url)`` for every surviving finding. Empty means the
    #: item carries no evidence and must not be presented as a ranked claim.
    citations: list[tuple[str, str]]
    #: The deterministic composite risk score for this pair.
    risk_score: float
    exposure: str
    business_tier: str
    in_kev: bool
    epss_probability: float
    cvss_base_score: float
    #: Set when the researcher abstained or every claim it made was discarded.
    unevidenced: bool
    #: CVE identifiers the research call returned evidence about instead of
    #: this item's own, set aside rather than filed under it. Non-empty means
    #: the item came back unevidenced because what came back was about
    #: something else — a different fact from nothing coming back at all, and
    #: the one the brief is entitled to state. Absent on states written before
    #: this key existed, so read it with ``.get``.
    set_aside_cve_ids: NotRequired[list[str]]


class TriageState(TypedDict, total=False):
    """Everything one run of the graph knows.

    ``total=False`` so that a node can return a partial update — which is the
    shape LangGraph merges — while :func:`initial_state` guarantees every key
    is present before the first node runs. The optionality is about *writes*,
    not about reads: nothing in the graph ever has to defend against a missing
    key, because the entry point filled them all in.
    """

    #: Schema version of this state. See :data:`STATE_VERSION`.
    state_version: int

    # -- how to find this run again ---------------------------------------
    #
    # A run that stops for a human is a run that has to be picked up again
    # later, possibly from another thread, and these three are how. They are in
    # the state rather than in an object the caller has to hold onto, because
    # the caller that resumes the run is the interface, and an interface that
    # had to keep a handle alive across a person's coffee break would lose runs
    # for the most ordinary of reasons.

    #: The trace this run writes to. The human's decision is scored against it
    #: after the fact, so it has to outlive the trace being closed.
    run_id: str
    #: Groups this run's traces — the one before the gate and the one after.
    session_id: str
    #: The checkpoint thread the graph is suspended on.
    thread_id: str

    # -- what was asked ---------------------------------------------------

    #: The analyst's request, verbatim. Never rewritten: a supervisor that
    #: paraphrases the question makes every downstream answer about a question
    #: nobody asked.
    request: str
    #: The supervisor's decomposition of that request into work.
    tasks: TaskList | None

    # -- what the specialists produced ------------------------------------

    #: The correlator's identification pass, including everything it set aside.
    correlation: CorrelationReport | None
    #: Every correlated pair, scored and ordered. The complete ranking, before
    #: any model call — nothing sampled, nothing truncated.
    scored: list[tuple[CorrelatedFinding, RiskBreakdown]]
    #: The head of that ranking, researched one pair at a time.
    researched: list[ResearchedItem]
    #: The analyst's business framing, one entry per evidenced item.
    assessments: list[BusinessAssessment]
    #: The planner's schedule. Replaced wholesale on each revision.
    plan: RemediationPlan | None

    # -- the critic loop --------------------------------------------------

    #: Every critic pass, oldest first. The escalation carries all of them.
    reviews: Annotated[list[CriticVerdict], operator.add]
    #: How many times the plan has been sent back. Capped in configuration.
    revisions: int
    #: Set when the cap was reached with objections still outstanding.
    escalated: bool

    # -- what the run could not do ----------------------------------------

    #: Plain statements of work that did not happen, appended by whichever
    #: node lost it. Never empty by omission: a partial run says so.
    gaps: Annotated[list[str], operator.add]
    #: Items the run planned to assess and never reached, verbatim from the
    #: budget ledger. Distinct from ``gaps``, which is prose: this is the list,
    #: and a caller that wants to know *which* items were skipped should not
    #: have to parse a sentence to find out.
    not_assessed: list[str]
    #: Every ambiguous version string the correlator asked the model about.
    #: An eval artefact in its own right — its size over time measures how
    #: much of the estate the deterministic parser covers.
    consultations: Annotated[list[LLMConsultation], operator.add]

    # -- the human gate ---------------------------------------------------

    #: Set while the run is suspended at the approval gate. A run carrying this
    #: has produced its whole analysis and drafted nothing: the ticket node is
    #: on the far side of an interrupt and cannot be reached by waiting.
    awaiting_approval: bool
    #: What the reviewer is being asked to decide about, assembled from
    #: everything above it. Kept on the state as well as handed out through the
    #: interrupt, so that a run picked up later can re-render its own gate.
    approval_request: ApprovalRequest | None
    #: The resolution a person gave. ``None`` until they give one, and nothing
    #: downstream treats ``None`` as anything other than "no".
    approval: ApprovalDecision | None
    #: The plan that was actually approved. Identical to :attr:`plan` on an
    #: approval and different on an edit — kept separately rather than
    #: overwriting, because the agents' proposal is evidence about the agents
    #: and losing it would lose the only external measurement of them there is.
    approved_plan: RemediationPlan | None
    #: What the reviewer changed. Empty on an approval, absent on a rejection.
    edit_diff: PlanDiff | None

    # -- the output -------------------------------------------------------

    #: The assembled stakeholder brief. The supervisor writes it last.
    brief: str
    #: The tickets written to a local file after approval, and the path they
    #: went to. ``None`` on every run that was not approved, which is most of
    #: the interesting ones.
    ticket_draft: TicketDraft | None


def initial_state(
    request: str,
    *,
    run_id: str = "",
    session_id: str = "",
    thread_id: str = "",
) -> TriageState:
    """The state the graph starts from, with every key present.

    Every collection starts empty rather than absent, which is what lets the
    rest of the graph read state without guarding each access. The reducers on
    the accumulating keys need a list to add to, so ``None`` would break them
    anyway.

    Args:
        request: The analyst's question, verbatim.
        run_id: The trace this run writes to.
        session_id: The session grouping this run's traces.
        thread_id: The checkpoint thread the graph runs on.

    The three identifiers default to empty rather than being minted here.
    :meth:`~bulwark.agents.graph.TriageGraph.run` supplies them because it is
    the thing that opens the trace and the checkpoint thread, and a state that
    minted its own would carry an identifier naming nothing.
    """
    return TriageState(
        state_version=STATE_VERSION,
        run_id=run_id,
        session_id=session_id,
        thread_id=thread_id,
        request=request,
        tasks=None,
        correlation=None,
        scored=[],
        researched=[],
        assessments=[],
        plan=None,
        reviews=[],
        revisions=0,
        escalated=False,
        gaps=[],
        not_assessed=[],
        consultations=[],
        awaiting_approval=False,
        approval_request=None,
        approval=None,
        approved_plan=None,
        edit_diff=None,
        brief="",
        ticket_draft=None,
    )


def check_state_version(state: TriageState) -> None:
    """Raise unless this state's version is one this code understands.

    Args:
        state: A state read from somewhere other than this process — a
            checkpoint, a captured eval output, a bug report.

    Raises:
        StateVersionError: naming both versions.
    """
    found = state.get("state_version", 0)
    if found != STATE_VERSION:
        raise StateVersionError(found)
