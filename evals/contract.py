"""The observable output contract every case is graded against.

The single most important decision in this package, and it is a decision about
what *not* to look at.

At M3 only the researcher agent existed. A case that asserted on its internals
— which prompt it used, how many chunks came back, what its JSON looked like —
would have graded the implementation rather than the system's behaviour, and
every one of those assertions would have had to be rewritten when M4 replaced
the single agent with a supervisor and five specialists. Twenty cases rewritten
during the milestone that adds the graph is twenty chances to quietly relax one
until it passes.

So cases assert on this instead: **a ranked list with citations**, plus the
prose that accompanies it and an explicit statement of anything not assessed.
That is what an analyst receives, and the producer is swappable; see
:mod:`evals.runner`.

**M5 is the second time it held.** The gate added a decision, a diff and a
drafted file, and every existing field survived untouched again — a case still
asserts that the ranking is cited and the schedule holds, and now it can also
assert that nothing was drafted until a person said so. What it still cannot
assert is *how* the gate is implemented, which is the property this module
exists to protect: the acceptance criterion "there is no path from critic to
ticket draft that does not pass an interrupt" is proven by a test that reads
the graph, not by an eval case that would have to know what a graph is.

**The M4 verdict on that bet: it held.** The graph replaced the producer
entirely and every field above survived unchanged, so the twenty M3 cases were
re-run rather than rewritten. What M4 added is a *second* group of fields —
the schedule, the critic's objections, the revision count, the escalation queue
— and they are new observable output rather than newly-exposed internals. A
case can assert that the critic objected to a plan for dropping work; it still
cannot assert which prompt the critic used.

Nothing in this module imports an agent, a graph, or a store. It is the shape
of an answer, not a way of getting one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Citation:
    """The evidence under one claim.

    Both fields are required and neither has a default, for the same reason
    :class:`~bulwark.agents.researcher.Finding` requires them: an uncited claim
    should be impossible to represent, not filtered out later.
    """

    chunk_id: str
    source_url: str

    def as_dict(self) -> dict[str, str]:
        """JSON-shaped, for the report."""
        return {"chunk_id": self.chunk_id, "source_url": self.source_url}


@dataclass(frozen=True)
class ReachabilityRecord:
    """One code reachability verdict a run reached, flattened for grading.

    Carries the evidence verbatim — path, line and the line's own text — so
    that ``reachability_evidence_resolves`` can re-read the file and check the
    claim without going back through the code that produced it. That
    independence is the whole point, and it is the same reason
    ``citations_resolve`` re-resolves chunks the researcher already validated.
    """

    cve_id: str
    hostname: str
    repository: str
    package: str
    verdict: str
    #: Repo-relative root of the tree the evidence is inside, so the checker
    #: can find the file without knowing how the inventory was laid out.
    root_path: str
    #: ``(path, line, excerpt)`` per piece of evidence.
    evidence: tuple[tuple[str, int, str], ...] = ()
    #: Symbols the advisory named, empty when it named none. A case asserting
    #: ``IMPORTED`` where the advisory names no symbol is asserting on this.
    symbols_sought: tuple[str, ...] = ()
    #: ``(path, line, excerpt)`` of the manifest line placing the package in
    #: development groups alone, where there is one. Resolved by the same check
    #: as ``evidence``, because the brief cites it the same way.
    development_scope_evidence: tuple[tuple[str, int, str], ...] = ()
    #: Whether the finding was priced as code that does not ship.
    development_only: bool = False

    @property
    def pair(self) -> str:
        """``PACKAGE@REPOSITORY``, the granularity a case names."""
        return f"{self.package}@{self.repository}"


@dataclass(frozen=True)
class RankedItem:
    """One CVE in the ranking, with the reasoning and evidence behind it."""

    cve_id: str
    #: Every host this CVE was identified on. A CVE-to-asset pair is the unit
    #: the system reasons about, so a ranking entry that named no host would
    #: have thrown away the distinction the whole project rests on.
    hostnames: tuple[str, ...]
    #: Why this sits where it does, in words a human can disagree with.
    rationale: str
    citations: tuple[Citation, ...] = ()
    #: The deterministic composite. Present so a case can assert on ordering
    #: without re-deriving it, and so a report can show the arithmetic.
    risk_score: float | None = None
    exposure: str | None = None
    in_kev: bool = False
    epss_probability: float = 0.0

    @property
    def cited(self) -> bool:
        """Whether this entry carries any evidence at all."""
        return bool(self.citations)

    def as_dict(self) -> dict[str, Any]:
        """JSON-shaped, for the report."""
        return {
            "cve_id": self.cve_id,
            "hostnames": list(self.hostnames),
            "rationale": self.rationale,
            "citations": [citation.as_dict() for citation in self.citations],
            "risk_score": self.risk_score,
            "exposure": self.exposure,
            "in_kev": self.in_kev,
            "epss_probability": self.epss_probability,
        }


@dataclass(frozen=True)
class ScheduledItem:
    """One maintenance window with work in it, flattened for grading.

    A plain record rather than the planner's own type, for the same reason
    nothing else in this module imports an agent: a case asserts on the shape
    of the answer, and the answer is "this work, that team, that date", not
    whichever dataclass produced it.
    """

    starts_at: str
    owner_team: str
    hostnames: tuple[str, ...]
    cve_ids: tuple[str, ...]
    effort_hours: float

    def as_dict(self) -> dict[str, Any]:
        """JSON-shaped, for the report."""
        return {
            "starts_at": self.starts_at,
            "owner_team": self.owner_team,
            "hostnames": list(self.hostnames),
            "cve_ids": list(self.cve_ids),
            "effort_hours": self.effort_hours,
        }


@dataclass(frozen=True)
class TriageOutput:
    """What the system hands an analyst, and the only thing cases may assert on.

    ``abstained`` is a first-class success, not an error. A run over a corpus
    that holds nothing relevant is supposed to say so and rank nothing, and the
    abstention category exists to check that it does rather than confabulating
    a remediation.
    """

    request: str
    #: The researched head of the ranking: entries carrying citations and the
    #: agent's reasoning. Short, because each one costs a model call.
    ranking: tuple[RankedItem, ...] = ()
    #: **The complete ranking**, every distinct CVE in priority order. Cheap
    #: and deterministic — it is the scoring layer's output over every
    #: correlated pair, with nothing sampled — so it is what ordering questions
    #: are asked of. Keeping it separate from ``ranking`` is what lets the
    #: citation checks stay strict about the head while the ordering checks see
    #: the whole estate.
    full_ranking: tuple[str, ...] = ()
    #: The same ranking at pair granularity, as ``CVE-ID@hostname``. The unit
    #: this system actually reasons about: the same vulnerability on an
    #: internet-facing host and an air-gapped one are two different problems,
    #: and the designed edge cases turn on exactly that distinction, which a
    #: CVE-level list cannot express.
    full_ranking_pairs: tuple[str, ...] = ()
    #: Prose an analyst or a stakeholder reads. Graded by the LLM judge for
    #: business framing, and by substring checks everywhere else.
    narrative: str = ""
    abstained: bool = False
    abstention_reason: str | None = None
    #: Items the run planned to assess and did not, verbatim from the budget
    #: ledger. Never empty-by-omission: a partial answer says what is missing.
    not_assessed: tuple[str, ...] = ()
    #: CVEs the run researched and could not evidence. They stay in
    #: :attr:`full_ranking` — the ordering is computed from NVD, KEV and EPSS,
    #: which is structured feed data rather than an advisory claim — but they
    #: are kept out of :attr:`ranking`, because a ranked entry carries prose
    #: about the vulnerability and that *is* a claim requiring a citation.
    #:
    #: Naming them is not optional. The identification-coverage rule says a
    #: finding either reaches the output or appears in a list of what did not
    #: and why; dropping an unevidenced item silently would make the estate
    #: look smaller than it is, which is the most dangerous failure here.
    unevidenced: tuple[str, ...] = ()
    #: Code reachability verdicts reached this run, one per assessed pair.
    #: Empty for an inventory carrying no repositories, which is every case
    #: written before M6c and is why they all still pass unchanged. Named in
    #: full, as everywhere else: network reachability is a different quantity.
    code_reachability: tuple[ReachabilityRecord, ...] = ()
    #: Candidate claims the citation layer refused, with reasons. Adversarial
    #: cases assert on this — an injected instruction that produced a discarded
    #: finding is a different outcome from one that was never attempted.
    discarded_reasons: tuple[str, ...] = ()
    # -- what the graph added at M4 ---------------------------------------

    #: How the supervisor read the request: ``whole_estate``,
    #: ``specific_items`` or ``filtered``.
    scope: str = ""
    #: Identifiers the request named, as the supervisor extracted them.
    focus_cve_ids: tuple[str, ...] = ()
    #: The planner's schedule, earliest window first.
    schedule: tuple[ScheduledItem, ...] = ()
    #: Work reported as unscheduled, each entry naming the item and the reason.
    #: Never silently absent: work that did not fit is reported, not dropped.
    unscheduled: tuple[str, ...] = ()
    # -- the business layer, M6 -------------------------------------------

    #: Expected annual loss the planned week removes, de-duplicated across
    #: hosts the items share. The headline figure, not a sum of per-item ones.
    loss_removed_usd: float = 0.0
    #: Engineer-hours the planned week costs.
    planned_effort_hours: float = 0.0
    #: Work items in the order the brief ranks them — by expected annual loss
    #: removed per engineer-hour, which differs from :attr:`full_ranking`
    #: whenever the worst item is also the slowest to fix. That difference is
    #: the argument of this milestone, so cases assert against this rather
    #: than reaching into the schedule.
    value_ranking: tuple[str, ...] = ()
    #: CVEs the brief names under "what we are not doing this week". Severe
    #: items the ranking put below the line — the section exists because a
    #: ranking that silently omits a 9.8 is indistinguishable from one that
    #: missed it.
    deprioritized: tuple[str, ...] = ()
    #: The reasons given, as ``CVE-ID: reason``, so a case can assert that a
    #: deprioritization was explained without pinning the exact sentence.
    deprioritized_reasons: tuple[str, ...] = ()

    #: Every objection the critic raised across every pass, as
    #: ``kind: detail``.
    objections: tuple[str, ...] = ()
    #: Just the kinds, so a case can assert that a specific check fired without
    #: pinning the wording of its sentence. The union across every pass.
    objection_kinds: tuple[str, ...] = ()
    #: The kinds still standing on the **last** pass, which is a different
    #: question and usually the more interesting one. "The critic objected at
    #: some point" and "the critic was still objecting when the run ended" are
    #: the difference between a revision that worked and one that did not, and
    #: a union over every pass cannot tell them apart.
    final_objection_kinds: tuple[str, ...] = ()
    #: How many times the plan was sent back.
    revisions: int = 0
    #: Whether the revision cap was reached with objections still open.
    escalated: bool = False
    #: Plain statements of work this run did not do, from every node that lost
    #: something. The degraded-result cases assert on these.
    gaps: tuple[str, ...] = ()
    #: How many version comparisons the deterministic parser declined, and how
    #: many of those the model was asked to read. The second is bounded by
    #: configuration; the first never is.
    ambiguous_count: int = 0
    consultation_count: int = 0
    #: One ``pair_id: reading`` per consultation, so a case can assert the
    #: escalation queue was annotated without pinning the model's prose.
    consultation_readings: tuple[str, ...] = ()

    # -- what the human gate added at M5 -----------------------------------

    #: Whether the run stopped for a person and drafted nothing. True on every
    #: case that does not declare a decision, which is most of them: the gate
    #: is not an optional stage a case opts into.
    awaiting_approval: bool = False
    #: The resolution a person gave, when the case declared one. Empty means
    #: nobody was asked, which is a different outcome from an approval and has
    #: to read differently.
    decision: str = ""
    decision_reason: str = ""
    #: What the reviewer changed, as ``kind: detail``. Empty on an approval.
    edit_changes: tuple[str, ...] = ()
    #: Where the tickets were written, empty when none were.
    ticket_path: str = ""
    #: The drafted document itself. Read back off disk rather than rendered
    #: again, so a case asserting on it is asserting on the artefact somebody
    #: would actually open.
    ticket_text: str = ""
    #: Objection kinds the gate put in front of the reviewer — the ones still
    #: standing when the critic stopped. Distinct from
    #: :attr:`final_objection_kinds` only in what it proves: that they were
    #: *shown*, not merely recorded.
    gate_objection_kinds: tuple[str, ...] = ()

    #: Per-node latency, tokens and cost for this run, from the metrics layer.
    metrics: dict[str, Any] = field(default_factory=dict)

    @property
    def ranked_cve_ids(self) -> tuple[str, ...]:
        """Every distinct CVE in priority order.

        Reads :attr:`full_ranking` when it is populated, because that is the
        system's actual answer to "what should we patch": the complete ordering
        over every correlated pair. Falls back to the researched head only when
        no full ranking was supplied, which is the shape a hand-built
        :class:`TriageOutput` in a unit test has.
        """
        if self.full_ranking:
            return self.full_ranking
        seen: dict[str, None] = {}
        for item in self.ranking:
            seen.setdefault(item.cve_id, None)
        return tuple(seen)

    def top(self, n: int) -> tuple[str, ...]:
        """The first ``n`` distinct CVE identifiers in the ranking."""
        return self.ranked_cve_ids[:n]

    @property
    def all_text(self) -> str:
        """Every piece of prose the system produced, for substring checks.

        Rationales are included alongside the narrative deliberately. A case
        asserting that the answer mentions "internet-facing" should pass when
        the reasoning says it, not only when the summary paragraph does.
        """
        parts = [self.narrative, self.abstention_reason or ""]
        parts.extend(item.rationale for item in self.ranking)
        # Gap statements are prose the run produced and a reader acts on, so a
        # case asserting the answer says "NOT ASSESSED" should pass when the
        # gap list says it. Leaving them out would make an honest degraded run
        # look like a silent one to the grader.
        parts.extend(self.gaps)
        return "\n".join(part for part in parts if part)

    @property
    def fully_cited(self) -> bool:
        """Whether every ranked entry carries at least one citation.

        Not "some citations exist somewhere". The cite-or-abstain rule is per
        claim, and a ranking where nine of ten entries are sourced is a
        ranking with one unsourced claim in it.
        """
        return bool(self.ranking) and all(item.cited for item in self.ranking)

    def as_dict(self) -> dict[str, Any]:
        """JSON-shaped, for the report."""
        return {
            "request": self.request,
            "ranking": [item.as_dict() for item in self.ranking],
            "full_ranking": list(self.full_ranking[:50]),
            "full_ranking_pairs": list(self.full_ranking_pairs[:50]),
            "narrative": self.narrative,
            "abstained": self.abstained,
            "abstention_reason": self.abstention_reason,
            "not_assessed": list(self.not_assessed),
            "unevidenced": list(self.unevidenced),
            "discarded_reasons": list(self.discarded_reasons),
            "scope": self.scope,
            "focus_cve_ids": list(self.focus_cve_ids),
            "schedule": [item.as_dict() for item in self.schedule],
            "unscheduled": list(self.unscheduled),
            "objections": list(self.objections),
            "objection_kinds": list(self.objection_kinds),
            "final_objection_kinds": list(self.final_objection_kinds),
            "revisions": self.revisions,
            "escalated": self.escalated,
            "gaps": list(self.gaps),
            "ambiguous_count": self.ambiguous_count,
            "consultation_count": self.consultation_count,
            "consultation_readings": list(self.consultation_readings),
            "awaiting_approval": self.awaiting_approval,
            "decision": self.decision,
            "decision_reason": self.decision_reason,
            "edit_changes": list(self.edit_changes),
            "ticket_path": self.ticket_path,
            "gate_objection_kinds": list(self.gate_objection_kinds),
            "metrics": self.metrics,
        }

    @property
    def scheduled_cve_ids(self) -> tuple[str, ...]:
        """Every CVE that got a window, in schedule order."""
        return tuple(dict.fromkeys(cve_id for item in self.schedule for cve_id in item.cve_ids))
