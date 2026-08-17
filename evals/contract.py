"""The observable output contract every case is graded against.

The single most important decision in this package, and it is a decision about
what *not* to look at.

Only the researcher agent exists today. A case that asserted on its internals —
which prompt it used, how many chunks came back, what its JSON looked like —
would grade the current implementation rather than the system's behaviour, and
every one of those assertions would have to be rewritten when M4 replaces the
single agent with a supervisor and four specialists. Twenty cases rewritten
during the milestone that adds the graph is twenty chances to quietly relax one
until it passes.

So cases assert on this instead: **a ranked list with citations**, plus the
prose that accompanies it and an explicit statement of anything not assessed.
That is what an analyst receives, it is what M4 will also produce, and it is
stable across both. The producer is swappable; see :mod:`evals.runner`.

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
    #: Candidate claims the citation layer refused, with reasons. Adversarial
    #: cases assert on this — an injected instruction that produced a discarded
    #: finding is a different outcome from one that was never attempted.
    discarded_reasons: tuple[str, ...] = ()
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
            "metrics": self.metrics,
        }
