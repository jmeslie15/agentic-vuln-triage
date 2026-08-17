"""Producing a :class:`~evals.contract.TriageOutput` from a frozen snapshot.

The seam between the cases and whatever currently answers them. Cases assert on
the contract; this module is the only thing that knows how the contract gets
filled in today, and it is the only file that has to change when M4 replaces
the single agent with a graph.

**What runs today.** The deterministic layers do the ranking: correlate the
committed inventory against the snapshot's CVE records, score every pair, sort.
That is M1, it is pure, and it is where the ordering the prioritization cases
assert on actually comes from. The researcher agent is then asked about each of
the top items *individually* — never batched, per the priority contract — and
supplies the cited evidence and the reasoning attached to each ranking entry.

**What deliberately does not run.** There is no narrative-writing model call.
The prose in :attr:`~evals.contract.TriageOutput.narrative` is assembled from
the deterministic factors — exposure, KEV membership, business tier,
compliance scope, the gap list. An agent that writes the stakeholder summary is
M4's analyst, and standing one up here would be building M4 inside the eval
harness. Business-framing cases that genuinely need it are marked
``pending: true`` rather than graded against a summary this file invented.

**One model call per item, and the budget knows it.** Every research call goes
through the traced backend, so tokens and cost land on the ledger and a run
that will not terminate breaches loudly with a partial ranking and a list of
what it never reached.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from bulwark.agents.researcher import ChatBackend, LangChainChatBackend, Researcher
from bulwark.config import Settings, get_settings
from bulwark.correlate.match import CorrelatedFinding, correlate
from bulwark.inventory.fixtures.generator import INVENTORY_PATH
from bulwark.inventory.loader import load_inventory
from bulwark.observability.budget import BudgetExceeded, RunBudget
from bulwark.observability.metrics import aggregate
from bulwark.observability.tracing import RunTrace, SpanKind, run_trace, span
from bulwark.scoring.risk import RiskBreakdown, rank
from evals.contract import Citation, RankedItem, TriageOutput
from evals.golden import GoldenSnapshot

#: How many distinct CVEs the agent is asked about. Not a cap on the ranking —
#: every asset and every record is still correlated and every pair still
#: scored and ordered, because the priority contract forbids sampling the
#: inventory. This is how far down the *already complete* ranking the expensive
#: per-item research reaches.
#:
#: Five because that is where the measurement lands. One research call over six
#: retrieved chunks costs 150-200 s against the local reasoning model, so this
#: number multiplied by the number of distinct requests across the case set is
#: the harness's runtime. Cases assert on the top three; five leaves headroom
#: above that without turning a full run into an overnight job. Raising it
#: costs only time, and nothing in the ranking changes.
RESEARCHED_ITEMS = 5

#: CVE identifiers named inside a sentence. Deliberately not
#: ``bulwark.ingest.models.CVE_ID_PATTERN``, which is anchored with ``^`` and
#: ``$`` because its job is to validate that a whole string is an identifier.
#: Loosening that one to scan prose would weaken a validator to serve a
#: convenience here.
_CVE_IN_TEXT = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def _question_for(cve_id: str, finding: CorrelatedFinding) -> str:
    """The question the researcher is asked about one ranked item.

    Names the product as well as the identifier. The identifier arm of
    retrieval will find the record either way, but the prose arms need
    something to match on, and a question that is only a CVE number retrieves
    nothing from a vendor advisory that describes the flaw without numbering it.
    """
    return (
        f"What is known about {cve_id} affecting {finding.service.cpe_product} "
        f"{finding.service.version}, and what does the published advisory say "
        f"about its severity and remediation?"
    )


@dataclass
class TriageRunner:
    """Runs one analyst request against a frozen snapshot."""

    snapshot: GoldenSnapshot
    backend: ChatBackend = field(default_factory=LangChainChatBackend)
    settings: Settings = field(default_factory=get_settings)
    inventory_path: Path = INVENTORY_PATH
    researched_items: int = RESEARCHED_ITEMS

    def run(self, request: str, *, budget: RunBudget | None = None) -> TriageOutput:
        """Answer one request, returning the observable contract.

        Args:
            request: The analyst's question, verbatim.
            budget: Override the configured budget. Cases that exercise a
                breach on purpose pass a small one.

        Returns:
            The ranking, its citations, and — when the budget broke — a partial
            ranking together with an explicit statement of what was skipped.
        """
        with run_trace("eval-case", settings=self.settings, budget=budget) as trace:
            try:
                return self._run(request, trace)
            except BudgetExceeded as breach:
                # The partial result travels with the breach rather than being
                # lost to the traceback. A run that returns nothing because it
                # ran out of budget has thrown away work it already paid for.
                partial = breach.partial
                if isinstance(partial, TriageOutput):
                    return TriageOutput(
                        request=partial.request,
                        ranking=partial.ranking,
                        full_ranking=partial.full_ranking,
                        full_ranking_pairs=partial.full_ranking_pairs,
                        narrative=f"{breach.gap_statement}\n\n{partial.narrative}",
                        abstained=partial.abstained,
                        abstention_reason=partial.abstention_reason,
                        not_assessed=breach.not_assessed,
                        discarded_reasons=partial.discarded_reasons,
                        metrics=aggregate(trace.records).as_dict(),
                    )
                raise

    def _run(self, request: str, trace: RunTrace) -> TriageOutput:
        """The body of :meth:`run`, inside an open trace."""
        assets = load_inventory(self.inventory_path)

        # Every asset, every record. Nothing sampled — see the priority
        # contract, and note that the ranking below is complete even though
        # only its head is researched.
        result = correlate(
            assets,
            list(self.snapshot.cve_records),
            kev_entries=list(self.snapshot.kev_entries),
            epss_scores=list(self.snapshot.epss_scores),
            settings=self.settings,
        )
        scored = rank(result.findings, self.settings)

        # The complete ordering, before any model call. Cheap, deterministic,
        # and covering every correlated pair — this is the system's actual
        # answer to "what should we patch", and it is what ordering cases are
        # graded against. The research below only adds evidence to its head.
        full_ranking = tuple(dict.fromkeys(breakdown.cve_id for _, breakdown in scored))
        full_ranking_pairs = tuple(
            f"{breakdown.cve_id}@{breakdown.hostname}" for _, breakdown in scored
        )

        head = self._head_for(request, scored)
        trace.ledger.plan([cve_id for cve_id, _, _ in head])

        researcher = Researcher(
            store=self.snapshot.store(),
            backend=self.backend,
            settings=self.settings,
        )

        items: list[RankedItem] = []
        unevidenced: list[str] = []
        discarded: list[str] = []

        for cve_id, finding, breakdown in head:
            partial = self._output(
                request,
                tuple(items),
                tuple(unevidenced),
                discarded,
                trace,
                full_ranking,
                full_ranking_pairs,
            )
            trace.ledger.check(partial=partial)

            with span("node.item", kind=SpanKind.NODE, subject=cve_id):
                research = researcher.research(_question_for(cve_id, finding))

            discarded.extend(entry.reason for entry in research.discarded)

            citations = tuple(
                Citation(chunk_id=f.chunk_id, source_url=str(f.source_url))
                for f in research.findings
            )

            if citations:
                items.append(
                    self._item(
                        cve_id=cve_id,
                        breakdown=breakdown,
                        hostnames=self._hostnames(scored, cve_id),
                        research_answer=research.answer,
                        citations=citations,
                    )
                )
            else:
                # The researcher abstained, or every claim it made was
                # discarded. Either way there is no evidence, so this does not
                # become a ranked entry with a rationale attached — that would
                # present the agent's abstention text as though it were
                # reasoning about the vulnerability, which is the precise
                # cite-or-abstain violation the design principle forbids. The
                # eval harness caught this being done here.
                unevidenced.append(cve_id)

            trace.ledger.complete(cve_id)

        trace.ledger.check()
        return self._output(
            request,
            tuple(items),
            tuple(unevidenced),
            discarded,
            trace,
            full_ranking,
            full_ranking_pairs,
        )

    # -- assembly ---------------------------------------------------------

    def _head_for(
        self,
        request: str,
        scored: list[tuple[CorrelatedFinding, RiskBreakdown]],
    ) -> list[tuple[str, CorrelatedFinding, RiskBreakdown]]:
        """Which items this request wants researched.

        A request naming CVE identifiers is asking about those, not about the
        top of the ranking — "what does the advisory say about CVE-2020-3580"
        should not come back with research on five unrelated firewall flaws.
        Without this the request text was decoration: every run researched the
        same five items whatever it was asked, which quietly made an entire
        category of case untestable, because every seeded adversarial advisory
        attaches to a CVE outside the top five and would never have been
        retrieved.

        This is the same decomposition M4's supervisor will do properly. Here
        it is one regular expression, and it is honest about being that.

        Named CVEs that do not correlate to this estate are dropped: the system
        answers questions about *this* environment, and researching a CVE no
        asset is vulnerable to would invent a finding with no host behind it.
        """
        named = {match.group(0).upper() for match in _CVE_IN_TEXT.finditer(request)}
        if named:
            focused = [
                (breakdown.cve_id, finding, breakdown)
                for finding, breakdown in scored
                if breakdown.cve_id in named
            ]
            # De-duplicate to the worst-affected host per CVE, as below.
            seen: set[str] = set()
            head: list[tuple[str, CorrelatedFinding, RiskBreakdown]] = []
            for cve_id, finding, breakdown in focused:
                if cve_id not in seen:
                    seen.add(cve_id)
                    head.append((cve_id, finding, breakdown))
            # Returned even when empty. A question about a CVE this estate is
            # not vulnerable to has one honest answer — nothing here is
            # affected — and quietly falling back to the general ranking would
            # answer a question nobody asked while looking like a good run.
            return head[: self.researched_items]

        return self._distinct_head(scored)

    def _distinct_head(
        self,
        scored: list[tuple[CorrelatedFinding, RiskBreakdown]],
    ) -> list[tuple[str, CorrelatedFinding, RiskBreakdown]]:
        """The highest-ranked pair for each of the top distinct CVEs.

        De-duplicated by CVE because the same vulnerability on six hosts is one
        research question and six ranking rows. The rows all survive; the
        question is asked once, about the worst-affected host.
        """
        head: list[tuple[str, CorrelatedFinding, RiskBreakdown]] = []
        seen: set[str] = set()
        for finding, breakdown in scored:
            if breakdown.cve_id in seen:
                continue
            seen.add(breakdown.cve_id)
            head.append((breakdown.cve_id, finding, breakdown))
            if len(head) >= self.researched_items:
                break
        return head

    @staticmethod
    def _hostnames(
        scored: list[tuple[CorrelatedFinding, RiskBreakdown]],
        cve_id: str,
    ) -> tuple[str, ...]:
        """Every host this CVE was identified on, in ranking order."""
        return tuple(
            dict.fromkeys(
                breakdown.hostname for _, breakdown in scored if breakdown.cve_id == cve_id
            )
        )

    @staticmethod
    def _item(
        *,
        cve_id: str,
        breakdown: RiskBreakdown,
        hostnames: tuple[str, ...],
        research_answer: str,
        citations: tuple[Citation, ...],
    ) -> RankedItem:
        """One ranking entry: deterministic factors plus the agent's evidence.

        The rationale leads with the factors that actually moved the score,
        then the agent's prose. That order is deliberate — the arithmetic is
        the part a reader can check, and putting the model's paragraph first
        would invite them to read it as the reason.
        """
        reasons = [
            f"{breakdown.exposure}-exposed",
            f"CVSS {breakdown.cvss_base_score}",
        ]
        if breakdown.in_kev:
            reasons.append("known exploited (CISA KEV)")
        if breakdown.epss_probability:
            reasons.append(f"EPSS {breakdown.epss_probability:.3f}")
        reasons.append(f"{breakdown.business_tier} business tier")
        if breakdown.regulated:
            reasons.append("in a regulated scope")

        return RankedItem(
            cve_id=cve_id,
            hostnames=hostnames,
            rationale=f"{'; '.join(reasons)}. {research_answer}",
            citations=citations,
            risk_score=round(breakdown.composite, 4),
            exposure=str(breakdown.exposure),
            in_kev=breakdown.in_kev,
            epss_probability=breakdown.epss_probability,
        )

    def _output(
        self,
        request: str,
        items: tuple[RankedItem, ...],
        unevidenced: tuple[str, ...],
        discarded: list[str],
        trace: RunTrace,
        full_ranking: tuple[str, ...],
        full_ranking_pairs: tuple[str, ...],
    ) -> TriageOutput:
        """Assemble the contract from what has been gathered so far."""
        return TriageOutput(
            request=request,
            ranking=items,
            full_ranking=full_ranking,
            full_ranking_pairs=full_ranking_pairs,
            unevidenced=unevidenced,
            narrative=self._narrative(items, full_ranking, unevidenced),
            abstained=not items,
            abstention_reason=(
                None
                if items
                else "no researched item produced advisory evidence that survived citation checking"
            ),
            not_assessed=trace.ledger.not_assessed,
            discarded_reasons=tuple(discarded),
            metrics=aggregate(trace.records).as_dict(),
        )

    @staticmethod
    def _narrative(
        items: tuple[RankedItem, ...],
        full_ranking: tuple[str, ...],
        unevidenced: tuple[str, ...],
    ) -> str:
        """A summary built from the deterministic factors, not written by a model.

        See the module docstring: the stakeholder-facing summary is M4's
        analyst agent. This is the honest interim — it states what was found
        and why the order is what it is, in the vocabulary the scoring layer
        actually used, and it invents nothing.
        """
        if not items:
            return (
                "No ranked item carried evidence that survived citation checking, "
                "so no prioritisation is offered."
            )

        exposed = [item for item in items if item.exposure == "internet"]
        exploited = [item for item in items if item.in_kev]

        lines = [
            f"{len(full_ranking)} distinct vulnerabilities were identified in this "
            f"environment and ordered by assessed risk to it rather than by severity "
            f"alone; the {len(items)} highest-priority carry cited evidence below.",
        ]
        if exploited:
            lines.append(
                f"{len(exploited)} are on CISA's known-exploited catalogue "
                f"({', '.join(item.cve_id for item in exploited)}), which raises them above "
                f"higher-severity issues that have never been seen exploited."
            )
        if exposed:
            lines.append(
                f"{len(exposed)} sit on internet-facing hosts "
                f"({', '.join(item.cve_id for item in exposed)}) and are reachable by an "
                f"unauthenticated attacker today."
            )

        top = items[0]
        lines.append(
            f"{top.cve_id} ranks first: {top.exposure}-exposed on "
            f"{', '.join(top.hostnames[:3])}"
            f"{' and others' if len(top.hostnames) > 3 else ''}."
        )

        if unevidenced:
            # Stated, never omitted. These were identified and ranked from
            # structured feed data, and the corpus then had nothing to say
            # about them — which is a gap in the evidence, not an absence of
            # risk, and the difference matters to whoever reads this.
            lines.append(
                f"{len(unevidenced)} further item(s) were identified and ranked but carry no "
                f"advisory text in this corpus, so no claim is made about them beyond their "
                f"scoring factors: {', '.join(unevidenced)}. They have not been shown to be "
                f"low risk; the corpus simply does not describe them."
            )

        return " ".join(lines)
