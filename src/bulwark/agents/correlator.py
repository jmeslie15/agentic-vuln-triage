r"""Identification, done deterministically, with the model kept off the ranking.

CPE identity and version-range comparison are mechanical problems with correct
answers, so :func:`bulwark.correlate.match.correlate` answers them in pure
Python and this node calls it. That part is M1's and has not changed.

What is new is the second half: the escalation queue. The version parser
refuses rather than guesses — Cisco writes bounds like ``8.2\\(2\\)`` and
Tandberg ships build tags like ``xcp3070``, and neither can be ordered against
an installed version with any confidence. A live run over the committed
inventory produces 152 such refusals across 18 hosts. Until now they were
reported and left.

This node asks the model to read them.

**And the model's answer never becomes a finding.** That is the decision worth
being explicit about, because the obvious design does the opposite. If a model
saying "8.2(2) means 8.2 build 2, so the installed 8.2(1) is inside the
affected range" produced a :class:`~bulwark.correlate.match.CorrelatedFinding`,
then a hallucinated comparison silently adds a host to the ranking or — worse,
because it is invisible — silently leaves one out. That is precisely the
failure the parser refuses to risk, reintroduced one layer up and harder to
see. Version ordering is arithmetic, and arithmetic does not go to the model:
see ``docs/adr/0003-deterministic-scoring-split.md``.

So a consultation is an *annotation on the escalation queue*. The pair stays
unresolved, exactly as :mod:`bulwark.correlate.match` left it, and now carries
a reading a human can check in seconds instead of a version string they have to
go and research. The queue is sorted so the ones the model thinks are
applicable come first. Nothing in the ranking moves.

**The log is an output, not a diagnostic.** Every consultation is written to a
per-run file and counted in the run metrics. Its size over time is a real
measurement of how much of the estate the deterministic parser covers, and it
is the input to deciding which version dialect to teach the parser next.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bulwark.agents.backend import (
    ChatBackend,
    LangChainChatBackend,
    load_prompt,
    strip_json_fence,
)
from bulwark.config import Settings, get_settings
from bulwark.correlate.cpe import unescape_cpe_component
from bulwark.correlate.match import AmbiguousVersion, CorrelationResult, correlate
from bulwark.ingest.models import CVERecord, EPSSScore, KEVEntry
from bulwark.inventory.components import Repository
from bulwark.inventory.schema import Asset
from bulwark.observability.tracing import SpanKind, current_run, span
from bulwark.reachability.annotate import annotate_findings

#: What the model is allowed to conclude about an ambiguous comparison.
#: ``unknown`` is a first-class answer and the prompt says so — a reading of
#: "I cannot tell either" is more useful than a coin flip, because it tells the
#: human triaging the queue not to expect a quick answer.
_READINGS = frozenset({"applies", "does_not_apply", "unknown"})


@dataclass(frozen=True)
class Intelligence:
    """The published data one run correlates against.

    Supplied rather than fetched, because the two callers get it from different
    places and neither should have to know about the other: the CLI reads live
    feeds through the cache, and the evaluation harness reads a frozen
    snapshot. A node that fetched its own would make the harness depend on the
    network, which is the one thing a reproducible evaluation cannot do.
    """

    cve_records: tuple[CVERecord, ...] = ()
    kev_entries: tuple[KEVEntry, ...] = ()
    epss_scores: tuple[EPSSScore, ...] = ()


@dataclass(frozen=True)
class LLMConsultation:
    """One ambiguous version comparison the model was asked to read.

    Carries the parser's refusal and the model's reading side by side, because
    the pair is the unit a human triaging the queue actually needs: the reason
    the machine gave up, and the sentence that might let them stop.
    """

    #: What the deterministic parser refused, verbatim from M1's queue.
    hostname: str
    service_name: str
    installed_version: str
    cve_id: str
    cpe_criteria: str
    offending_version: str
    parser_reason: str

    #: What the model made of it. ``reading`` is one of ``applies``,
    #: ``does_not_apply`` or ``unknown``; anything else is refused and the
    #: consultation is recorded with ``accepted=False``.
    reading: str = "unknown"
    interpretation: str = ""
    model_reason: str = ""
    accepted: bool = True
    #: Why a reply was refused, when it was.
    refusal_reason: str | None = None

    @property
    def pair_id(self) -> str:
        """The pair this consultation concerns."""
        return f"{self.cve_id}@{self.hostname}"

    def as_dict(self) -> dict[str, Any]:
        """JSON-shaped, for the per-run log and the eval contract."""
        return {
            "pair_id": self.pair_id,
            "hostname": self.hostname,
            "service_name": self.service_name,
            "installed_version": self.installed_version,
            "cve_id": self.cve_id,
            "cpe_criteria": self.cpe_criteria,
            "offending_version": self.offending_version,
            "parser_reason": self.parser_reason,
            "reading": self.reading,
            "interpretation": self.interpretation,
            "model_reason": self.model_reason,
            "accepted": self.accepted,
            "refusal_reason": self.refusal_reason,
        }


@dataclass(frozen=True)
class CorrelationReport:
    """What the correlator node produced, including what it could not settle."""

    result: CorrelationResult
    consultations: tuple[LLMConsultation, ...] = ()
    #: Ambiguous comparisons the model was not asked about, because the run hit
    #: its consultation limit. Still in ``result.ambiguous`` and still
    #: reported — the limit bounds attention, never coverage.
    not_consulted: int = 0

    @property
    def ambiguous_count(self) -> int:
        """Every comparison the deterministic parser declined."""
        return len(self.result.ambiguous)

    @property
    def probably_applicable(self) -> tuple[LLMConsultation, ...]:
        """Consultations where the model read the pair as affected.

        The head of the escalation queue. These are the ones worth a human's
        first hour, and they are still unresolved — a reading is a lead, not a
        finding.
        """
        return tuple(
            consultation
            for consultation in self.consultations
            if consultation.accepted and consultation.reading == "applies"
        )

    def metrics(self) -> dict[str, int]:
        """Counts for the run metrics and the span."""
        return {
            "pairs_identified": len(self.result.findings),
            "assets_considered": self.result.assets_considered,
            "ambiguous": self.ambiguous_count,
            "consulted": len(self.consultations),
            "consultations_accepted": sum(1 for c in self.consultations if c.accepted),
            "consultations_probably_applicable": len(self.probably_applicable),
            "not_consulted": self.not_consulted,
            "excluded_assets": len(self.result.excluded_assets),
            "unreadable_statements": len(self.result.unreadable_statements),
            "unmatched_products": len(self.result.unmatched_products),
        }


def _consultation_question(entry: AmbiguousVersion) -> str:
    r"""The question asked about one refused comparison.

    Both strings are quoted verbatim and labelled with which is which. Getting
    that backwards is the easiest mistake here: the string the parser choked on
    is frequently the vendor's published bound rather than the installed
    version, and a question that implies otherwise gets a confident answer
    about the wrong thing.

    **CPE escaping is removed before the model sees it, and this was measured
    rather than assumed.** NVD publishes bounds CPE-escaped, so Cisco's
    ``8.2(2)`` arrives as ``8.2\(2\)``. Handing that to a model asked to reply
    in JSON produced a reply containing ``"8.2\(2\)"`` — and ``\(`` is not a
    valid JSON escape, so the reply failed to parse and the consultation was
    recorded as refused. On the first live run **14 of 25 consultations failed
    this way, every one of them for the same reason**.

    The fix is the input, not the parser. Repairing malformed JSON is exactly
    what this codebase refuses to do everywhere else, and a backslash the
    vendor never typed is noise the model has no reason to reproduce. The
    verbatim string is still shown, labelled as the published form, because
    the escalation queue reports it verbatim and a human comparing the two
    should see the same thing.
    """
    installed = unescape_cpe_component(entry.installed_version)
    offending = unescape_cpe_component(entry.offending_version)

    published_note = (
        f"\n  (NVD publishes this CPE-escaped, as {entry.offending_version!r}; the "
        f"backslashes are CPE syntax and not part of the version.)"
        if offending != entry.offending_version
        else ""
    )

    return (
        f"Vulnerability: {entry.cve_id}\n"
        f"Host: {entry.hostname}\n"
        f"Installed software: {entry.service_name}, version string {installed!r}\n"
        f"Published applicability statement: {entry.cpe_criteria}\n"
        f"The version string the parser could not order: {offending!r}{published_note}\n"
        f"Why it refused: {entry.reason}"
    )


def _consultation(
    entry: AmbiguousVersion,
    *,
    reading: str = "unknown",
    interpretation: str = "",
    model_reason: str = "",
    accepted: bool = True,
    refusal_reason: str | None = None,
) -> LLMConsultation:
    """Build a consultation record, carrying the parser's refusal verbatim.

    One constructor for both outcomes. A refused reply and an accepted one
    differ in three fields and agree on seven, and writing the seven twice is
    how the log ends up describing the two cases differently.

    The strings recorded here are the *published* ones, escaping and all, even
    though the model was shown them unescaped. The log is the escalation
    queue's record and a human working it needs to match what NVD published.
    """
    return LLMConsultation(
        hostname=entry.hostname,
        service_name=entry.service_name,
        installed_version=entry.installed_version,
        cve_id=entry.cve_id,
        cpe_criteria=entry.cpe_criteria,
        offending_version=entry.offending_version,
        parser_reason=entry.reason,
        reading=reading,
        interpretation=interpretation,
        model_reason=model_reason,
        accepted=accepted,
        refusal_reason=refusal_reason,
    )


@dataclass
class Correlator:
    """Identifies which published CVEs apply here, and reads what it cannot order."""

    backend: ChatBackend = field(default_factory=LangChainChatBackend)
    settings: Settings = field(default_factory=get_settings)

    def identify(
        self,
        assets: Sequence[Asset],
        intelligence: Intelligence,
        *,
        repositories: Sequence[Repository] = (),
        inventory_root: Path | None = None,
    ) -> CorrelationReport:
        """Correlate the estate, then consult the model on what would not order.

        Args:
            assets: Every asset in the environment. All of them — nothing here
                samples, and a run that assessed part of the estate would be
                answering a question nobody asked.
            intelligence: The published records to correlate against.
            repositories: Source trees deployed onto those assets, whose
                dependencies are correlated as software on the hosts they
                deploy to and then assessed for whether the code runs. Empty —
                the default — leaves every finding UNDETERMINED at a multiplier
                of 1.0, which is the behaviour before repositories existed.
            inventory_root: Directory repository paths are relative to.

        Returns:
            The identification, the escalation queue, and the model's reading
            of as much of that queue as the run was permitted to ask about.
        """
        with span("node.correlator", kind=SpanKind.NODE) as node:
            result = correlate(
                assets,
                list(intelligence.cve_records),
                repositories=list(repositories),
                kev_entries=list(intelligence.kev_entries),
                epss_scores=list(intelligence.epss_scores),
                settings=self.settings,
            )
            # Correlation is pure; reading the trees is separate I/O. Both
            # happen here so that every consumer of a report sees findings that
            # already carry their verdict — a second caller that forgot to
            # annotate would price the same pair differently, which is the
            # class of defect M6b paid for.
            result = annotate_findings(
                result,
                repositories,
                inventory_root=inventory_root,
                settings=self.settings,
            )

            limit = self.settings.correlator_llm_consultation_limit
            queue = list(result.ambiguous)
            consultations = tuple(self._consult(entry) for entry in queue[:limit])

            report = CorrelationReport(
                result=result,
                consultations=consultations,
                not_consulted=max(len(queue) - limit, 0),
            )
            self._write_log(report)

            node.annotate(**report.metrics())
            if report.not_consulted:
                node.warn(
                    f"{report.not_consulted} ambiguous comparison(s) were not put to the model "
                    f"this run; every one of them is still in the escalation queue"
                )
            return report

    def _consult(self, entry: AmbiguousVersion) -> LLMConsultation:
        """Ask the model to read one refused comparison.

        A reply that does not validate is recorded with ``accepted=False``
        rather than repaired. The consultation still happened, it still cost
        tokens, and a log that only kept the successful ones would understate
        how hard these strings are — which is the one thing the log exists to
        measure.
        """
        with span(
            "consultation.version",
            kind=SpanKind.NODE,
            subject=f"{entry.cve_id}@{entry.hostname}",
        ) as consultation_span:

            def refused(reason: str) -> LLMConsultation:
                """Record the consultation as having produced no reading."""
                consultation_span.warn(reason)
                return _consultation(entry, accepted=False, refusal_reason=reason)

            reply = self.backend.complete(
                system=load_prompt(self.settings.correlator_prompt),
                user=_consultation_question(entry),
            )

            try:
                payload = json.loads(strip_json_fence(reply))
            except json.JSONDecodeError as exc:
                return refused(f"reply was not JSON: {exc}")

            if not isinstance(payload, dict):
                return refused(f"reply was a {type(payload).__name__}, expected an object")

            reading = str(payload.get("reading", "")).strip().lower()
            if reading not in _READINGS:
                return refused(
                    f"reading {reading!r} is not one of {sorted(_READINGS)}; no reading "
                    f"was recorded for this pair"
                )

            consultation_span.annotate(reading=reading)
            return _consultation(
                entry,
                reading=reading,
                interpretation=str(payload.get("interpretation", "")).strip(),
                model_reason=str(payload.get("reason", "")).strip(),
            )

    def _write_log(self, report: CorrelationReport) -> None:
        """Write this run's consultation log.

        One file per run, named by the run's session identifier so two runs
        cannot overwrite each other. Written even when it is empty, because
        "the model was asked nothing this run" and "nobody wrote the log" are
        different states and only one of them is fine.

        A log that cannot be written does not fail the run. The analysis is the
        thing that matters and the log is the record of it — the same argument
        that makes the tracing exporter degrade rather than raise.
        """
        run = current_run()
        session = run.session_id if run is not None else "unscoped"
        directory = Path(self.settings.consultation_log_dir)

        payload = {
            "session_id": session,
            "ambiguous_total": report.ambiguous_count,
            "consulted": len(report.consultations),
            "not_consulted": report.not_consulted,
            "consultation_limit": self.settings.correlator_llm_consultation_limit,
            "consultations": [entry.as_dict() for entry in report.consultations],
        }

        try:
            directory.mkdir(parents=True, exist_ok=True)
            (directory / f"{session}.json").write_text(
                json.dumps(payload, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        except OSError as exc:  # pragma: no cover - depends on the filesystem
            tracked = current_run()
            if tracked is not None:
                # Recorded on the run rather than raised. The consultations are
                # in the state either way; only the file is missing.
                tracked.ledger.plan([])
            span_message = f"consultation log could not be written to {directory}: {exc}"
            with span("consultation.log", kind=SpanKind.TOOL) as logging_span:
                logging_span.warn(span_message)
