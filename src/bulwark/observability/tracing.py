"""Spans for every model call, tool call, retrieval and scoring invocation.

**An untraced code path is a bug.** That is the milestone's wording and it is
meant literally, which forces one design decision up front: spans are built in
process, always, and *exporting* them to Langfuse is a separate concern that is
allowed to fail.

The alternative — reaching for the Langfuse client at each call site and doing
nothing when it is absent — makes observability conditional on infrastructure.
The evaluation harness has to produce identical numbers on a machine with no
containers running, and per-node latency and token counts are part of what it
reports. If those disappear when the collector does, the harness measures the
collector. So :class:`RunTrace` records every span into memory regardless, and
:class:`_LangfuseExporter` mirrors them outward when it can. Turning export off
is a deployment choice; skipping a span is not, and there is no flag for it.

**Conventions, fixed here because moving them later is painful.** One Langfuse
*session* per triage run. One *trace* per top-level request. Nested spans per
node and per tool call. Every span carries the model identifier, token counts
and cost where a model was involved, and — the field that does the real work —
``subject``: the CVE or asset the call concerns. Without it a failed run is
attributable to "the agent". With it, the failure has an item's name on it.
"""

from __future__ import annotations

import contextvars
import functools
import logging
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, ParamSpec, Protocol, TypeVar

from bulwark.config import Settings, get_settings
from bulwark.observability.budget import BudgetLedger, RunBudget

logger = logging.getLogger(__name__)

P = ParamSpec("P")
R = TypeVar("R")


class SpanKind(StrEnum):
    """What sort of work a span covers.

    Kinds are not decoration: the metrics layer aggregates by them, and the
    acceptance criterion "every code path that calls a model or a tool emits a
    span" is checked by asking which kinds appear in a run.
    """

    #: A unit of agent work. The researcher today; supervisor, correlator,
    #: analyst, planner and critic once M4 exists.
    NODE = "node"
    #: A call to something in ``tools/``.
    TOOL = "tool"
    #: Corpus retrieval — an arm, a fusion, a rerank.
    RETRIEVAL = "retrieval"
    #: Deterministic scoring. Traced despite involving no model, because a
    #: ranking nobody can reconstruct is not traceable, and traceability is
    #: second in the priority contract.
    SCORING = "scoring"
    #: A language model call. The only kind that carries tokens and cost.
    GENERATION = "generation"


@dataclass(frozen=True)
class SpanRecord:
    """One completed span, as kept in process.

    This is the record the metrics layer and the evaluation harness read. It is
    deliberately not a Langfuse object: nothing downstream of here should need
    the tracing backend to be installed in order to answer "how long did the
    rerank take".
    """

    span_id: str
    parent_id: str | None
    name: str
    kind: SpanKind
    started_at: datetime
    ended_at: datetime
    #: The CVE or asset this call concerns. What makes a failure attributable.
    subject: str | None = None
    model: str | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    #: ``DEFAULT``, ``WARNING`` or ``ERROR``, following Langfuse's vocabulary.
    level: str = "DEFAULT"
    status_message: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    @property
    def duration_seconds(self) -> float:
        """Wall clock the span covered."""
        return (self.ended_at - self.started_at).total_seconds()

    @property
    def total_tokens(self) -> int:
        """Prompt plus completion."""
        return self.input_tokens + self.output_tokens


@dataclass(frozen=True)
class ScoreRecord:
    """A judgement about a whole run, attached to it after the fact.

    Spans say what the run did. A score says what somebody thought of it, and
    the two are recorded separately because they arrive at different times: a
    span closes microseconds after it opens, and the score below closes when a
    human has read the brief and decided. That gap is the reason
    :attr:`RunTrace.trace_id` is minted by this module rather than by the
    collector — a score has to name the trace it belongs to long after the
    trace was closed.

    Kept in process like everything else here, so a test can assert that a
    decision was scored without a Langfuse container being up.
    """

    name: str
    #: Numeric for something you want to average, a string for something you
    #: want to group by. Langfuse's own distinction, kept rather than flattened
    #: because "the mean of approved and rejected" is not a number anyone wants.
    value: float | str
    data_type: str
    comment: str | None = None
    recorded_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def as_dict(self) -> dict[str, Any]:
        """JSON-shaped, for the report and for span metadata."""
        return {
            "name": self.name,
            "value": self.value,
            "data_type": self.data_type,
            "comment": self.comment,
            "recorded_at": self.recorded_at.isoformat(),
        }


class _Exporter(Protocol):
    """Where completed spans go, if anywhere.

    Narrow on purpose, and every method returns something opaque. The tracing
    layer never inspects an exporter's handles, which is what keeps the no-op
    implementation honest rather than a special case threaded through the
    call sites.
    """

    def start_trace(
        self,
        *,
        trace_id: str,
        name: str,
        session_id: str,
        metadata: Mapping[str, Any],
    ) -> Any:
        """Open a trace for one top-level request, under an identifier we chose."""
        ...

    def start_span(self, *, parent: Any, record: SpanRecord) -> Any:
        """Open a span beneath a trace or another span."""
        ...

    def end_span(self, *, handle: Any, record: SpanRecord) -> None:
        """Close a span, attaching its final metadata."""
        ...

    def end_trace(self, *, handle: Any, output: Any) -> None:
        """Close a trace."""
        ...

    def score(self, *, trace_id: str, record: ScoreRecord) -> None:
        """Attach a score to a trace, which may already be closed."""
        ...

    def flush(self) -> None:
        """Ship anything buffered."""
        ...


class _NullExporter:
    """Discards spans. The fallback when Langfuse is off or unreachable.

    Spans are still constructed, recorded and aggregated — this class only
    means nobody outside the process is told about them.
    """

    def start_trace(
        self,
        *,
        trace_id: str,
        name: str,
        session_id: str,
        metadata: Mapping[str, Any],
    ) -> Any:
        """Return no handle."""
        return None

    def start_span(self, *, parent: Any, record: SpanRecord) -> Any:
        """Return no handle."""
        return None

    def end_span(self, *, handle: Any, record: SpanRecord) -> None:
        """Do nothing."""

    def end_trace(self, *, handle: Any, output: Any) -> None:
        """Do nothing."""

    def score(self, *, trace_id: str, record: ScoreRecord) -> None:
        """Do nothing."""

    def flush(self) -> None:
        """Do nothing."""


class _LangfuseExporter:
    """Mirrors spans to a Langfuse server.

    Every method swallows its own exceptions and degrades to the null path.
    That is not defensiveness for its own sake: the tracing backend is
    infrastructure the triage run does not depend on, and a collector that has
    gone away must not be able to fail a run whose answer is already correct.
    Failures are logged once at warning level, not per span, because a
    collector that is down is down for the whole run and a warning per span
    would bury the analysis output.
    """

    def __init__(self, client: Any) -> None:
        """Wrap an authenticated Langfuse client."""
        self._client = client
        self._warned = False

    def _warn_once(self, action: str, exc: Exception) -> None:
        if not self._warned:
            logger.warning(
                "Langfuse export failed during %s (%s). Spans are still being recorded "
                "in process; nothing about this run's result changes. Further export "
                "failures this run are not logged.",
                action,
                exc,
            )
            self._warned = True

    def start_trace(
        self,
        *,
        trace_id: str,
        name: str,
        session_id: str,
        metadata: Mapping[str, Any],
    ) -> Any:
        """Open a Langfuse trace bound to this run's session.

        The identifier is supplied rather than generated, and passing the same
        one twice updates that trace instead of creating a second. That is what
        makes a run survive its human gate: the graph pauses, the process may
        do anything at all in between, and the spans drafted after the decision
        land on the trace the decision was about.
        """
        try:
            return self._client.trace(
                id=trace_id,
                name=name,
                session_id=session_id,
                metadata=dict(metadata),
            )
        except Exception as exc:
            self._warn_once("start_trace", exc)
            return None

    def start_span(self, *, parent: Any, record: SpanRecord) -> Any:
        """Open a Langfuse span or generation beneath ``parent``."""
        if parent is None:
            return None
        try:
            common: dict[str, Any] = {
                "id": record.span_id,
                "name": record.name,
                "start_time": record.started_at,
                "metadata": self._metadata_for(record),
            }
            if record.kind is SpanKind.GENERATION:
                return parent.generation(model=record.model, **common)
            return parent.span(**common)
        except Exception as exc:
            self._warn_once("start_span", exc)
            return None

    def end_span(self, *, handle: Any, record: SpanRecord) -> None:
        """Close a span, attaching tokens and cost if it was a generation."""
        if handle is None:
            return
        try:
            payload: dict[str, Any] = {
                "end_time": record.ended_at,
                "metadata": self._metadata_for(record),
                "level": record.level,
                "status_message": record.status_message,
            }
            if record.kind is SpanKind.GENERATION:
                # `model` is set again here, not only at span start. A span
                # opens before the call it measures runs, so at that point the
                # model and the token counts are both still unknown — sending
                # them only on open silently records every generation as an
                # unattributed, zero-token call.
                payload["model"] = record.model
                # `usage` rather than `usage_details`: the latter is the v3
                # ingestion shape, and against a v2 server it is accepted and
                # then ignored, which shows up as a generation with correct
                # timings and no tokens.
                payload["usage"] = {
                    "unit": "TOKENS",
                    "input": record.input_tokens,
                    "output": record.output_tokens,
                    "total": record.total_tokens,
                    "total_cost": record.cost_usd,
                }
            handle.end(**payload)
        except Exception as exc:
            self._warn_once("end_span", exc)

    def end_trace(self, *, handle: Any, output: Any) -> None:
        """Close a trace with its output summary."""
        if handle is None:
            return
        try:
            handle.update(output=output)
        except Exception as exc:
            self._warn_once("end_trace", exc)

    def score(self, *, trace_id: str, record: ScoreRecord) -> None:
        """Attach a score to a trace by identifier.

        By identifier rather than through the trace handle, deliberately. The
        decision this carries is made after the run finished, frequently in a
        different thread and potentially in a different process, and a method
        that needed the live handle would have forced the trace to stay open
        for as long as a person took to read the brief.
        """
        try:
            self._client.score(
                trace_id=trace_id,
                name=record.name,
                value=record.value,
                data_type=record.data_type,
                comment=record.comment,
            )
        except Exception as exc:
            self._warn_once("score", exc)

    def flush(self) -> None:
        """Ship buffered events."""
        try:
            self._client.flush()
        except Exception as exc:
            self._warn_once("flush", exc)

    @staticmethod
    def _metadata_for(record: SpanRecord) -> dict[str, Any]:
        """Span metadata in the shape the conventions fix.

        ``subject`` is promoted to a top-level key rather than left inside the
        caller's metadata dict, because it is the field that makes a failed run
        attributable to a specific CVE or asset and it needs to be filterable
        in the Langfuse UI.
        """
        return {
            "kind": str(record.kind),
            "subject": record.subject,
            "model": record.model,
            "input_tokens": record.input_tokens,
            "output_tokens": record.output_tokens,
            "cost_usd": record.cost_usd,
            **dict(record.metadata),
        }


def build_exporter(settings: Settings | None = None) -> _Exporter:
    """Return a Langfuse exporter if one can be built, otherwise the null one.

    Reachability is settled here, once, rather than per span. ``auth_check``
    is a network call against a container that may well not be running, and
    doing it once at run start is the difference between a five-second penalty
    and a five-second penalty per span.
    """
    resolved = settings or get_settings()

    if not resolved.langfuse_export_enabled:
        return _NullExporter()

    if not resolved.langfuse_public_key or not resolved.langfuse_secret_key:
        logger.info(
            "No Langfuse keys configured, so spans will be recorded in process and not "
            "exported. Set BULWARK_LANGFUSE_PUBLIC_KEY and BULWARK_LANGFUSE_SECRET_KEY "
            "after creating a project at %s.",
            resolved.langfuse_host,
        )
        return _NullExporter()

    try:
        from langfuse import Langfuse

        client = Langfuse(
            public_key=resolved.langfuse_public_key,
            secret_key=resolved.langfuse_secret_key,
            host=resolved.langfuse_host,
            timeout=int(resolved.langfuse_timeout_seconds),
            flush_at=resolved.langfuse_flush_at,
        )
        if not client.auth_check():
            logger.warning(
                "Langfuse at %s rejected the configured keys. Spans are recorded in "
                "process and not exported.",
                resolved.langfuse_host,
            )
            return _NullExporter()
    except Exception as exc:
        logger.warning(
            "Langfuse at %s is not reachable (%s). Spans are recorded in process and "
            "not exported; the run is unaffected.",
            resolved.langfuse_host,
            exc,
        )
        return _NullExporter()

    return _LangfuseExporter(client)


class Span:
    """A live span. Mutable while open, frozen into a :class:`SpanRecord` at close.

    Obtained from :meth:`RunTrace.span`, never constructed directly.
    """

    def __init__(
        self,
        *,
        run: RunTrace,
        name: str,
        kind: SpanKind,
        parent_id: str | None,
        subject: str | None,
        metadata: Mapping[str, Any] | None,
    ) -> None:
        """Open a span. Called by :meth:`RunTrace.span`."""
        self.span_id = uuid.uuid4().hex
        self.parent_id = parent_id
        self.name = name
        self.kind = kind
        self.subject = subject
        self.started_at = datetime.now(UTC)
        self.model: str | None = None
        self.input_tokens = 0
        self.output_tokens = 0
        self.cost_usd = 0.0
        self.level = "DEFAULT"
        self.status_message: str | None = None
        self.metadata: dict[str, Any] = dict(metadata or {})
        self._run = run

    def annotate(self, **metadata: Any) -> None:
        """Attach arbitrary metadata to the span."""
        self.metadata.update(metadata)

    def concerns(self, subject: str) -> None:
        """Name the CVE or asset this span is about.

        Set as late as it becomes known. A retrieval span often does not know
        its subject until the chunks come back.
        """
        self.subject = subject

    def record_generation(
        self,
        *,
        model: str,
        input_tokens: int,
        output_tokens: int,
    ) -> float:
        """Record a model call on this span and charge the run's budget.

        Charging happens here rather than at the call site so that a model call
        cannot be traced without also being metered, or metered without being
        traced. The two are the same event.

        Returns:
            The dollar cost of the call.
        """
        self.model = model
        self.input_tokens += input_tokens
        self.output_tokens += output_tokens
        cost = self._run.ledger.charge(
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
        )
        self.cost_usd += cost
        return cost

    def warn(self, message: str) -> None:
        """Mark the span as degraded but successful."""
        self.level = "WARNING"
        self.status_message = message

    def fail(self, message: str) -> None:
        """Mark the span as failed."""
        self.level = "ERROR"
        self.status_message = message

    def freeze(self) -> SpanRecord:
        """Close the span into an immutable record."""
        return SpanRecord(
            span_id=self.span_id,
            parent_id=self.parent_id,
            name=self.name,
            kind=self.kind,
            started_at=self.started_at,
            ended_at=datetime.now(UTC),
            subject=self.subject,
            model=self.model,
            input_tokens=self.input_tokens,
            output_tokens=self.output_tokens,
            cost_usd=self.cost_usd,
            level=self.level,
            status_message=self.status_message,
            metadata=dict(self.metadata),
        )


@dataclass
class RunTrace:
    """One top-level request, its span tree, and its budget.

    A run owns exactly one Langfuse session and one trace. Everything beneath
    it is a nested span. The ledger lives here too rather than beside it,
    because "what did this run spend" and "what did this run do" are the same
    question asked twice, and keeping them in one object is what stops a model
    call being recorded in one and missed in the other.
    """

    name: str
    session_id: str
    #: The identifier this run's trace carries, chosen here rather than by the
    #: collector. It outlives the trace: a score written after a human decides
    #: names it, and so does the continuation that resumes a paused run.
    trace_id: str
    ledger: BudgetLedger
    exporter: _Exporter
    settings: Settings = field(default_factory=get_settings)
    #: Set when the run was opened implicitly by :func:`traced` outside any
    #: explicit run. Visible in the trace so that a call path nobody scoped is
    #: obvious rather than silently normal.
    implicit: bool = False

    _records: list[SpanRecord] = field(default_factory=list, init=False)
    _scores: list[ScoreRecord] = field(default_factory=list, init=False)
    _trace_handle: Any = field(default=None, init=False)
    _handles: dict[str, Any] = field(default_factory=dict, init=False)

    @property
    def records(self) -> tuple[SpanRecord, ...]:
        """Every completed span, in the order they closed."""
        return tuple(self._records)

    @property
    def scores(self) -> tuple[ScoreRecord, ...]:
        """Every score attached to this run, in the order they were given."""
        return tuple(self._scores)

    def open(self, metadata: Mapping[str, Any] | None = None) -> None:
        """Open the Langfuse trace for this run."""
        self._trace_handle = self.exporter.start_trace(
            trace_id=self.trace_id,
            name=self.name,
            session_id=self.session_id,
            metadata={"implicit_run": self.implicit, **dict(metadata or {})},
        )

    def score(
        self,
        name: str,
        value: float | str,
        *,
        data_type: str = "NUMERIC",
        comment: str | None = None,
    ) -> ScoreRecord:
        """Attach a judgement about this whole run.

        Recorded in process first and exported second, which is the same
        arrangement spans have and for the same reason: a human's decision
        about a plan is part of what this run produced, and losing it because a
        collector was down would be losing data the system cannot regenerate.

        Args:
            name: What is being scored. Configured, not literal — see
                :attr:`~bulwark.config.Settings.approval_score_name`.
            value: A number to average, or a string to group by.
            data_type: ``NUMERIC``, ``CATEGORICAL`` or ``BOOLEAN``, following
                Langfuse's vocabulary.
            comment: Free text. Where the reviewer's reason and the diff
                between their plan and the agent's go.

        Returns:
            The record, also kept on this run.
        """
        record = ScoreRecord(name=name, value=value, data_type=data_type, comment=comment)
        self._scores.append(record)
        self.exporter.score(trace_id=self.trace_id, record=record)
        return record

    def close(self, output: Any = None) -> None:
        """Close the Langfuse trace and flush."""
        self.exporter.end_trace(handle=self._trace_handle, output=output)
        self.exporter.flush()

    @contextmanager
    def span(
        self,
        name: str,
        *,
        kind: SpanKind,
        subject: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> Iterator[Span]:
        """Open a nested span for one node, tool, retrieval or scoring call.

        Nesting follows the call stack: a span opened inside another span is a
        child of it. An exception passing through marks the span failed and is
        re-raised — a span that swallowed the error it recorded would be worse
        than no span.
        """
        parent_span = _current_span.get()
        live = Span(
            run=self,
            name=name,
            kind=kind,
            parent_id=parent_span.span_id if parent_span else None,
            subject=subject,
            metadata=metadata,
        )

        parent_handle = (
            self._handles.get(parent_span.span_id) if parent_span else self._trace_handle
        )
        handle = self.exporter.start_span(parent=parent_handle, record=live.freeze())
        self._handles[live.span_id] = handle

        token = _current_span.set(live)
        try:
            yield live
        except Exception as exc:
            live.fail(f"{type(exc).__name__}: {exc}")
            raise
        finally:
            _current_span.reset(token)
            record = live.freeze()
            self._records.append(record)
            self.exporter.end_span(handle=handle, record=record)


#: The run and span the current call is executing inside. Context variables
#: rather than globals so that the Chainlit UI, which serves several sessions
#: from one process, cannot cross one run's spans into another's trace.
_current_run: contextvars.ContextVar[RunTrace | None] = contextvars.ContextVar(
    "bulwark_current_run", default=None
)
_current_span: contextvars.ContextVar[Span | None] = contextvars.ContextVar(
    "bulwark_current_span", default=None
)


def current_run() -> RunTrace | None:
    """The run this call is executing inside, if any."""
    return _current_run.get()


def current_span() -> Span | None:
    """The innermost open span, if any.

    Lets a function decorated with :func:`traced` annotate its own span
    without being restructured around a ``with`` block. Returns ``None``
    rather than raising when nothing is open, so annotating stays a thing
    code can do unconditionally.
    """
    return _current_span.get()


@contextmanager
def run_trace(
    name: str = "triage",
    *,
    session_id: str | None = None,
    trace_id: str | None = None,
    budget: RunBudget | None = None,
    settings: Settings | None = None,
    exporter: _Exporter | None = None,
    metadata: Mapping[str, Any] | None = None,
    implicit: bool = False,
) -> Iterator[RunTrace]:
    """Open one triage run: one session, one trace, one budget.

    Args:
        name: Trace name, e.g. ``triage`` or ``eval-case``.
        session_id: Reuse to group several requests into one session. A fresh
            one is minted otherwise.
        trace_id: Reuse to *continue* a trace rather than open a second one.
            That is what a run resumed after its human gate passes, so the work
            done after the decision lands on the trace the decision was about.
            A fresh one is minted otherwise.
        budget: Override the configured budget. The evaluation harness uses
            this to force a breach on purpose.
        settings: Override the process settings, for tests.
        exporter: Override the exporter, for tests.
        metadata: Attached to the trace.
        implicit: Set by :func:`traced` when no run was open. Not for callers.

    Yields:
        The run, also installed as :func:`current_run` for its duration.
    """
    resolved = settings or get_settings()
    run = RunTrace(
        name=name,
        session_id=session_id or uuid.uuid4().hex,
        trace_id=trace_id or uuid.uuid4().hex,
        ledger=BudgetLedger(
            budget=budget or RunBudget.from_settings(resolved),
            settings=resolved,
        ),
        exporter=exporter if exporter is not None else build_exporter(resolved),
        settings=resolved,
        implicit=implicit,
    )
    run.open(metadata)

    token = _current_run.set(run)
    try:
        yield run
    finally:
        _current_run.reset(token)
        run.close(
            output={
                "spans": len(run.records),
                **run.ledger.snapshot(),
            }
        )


@contextmanager
def _ambient_run() -> Iterator[RunTrace]:
    """The run a decorated function should use, opening one if none is active.

    Opening an implicit run rather than skipping the span is the whole point:
    "an untraced code path is a bug" cannot be enforced by a decorator that
    silently does nothing when called from a script. The implicit run is
    flagged, so a path nobody scoped shows up in the trace tree as exactly
    that, instead of vanishing.
    """
    existing = _current_run.get()
    if existing is not None:
        yield existing
        return

    # The null exporter, always, and this is load-bearing rather than tidy.
    # An implicit run means a decorated function was called outside any triage
    # run — from a unit test, a script, the snapshot builder. Building a real
    # exporter there would have every such call construct a Langfuse client and
    # make a network round trip to `auth_check`, which turned the offline unit
    # suite into one that fails whenever a `.env` supplies keys and the
    # collector is slow. Spans are still built and recorded; an unscoped run is
    # a diagnostic, and nobody wants those in the trace history anyway.
    with run_trace(name="unscoped", implicit=True, exporter=_NullExporter()) as run:
        yield run


@contextmanager
def span(
    name: str,
    *,
    kind: SpanKind,
    subject: str | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> Iterator[Span]:
    """Open a span in whatever run is active, opening one if none is.

    The form instrumentation should reach for by default. Threading a
    :class:`RunTrace` handle down to every call site would make tracing a
    parameter that functions could be written without, and the ones written
    without it would be the untraced code paths this milestone forbids. Here
    the ambient run is found rather than passed, so adding a span costs one
    ``with`` and nothing else.
    """
    with _ambient_run() as run, run.span(name, kind=kind, subject=subject, metadata=metadata) as s:
        yield s


def traced(
    name: str,
    *,
    kind: SpanKind,
    subject: Callable[..., str | None] | None = None,
) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """Wrap a function so that calling it emits a span.

    Args:
        name: Span name. Dotted, e.g. ``retrieval.rerank``.
        kind: What sort of work this is.
        subject: Optional callable receiving the same arguments as the wrapped
            function and returning the CVE or asset it concerns. Kept as a
            callable rather than a string because the subject is usually an
            argument, and hard-coding it at decoration time would make every
            call look like it was about the same thing.

    Returns:
        The decorator.
    """

    def decorate(function: Callable[P, R]) -> Callable[P, R]:
        @functools.wraps(function)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            with _ambient_run() as run:
                concerns = subject(*args, **kwargs) if subject is not None else None
                with run.span(name, kind=kind, subject=concerns):
                    return function(*args, **kwargs)

        return wrapper

    return decorate
