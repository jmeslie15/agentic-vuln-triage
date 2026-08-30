"""Spans, budgets and the aggregation over both.

Two properties get the most attention here, because they are the ones that
would be easy to break later without anybody noticing.

**Spans survive the collector.** Every test in this file runs with the null
exporter, which is exactly the state of a laptop with no containers up. If
tracing ever becomes conditional on Langfuse being reachable, these tests stop
seeing spans and fail — which is the alarm the evaluation harness needs, since
it reports per-node latency and tokens on machines that have never run Langfuse.

**A score outlives its trace.** A human decision arrives long after the run
that produced it closed, so the trace identifier is minted here rather than by
the collector and a score can name it afterwards. ``test_a_score_*`` covers
that; the decision it carries is built in ``test_approval.py``.

**A breach is loud and carries its gap.** The milestone's acceptance criterion
is that forcing a low budget produces a ``BudgetExceeded`` with a partial result
and an explicit statement of what was not assessed. ``test_forced_low_budget_*``
is that criterion, written down.

No Langfuse client is constructed anywhere in this file and no network call is
made, which is what keeps the suite offline by construction.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from bulwark.config import Settings, get_settings
from bulwark.observability.budget import (
    BudgetExceeded,
    BudgetLedger,
    RunBudget,
    UnpricedModelError,
    price_call,
)
from bulwark.observability.metrics import aggregate
from bulwark.observability.tracing import (
    SpanKind,
    SpanRecord,
    _NullExporter,
    build_exporter,
    current_run,
    run_trace,
    traced,
)

LOCAL_MODEL = "qwen/qwen3.5-9b"


@pytest.fixture
def settings() -> Settings:
    """Settings with export off, so no test can reach for a collector."""
    return Settings(langfuse_export_enabled=False)


@pytest.fixture
def generous_budget() -> RunBudget:
    return RunBudget(tokens=1_000_000, cost_usd=100.0, wall_clock_seconds=3600.0)


# ---------------------------------------------------------------------------
# Pricing
# ---------------------------------------------------------------------------


def test_local_model_is_priced_at_zero_not_absent(settings: Settings):
    assert (
        price_call(model=LOCAL_MODEL, input_tokens=1_000, output_tokens=1_000, settings=settings)
        == 0.0
    )


def test_unpriced_model_raises_rather_than_assuming_free(settings: Settings):
    with pytest.raises(UnpricedModelError) as caught:
        price_call(
            model="some-hosted-model",
            input_tokens=1_000,
            output_tokens=1_000,
            settings=settings,
        )

    # The message has to say what to do about it, because the person who hits
    # this is mid-way through pointing the agent at a paid endpoint.
    assert "not assumed to be free" in str(caught.value)
    assert caught.value.model == "some-hosted-model"


def test_pricing_is_per_million_tokens_and_direction_aware():
    settings = Settings(
        model_price_usd_per_million_input_tokens={"m": 3.0},
        model_price_usd_per_million_output_tokens={"m": 15.0},
    )

    cost = price_call(model="m", input_tokens=1_000_000, output_tokens=1_000_000, settings=settings)

    assert cost == pytest.approx(18.0)


# ---------------------------------------------------------------------------
# The ledger
# ---------------------------------------------------------------------------


def test_ledger_reports_what_was_planned_and_never_reached(
    settings: Settings, generous_budget: RunBudget
):
    ledger = BudgetLedger(budget=generous_budget, settings=settings)
    ledger.plan(["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"])
    ledger.complete("CVE-2026-0002")

    assert ledger.completed == ("CVE-2026-0002",)
    # Plan order, not completion order: the analyst is reading a list of work.
    assert ledger.not_assessed == ("CVE-2026-0001", "CVE-2026-0003")


def test_charging_records_the_call_that_broke_the_budget(settings: Settings):
    # Charging and checking are separate so the offending call is still fully
    # recorded before the run stops.
    ledger = BudgetLedger(
        budget=RunBudget(tokens=10, cost_usd=100.0, wall_clock_seconds=3600.0),
        settings=settings,
    )

    ledger.charge(model=LOCAL_MODEL, input_tokens=50, output_tokens=50)

    assert ledger.tokens == 100
    with pytest.raises(BudgetExceeded):
        ledger.check()


def test_wall_clock_breaches_without_spending_a_token(settings: Settings):
    # A retry storm burns clock and no tokens. Checking only the convenient
    # dimension would miss it entirely.
    now = [0.0]
    ledger = BudgetLedger(
        budget=RunBudget(tokens=1_000_000, cost_usd=100.0, wall_clock_seconds=30.0),
        clock=lambda: now[0],
        settings=settings,
    )
    ledger.plan(["CVE-2026-0001"])

    now[0] = 31.0

    with pytest.raises(BudgetExceeded) as caught:
        ledger.check()

    assert caught.value.dimension == "wall_clock_seconds"
    assert ledger.tokens == 0


def test_cost_breaches_independently_of_tokens():
    settings = Settings(
        model_price_usd_per_million_input_tokens={"pricey": 1000.0},
        model_price_usd_per_million_output_tokens={"pricey": 1000.0},
    )
    ledger = BudgetLedger(
        budget=RunBudget(tokens=10_000_000, cost_usd=1.0, wall_clock_seconds=3600.0),
        settings=settings,
    )

    ledger.charge(model="pricey", input_tokens=1_000_000, output_tokens=1_000_000)

    with pytest.raises(BudgetExceeded) as caught:
        ledger.check()

    assert caught.value.dimension == "cost_usd"


# ---------------------------------------------------------------------------
# The acceptance criterion: a forced low budget fails loudly with a partial
# result and an explicit gap statement.
# ---------------------------------------------------------------------------


def test_forced_low_budget_raises_with_partial_result_and_named_gaps(settings: Settings):
    forced = RunBudget(tokens=100, cost_usd=100.0, wall_clock_seconds=3600.0)
    partial_result = {"findings": ["CVE-2026-0001 ranked first"]}

    with run_trace("triage", budget=forced, settings=settings, exporter=_NullExporter()) as run:
        run.ledger.plan(["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"])

        with run.span("llm.research", kind=SpanKind.GENERATION, subject="CVE-2026-0001") as span:
            span.record_generation(model=LOCAL_MODEL, input_tokens=40, output_tokens=20)
        run.ledger.complete("CVE-2026-0001")

        with (
            pytest.raises(BudgetExceeded) as caught,
            run.span("llm.research", kind=SpanKind.GENERATION, subject="CVE-2026-0002") as span,
        ):
            span.record_generation(model=LOCAL_MODEL, input_tokens=90, output_tokens=10)
            run.ledger.check(partial=partial_result)

    breach = caught.value

    # Loud: it names the dimension and both numbers.
    assert breach.dimension == "tokens"
    assert breach.consumed == 160
    assert breach.limit == 100

    # Partial: the work already done is not thrown away.
    assert breach.partial == partial_result
    assert breach.completed == ("CVE-2026-0001",)

    # Explicit about the gap, by name. This is the part that stops a short
    # answer reading as a healthy estate.
    assert breach.not_assessed == ("CVE-2026-0002", "CVE-2026-0003")
    statement = breach.gap_statement
    assert "NOT ASSESSED" in statement
    assert "CVE-2026-0002" in statement
    assert "CVE-2026-0003" in statement
    assert "have not been shown to be low risk" in statement


def test_gap_statement_truncates_a_long_list_but_says_how_many(settings: Settings):
    ledger = BudgetLedger(
        budget=RunBudget(tokens=1, cost_usd=100.0, wall_clock_seconds=3600.0),
        settings=settings,
    )
    ledger.plan([f"CVE-2026-{n:04d}" for n in range(50)])
    ledger.charge(model=LOCAL_MODEL, input_tokens=10, output_tokens=10)

    with pytest.raises(BudgetExceeded) as caught:
        ledger.check()

    assert "and 30 more" in caught.value.gap_statement


def test_breach_before_anything_was_planned_still_reads_sensibly(settings: Settings):
    ledger = BudgetLedger(
        budget=RunBudget(tokens=1, cost_usd=100.0, wall_clock_seconds=3600.0),
        settings=settings,
    )
    ledger.charge(model=LOCAL_MODEL, input_tokens=10, output_tokens=10)

    with pytest.raises(BudgetExceeded) as caught:
        ledger.check()

    assert "before any further work was planned" in caught.value.gap_statement


# ---------------------------------------------------------------------------
# Spans
# ---------------------------------------------------------------------------


def test_spans_are_recorded_with_no_collector_anywhere(
    settings: Settings, generous_budget: RunBudget
):
    with (
        run_trace(
            "triage", budget=generous_budget, settings=settings, exporter=_NullExporter()
        ) as run,
        run.span("node.researcher", kind=SpanKind.NODE),
    ):
        pass

    assert len(run.records) == 1
    assert run.records[0].name == "node.researcher"


def test_export_disabled_still_yields_the_null_exporter_not_a_client():
    # Not merely "does not crash": the point is that no Langfuse object is ever
    # constructed, so the suite cannot reach the network by accident.
    exporter = build_exporter(Settings(langfuse_export_enabled=False))
    assert isinstance(exporter, _NullExporter)


def test_missing_keys_fall_back_to_the_null_exporter():
    exporter = build_exporter(
        Settings(
            langfuse_export_enabled=True,
            langfuse_public_key=None,
            langfuse_secret_key=None,
        )
    )
    assert isinstance(exporter, _NullExporter)


def test_spans_nest_along_the_call_stack(settings: Settings, generous_budget: RunBudget):
    with (
        run_trace(
            "triage", budget=generous_budget, settings=settings, exporter=_NullExporter()
        ) as run,
        run.span("node.researcher", kind=SpanKind.NODE) as outer,
    ):
        with run.span("tool.advisory_search", kind=SpanKind.TOOL) as inner:
            inner_id = inner.span_id
        outer_id = outer.span_id

    by_id = {record.span_id: record for record in run.records}

    assert by_id[inner_id].parent_id == outer_id
    assert by_id[outer_id].parent_id is None


def test_sibling_spans_do_not_parent_each_other(settings: Settings, generous_budget: RunBudget):
    # Deliberately not collapsed into one `with`. Combining the run with the
    # first span would hold that span open while the second one opened, making
    # them parent and child — which is the exact arrangement this test exists
    # to rule out.
    with run_trace(
        "triage", budget=generous_budget, settings=settings, exporter=_NullExporter()
    ) as run:
        with run.span("first", kind=SpanKind.TOOL):
            pass
        with run.span("second", kind=SpanKind.TOOL):
            pass

    assert all(record.parent_id is None for record in run.records)


def test_a_span_records_the_exception_passing_through_and_re_raises(
    settings: Settings, generous_budget: RunBudget
):
    with (
        run_trace(
            "triage", budget=generous_budget, settings=settings, exporter=_NullExporter()
        ) as run,
        pytest.raises(ValueError, match="corpus is empty"),
        run.span("node.researcher", kind=SpanKind.NODE),
    ):
        raise ValueError("corpus is empty")

    record = run.records[0]
    assert record.level == "ERROR"
    assert record.status_message is not None
    assert "corpus is empty" in record.status_message


def test_generation_span_carries_model_tokens_and_cost(
    settings: Settings, generous_budget: RunBudget
):
    with (
        run_trace(
            "triage", budget=generous_budget, settings=settings, exporter=_NullExporter()
        ) as run,
        run.span("llm.research", kind=SpanKind.GENERATION) as span,
    ):
        span.concerns("CVE-2021-44228")
        span.record_generation(model=LOCAL_MODEL, input_tokens=1_200, output_tokens=300)

    record = run.records[0]
    assert record.model == LOCAL_MODEL
    assert record.input_tokens == 1_200
    assert record.output_tokens == 300
    assert record.total_tokens == 1_500
    # The field that makes a failed run attributable to an item rather than to
    # "the agent".
    assert record.subject == "CVE-2021-44228"


def test_recording_a_generation_also_charges_the_run(
    settings: Settings, generous_budget: RunBudget
):
    # Tracing and metering are the same event. A model call that is traced but
    # not charged is how a budget silently stops working.
    with (
        run_trace(
            "triage", budget=generous_budget, settings=settings, exporter=_NullExporter()
        ) as run,
        run.span("llm.research", kind=SpanKind.GENERATION) as span,
    ):
        span.record_generation(model=LOCAL_MODEL, input_tokens=100, output_tokens=50)

    assert run.ledger.tokens == 150


def test_current_run_is_scoped_to_the_context(settings: Settings, generous_budget: RunBudget):
    assert current_run() is None

    with run_trace(
        "triage", budget=generous_budget, settings=settings, exporter=_NullExporter()
    ) as run:
        assert current_run() is run

    assert current_run() is None


def test_traced_decorator_emits_a_span_inside_an_open_run(
    settings: Settings, generous_budget: RunBudget
):
    @traced("scoring.risk", kind=SpanKind.SCORING, subject=lambda cve: cve)
    def score(cve: str) -> float:
        return 42.0

    with run_trace(
        "triage", budget=generous_budget, settings=settings, exporter=_NullExporter()
    ) as run:
        assert score("CVE-2021-44228") == 42.0

    assert run.records[0].name == "scoring.risk"
    assert run.records[0].kind is SpanKind.SCORING
    assert run.records[0].subject == "CVE-2021-44228"


def test_traced_outside_a_run_opens_an_implicit_one_rather_than_dropping_the_span():
    # "An untraced code path is a bug" cannot be enforced by a decorator that
    # silently does nothing when called from a script, so the span is still
    # built — and the run it lands in is flagged as unscoped rather than
    # passing for a normal triage run.
    seen: list[bool] = []

    @traced("scoring.risk", kind=SpanKind.SCORING)
    def score() -> None:
        run = current_run()
        assert run is not None
        seen.append(run.implicit)

    score()

    assert seen == [True]


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------


def _record(
    name: str,
    kind: SpanKind,
    *,
    seconds: float,
    start: float = 0.0,
    input_tokens: int = 0,
    output_tokens: int = 0,
    cost_usd: float = 0.0,
    level: str = "DEFAULT",
) -> SpanRecord:
    base = datetime(2026, 8, 16, 12, 0, 0, tzinfo=UTC)
    return SpanRecord(
        span_id=f"{name}-{start}",
        parent_id=None,
        name=name,
        kind=kind,
        started_at=base + timedelta(seconds=start),
        ended_at=base + timedelta(seconds=start + seconds),
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cost_usd=cost_usd,
        level=level,
    )


def test_aggregate_sums_repeated_calls_to_one_node():
    metrics = aggregate(
        [
            _record("llm.research", SpanKind.GENERATION, seconds=2.0, input_tokens=100),
            _record("llm.research", SpanKind.GENERATION, seconds=4.0, start=2.0, input_tokens=200),
        ]
    )

    node = metrics.nodes[0]
    assert node.calls == 2
    assert node.total_seconds == pytest.approx(6.0)
    assert node.mean_seconds == pytest.approx(3.0)
    assert node.input_tokens == 300


def test_wall_clock_is_span_of_the_run_not_the_sum_of_nested_spans():
    # The parent covers the child. Summing durations would report 15 seconds
    # for 10 seconds of work, and the error grows with nesting depth.
    parent = _record("node.researcher", SpanKind.NODE, seconds=10.0, start=0.0)
    child = _record("retrieval.hybrid", SpanKind.RETRIEVAL, seconds=5.0, start=1.0)

    metrics = aggregate([parent, child])

    assert metrics.wall_clock_seconds == pytest.approx(10.0)


def test_nodes_with_no_model_calls_still_get_a_row():
    metrics = aggregate([_record("scoring.risk", SpanKind.SCORING, seconds=0.01)])

    assert [node.name for node in metrics.nodes] == ["scoring.risk"]
    assert metrics.cost_usd == 0.0


def test_model_calls_counts_only_generation_spans():
    metrics = aggregate(
        [
            _record("llm.research", SpanKind.GENERATION, seconds=1.0),
            _record("llm.research", SpanKind.GENERATION, seconds=1.0, start=1.0),
            _record("tool.inventory_query", SpanKind.TOOL, seconds=0.1, start=2.0),
        ]
    )

    assert metrics.model_calls == 2


def test_kinds_present_reports_what_the_run_actually_emitted():
    metrics = aggregate(
        [
            _record("node.researcher", SpanKind.NODE, seconds=1.0),
            _record("tool.advisory_search", SpanKind.TOOL, seconds=0.1, start=1.0),
        ]
    )

    assert metrics.kinds_present() == frozenset({SpanKind.NODE, SpanKind.TOOL})


def test_errors_and_warnings_are_counted():
    metrics = aggregate(
        [
            _record("a", SpanKind.NODE, seconds=1.0, level="ERROR"),
            _record("b", SpanKind.NODE, seconds=1.0, start=1.0, level="WARNING"),
            _record("c", SpanKind.NODE, seconds=1.0, start=2.0),
        ]
    )

    assert metrics.error_count == 1
    assert metrics.warning_count == 1


def test_empty_run_aggregates_to_zeros_rather_than_raising():
    # A run that recorded nothing is a real state, and it is exactly the state
    # the "untraced code path" criterion is hunting for.
    metrics = aggregate([])

    assert metrics.span_count == 0
    assert metrics.wall_clock_seconds == 0.0
    assert metrics.nodes == ()


def test_node_ordering_is_stable_across_identical_runs():
    # Reproducibility: two runs on the same commit must print the same table.
    records = [
        _record("b", SpanKind.NODE, seconds=1.0, cost_usd=0.0),
        _record("a", SpanKind.NODE, seconds=1.0, start=1.0, cost_usd=0.0),
        _record("c", SpanKind.NODE, seconds=1.0, start=2.0, cost_usd=0.0),
    ]

    first = [node.name for node in aggregate(records).nodes]
    second = [node.name for node in aggregate(list(reversed(records))).nodes]

    assert first == second == ["a", "b", "c"]


def test_an_implicit_run_never_builds_a_real_exporter(monkeypatch):
    # Regression. `.env` supplying Langfuse keys used to make every unit test
    # that touched `correlate()` or `rank()` construct a Langfuse client and
    # attempt an `auth_check` round trip, because those functions open an
    # implicit run through `@traced`. The socket guard caught the connection,
    # but 35 tests still errored — the suite had quietly stopped being
    # hermetic, and only an unrelated `.env` appearing on disk revealed it.
    #
    # Implicit runs now always use the null exporter. Spans are still built.
    monkeypatch.setenv("BULWARK_LANGFUSE_EXPORT_ENABLED", "true")
    monkeypatch.setenv("BULWARK_LANGFUSE_PUBLIC_KEY", "pk-should-never-be-used")
    monkeypatch.setenv("BULWARK_LANGFUSE_SECRET_KEY", "sk-should-never-be-used")
    get_settings.cache_clear()

    def explode(*args: object, **kwargs: object) -> None:
        raise AssertionError("an implicit run tried to construct a Langfuse client")

    monkeypatch.setattr("langfuse.Langfuse", explode)

    seen: list[str] = []

    @traced("scoring.rank", kind=SpanKind.SCORING)
    def score() -> None:
        run = current_run()
        assert run is not None
        seen.append(type(run.exporter).__name__)

    try:
        score()
    finally:
        get_settings.cache_clear()

    assert seen == ["_NullExporter"]


# ---------------------------------------------------------------------------
# Trace identity, and scores that arrive later
# ---------------------------------------------------------------------------


def test_a_run_names_its_own_trace(settings):
    with run_trace("triage", settings=settings, exporter=_NullExporter()) as run:
        assert run.trace_id
        assert run.session_id
        assert run.trace_id != run.session_id


def test_a_continuation_reuses_the_identifier_it_is_given(settings):
    # This is what makes a run survive its human gate: the graph pauses, the
    # process does anything at all in between, and the work done after the
    # decision lands on the trace the decision was about.
    with run_trace("triage", settings=settings, exporter=_NullExporter()) as first:
        identifier, session = first.trace_id, first.session_id

    with run_trace(
        "triage-decision",
        settings=settings,
        exporter=_NullExporter(),
        trace_id=identifier,
        session_id=session,
    ) as second:
        assert second.trace_id == identifier
        assert second.session_id == session


def test_a_score_is_recorded_in_process_whatever_the_collector_does(settings):
    # Same argument as spans: a judgement about a run is part of what the run
    # produced, and losing it because a container was down would lose data the
    # system cannot regenerate.
    with run_trace("triage", settings=settings, exporter=_NullExporter()) as run:
        run.score("human-decision", "approved", data_type="CATEGORICAL", comment="looks right")
        run.score("human-edits", 0.0)

    assert [score.name for score in run.scores] == ["human-decision", "human-edits"]
    assert run.scores[0].value == "approved"
    assert run.scores[0].data_type == "CATEGORICAL"
    assert run.scores[1].data_type == "NUMERIC"
    assert run.scores[0].comment == "looks right"


def test_a_score_reaches_the_exporter_with_the_trace_it_belongs_to(settings):
    class Recording(_NullExporter):
        def __init__(self) -> None:
            self.scored = []

        def score(self, *, trace_id, record):
            self.scored.append((trace_id, record.name, record.value))

    exporter = Recording()
    with run_trace("triage", settings=settings, exporter=exporter) as run:
        run.score("human-decision", "rejected", data_type="CATEGORICAL")

    assert exporter.scored == [(run.trace_id, "human-decision", "rejected")]
