"""Tracing, run budgets, and the metrics aggregated from both.

Three modules, one idea: a run that cannot be inspected afterwards did not
happen. :mod:`bulwark.observability.tracing` records every model call, tool
call, retrieval and scoring invocation as a span;
:mod:`bulwark.observability.budget` bounds what a run may spend before it is
treated as broken; :mod:`bulwark.observability.metrics` turns the recorded
spans into per-node latency, token and cost figures.

Spans are always built in process. Exporting them to Langfuse is a separate
concern that is allowed to fail — see :mod:`bulwark.observability.tracing` for
why that separation is deliberate rather than a convenience.
"""

from bulwark.observability.budget import (
    BudgetExceeded,
    BudgetLedger,
    RunBudget,
    UnpricedModelError,
    price_call,
)
from bulwark.observability.metrics import NodeMetrics, RunMetrics, aggregate
from bulwark.observability.tracing import (
    RunTrace,
    ScoreRecord,
    Span,
    SpanKind,
    SpanRecord,
    current_run,
    current_span,
    run_trace,
    span,
    traced,
)

__all__ = [
    "BudgetExceeded",
    "BudgetLedger",
    "NodeMetrics",
    "RunBudget",
    "RunMetrics",
    "RunTrace",
    "ScoreRecord",
    "Span",
    "SpanKind",
    "SpanRecord",
    "UnpricedModelError",
    "aggregate",
    "current_run",
    "current_span",
    "price_call",
    "run_trace",
    "span",
    "traced",
]
