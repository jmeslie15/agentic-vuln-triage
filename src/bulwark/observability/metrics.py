"""Per-node latency, tokens and cost, aggregated from recorded spans.

Reads :class:`~bulwark.observability.tracing.SpanRecord` objects and nothing
else. That constraint is what lets the evaluation harness report the same
numbers on a machine with no Langfuse container running as on one with the
whole stack up — the aggregation reads in-process records, not the collector.

Two things here are easy to get subtly wrong and are done deliberately.

**Wall clock is not the sum of span durations.** Spans nest, so adding them up
double-counts every parent. Total wall clock is measured from the earliest
start to the latest end across the whole run; the per-node figures are summed
within a node because sibling calls to one node genuinely do add up.

**A node with no model calls still gets a row.** Scoring costs nothing and
takes milliseconds, and dropping it from the table would quietly answer "which
stages did this run go through" with a lie of omission.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from bulwark.observability.tracing import SpanKind, SpanRecord


@dataclass(frozen=True)
class NodeMetrics:
    """What one named span cost, summed over every time it ran."""

    name: str
    kind: SpanKind
    calls: int
    total_seconds: float
    input_tokens: int
    output_tokens: int
    cost_usd: float
    errors: int
    warnings: int

    @property
    def total_tokens(self) -> int:
        """Prompt plus completion across every call to this node."""
        return self.input_tokens + self.output_tokens

    @property
    def mean_seconds(self) -> float:
        """Mean wall clock per call."""
        return self.total_seconds / self.calls if self.calls else 0.0


@dataclass(frozen=True)
class RunMetrics:
    """Everything one run spent, by node and in total."""

    nodes: tuple[NodeMetrics, ...]
    wall_clock_seconds: float
    input_tokens: int
    output_tokens: int
    cost_usd: float
    span_count: int
    error_count: int
    warning_count: int

    @property
    def total_tokens(self) -> int:
        """Prompt plus completion across the run."""
        return self.input_tokens + self.output_tokens

    @property
    def model_calls(self) -> int:
        """How many generation spans the run emitted.

        The priority contract forbids batching CVEs into a shared context to
        save tokens, so this number is expected to track the number of items
        assessed. A run where it does not is worth looking at.
        """
        return sum(node.calls for node in self.nodes if node.kind is SpanKind.GENERATION)

    def kinds_present(self) -> frozenset[SpanKind]:
        """Which span kinds this run emitted at all.

        Used by the acceptance check for "every code path that calls a model or
        a tool emits a span": a triage run that reports no ``TOOL`` spans did
        not call a tool, or is not tracing the ones it called.
        """
        return frozenset(node.kind for node in self.nodes)

    def as_dict(self) -> dict[str, object]:
        """Report-shaped summary, for JSON output and span metadata."""
        return {
            "wall_clock_seconds": round(self.wall_clock_seconds, 4),
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total_tokens,
            "cost_usd": round(self.cost_usd, 6),
            "spans": self.span_count,
            "model_calls": self.model_calls,
            "errors": self.error_count,
            "warnings": self.warning_count,
            "nodes": [
                {
                    "name": node.name,
                    "kind": str(node.kind),
                    "calls": node.calls,
                    "total_seconds": round(node.total_seconds, 4),
                    "mean_seconds": round(node.mean_seconds, 4),
                    "total_tokens": node.total_tokens,
                    "cost_usd": round(node.cost_usd, 6),
                    "errors": node.errors,
                    "warnings": node.warnings,
                }
                for node in self.nodes
            ],
        }


def aggregate(records: Iterable[SpanRecord]) -> RunMetrics:
    """Roll a run's spans into per-node and whole-run figures.

    Args:
        records: Completed spans, in any order.

    Returns:
        The aggregate. An empty run yields zeros rather than raising — a run
        that recorded nothing is a real and reportable state, and it is
        precisely the state the "untraced code path" criterion is looking for.
    """
    collected: Sequence[SpanRecord] = list(records)

    if not collected:
        return RunMetrics(
            nodes=(),
            wall_clock_seconds=0.0,
            input_tokens=0,
            output_tokens=0,
            cost_usd=0.0,
            span_count=0,
            error_count=0,
            warning_count=0,
        )

    buckets: dict[tuple[str, SpanKind], list[SpanRecord]] = {}
    for record in collected:
        buckets.setdefault((record.name, record.kind), []).append(record)

    nodes = tuple(
        NodeMetrics(
            name=name,
            kind=kind,
            calls=len(group),
            total_seconds=sum(record.duration_seconds for record in group),
            input_tokens=sum(record.input_tokens for record in group),
            output_tokens=sum(record.output_tokens for record in group),
            cost_usd=sum(record.cost_usd for record in group),
            errors=sum(1 for record in group if record.level == "ERROR"),
            warnings=sum(1 for record in group if record.level == "WARNING"),
        )
        # Sorted by cost then time then name: the expensive thing is what the
        # reader came for, and a stable tiebreak keeps two runs of the same
        # commit printing identical tables, which reproducibility needs.
        for (name, kind), group in sorted(
            buckets.items(),
            key=lambda item: (
                -sum(record.cost_usd for record in item[1]),
                -sum(record.duration_seconds for record in item[1]),
                item[0][0],
            ),
        )
    )

    # Earliest start to latest end. Summing span durations would count every
    # parent again for each of its children.
    earliest = min(record.started_at for record in collected)
    latest = max(record.ended_at for record in collected)

    return RunMetrics(
        nodes=nodes,
        wall_clock_seconds=(latest - earliest).total_seconds(),
        input_tokens=sum(record.input_tokens for record in collected),
        output_tokens=sum(record.output_tokens for record in collected),
        cost_usd=sum(record.cost_usd for record in collected),
        span_count=len(collected),
        error_count=sum(1 for record in collected if record.level == "ERROR"),
        warning_count=sum(1 for record in collected if record.level == "WARNING"),
    )
