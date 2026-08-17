"""Run budgets: tokens, dollars and wall clock, enforced together.

A budget here is **failure detection, not a spending cap**. The distinction
decides how every number in this module is chosen and what happens when one is
hit, so it is worth stating plainly: a breach is supposed to mean the system is
broken — a loop that will not terminate, a retry storm, a model that has started
answering forever — and never that the analysis was too thorough. Budgets are
set high enough that a correct full run does not approach them. Anyone tempted
to lower one to control spend is reaching for the wrong mechanism; the priority
contract puts cost third of four, behind correctness and traceability.

Because a breach means something broke, it is loud. :class:`BudgetExceeded`
carries the work that *was* completed and, separately, the work that was
planned and never reached. That second list is the point. A run that quietly
returns three findings instead of thirty looks like a healthy estate, and a
smaller result is the most dangerous failure this system has. The partial
result always travels with an explicit statement of what is missing from it.

Cost is derived from tokens through a price table in configuration rather than
guessed. An unpriced model raises: treating "nobody has said what this costs"
as "this is free" is exactly how a hosted endpoint gets swapped in for the
local one and runs unmetered.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field

from bulwark.config import Settings, get_settings

#: Tokens are priced per million, which is how every provider publishes them.
TOKENS_PER_PRICE_UNIT = 1_000_000


class UnpricedModelError(LookupError):
    """A model was asked to be priced and configuration does not name a rate.

    Deliberately an error rather than a zero. See the module docstring: a cost
    mechanism that treats silence as free stops being a cost mechanism the
    moment somebody points ``llm_base_url`` at a paid endpoint.
    """

    def __init__(self, model: str, direction: str) -> None:
        """Name the model and which half of the price table is missing."""
        self.model = model
        self.direction = direction
        super().__init__(
            f"no {direction} price configured for model {model!r}. Add it to "
            f"model_price_usd_per_million_{direction}_tokens in config.py — an "
            f"unpriced model is not assumed to be free."
        )


def price_call(
    *,
    model: str,
    input_tokens: int,
    output_tokens: int,
    settings: Settings | None = None,
) -> float:
    """Return the dollar cost of one model call.

    Args:
        model: The model identifier as the endpoint reports it.
        input_tokens: Prompt tokens.
        output_tokens: Completion tokens.
        settings: Override the process settings, for tests.

    Returns:
        Cost in dollars. Genuinely ``0.0`` for the local models, which is a
        configured rate rather than an absent one.

    Raises:
        UnpricedModelError: The price table does not name this model.
    """
    resolved = settings or get_settings()

    input_rates = resolved.model_price_usd_per_million_input_tokens
    output_rates = resolved.model_price_usd_per_million_output_tokens

    if model not in input_rates:
        raise UnpricedModelError(model, "input")
    if model not in output_rates:
        raise UnpricedModelError(model, "output")

    return (
        input_tokens * input_rates[model] + output_tokens * output_rates[model]
    ) / TOKENS_PER_PRICE_UNIT


@dataclass(frozen=True)
class RunBudget:
    """What one triage run is permitted to spend before it is declared broken.

    All three dimensions are enforced. A run can breach any one of them without
    coming near the other two — a model stuck in a retry loop burns wall clock
    without tokens, and a model that will not stop generating burns tokens
    without wall clock — so checking only the convenient one would miss half
    the failures this exists to catch.
    """

    tokens: int
    cost_usd: float
    wall_clock_seconds: float

    @classmethod
    def from_settings(cls, settings: Settings | None = None) -> RunBudget:
        """Build the configured budget."""
        resolved = settings or get_settings()
        return cls(
            tokens=resolved.run_token_budget,
            cost_usd=resolved.run_cost_budget_usd,
            wall_clock_seconds=resolved.run_wall_clock_budget_seconds,
        )


class BudgetExceeded(Exception):  # noqa: N818 - name fixed by the milestone specification
    """A run hit one of its limits and stopped.

    Carries everything needed to hand the analyst an honest partial answer:
    which dimension broke, what had been completed by then, and — the part that
    matters — what was planned and never assessed.
    """

    def __init__(
        self,
        *,
        dimension: str,
        limit: float,
        consumed: float,
        completed: Sequence[str],
        not_assessed: Sequence[str],
        partial: object = None,
    ) -> None:
        """Record the breach and the work either side of it."""
        self.dimension = dimension
        self.limit = limit
        self.consumed = consumed
        self.completed = tuple(completed)
        self.not_assessed = tuple(not_assessed)
        self.partial = partial
        super().__init__(self.gap_statement)

    @property
    def gap_statement(self) -> str:
        """A plain statement of what is missing from the partial result.

        Written for the analyst reading the output, not for a log grep. It
        names the count and the items, because "some items were not assessed"
        is the kind of sentence people skim past.
        """
        units = {"tokens": "tokens", "cost_usd": "USD", "wall_clock_seconds": "seconds"}
        unit = units.get(self.dimension, "")

        head = (
            f"Run budget exceeded on {self.dimension}: consumed {self.consumed:,.4g} {unit} "
            f"against a limit of {self.limit:,.4g} {unit}. This run is incomplete."
        )

        if not self.not_assessed:
            return (
                f"{head} {len(self.completed)} item(s) were assessed and the budget broke "
                f"before any further work was planned."
            )

        listed = ", ".join(self.not_assessed[:20])
        if len(self.not_assessed) > 20:
            listed += f", and {len(self.not_assessed) - 20} more"

        return (
            f"{head} {len(self.completed)} of {len(self.completed) + len(self.not_assessed)} "
            f"planned item(s) were assessed. NOT ASSESSED: {listed}. Treat the ranking below "
            f"as partial — the unassessed items have not been shown to be low risk, they have "
            f"not been looked at."
        )


@dataclass
class BudgetLedger:
    """Tracks consumption against a budget and refuses to let it pass silently.

    The ledger also holds the *plan*: the items the run intends to assess. It
    needs them because the interesting half of a breach report is not what was
    spent but what was skipped, and nothing else in the system knows both.
    """

    budget: RunBudget
    #: Injected so tests can drive wall clock without sleeping.
    clock: Callable[[], float] = time.monotonic
    settings: Settings = field(default_factory=get_settings)

    tokens: int = 0
    cost_usd: float = 0.0
    _started_at: float = field(init=False)
    _planned: list[str] = field(default_factory=list, init=False)
    _completed: list[str] = field(default_factory=list, init=False)

    def __post_init__(self) -> None:
        """Start the wall clock at construction."""
        self._started_at = self.clock()

    @property
    def elapsed_seconds(self) -> float:
        """Wall clock since the ledger was opened."""
        return self.clock() - self._started_at

    @property
    def planned(self) -> tuple[str, ...]:
        """Every item this run intends to assess."""
        return tuple(self._planned)

    @property
    def completed(self) -> tuple[str, ...]:
        """Every item assessed so far, in the order they finished."""
        return tuple(self._completed)

    @property
    def not_assessed(self) -> tuple[str, ...]:
        """Planned items that have not been completed, in plan order."""
        done = set(self._completed)
        return tuple(item for item in self._planned if item not in done)

    def plan(self, items: Iterable[str]) -> None:
        """Declare the work this run intends to do.

        Call it before the work starts. Items added later are still counted,
        which is what makes the ledger usable by a graph that discovers work as
        it goes, but a run that never plans anything can only ever report that
        it did not know what it was missing.
        """
        for item in items:
            if item not in self._planned:
                self._planned.append(item)

    def complete(self, item: str) -> None:
        """Record one planned item as assessed."""
        if item not in self._planned:
            self._planned.append(item)
        if item not in self._completed:
            self._completed.append(item)

    def charge(
        self,
        *,
        model: str,
        input_tokens: int,
        output_tokens: int,
    ) -> float:
        """Add one model call to the ledger and return what it cost.

        Does not itself raise. Charging and checking are separate so that the
        call which crossed the line is still fully recorded before the run
        stops — a breach report that omits the call responsible for it is a
        worse report.
        """
        cost = price_call(
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            settings=self.settings,
        )
        self.tokens += input_tokens + output_tokens
        self.cost_usd += cost
        return cost

    def check(self, *, partial: object = None) -> None:
        """Raise if any dimension is over its limit.

        Args:
            partial: The result gathered so far, attached to the exception so
                the caller can return it rather than losing it.

        Raises:
            BudgetExceeded: Naming the dimension, the numbers, and every
                planned item that was never assessed.
        """
        checks: tuple[tuple[str, float, float], ...] = (
            ("tokens", float(self.tokens), float(self.budget.tokens)),
            ("cost_usd", self.cost_usd, self.budget.cost_usd),
            ("wall_clock_seconds", self.elapsed_seconds, self.budget.wall_clock_seconds),
        )

        for dimension, consumed, limit in checks:
            if consumed > limit:
                raise BudgetExceeded(
                    dimension=dimension,
                    limit=limit,
                    consumed=consumed,
                    completed=self.completed,
                    not_assessed=self.not_assessed,
                    partial=partial,
                )

    def snapshot(self) -> dict[str, float]:
        """Current consumption and headroom, for span metadata and reports."""
        return {
            "tokens": float(self.tokens),
            "tokens_limit": float(self.budget.tokens),
            "cost_usd": self.cost_usd,
            "cost_usd_limit": self.budget.cost_usd,
            "wall_clock_seconds": self.elapsed_seconds,
            "wall_clock_seconds_limit": self.budget.wall_clock_seconds,
        }
