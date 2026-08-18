"""Tools an agent can call.

Three of them: one reads the committed inventory, one searches the advisory
corpus, and one hands over figures the scoring layer already computed. All
three have tight, typed argument schemas and docstrings written
for a model rather than for a maintainer — the docstring *is* the interface
description the model sees, so it says what the tool is for and when not to
reach for it.

Neither tool can return advisory text without its provenance. That is a
property of the return types, not a convention: see
:mod:`bulwark.tools.advisory_search`.
"""

from bulwark.tools.advisory_search import (
    AdvisorySearchArgs,
    build_advisory_search_tool,
    search_advisories,
)
from bulwark.tools.inventory_query import (
    InventoryQueryArgs,
    build_inventory_query_tool,
    query_inventory,
)
from bulwark.tools.score_calculator import (
    ScoreCalculatorArgs,
    ScoreExplanation,
    build_score_calculator_tool,
    explain_score,
)

__all__ = [
    "AdvisorySearchArgs",
    "InventoryQueryArgs",
    "ScoreCalculatorArgs",
    "ScoreExplanation",
    "build_advisory_search_tool",
    "build_inventory_query_tool",
    "build_score_calculator_tool",
    "explain_score",
    "query_inventory",
    "search_advisories",
]
