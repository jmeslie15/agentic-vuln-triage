"""Tools an agent can call, and one it deliberately cannot.

Three are model-callable: one reads the committed inventory, one searches the
advisory corpus, and one hands over figures the scoring layer already computed.
All three have tight, typed argument schemas and docstrings written for a model
rather than for a maintainer — the docstring *is* the interface description the
model sees, so it says what the tool is for and when not to reach for it.

None of them can return advisory text without its provenance. That is a
property of the return types, not a convention: see
:mod:`bulwark.tools.advisory_search`.

:mod:`bulwark.tools.ticket_draft` is the fourth, and it is bound to no model.
It is the only thing here with an effect outside the process, it runs after a
human has approved the plan, and a tool description that let a model decide to
call it would be the approval gate with a hole in it. The graph calls it
directly, once, on the far side of an interrupt.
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
from bulwark.tools.ticket_draft import (
    Ticket,
    TicketDraft,
    UnapprovedDraftError,
    build_tickets,
    render_draft,
    write_draft,
)

__all__ = [
    "AdvisorySearchArgs",
    "InventoryQueryArgs",
    "ScoreCalculatorArgs",
    "ScoreExplanation",
    "Ticket",
    "TicketDraft",
    "UnapprovedDraftError",
    "build_advisory_search_tool",
    "build_inventory_query_tool",
    "build_score_calculator_tool",
    "build_tickets",
    "explain_score",
    "query_inventory",
    "render_draft",
    "search_advisories",
    "write_draft",
]
