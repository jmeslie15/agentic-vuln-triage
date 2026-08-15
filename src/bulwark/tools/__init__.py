"""Tools an agent can call.

Two of them for now: one reads the committed inventory, one searches the
advisory corpus. Both have tight, typed argument schemas and docstrings written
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

__all__ = [
    "AdvisorySearchArgs",
    "InventoryQueryArgs",
    "build_advisory_search_tool",
    "build_inventory_query_tool",
    "query_inventory",
    "search_advisories",
]
