"""Chainlit entry point.

    uv run chainlit run src/bulwark/ui/app.py

One question in, the whole graph, and then the interface stops and asks a
person what to do with the answer. That last part is the whole point of this
milestone: the run suspends at an interrupt inside the graph, and the buttons
below are how somebody resolves it. If this file were deleted, the graph would
still stop — it would simply stop with nobody there to answer, and nothing
would be drafted, which is the correct outcome for a plan no person approved.

**A run is slow, and deliberately so.** One model call per CVE-to-asset pair,
never a batch — see `docs/adr/0002-per-cve-calls-vs-batched-context.md`. The
per-stage cost is reported before the decision is asked for, because a reviewer
weighing whether to send a plan back is entitled to know what that costs.

This module is intentionally thin. Every string it displays is built by
:mod:`bulwark.ui.components`, which has no Chainlit import and is unit-tested
without a browser; every decision it collects is validated by
:mod:`bulwark.agents.approval`, which has no Chainlit import either.
"""

from __future__ import annotations

import chainlit as cl

from bulwark.agents.approval import ApprovalDecision
from bulwark.agents.correlator import Intelligence
from bulwark.agents.graph import TriageDependencies, TriageGraph
from bulwark.agents.state import TriageState
from bulwark.cli import gather_intelligence
from bulwark.config import Settings, get_settings
from bulwark.ingest.cache import DiskCache, FeedClient, FeedError, build_client
from bulwark.ingest.models import CVERecord, EPSSScore, KEVEntry
from bulwark.inventory.fixtures.generator import INVENTORY_PATH
from bulwark.inventory.loader import InventoryError, load_inventory
from bulwark.inventory.schema import Asset
from bulwark.observability.metrics import RunMetrics
from bulwark.rag.store import AdvisoryStore, StoreError
from bulwark.ui.approval import request_decision
from bulwark.ui.components import render_decision, render_run_summary

#: Session keys.
_STORE = "bulwark_store"
_GRAPH = "bulwark_graph"


@cl.on_chat_start
async def start() -> None:
    """Open the corpus, gather intelligence, and build this session's graph.

    Everything that can fail for an environmental reason fails here, with the
    two-line fix printed, rather than four nodes into a run somebody waited
    three minutes for.
    """
    settings = get_settings()

    try:
        assets = load_inventory(INVENTORY_PATH)
    except InventoryError as exc:
        await cl.Message(content=f"## The inventory will not load\n\n```\n{exc}\n```").send()
        return

    try:
        store = AdvisoryStore(settings)
        chunk_count = store.count()
    except StoreError as exc:
        await cl.Message(
            content=(
                f"## The advisory corpus is not available\n\n```\n{exc}\n```\n\n"
                f"Start it and seed it:\n\n"
                f"```bash\ndocker compose up -d\nuv run python scripts/seed_db.py\n```"
            )
        ).send()
        return

    async with cl.Step(name="Vulnerability intelligence", type="tool") as step:
        try:
            cve_records, kev_entries, epss_scores = await cl.make_async(_intelligence)(
                assets, settings
            )
        except FeedError as exc:
            step.output = str(exc)
            await cl.Message(content=f"## A feed could not be read\n\n```\n{exc}\n```").send()
            return
        step.output = (
            f"{len(cve_records):,} CVE record(s), {len(kev_entries):,} known-exploited "
            f"entries, {len(epss_scores):,} exploitation probabilities, over "
            f"{len(assets)} asset(s)."
        )

    cl.user_session.set(_STORE, store)
    cl.user_session.set(
        _GRAPH,
        TriageGraph(
            TriageDependencies.build(
                store=store,
                intelligence=Intelligence(
                    cve_records=tuple(cve_records),
                    kev_entries=tuple(kev_entries),
                    epss_scores=tuple(epss_scores),
                ),
                settings=settings,
                inventory_path=INVENTORY_PATH,
            )
        ),
    )

    await cl.Message(
        content=(
            f"**Bulwark** — ask what to patch, and a person decides what gets filed.\n\n"
            f"Corpus: **{chunk_count:,}** chunks. Estate: **{len(assets)}** assets. "
            f"Model: `{settings.llm_model}` at `{settings.llm_base_url}`.\n\n"
            f"Try *What should we patch this week?* A full run makes one model call per "
            f"item and takes a few minutes. When it finishes you will be shown the plan, "
            f"the evidence under it and anything the critic is still objecting to — and "
            f"nothing is drafted until you approve, edit or reject it."
        )
    ).send()


def _intelligence(
    assets: list[Asset],
    settings: Settings,
) -> tuple[list[CVERecord], list[KEVEntry], list[EPSSScore]]:
    """Fetch the feeds, cache-first. Runs off the event loop."""
    cache = DiskCache(settings.cache_dir)
    with build_client(settings) as http_client:
        client = FeedClient(client=http_client, cache=cache, settings=settings)
        return gather_intelligence(assets, client=client, settings=settings, refresh=False)


@cl.on_message
async def on_message(message: cl.Message) -> None:
    """Run one request to the gate, collect a decision, and finish it."""
    graph: TriageGraph | None = cl.user_session.get(_GRAPH)
    if graph is None:
        await cl.Message(
            content="This session has no graph. Restart the chat once the corpus is running."
        ).send()
        return

    request = message.content.strip()
    if not request:
        await cl.Message(content="Ask what to patch, or about a specific vulnerability.").send()
        return

    state, _ = await _triage(graph, request)
    await cl.Message(content=state.get("brief", "")).send()

    approval_request = state.get("approval_request")
    if not state.get("awaiting_approval") or approval_request is None:
        # A run that never reached the gate — a budget breach, most likely.
        # It has an answer and it has no plan anybody approved, and saying so
        # is the honest end of it.
        await cl.Message(
            content=(
                "## Nothing was drafted\n\n"
                "This run did not reach the approval gate, so there was nothing to "
                "approve. The gaps in the brief above say why."
            )
        ).send()
        return

    decision = await request_decision(approval_request, state, settings=graph.deps.settings)
    if decision is None:
        await cl.Message(
            content=(
                "## Nothing was drafted\n\n"
                "No decision was recorded, so the plan stays a proposal. Ask again when "
                "you are ready to review it."
            )
        ).send()
        return

    final = await _resolve(graph, state, decision)
    await cl.Message(content=render_decision(decision, final.get("ticket_draft"))).send()


async def _triage(graph: TriageGraph, request: str) -> tuple[TriageState, RunMetrics]:
    """Run the graph to the gate, showing what each stage cost."""
    async with cl.Step(name="Triage run", type="run") as step:
        step.input = request
        state, metrics = await cl.make_async(graph.run)(request)
        step.output = render_run_summary(metrics)
    return state, metrics


async def _resolve(
    graph: TriageGraph,
    state: TriageState,
    decision: ApprovalDecision,
) -> TriageState:
    """Carry the suspended run past the gate with the reviewer's decision."""
    async with cl.Step(name="Decision", type="run") as step:
        step.input = str(decision.decision)
        final, metrics = await cl.make_async(graph.resume)(state, decision)
        step.output = render_run_summary(metrics)
    return final


@cl.on_chat_end
async def end() -> None:
    """Close the corpus connection with the session."""
    store: AdvisoryStore | None = cl.user_session.get(_STORE)
    if store is not None:
        store.close()
