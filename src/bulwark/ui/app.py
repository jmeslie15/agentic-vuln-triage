"""Chainlit entry point.

    uv run chainlit run src/bulwark/ui/app.py

Each retrieval stage is emitted as its own step as it happens, so the reasoning
is watchable rather than a spinner followed by an answer. That is the point of
the interface at this milestone: a reader who can see which arm found which
chunk can tell the difference between an answer that was retrieved and one that
was remembered.

This module is intentionally thin. Every string it displays is built by
:mod:`bulwark.ui.components`, which has no Chainlit import and is unit-tested
without a browser.
"""

from __future__ import annotations

from typing import Any

import chainlit as cl

from bulwark.agents.researcher import Researcher, ResearchResult
from bulwark.config import get_settings
from bulwark.rag.store import AdvisoryStore, StoreError
from bulwark.ui.components import render_chunk, render_result, render_trace

#: Session keys.
_STORE = "bulwark_store"
_RESEARCHER = "bulwark_researcher"


@cl.on_chat_start
async def start() -> None:
    """Open a corpus connection and greet the analyst.

    A store that will not open is reported here, at the start, rather than as a
    failure on the analyst's first question.
    """
    settings = get_settings()

    try:
        store = AdvisoryStore(settings)
        chunk_count = store.count()
        sources = store.sources()
    except StoreError as exc:
        await cl.Message(
            content=(
                f"## The advisory corpus is not available\n\n```\n{exc}\n```\n\n"
                f"Start it and seed it:\n\n"
                f"```bash\ndocker compose up -d\nuv run python scripts/seed_db.py\n```"
            )
        ).send()
        return

    cl.user_session.set(_STORE, store)
    cl.user_session.set(_RESEARCHER, Researcher(store=store, settings=settings))

    if chunk_count == 0:
        await cl.Message(
            content=(
                "## The corpus is empty\n\n"
                "Every question will abstain until it is seeded:\n\n"
                "```bash\nuv run python scripts/seed_db.py\n```"
            )
        ).send()
        return

    breakdown = " · ".join(f"{source} {count}" for source, count in sources.items())
    await cl.Message(
        content=(
            f"**Bulwark researcher** — ask about a published vulnerability.\n\n"
            f"Corpus: **{chunk_count}** chunks ({breakdown}). "
            f"Model: `{settings.llm_model}` at `{settings.llm_base_url}`.\n\n"
            f"Every claim comes with a citation you can follow, or the answer is "
            f"an explicit abstention. Ask about a CVE the corpus does not cover "
            f"and you will get the abstention — that is the interesting case."
        )
    ).send()


@cl.step(name="Hybrid retrieval", type="retrieval")
async def retrieval_step(researcher: Researcher, question: str) -> ResearchResult:
    """Run the research and record the retrieval trace as a visible step."""
    step: Any = cl.context.current_step

    result = await cl.make_async(researcher.research)(question)

    if result.trace is not None:
        step.output = render_trace(result.trace)
    else:
        step.output = "Retrieval did not run."
    return result


@cl.step(name="Evidence retrieved", type="tool")
async def evidence_step(result: ResearchResult) -> None:
    """Show the chunks that were actually handed to the model."""
    step: Any = cl.context.current_step
    if not result.retrieved:
        step.output = "No chunk in the corpus matched this question."
        return
    step.output = "\n\n---\n\n".join(
        render_chunk(hit, position) for position, hit in enumerate(result.retrieved, start=1)
    )


@cl.on_message
async def on_message(message: cl.Message) -> None:
    """Answer one question, showing the retrieval work along the way."""
    researcher: Researcher | None = cl.user_session.get(_RESEARCHER)
    if researcher is None:
        await cl.Message(
            content="The corpus is not available. Restart the chat once it is running."
        ).send()
        return

    question = message.content.strip()
    if not question:
        await cl.Message(content="Ask a question about a published vulnerability.").send()
        return

    result = await retrieval_step(researcher, question)
    await evidence_step(result)

    await cl.Message(content=render_result(result)).send()


@cl.on_chat_end
async def end() -> None:
    """Close the corpus connection with the session."""
    store: AdvisoryStore | None = cl.user_session.get(_STORE)
    if store is not None:
        store.close()
