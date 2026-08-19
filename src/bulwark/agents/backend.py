"""How every agent reaches a model, and where its prompt comes from.

Extracted from :mod:`bulwark.agents.researcher` when the graph arrived and six
nodes needed the same two things. The protocol and the loader did not change in
the move; only where they live did.

Two ideas, both narrow on purpose.

:class:`ChatBackend` is the *minimum* an agent needs from a language model —
one system message, one user message, one string back. Nothing here knows about
tool calling, streaming or message history, because no node in this graph
needs them and a wider interface is a wider surface for a test double to get
subtly wrong. Tests supply a scripted implementation, which is what keeps "no
live model call in the test suite" true by construction rather than by
discipline.

:func:`load_prompt` reads a versioned Markdown file by name. Prompts are files
rather than inline strings so that a prompt change is a diff somebody reviews,
and the version in use is named in configuration rather than buried in an
import.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

from bulwark.config import Settings, get_settings
from bulwark.observability.tracing import SpanKind, span

if TYPE_CHECKING:
    from langchain_core.language_models.chat_models import BaseChatModel

#: Where versioned prompt files live.
PROMPT_DIR = Path(__file__).parent / "prompts"

#: An opening Markdown code fence, with or without a language tag.
_OPENING_FENCE = re.compile(r"^```[a-zA-Z0-9_+-]*[ \t]*")


def strip_json_fence(reply: str) -> str:
    """Remove a Markdown code fence a model wrapped its JSON in.

    Every node asks for bare JSON and models add a fence anyway, so every node
    needs this. It lived as a copy-pasted regex in six modules until one of
    them met the case the regex could not handle, at which point all six were
    wrong in the same way and only one of them showed it.

    **Removing a wrapper is not repairing content.** The JSON inside is parsed
    exactly as the model wrote it and is still discarded if it is wrong. That
    distinction is the line this codebase holds everywhere: a parser that fixes
    malformed JSON is a parser that will one day fix a malformed citation.

    The case that forced this: a model emitted ```` ```json ```` followed by
    valid JSON and then stopped cleanly — ``finish_reason: stop``, no closing
    fence. The previous pattern required a *balanced* pair, so it did not
    match, the raw string went to ``json.loads``, and the failure surfaced as
    ``Expecting value: line 1 column 1 (char 0)`` — which reads exactly like an
    empty reply and is not one. Three planner passes in a live evaluation run
    were discarded for it before anyone looked at the actual bytes.
    """
    text = reply.strip()
    if not text.startswith("```"):
        return text

    opening = _OPENING_FENCE.match(text)
    if opening is None:  # pragma: no cover - startswith already guarantees it
        return text
    body = text[opening.end() :]

    # A closing fence if there is one, and there frequently is not. Searching
    # from the right rather than the left so that a fence *inside* the JSON —
    # in a rationale quoting a code block, say — does not truncate the reply.
    closing = body.rfind("```")
    if closing != -1:
        body = body[:closing]

    return body.strip()


class ChatBackend(Protocol):
    """The minimum an agent needs from a language model."""

    def complete(self, *, system: str, user: str) -> str:
        """Return the model's reply to one system and one user message."""
        ...


class LangChainChatBackend:
    """A chat backend over any OpenAI-compatible endpoint.

    OpenAI-compatible is a wire protocol, not a vendor choice. The configured
    default is LM Studio on this machine; pointing at a hosted endpoint is a
    change to ``llm_base_url``, ``llm_model`` and ``llm_api_key``.
    """

    def __init__(self, settings: Settings | None = None) -> None:
        """Record settings; the client is constructed on first use."""
        self._settings = settings or get_settings()
        self._client: BaseChatModel | None = None

    @property
    def client(self) -> BaseChatModel:
        """The chat client, built on first access."""
        if self._client is None:
            from langchain_openai import ChatOpenAI
            from pydantic import SecretStr

            # These are the alias names `ChatOpenAI` publishes, which is what a
            # type checker sees. Note `max_completion_tokens` rather than
            # `max_tokens`: the field is named the latter and aliased to the
            # former, and only the alias type-checks.
            self._client = ChatOpenAI(
                base_url=self._settings.llm_base_url,
                api_key=SecretStr(self._settings.llm_api_key),
                model=self._settings.llm_model,
                temperature=self._settings.llm_temperature,
                max_completion_tokens=self._settings.llm_max_tokens,
                timeout=self._settings.llm_timeout_seconds,
            )
        return self._client

    def complete(self, *, system: str, user: str) -> str:
        """Send one exchange and return the reply as text.

        The span opened here is the only place tokens enter the system, which
        is why charging the run's budget happens inside it rather than at the
        caller: a model call that is traced but not metered is how a budget
        quietly stops working.
        """
        from langchain_core.messages import HumanMessage, SystemMessage

        with span("llm.complete", kind=SpanKind.GENERATION) as generation:
            response = self.client.invoke([SystemMessage(system), HumanMessage(user)])

            usage = getattr(response, "usage_metadata", None) or {}
            input_tokens = int(usage.get("input_tokens", 0))
            output_tokens = int(usage.get("output_tokens", 0))

            if not usage:
                # An endpoint that reports no usage leaves the token and cost
                # budgets reading zero, which is a safety mechanism that has
                # silently stopped working. Estimating a count here would be
                # inventing a measurement; saying so on the span is not.
                generation.warn(
                    "endpoint returned no usage metadata, so this call contributes "
                    "nothing to the token or cost budget"
                )

            generation.record_generation(
                model=self._settings.llm_model,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
            )

        return str(response.content)


@lru_cache(maxsize=16)
def load_prompt(name: str) -> str:
    """Read a versioned prompt file by name.

    Args:
        name: File name under ``agents/prompts/``, e.g. ``researcher.v1.md``.

    Raises:
        FileNotFoundError: naming the directory searched. A missing prompt is
            a broken deployment, not something to fall back from.
    """
    path = PROMPT_DIR / name
    if not path.is_file():
        msg = f"no prompt named {name!r} in {PROMPT_DIR}"
        raise FileNotFoundError(msg)
    return path.read_text(encoding="utf-8")
