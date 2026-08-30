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

**A third idea arrived at M5, after the environment invalidated two whole
evaluation runs.** The graph treats a node that raises as a *degraded analysis*
— it writes a plain sentence into ``gaps`` and carries on, which is right when
a feed is corrupt and wrong when the model endpoint is misconfigured. Those are
not the same failure. A corrupt feed produced a smaller answer; an endpoint
serving a 4,096-token context to a system whose prompts are 4,300 tokens
produced *no* answer, nineteen times, and the suite scored it 53% as though the
agent had got worse.

So this module classifies the failures that come back off the wire, and
:class:`EndpointError` names the ones that mean **the environment is wrong**
rather than the analysis is thin. The line between them is worth stating
exactly:

    A failure that will recur identically on the next call is an environment
    failure. A failure that might not is an analysis failure.

A refused connection, a rejected key, a missing model and a context window too
small for the prompt are all in the first group: nothing about running the next
case changes them, and grinding through eighteen more runs produces a number
that describes the endpoint rather than the agent. A timeout or a rate limit is
in the second: it is per-call, it may not repeat, and the existing degrade-and-
report path is the right answer for it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from bulwark.config import Settings, get_settings
from bulwark.observability.tracing import SpanKind, span

if TYPE_CHECKING:
    from langchain_core.language_models.chat_models import BaseChatModel

#: Where versioned prompt files live.
PROMPT_DIR = Path(__file__).parent / "prompts"

#: An opening Markdown code fence, with or without a language tag.
_OPENING_FENCE = re.compile(r"^```[a-zA-Z0-9_+-]*[ \t]*")

#: Phrases servers use when a prompt does not fit the loaded context. Matched
#: case-insensitively against the body of an HTTP 400, because a 400 is
#: otherwise ambiguous — it is also what a malformed request returns, and that
#: is a bug in this code rather than a broken environment.
#:
#: The first entry is llama.cpp's, verbatim from the failure that made this
#: module necessary: "The number of tokens to keep from the initial prompt is
#: greater than the context length (n_keep: 4236 >= n_ctx: 4096)".
_CONTEXT_MARKERS = (
    "n_ctx",
    "context length",
    "context window",
    "maximum context",
    "context_length_exceeded",
    "too many tokens",
)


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


class EndpointFault(StrEnum):
    """Which way the endpoint is wrong.

    A closed vocabulary rather than free text, because the remediation differs
    per fault and the caller is entitled to print the right one instead of a
    generic "check your configuration".
    """

    #: Nothing is listening, or the connection was refused or dropped.
    UNREACHABLE = "unreachable"
    #: The prompt does not fit the context the model was loaded with. The one
    #: that cost this project two evaluation runs.
    CONTEXT_TOO_SMALL = "context-too-small"
    #: The key was rejected.
    UNAUTHENTICATED = "unauthenticated"
    #: The endpoint is there and does not serve the model asked for.
    MODEL_MISSING = "model-missing"


class EndpointError(RuntimeError):
    """The model endpoint cannot serve this run, and will not serve the next.

    Distinct from every other exception a node can raise, and the distinction
    is the whole point: this one must **not** be absorbed into a gap statement.
    A run that meets it has not produced a thin answer, it has produced no
    answer, and a suite that keeps going produces a score describing the
    endpoint rather than the agent.

    Handled like :class:`~bulwark.observability.budget.BudgetExceeded`: the
    node guard re-raises it, it leaves the graph, and the caller decides. The
    command line prints it and stops; the evaluation harness abandons the run
    **without writing a report**, because a number produced against a broken
    endpoint is worse than no number at all.
    """

    def __init__(
        self,
        *,
        fault: EndpointFault,
        detail: str,
        remedy: str,
        base_url: str,
        model: str,
    ) -> None:
        """Name the fault, what the endpoint said, and what to do about it."""
        self.fault = fault
        self.detail = detail
        self.remedy = remedy
        self.base_url = base_url
        self.model = model
        super().__init__(
            f"the model endpoint at {base_url} cannot serve {model}: {fault} — {detail}\n"
            f"What to do: {remedy}"
        )


def _remedy_for(fault: EndpointFault, *, base_url: str, model: str, needed: int) -> str:
    """The sentence that tells somebody how to fix this specific fault."""
    if fault is EndpointFault.CONTEXT_TOO_SMALL:
        return (
            f"load {model} with a context of at least {needed:,} tokens and try again. "
            f"With LM Studio: `lms load {model} --context-length 16384`, then confirm with "
            f"`lms ps` — starting the server alone lets it load the model at its default "
            f"context, which is how this fails silently."
        )
    if fault is EndpointFault.UNREACHABLE:
        return (
            f"start the model server on {base_url} and confirm it answers "
            f"`curl {base_url}/models`. If it was running, it may have gone away "
            f"mid-run: a laptop that idle-sleeps drops the endpoint, so run long "
            f"suites under `caffeinate -i`."
        )
    if fault is EndpointFault.UNAUTHENTICATED:
        return "check BULWARK_LLM_API_KEY against what the endpoint expects."
    return (
        f"the endpoint does not serve {model!r}. Check BULWARK_LLM_MODEL against what "
        f"`curl {base_url}/models` lists."
    )


def classify_endpoint_failure(
    exc: Exception,
    *,
    settings: Settings,
) -> EndpointError | None:
    """Decide whether a failure off the wire means the environment is wrong.

    Args:
        exc: Whatever the client raised.
        settings: For the endpoint, the model, and the context floor quoted in
            the remediation.

    Returns:
        An :class:`EndpointError` when this failure will recur identically on
        the next call, and ``None`` when it might not — a timeout, a rate
        limit, a malformed request. ``None`` means "not mine": the caller
        re-raises the original and the graph degrades as it always has.

    The import is local because ``openai`` arrives transitively through
    ``langchain-openai`` and nothing else in this module needs it. A missing
    client library means no call was made over it either, so returning
    ``None`` there is correct rather than defensive.
    """
    try:
        import openai
    except ImportError:  # pragma: no cover - the client is a hard dependency
        return None

    needed = settings.llm_preflight_prompt_tokens + settings.llm_max_tokens
    body = str(exc)

    def build(fault: EndpointFault, detail: str) -> EndpointError:
        return EndpointError(
            fault=fault,
            detail=detail,
            remedy=_remedy_for(
                fault,
                base_url=settings.llm_base_url,
                model=settings.llm_model,
                needed=needed,
            ),
            base_url=settings.llm_base_url,
            model=settings.llm_model,
        )

    # Checked before `APIConnectionError`, which it subclasses. A timeout is a
    # per-call failure — the model was thinking and ran out of clock — and M3
    # already raised `llm_timeout_seconds` rather than treating one as fatal.
    if isinstance(exc, openai.APITimeoutError):
        return None
    if isinstance(exc, openai.APIConnectionError):
        return build(EndpointFault.UNREACHABLE, body)
    if isinstance(exc, openai.AuthenticationError | openai.PermissionDeniedError):
        return build(EndpointFault.UNAUTHENTICATED, body)
    if isinstance(exc, openai.NotFoundError):
        return build(EndpointFault.MODEL_MISSING, body)
    if isinstance(exc, openai.BadRequestError):
        # A 400 is ambiguous. Only the context-overflow shape of it is an
        # environment fault; the rest is this code sending something wrong,
        # which is a bug and must not be reported as somebody else's problem.
        lowered = body.lower()
        if any(marker in lowered for marker in _CONTEXT_MARKERS):
            return build(EndpointFault.CONTEXT_TOO_SMALL, body)
        return None
    return None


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
            try:
                response = self.client.invoke([SystemMessage(system), HumanMessage(user)])
            except Exception as exc:
                # Translated here, at the one place this system touches the
                # wire, rather than at six call sites that would each have to
                # remember. An endpoint fault leaves as `EndpointError` and
                # stops the run; anything else leaves unchanged and degrades
                # into a gap statement exactly as it always has.
                fault = classify_endpoint_failure(exc, settings=self._settings)
                if fault is not None:
                    raise fault from exc
                raise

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


@dataclass(frozen=True)
class EndpointCheck:
    """What the endpoint is, and evidence it can carry this system's prompts.

    Recorded into every evaluation report. Committed inventory, a pinned
    snapshot and a fixed seed are three of the four inputs that make a run
    reproducible; the fourth is the model server, and until M5 it was the only
    one that left no trace in the output. A report that cannot say what context
    it was measured at is a report whose numbers cannot be compared with
    another machine's.
    """

    base_url: str
    model: str
    #: Roughly how many tokens the probe prompt carried. Approximate on
    #: purpose — the point is that it is comfortably larger than anything this
    #: system sends, not that it is exact.
    probe_tokens: int
    #: What the server says it loaded the model with, when it says. ``None``
    #: against an endpoint that does not publish it, which is most of them:
    #: the OpenAI-compatible protocol has no field for this.
    context_length: int | None = None

    def as_dict(self) -> dict[str, Any]:
        """JSON-shaped, for the evaluation report and the baseline."""
        return {
            "base_url": self.base_url,
            "model": self.model,
            "probe_tokens": self.probe_tokens,
            "context_length": self.context_length,
        }

    def describe(self) -> str:
        """One line for the console."""
        context = (
            f"{self.context_length:,}-token context"
            if self.context_length
            else "context not reported"
        )
        return (
            f"{self.model} at {self.base_url} — {context}, probed at ~{self.probe_tokens:,} tokens"
        )


def _reported_context_length(settings: Settings) -> int | None:
    """Ask the server what context it loaded the model with, if it will say.

    Best-effort enrichment and never a requirement. The OpenAI-compatible
    protocol this project speaks has no field for a context window, so this
    reaches for LM Studio's native endpoint and shrugs at anything else. That
    asymmetry is deliberate: the *check* below is provider-neutral because it
    sends a real prompt, and this only decorates the record with a number when
    the server happens to publish one.
    """
    import httpx

    root = settings.llm_base_url.rstrip("/").removesuffix("/v1")
    try:
        # An explicit client rather than `httpx.get`, so the connection is
        # closed on the failure path too. The module-level helper leaks its
        # socket when the connect raises, which shows up as a resource warning
        # in a suite that turns warnings into errors — and the failure path is
        # the common one here, because most endpoints do not serve this.
        with httpx.Client(timeout=5.0) as client:
            response = client.get(f"{root}/api/v0/models")
        if response.status_code != 200:
            return None
        for entry in response.json().get("data", []):
            if entry.get("id") == settings.llm_model and entry.get("state") == "loaded":
                loaded = entry.get("loaded_context_length")
                return int(loaded) if loaded else None
    except Exception:
        # Any failure here means the server does not publish this, which is
        # the normal case and not worth a word. The probe is the real check.
        return None
    return None


def check_endpoint(
    settings: Settings | None = None,
    *,
    backend: ChatBackend | None = None,
) -> EndpointCheck:
    """Prove the endpoint can carry this system's prompts, before spending on it.

    Sends one deliberately large prompt and asks for a few tokens back. That is
    the whole check, and its provider-neutrality is the reason it is shaped
    that way: it tests the property that actually matters — *will this endpoint
    accept what this system sends* — rather than trusting a configuration field
    somebody might have set on a different model.

    Two evaluation runs were invalidated before this existed. The first scored
    53% and the second 81%, both because the server was serving a 4,096-token
    context to a system whose researcher prompts are around 4,300, and both
    took over an hour to produce a number that described the endpoint. This
    call takes a couple of seconds.

    Args:
        settings: Process settings. The probe is sized from
            ``llm_preflight_prompt_tokens``.
        backend: Override the backend, for tests.

    Returns:
        What the endpoint is, for the run's record.

    Raises:
        EndpointError: The endpoint refused the probe in a way that will recur.
    """
    resolved = settings or get_settings()
    client = backend or LangChainChatBackend(resolved)

    # One short word per token, near enough. The count only has to be
    # comfortably above the largest prompt this system produces; being exact
    # would mean shipping a tokeniser to ask a question a real prompt answers.
    probe = "advisory " * resolved.llm_preflight_prompt_tokens

    with span("llm.preflight", kind=SpanKind.NODE) as check:
        client.complete(
            system="You are checking that this endpoint is reachable. Answer in one word.",
            user=f"{probe}\n\nReply with the single word OK.",
        )
        reported = _reported_context_length(resolved)
        check.annotate(
            model=resolved.llm_model,
            probe_tokens=resolved.llm_preflight_prompt_tokens,
            context_length=reported,
        )

    return EndpointCheck(
        base_url=resolved.llm_base_url,
        model=resolved.llm_model,
        probe_tokens=resolved.llm_preflight_prompt_tokens,
        context_length=reported,
    )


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
