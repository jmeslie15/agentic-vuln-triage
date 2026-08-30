"""Telling a broken environment apart from a thin answer.

Two evaluation runs were scored against a model server serving a 4,096-token
context to a system whose prompts are ~4,300 tokens. Both took over an hour and
both produced a number describing the endpoint rather than the agent. These
tests are the rule that stops it: a failure that will recur identically on the
next call stops the run, and a failure that might not degrades as before.
"""

from __future__ import annotations

import httpx
import openai
import pytest

from bulwark.agents.backend import (
    EndpointCheck,
    EndpointError,
    EndpointFault,
    _reported_context_length,
    check_endpoint,
    classify_endpoint_failure,
)

#: The exact body llama.cpp returned during the M5 evaluation runs. Kept
#: verbatim rather than paraphrased — the classifier matches on this text, and
#: a test that invented its own wording would pass while the real message went
#: unrecognised.
CONTEXT_OVERFLOW = (
    "Error code: 400 - {'error': 'The number of tokens to keep from the initial prompt is "
    "greater than the context length (n_keep: 4236>= n_ctx: 4096). Try to load the model "
    "with a larger context length, or provide a shorter input.'}"
)


def _response(status: int) -> httpx.Response:
    return httpx.Response(status_code=status, request=httpx.Request("POST", "http://x/v1"))


def _bad_request(message: str) -> openai.BadRequestError:
    return openai.BadRequestError(message, response=_response(400), body=None)


# ---------------------------------------------------------------------------
# What counts as an environment fault
# ---------------------------------------------------------------------------


def test_the_context_overflow_that_cost_two_eval_runs_is_recognised(settings):
    fault = classify_endpoint_failure(_bad_request(CONTEXT_OVERFLOW), settings=settings)

    assert fault is not None
    assert fault.fault is EndpointFault.CONTEXT_TOO_SMALL
    # The remediation has to name the actual fix, not "check your config".
    assert "--context-length" in fault.remedy


def test_a_refused_connection_is_an_environment_fault(settings):
    exc = openai.APIConnectionError(request=httpx.Request("POST", "http://x/v1"))
    fault = classify_endpoint_failure(exc, settings=settings)

    assert fault is not None
    assert fault.fault is EndpointFault.UNREACHABLE
    # The second run died to an idle-sleeping laptop; the remedy says so.
    assert "caffeinate" in fault.remedy


def test_a_rejected_key_and_a_missing_model_are_told_apart(settings):
    unauthenticated = classify_endpoint_failure(
        openai.AuthenticationError("bad key", response=_response(401), body=None),
        settings=settings,
    )
    missing = classify_endpoint_failure(
        openai.NotFoundError("no such model", response=_response(404), body=None),
        settings=settings,
    )

    assert unauthenticated is not None
    assert unauthenticated.fault is EndpointFault.UNAUTHENTICATED
    assert missing is not None
    assert missing.fault is EndpointFault.MODEL_MISSING


# ---------------------------------------------------------------------------
# What does not
# ---------------------------------------------------------------------------


def test_a_timeout_is_not_an_environment_fault(settings):
    # A timeout is per-call: the model was thinking and ran out of clock. M3
    # raised `llm_timeout_seconds` rather than treating one as fatal, and
    # killing a whole suite for one slow answer would undo that.
    exc = openai.APITimeoutError(request=httpx.Request("POST", "http://x/v1"))
    assert classify_endpoint_failure(exc, settings=settings) is None


def test_a_timeout_is_checked_before_the_connection_error_it_subclasses(settings):
    # `APITimeoutError` subclasses `APIConnectionError`. Ordering the checks
    # the other way round would classify every timeout as an unreachable
    # endpoint and abandon suites over a single slow call.
    assert issubclass(openai.APITimeoutError, openai.APIConnectionError)
    assert (
        classify_endpoint_failure(
            openai.APITimeoutError(request=httpx.Request("POST", "http://x/v1")),
            settings=settings,
        )
        is None
    )


def test_a_bad_request_that_is_not_about_context_stays_our_bug(settings):
    # A 400 is ambiguous: it is also what a malformed request returns, and
    # that is this code's fault. Reporting it as a broken environment would
    # send somebody to reconfigure a server that is working fine.
    assert (
        classify_endpoint_failure(
            _bad_request("Error code: 400 - {'error': 'unknown field: temperatures'}"),
            settings=settings,
        )
        is None
    )


def test_an_ordinary_failure_is_not_an_environment_fault(settings):
    assert (
        classify_endpoint_failure(ValueError("the feed will not parse"), settings=settings) is None
    )


# ---------------------------------------------------------------------------
# The pre-flight check
# ---------------------------------------------------------------------------


class _Recording:
    """A backend that records the prompt it was asked to send."""

    def __init__(self, reply: str = "OK") -> None:
        self.prompts: list[str] = []
        self.reply = reply

    def complete(self, *, system: str, user: str) -> str:
        self.prompts.append(user)
        return self.reply


class _Refusing:
    """A backend whose endpoint refuses anything this large."""

    def complete(self, *, system: str, user: str) -> str:
        raise EndpointError(
            fault=EndpointFault.CONTEXT_TOO_SMALL,
            detail=CONTEXT_OVERFLOW,
            remedy="load it larger",
            base_url="http://localhost:1234/v1",
            model="test-model",
        )


@pytest.fixture
def no_context_endpoint(monkeypatch):
    """An endpoint that does not publish its context length, which is most.

    Patched rather than left to the network block, because the block raises a
    ``RuntimeError`` and ``socket.create_connection`` only closes its socket
    for an ``OSError`` — so a real attempt leaks a descriptor and the suite
    reports a resource warning instead of the thing under test. The lookup's
    own behaviour is covered against a mocked transport below.
    """
    monkeypatch.setattr("bulwark.agents.backend._reported_context_length", lambda settings: None)


def test_the_probe_is_larger_than_anything_the_system_sends(settings, no_context_endpoint):
    backend = _Recording()
    check_endpoint(settings, backend=backend)

    # One word per token, near enough, and the floor is measured from the
    # largest real prompt rather than guessed.
    assert len(backend.prompts) == 1
    words = backend.prompts[0].count("advisory ")
    assert words == settings.llm_preflight_prompt_tokens
    assert words > 4236, "the probe must exceed the researcher prompt that failed"


def test_an_endpoint_that_cannot_carry_the_probe_raises_rather_than_returning(settings):
    with pytest.raises(EndpointError) as caught:
        check_endpoint(settings, backend=_Refusing())

    assert caught.value.fault is EndpointFault.CONTEXT_TOO_SMALL


def test_the_check_records_what_it_probed_for_the_report(settings, no_context_endpoint):
    result = check_endpoint(settings, backend=_Recording())

    assert result.model == settings.llm_model
    assert result.base_url == settings.llm_base_url
    assert result.probe_tokens == settings.llm_preflight_prompt_tokens
    # No server publishing it, so the context length is honestly absent rather
    # than invented.
    assert result.context_length is None
    assert "probed at" in result.describe()


# ---------------------------------------------------------------------------
# Reading the context length off a server that publishes one
# ---------------------------------------------------------------------------


def test_a_server_that_publishes_its_context_length_is_recorded(settings, respx_mock):
    # LM Studio's native endpoint. Best-effort enrichment: the OpenAI-compatible
    # protocol has no field for a context window, so this is the only way to
    # record the number that invalidated two runs.
    respx_mock.get("http://localhost:1234/api/v0/models").respond(
        json={
            "data": [
                {
                    "id": settings.llm_model,
                    "state": "loaded",
                    "loaded_context_length": 16384,
                    "max_context_length": 128000,
                }
            ]
        }
    )
    assert _reported_context_length(settings) == 16384


def test_a_model_that_is_not_loaded_reports_nothing(settings, respx_mock):
    respx_mock.get("http://localhost:1234/api/v0/models").respond(
        json={"data": [{"id": settings.llm_model, "state": "not-loaded"}]}
    )
    assert _reported_context_length(settings) is None


def test_a_server_without_the_native_endpoint_reports_nothing(settings, respx_mock):
    # The normal case for anything that is not LM Studio, and it must be quiet
    # rather than an error: the probe is the real check.
    respx_mock.get("http://localhost:1234/api/v0/models").respond(404)
    assert _reported_context_length(settings) is None


def test_the_context_floor_accounts_for_the_completion_too(settings):
    # The endpoint has to hold the prompt *and* the reply. A floor that only
    # counted the prompt would pass a server that then refused a real call.
    fault = classify_endpoint_failure(_bad_request(CONTEXT_OVERFLOW), settings=settings)

    assert fault is not None
    needed = settings.llm_preflight_prompt_tokens + settings.llm_max_tokens
    assert f"{needed:,}" in fault.remedy


def test_an_endpoint_check_serialises_for_the_report():
    check = EndpointCheck(
        base_url="http://localhost:1234/v1",
        model="qwen/qwen2.5-vl-7b",
        probe_tokens=5000,
        context_length=16384,
    )
    assert check.as_dict() == {
        "base_url": "http://localhost:1234/v1",
        "model": "qwen/qwen2.5-vl-7b",
        "probe_tokens": 5000,
        "context_length": 16384,
    }
    assert "16,384-token context" in check.describe()
