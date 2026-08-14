"""Shared test fixtures, and the rule that keeps this suite honest.

Two things are enforced here rather than trusted:

* **No network.** Every socket connection raises. A unit test that quietly
  reached NVD would pass on the author's machine, pass slowly in CI, and fail
  the day the feed changed or the runner had no egress. Blocking it outright
  means the recorded fixtures are genuinely exercised.
* **No ambient settings.** Every test gets settings pointed at its own
  temporary cache directory, so no test can be influenced by a developer's
  ``.env`` or by another test's cached bytes.
"""

from __future__ import annotations

import socket
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from bulwark.config import Settings
from bulwark.ingest.cache import DiskCache, FeedClient

FIXTURE_DIR = Path(__file__).parent / "fixtures"


class NetworkAccessDuringTestError(RuntimeError):
    """A test tried to open a network connection."""


@pytest.fixture(autouse=True)
def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make every outbound socket connection fail loudly."""

    def guard(*args: object, **kwargs: object) -> None:
        msg = (
            "this test attempted a real network connection; unit tests run "
            "against recorded fixtures only"
        )
        raise NetworkAccessDuringTestError(msg)

    monkeypatch.setattr(socket.socket, "connect", guard)
    monkeypatch.setattr(socket.socket, "connect_ex", guard)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    """Default settings with the cache isolated to this test."""
    return Settings(cache_dir=tmp_path / "cache")


@pytest.fixture
def cache(settings: Settings) -> DiskCache:
    """A disk cache rooted inside this test's temporary directory."""
    return DiskCache(settings.cache_dir)


def read_fixture(name: str) -> bytes:
    """Return the bytes of a recorded fixture."""
    return (FIXTURE_DIR / name).read_bytes()


def json_responder(
    payload: bytes, *, status_code: int = 200
) -> Callable[[httpx.Request], httpx.Response]:
    """Build a mock transport handler that always returns ``payload``."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code, content=payload, request=request)

    return handler


class SleepRecorder:
    """Stands in for ``time.sleep`` so backoff is observable, not endured."""

    def __init__(self) -> None:
        """Start with an empty record and a clock at zero."""
        self.delays: list[float] = []
        self.elapsed = 0.0

    def __call__(self, seconds: float) -> None:
        """Record a requested delay and advance the fake clock."""
        self.delays.append(seconds)
        self.elapsed += seconds

    def clock(self) -> float:
        """Monotonic time that only moves when something sleeps."""
        return self.elapsed


@pytest.fixture
def sleeper() -> SleepRecorder:
    """A sleep/clock pair that records instead of waiting."""
    return SleepRecorder()


@pytest.fixture
def make_feed_client(
    settings: Settings,
    cache: DiskCache,
    sleeper: SleepRecorder,
) -> Iterator[Callable[..., FeedClient]]:
    """Factory for feed clients backed by a mock transport."""
    clients: list[httpx.Client] = []

    def build(
        handler: Callable[[httpx.Request], httpx.Response],
        *,
        overrides: dict[str, Any] | None = None,
    ) -> FeedClient:
        resolved = settings.model_copy(update=overrides or {})
        http_client = httpx.Client(
            transport=httpx.MockTransport(handler),
            follow_redirects=True,
        )
        clients.append(http_client)
        return FeedClient(
            client=http_client,
            cache=cache,
            settings=resolved,
            sleep=sleeper,
            clock=sleeper.clock,
        )

    yield build

    for client in clients:
        client.close()
