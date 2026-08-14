"""On-disk cache and the polite HTTP client every feed goes through.

These feeds are free, publicly funded, and under no obligation to us. The cache
is therefore a courtesy requirement rather than an optimisation: a warm cache
means a full triage run costs the upstream services nothing at all.

The on-disk layout is deliberately stable and inspectable, so that a snapshot
taken today can be committed later as golden evaluation data and still be
readable by the same code.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from bulwark.config import Settings, get_settings

#: Cache files are named for a digest of the request they answer. Sixteen hex
#: characters is 64 bits — collision-free at any plausible number of queries,
#: and short enough that the directory stays readable.
_DIGEST_LENGTH = 16

_RETRYABLE_STATUS_CODES = frozenset({408, 425, 429, 500, 502, 503, 504})


class FeedError(RuntimeError):
    """A feed request failed in a way retrying will not fix."""

    def __init__(self, url: str, message: str, status_code: int | None = None) -> None:
        """Record the URL and status alongside the human-readable message."""
        self.url = url
        self.status_code = status_code
        super().__init__(f"{message} ({url})")


@dataclass(frozen=True)
class CacheEntry:
    """A cached response body together with when it was retrieved."""

    source: str
    key: str
    payload: bytes
    fetched_at: datetime

    def age(self, *, now: datetime | None = None) -> timedelta:
        """How long ago this entry was retrieved."""
        return (now or datetime.now(UTC)) - self.fetched_at


class DiskCache:
    """A content-addressed cache of raw feed responses.

    Each entry is two files under ``{root}/{source}/``: the response body
    verbatim, and a sibling JSON document recording what was requested, when,
    and the digest of what came back.
    """

    def __init__(self, root: Path) -> None:
        """Point the cache at a directory, which is created lazily on write."""
        self.root = root

    def _digest(self, key: str) -> str:
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:_DIGEST_LENGTH]

    def paths_for(self, source: str, key: str) -> tuple[Path, Path]:
        """Return the ``(body, metadata)`` paths for a cache key."""
        directory = self.root / source
        digest = self._digest(key)
        return directory / f"{digest}.body", directory / f"{digest}.meta.json"

    def read(self, source: str, key: str, *, ttl: timedelta) -> CacheEntry | None:
        """Return a cached entry if one exists and has not aged out."""
        body_path, meta_path = self.paths_for(source, key)
        if not body_path.is_file() or not meta_path.is_file():
            return None

        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            fetched_at = datetime.fromisoformat(meta["fetched_at"])
        except (OSError, ValueError, KeyError):
            # A corrupt or half-written entry is treated as absent. Refetching
            # is cheap; reasoning over a truncated feed is not.
            return None

        entry = CacheEntry(
            source=source,
            key=key,
            payload=body_path.read_bytes(),
            fetched_at=fetched_at,
        )
        return None if entry.age() > ttl else entry

    def write(self, source: str, key: str, payload: bytes, *, url: str = "") -> CacheEntry:
        """Store a response body and its metadata, returning the new entry."""
        body_path, meta_path = self.paths_for(source, key)
        body_path.parent.mkdir(parents=True, exist_ok=True)
        fetched_at = datetime.now(UTC)

        body_path.write_bytes(payload)
        meta_path.write_text(
            json.dumps(
                {
                    "source": source,
                    "key": key,
                    "url": url,
                    "fetched_at": fetched_at.isoformat(),
                    "bytes": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        return CacheEntry(source=source, key=key, payload=payload, fetched_at=fetched_at)

    def last_fetched(self, source: str) -> datetime | None:
        """Return the most recent fetch time recorded for a source, if any.

        This is what lets the CLI footer state honestly how old each feed's
        data is, rather than implying everything was retrieved just now.
        """
        directory = self.root / source
        if not directory.is_dir():
            return None

        timestamps: list[datetime] = []
        for meta_path in directory.glob("*.meta.json"):
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                timestamps.append(datetime.fromisoformat(meta["fetched_at"]))
            except (OSError, ValueError, KeyError):
                continue
        return max(timestamps, default=None)


class FeedClient:
    """Cache-first HTTP access to the public intelligence feeds.

    Responsibilities, all of which exist to keep us a good citizen of services
    we do not pay for:

    * serve from disk whenever a cached response is still within its TTL;
    * hold a minimum interval between requests to the same source;
    * back off exponentially on 429 and 5xx, honouring ``Retry-After``;
    * fail loudly on anything a retry cannot fix.
    """

    def __init__(
        self,
        *,
        client: httpx.Client,
        cache: DiskCache | None = None,
        settings: Settings | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Wire up the client.

        Args:
            client: The underlying HTTP client. Tests inject one backed by a
                mock transport, which is what keeps the unit suite offline.
            cache: Where responses are stored. Defaults to the configured root.
            settings: Override the process settings.
            sleep: Injected so tests exercise backoff without waiting for it.
            clock: Monotonic time source, injected for the same reason.
        """
        self.settings = settings or get_settings()
        self.cache = cache or DiskCache(self.settings.cache_dir)
        self._client = client
        self._sleep = sleep
        self._clock = clock
        self._next_allowed_at: dict[str, float] = {}

    # -- rate limiting ----------------------------------------------------

    def _throttle(self, source: str, min_interval: float) -> None:
        """Wait until this source is allowed another request."""
        now = self._clock()
        earliest = self._next_allowed_at.get(source, 0.0)
        if now < earliest:
            self._sleep(earliest - now)
        self._next_allowed_at[source] = self._clock() + min_interval

    def _backoff_seconds(self, attempt: int, response: httpx.Response | None) -> float:
        """Delay before the next attempt, preferring the server's own instruction."""
        if response is not None:
            retry_after = response.headers.get("Retry-After")
            if retry_after and retry_after.strip().isdigit():
                return min(float(retry_after), self.settings.http_backoff_max_seconds)
        delay = self.settings.http_backoff_base_seconds * (2.0 ** (attempt - 1))
        return min(delay, self.settings.http_backoff_max_seconds)

    # -- fetching ---------------------------------------------------------

    def get(
        self,
        *,
        source: str,
        url: str,
        cache_key: str,
        ttl: timedelta,
        params: Mapping[str, str | int] | None = None,
        headers: Mapping[str, str] | None = None,
        min_interval: float = 0.0,
        refresh: bool = False,
    ) -> bytes:
        """Return the response body for a request, from cache when possible.

        Args:
            source: Feed name; also the cache subdirectory.
            url: Absolute URL to request.
            cache_key: Stable identity of this request. Must capture every
                parameter that changes the response, or the cache will serve
                one query's answer for another.
            ttl: How long a cached body stays usable.
            params: Query parameters.
            headers: Additional request headers.
            min_interval: Minimum seconds between requests to this source.
            refresh: Bypass the cache and refetch. The ``--refresh`` escape
                hatch lands here.

        Raises:
            FeedError: on a non-retryable status, or once retries are spent.
        """
        if not refresh:
            cached = self.cache.read(source, cache_key, ttl=ttl)
            if cached is not None:
                return cached.payload

        response: httpx.Response | None = None
        last_error: str = "no attempt was made"

        for attempt in range(1, self.settings.http_max_attempts + 1):
            self._throttle(source, min_interval)
            try:
                response = self._client.get(
                    url,
                    params=dict(params or {}),
                    headers=dict(headers or {}),
                )
            except httpx.TransportError as exc:
                response = None
                last_error = f"transport error: {exc}"
            else:
                if response.status_code == httpx.codes.OK:
                    self.cache.write(source, cache_key, response.content, url=str(response.url))
                    return response.content
                if response.status_code not in _RETRYABLE_STATUS_CODES:
                    raise FeedError(
                        url,
                        f"{source} returned HTTP {response.status_code}",
                        status_code=response.status_code,
                    )
                last_error = f"HTTP {response.status_code}"

            if attempt < self.settings.http_max_attempts:
                self._sleep(self._backoff_seconds(attempt, response))

        raise FeedError(
            url,
            f"{source} failed after {self.settings.http_max_attempts} attempts ({last_error})",
            status_code=response.status_code if response is not None else None,
        )

    def get_json(
        self,
        *,
        source: str,
        url: str,
        cache_key: str,
        ttl: timedelta,
        params: Mapping[str, str | int] | None = None,
        headers: Mapping[str, str] | None = None,
        min_interval: float = 0.0,
        refresh: bool = False,
    ) -> dict[str, Any]:
        """Fetch a body and decode it as a JSON object.

        Raises:
            FeedError: if the body is not valid JSON, or decodes to something
                other than an object. Both feeds that use this return an
                object at the top level; anything else means the endpoint has
                changed shape and we should stop rather than guess.
        """
        payload = self.get(
            source=source,
            url=url,
            cache_key=cache_key,
            ttl=ttl,
            params=params,
            headers=headers,
            min_interval=min_interval,
            refresh=refresh,
        )
        try:
            decoded = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise FeedError(url, f"{source} returned a body that is not JSON: {exc}") from exc

        if not isinstance(decoded, dict):
            raise FeedError(url, f"{source} returned {type(decoded).__name__}, expected an object")
        return decoded


def build_client(settings: Settings | None = None) -> httpx.Client:
    """Construct the HTTP client the feeds use.

    Redirects are followed because FIRST serves the EPSS "current" file as a
    redirect to that day's dated file. The user agent identifies the project so
    that a feed operator seeing our traffic can work out who to contact.
    """
    resolved = settings or get_settings()
    return httpx.Client(
        timeout=resolved.http_timeout_seconds,
        follow_redirects=True,
        headers={"User-Agent": "bulwark/0.1 (+https://github.com/bulwark; triage tooling)"},
    )
