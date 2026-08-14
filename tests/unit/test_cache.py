"""The disk cache and the politeness guarantees of the feed client.

These behaviours are a courtesy to services run at public expense, which makes
them worth testing rather than assuming: an untested backoff path is a
rate-limit violation waiting for a bad day upstream.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import pytest

from bulwark.ingest.cache import DiskCache, FeedError

from tests.conftest import json_responder

HOUR = timedelta(hours=1)


class TestDiskCache:
    def test_round_trips_a_payload(self, cache: DiskCache):
        cache.write("nvd", "query=a", b"{}")
        entry = cache.read("nvd", "query=a", ttl=HOUR)

        assert entry is not None
        assert entry.payload == b"{}"
        assert entry.source == "nvd"

    def test_misses_on_an_unseen_key(self, cache: DiskCache):
        cache.write("nvd", "query=a", b"{}")
        assert cache.read("nvd", "query=b", ttl=HOUR) is None

    def test_keys_are_isolated_per_source(self, cache: DiskCache):
        cache.write("nvd", "shared", b"nvd")
        cache.write("kev", "shared", b"kev")

        nvd_entry = cache.read("nvd", "shared", ttl=HOUR)
        kev_entry = cache.read("kev", "shared", ttl=HOUR)
        assert nvd_entry is not None
        assert kev_entry is not None
        assert nvd_entry.payload == b"nvd"
        assert kev_entry.payload == b"kev"

    def test_expires_an_entry_past_its_ttl(self, cache: DiskCache):
        cache.write("nvd", "query=a", b"{}")
        assert cache.read("nvd", "query=a", ttl=timedelta(seconds=0)) is None

    def test_writes_an_inspectable_metadata_sidecar(self, cache: DiskCache):
        cache.write("epss", "current", b"payload", url="https://example.invalid/x")
        _, meta_path = cache.paths_for("epss", "current")

        assert meta_path.is_file()
        text = meta_path.read_text(encoding="utf-8")
        assert "sha256" in text
        assert "https://example.invalid/x" in text

    def test_treats_a_corrupt_entry_as_absent(self, cache: DiskCache):
        cache.write("nvd", "query=a", b"{}")
        _, meta_path = cache.paths_for("nvd", "query=a")
        meta_path.write_text("not json at all", encoding="utf-8")

        # Refetching is cheap. Reasoning over a truncated feed is not.
        assert cache.read("nvd", "query=a", ttl=HOUR) is None

    def test_reports_the_newest_fetch_time_for_a_source(self, cache: DiskCache):
        before = datetime.now(UTC)
        cache.write("kev", "a", b"1")
        cache.write("kev", "b", b"2")

        latest = cache.last_fetched("kev")
        assert latest is not None
        assert latest >= before

    def test_reports_no_fetch_time_for_an_unused_source(self, cache: DiskCache):
        assert cache.last_fetched("nvd") is None

    def test_skips_a_corrupt_sidecar_when_reporting_fetch_times(self, cache: DiskCache):
        cache.write("kev", "good", b"1")
        cache.write("kev", "bad", b"2")
        _, bad_meta = cache.paths_for("kev", "bad")
        bad_meta.write_text("{}", encoding="utf-8")

        # One unreadable sidecar must not cost the footer every other date it
        # could have reported.
        assert cache.last_fetched("kev") is not None


class TestFeedClientCaching:
    def test_serves_the_second_request_from_disk(self, make_feed_client):
        calls: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            return httpx.Response(200, content=b'{"ok": true}', request=request)

        client = make_feed_client(handler)
        for _ in range(3):
            client.get(source="kev", url="https://example.invalid/k", cache_key="k", ttl=HOUR)

        assert len(calls) == 1

    def test_refresh_bypasses_the_cache(self, make_feed_client):
        calls: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            return httpx.Response(200, content=b"{}", request=request)

        client = make_feed_client(handler)
        client.get(source="kev", url="https://example.invalid/k", cache_key="k", ttl=HOUR)
        client.get(
            source="kev", url="https://example.invalid/k", cache_key="k", ttl=HOUR, refresh=True
        )

        assert len(calls) == 2

    def test_holds_the_configured_interval_between_requests(self, make_feed_client, sleeper):
        client = make_feed_client(json_responder(b"{}"))
        for key in ("a", "b", "c"):
            client.get(
                source="nvd",
                url="https://example.invalid/n",
                cache_key=key,
                ttl=HOUR,
                min_interval=6.0,
            )

        # First request goes straight out; each subsequent one waits its turn.
        assert sleeper.delays == [6.0, 6.0]


class TestFeedClientRetries:
    @pytest.mark.parametrize("status", [429, 500, 502, 503, 504])
    def test_retries_then_gives_up_loudly(self, make_feed_client, sleeper, status):
        attempts: list[int] = []

        def handler(request: httpx.Request) -> httpx.Response:
            attempts.append(status)
            return httpx.Response(status, request=request)

        client = make_feed_client(handler)
        with pytest.raises(FeedError) as caught:
            client.get(source="nvd", url="https://example.invalid/n", cache_key="k", ttl=HOUR)

        assert len(attempts) == 4  # http_max_attempts
        assert caught.value.status_code == status
        # Exponential: base 2.0 doubling, and no sleep after the final attempt.
        assert sleeper.delays == [2.0, 4.0, 8.0]

    def test_succeeds_after_a_transient_failure(self, make_feed_client):
        statuses = [503, 429, 200]

        def handler(request: httpx.Request) -> httpx.Response:
            status = statuses.pop(0)
            body = b'{"recovered": true}' if status == 200 else b""
            return httpx.Response(status, content=body, request=request)

        client = make_feed_client(handler)
        payload = client.get(source="nvd", url="https://example.invalid/n", cache_key="k", ttl=HOUR)

        assert payload == b'{"recovered": true}'

    def test_honours_retry_after_over_its_own_backoff(self, make_feed_client, sleeper):
        statuses = [429, 200]

        def handler(request: httpx.Request) -> httpx.Response:
            status = statuses.pop(0)
            headers = {"Retry-After": "17"} if status == 429 else {}
            return httpx.Response(status, content=b"{}", headers=headers, request=request)

        client = make_feed_client(handler)
        client.get(source="nvd", url="https://example.invalid/n", cache_key="k", ttl=HOUR)

        # The server knows better than our formula does.
        assert sleeper.delays == [17.0]

    def test_caps_a_absurd_retry_after(self, make_feed_client, sleeper):
        statuses = [503, 200]

        def handler(request: httpx.Request) -> httpx.Response:
            status = statuses.pop(0)
            headers = {"Retry-After": "99999"} if status == 503 else {}
            return httpx.Response(status, content=b"{}", headers=headers, request=request)

        client = make_feed_client(handler)
        client.get(source="nvd", url="https://example.invalid/n", cache_key="k", ttl=HOUR)

        assert sleeper.delays == [60.0]  # http_backoff_max_seconds

    def test_does_not_retry_a_client_error(self, make_feed_client, sleeper):
        attempts: list[int] = []

        def handler(request: httpx.Request) -> httpx.Response:
            attempts.append(404)
            return httpx.Response(404, request=request)

        client = make_feed_client(handler)
        with pytest.raises(FeedError, match="HTTP 404"):
            client.get(source="nvd", url="https://example.invalid/n", cache_key="k", ttl=HOUR)

        # A 404 is our bug, not the server's mood. Retrying is just rude.
        assert len(attempts) == 1
        assert sleeper.delays == []

    def test_retries_a_transport_error(self, make_feed_client):
        attempts: list[int] = []

        def handler(request: httpx.Request) -> httpx.Response:
            attempts.append(1)
            if len(attempts) < 3:
                raise httpx.ConnectTimeout("timed out", request=request)
            return httpx.Response(200, content=b"{}", request=request)

        client = make_feed_client(handler)
        payload = client.get(source="nvd", url="https://example.invalid/n", cache_key="k", ttl=HOUR)

        assert payload == b"{}"
        assert len(attempts) == 3

    def test_reports_a_persistent_transport_failure(self, make_feed_client):
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("no route", request=request)

        client = make_feed_client(handler)
        with pytest.raises(FeedError, match="transport error"):
            client.get(source="nvd", url="https://example.invalid/n", cache_key="k", ttl=HOUR)


class TestFeedClientJson:
    def test_decodes_an_object(self, make_feed_client):
        client = make_feed_client(json_responder(b'{"count": 2}'))
        payload = client.get_json(
            source="kev", url="https://example.invalid/k", cache_key="k", ttl=HOUR
        )
        assert payload == {"count": 2}

    def test_rejects_a_body_that_is_not_json(self, make_feed_client):
        client = make_feed_client(json_responder(b"<html>maintenance</html>"))
        with pytest.raises(FeedError, match="not JSON"):
            client.get_json(source="kev", url="https://example.invalid/k", cache_key="k", ttl=HOUR)

    def test_rejects_json_that_is_not_an_object(self, make_feed_client):
        client = make_feed_client(json_responder(b"[1, 2, 3]"))
        with pytest.raises(FeedError, match="expected an object"):
            client.get_json(source="kev", url="https://example.invalid/k", cache_key="k", ttl=HOUR)


class TestBuildClient:
    def test_follows_redirects_and_identifies_itself(self):
        from bulwark.ingest.cache import build_client

        # FIRST serves the EPSS "current" file as a redirect to that day's
        # dated file, so a client that does not follow redirects gets nothing.
        with build_client() as client:
            assert client.follow_redirects is True
            assert "bulwark" in client.headers["User-Agent"]
