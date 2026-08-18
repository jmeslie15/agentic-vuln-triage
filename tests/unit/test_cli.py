"""The command-line surface, including the cache-warm no-network guarantee.

The CLI is the deliverable a reader meets first, so it gets tested rather than
demonstrated once by hand. The network-blocking fixture in ``conftest`` applies
here too, which makes the "warm cache reaches nothing upstream" claim an
assertion rather than a promise.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from bulwark.cli import app
from bulwark.config import get_settings
from bulwark.ingest import epss as epss_module
from bulwark.ingest import kev as kev_module
from bulwark.ingest import nvd as nvd_module
from bulwark.inventory.fixtures.generator import INVENTORY_PATH

from tests.conftest import read_fixture

runner = CliRunner()

FIXTURE_BY_SOURCE = {
    nvd_module.SOURCE: "nvd_cve_response.json",
    kev_module.SOURCE: "kev_catalog.json",
    epss_module.SOURCE: "epss_scores.csv.gz",
}

HOST_TO_SOURCE = {
    "nvd.nist.gov": nvd_module.SOURCE,
    "cisa.gov": kev_module.SOURCE,
    "epss": epss_module.SOURCE,
}


@pytest.fixture
def isolated_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[httpx.Request]:
    """Point the CLI at a private cache and a recorded transport.

    Returns the list every outbound request is appended to, so a test can
    assert on how many were made — including that a second run makes none.
    """
    monkeypatch.setenv("BULWARK_CACHE_DIR", str(tmp_path / "cache"))
    # The recorded EPSS snapshot is fixed in time; without this the test would
    # start failing a week after the fixture was recorded.
    monkeypatch.setenv("BULWARK_EPSS_MAX_STALENESS_DAYS", "100000")
    # The politeness delay is real and correct against NVD — six seconds per
    # request, fourteen products in the fixture estate. Against a mock
    # transport it is fourteen minutes of nothing, so turn it off here. That it
    # can be turned off from the environment, rather than needing a patch, is
    # the payoff for keeping every tunable in config.
    monkeypatch.setenv("BULWARK_NVD_REQUEST_DELAY_SECONDS", "0")
    monkeypatch.delenv("BULWARK_NVD_API_KEY", raising=False)
    get_settings.cache_clear()

    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        # One transport stands in for three different hosts, so route on the
        # URL rather than pretending a single payload fits all of them.
        requests.append(request)
        host = request.url.host
        source = next((s for h, s in HOST_TO_SOURCE.items() if h in host), None)
        if source is None:  # pragma: no cover - defensive
            return httpx.Response(404, request=request)
        return httpx.Response(200, content=read_fixture(FIXTURE_BY_SOURCE[source]), request=request)

    def build_client(settings=None):
        return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True)

    monkeypatch.setattr("bulwark.cli.build_client", build_client)

    yield requests

    get_settings.cache_clear()


class TestTriage:
    def test_prints_a_ranked_table(self, isolated_cli):
        result = runner.invoke(app, ["triage", "--inventory", str(INVENTORY_PATH), "--top", "5"])

        assert result.exit_code == 0, result.output
        assert "Triage ranking" in result.output
        assert "CVE-2020-3580" in result.output
        assert "acme-edge-fw-01" in result.output

    def test_shows_the_factors_that_produced_each_position(self, isolated_cli):
        result = runner.invoke(app, ["triage", "--inventory", str(INVENTORY_PATH)])

        # A row that shows only a score is unauditable. Each component that went
        # into the product has to be visible beside it.
        for column in ("CVSS", "EPSS", "KEV", "Reach", "Biz", "Risk", "Hrs"):
            assert column in result.output

    def test_states_the_feed_snapshot_dates(self, isolated_cli):
        result = runner.invoke(app, ["triage", "--inventory", str(INVENTORY_PATH)])
        assert "Feed snapshots" in result.output
        assert "NVD" in result.output

    def test_reports_the_decommissioned_host_rather_than_dropping_it(self, isolated_cli):
        result = runner.invoke(app, ["triage", "--inventory", str(INVENTORY_PATH)])

        assert "Held out as a data-quality question" in result.output
        assert "acme-legacy-crm-01" in result.output

    def test_disclaims_what_the_score_is_not(self, isolated_cli):
        result = runner.invoke(app, ["triage", "--inventory", str(INVENTORY_PATH)])

        assert "ordering heuristic" in result.output
        assert "No language model was involved" in result.output

    def test_honours_the_row_limit(self, isolated_cli):
        narrow = runner.invoke(app, ["triage", "--inventory", str(INVENTORY_PATH), "--top", "3"])
        wide = runner.invoke(app, ["triage", "--inventory", str(INVENTORY_PATH), "--top", "20"])

        assert "showing top 3" in narrow.output
        assert "showing top 20" in wide.output

    def test_a_warm_cache_reaches_nothing_upstream(self, isolated_cli):
        first = runner.invoke(app, ["triage", "--inventory", str(INVENTORY_PATH), "--top", "1"])
        assert first.exit_code == 0
        assert len(isolated_cli) > 0

        upstream_calls_after_warming = len(isolated_cli)
        second = runner.invoke(app, ["triage", "--inventory", str(INVENTORY_PATH), "--top", "1"])

        assert second.exit_code == 0
        assert len(isolated_cli) == upstream_calls_after_warming

    def test_refresh_goes_back_to_the_feeds(self, isolated_cli):
        runner.invoke(app, ["triage", "--inventory", str(INVENTORY_PATH), "--top", "1"])
        warmed = len(isolated_cli)

        runner.invoke(
            app, ["triage", "--inventory", str(INVENTORY_PATH), "--top", "1", "--refresh"]
        )

        assert len(isolated_cli) > warmed


class TestTriageJson:
    def test_emits_parseable_json(self, isolated_cli):
        result = runner.invoke(
            app, ["triage", "--inventory", str(INVENTORY_PATH), "--top", "5", "--json"]
        )

        assert result.exit_code == 0, result.output
        payload = json.loads(result.output)
        assert payload["assets_assessed"] == 39
        assert len(payload["ranking"]) == 5

    def test_each_row_carries_its_evidence(self, isolated_cli):
        result = runner.invoke(
            app, ["triage", "--inventory", str(INVENTORY_PATH), "--top", "3", "--json"]
        )
        payload = json.loads(result.output)

        for row in payload["ranking"]:
            assert row["evidence"]["cpe_criteria"].startswith("cpe:2.3:")
            assert row["evidence"]["reason"]

    def test_reports_what_was_set_aside(self, isolated_cli):
        result = runner.invoke(
            app, ["triage", "--inventory", str(INVENTORY_PATH), "--top", "1", "--json"]
        )
        payload = json.loads(result.output)

        assert [e["hostname"] for e in payload["excluded_assets"]] == ["acme-legacy-crm-01"]
        assert "unscored_cve_ids" in payload
        assert "ambiguous_versions" in payload


class TestFailureModes:
    def test_a_missing_inventory_exits_two_with_a_useful_message(
        self, isolated_cli, tmp_path: Path
    ):
        result = runner.invoke(app, ["triage", "--inventory", str(tmp_path / "absent.json")])

        assert result.exit_code == 2
        assert "no inventory file at" in result.output

    def test_a_malformed_inventory_names_the_field(self, isolated_cli, tmp_path: Path):
        broken = tmp_path / "broken.json"
        broken.write_text('[{"hostname": "acme-a-01"}]', encoding="utf-8")

        result = runner.invoke(app, ["triage", "--inventory", str(broken)])

        assert result.exit_code == 2
        assert "asset #0 (acme-a-01)" in result.output

    def test_a_feed_failure_exits_three_rather_than_reporting_a_partial_ranking(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        # A confident ranking built on a feed that did not answer is worse than
        # no ranking at all.
        monkeypatch.setenv("BULWARK_CACHE_DIR", str(tmp_path / "cache"))
        monkeypatch.setenv("BULWARK_HTTP_MAX_ATTEMPTS", "1")
        get_settings.cache_clear()

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(503, request=request)

        monkeypatch.setattr(
            "bulwark.cli.build_client",
            lambda settings=None: httpx.Client(transport=httpx.MockTransport(handler)),
        )

        result = runner.invoke(app, ["triage", "--inventory", str(INVENTORY_PATH)])

        assert result.exit_code == 3
        assert "Feed error" in result.output
        get_settings.cache_clear()


class TestInventorySummary:
    def test_describes_the_estate_without_touching_a_feed(self, isolated_cli):
        result = runner.invoke(app, ["inventory-summary", "--inventory", str(INVENTORY_PATH)])

        assert result.exit_code == 0, result.output
        assert "40 assets" in result.output
        for tier in ("internet", "dmz", "internal", "airgapped"):
            assert tier in result.output
        assert isolated_cli == []

    def test_counts_the_overdue_decommission(self, isolated_cli):
        result = runner.invoke(app, ["inventory-summary", "--inventory", str(INVENTORY_PATH)])
        assert "Past decommission" in result.output

    def test_a_missing_inventory_exits_two(self, isolated_cli, tmp_path: Path):
        result = runner.invoke(
            app, ["inventory-summary", "--inventory", str(tmp_path / "absent.json")]
        )
        assert result.exit_code == 2


class TestFooterReportsImperfectData:
    """The footer has to describe what the run could not settle.

    These paths are the ones that matter most when the data is messy, and the
    recorded fixtures are deliberately clean, so they are exercised directly
    rather than left to chance.
    """

    def test_names_the_version_strings_it_declined_to_order(self, capsys):
        from bulwark.cli import _print_footer
        from bulwark.config import Settings
        from bulwark.correlate.match import AmbiguousVersion, CorrelationResult
        from bulwark.ingest.cache import DiskCache

        result = CorrelationResult(
            ambiguous=(
                AmbiguousVersion(
                    hostname="acme-edge-fw-01",
                    service_name="Cisco ASA Software",
                    installed_version="9.12.4",
                    cve_id="CVE-2020-3580",
                    cpe_criteria="cpe:2.3:o:cisco:x:*:*:*:*:*:*:*:*",
                    offending_version=r"8.2\(2\)",
                    reason="not dot-separated numerics",
                ),
            ),
            assets_considered=1,
        )

        _print_footer(
            result, shown=0, total=0, cache=DiskCache(Path("nonexistent")), settings=Settings()
        )
        output = capsys.readouterr().out

        assert "Version comparisons declined" in output
        assert "unresolved, not safe" in output
        assert "8.2" in output

    def test_says_that_an_unscored_cve_is_missing_data_not_good_news(self, capsys):
        from bulwark.cli import _print_footer
        from bulwark.config import Settings
        from bulwark.correlate.match import CorrelationResult
        from bulwark.ingest.cache import DiskCache

        result = CorrelationResult(unscored_cve_ids=("CVE-2026-9999",), assets_considered=1)

        _print_footer(
            result, shown=0, total=0, cache=DiskCache(Path("nonexistent")), settings=Settings()
        )
        output = capsys.readouterr().out

        assert "Unscored by NVD" in output
        assert "not evidence of harmlessness" in output

    def test_says_when_a_feed_has_never_been_cached(self, capsys):
        from bulwark.cli import _print_footer
        from bulwark.config import Settings
        from bulwark.correlate.match import CorrelationResult
        from bulwark.ingest.cache import DiskCache

        _print_footer(
            CorrelationResult(),
            shown=0,
            total=0,
            cache=DiskCache(Path("nonexistent")),
            settings=Settings(),
        )

        assert "not cached" in capsys.readouterr().out


class TestSmallNumberFormatting:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [(0.0, "0"), (0.0001, "<0.01"), (0.009, "<0.01"), (0.01, "0.01"), (0.856, "0.86")],
    )
    def test_distinguishes_vanishingly_small_from_absent(self, value, expected):
        # "0" and "<0.01" are different claims about the evidence, and a reader
        # deciding what to patch is entitled to know which one they are seeing.
        from bulwark.cli import _format_small

        assert _format_small(value) == expected


class TestBrief:
    """The graph's demo command, and the failure it has to report kindly."""

    def test_an_unavailable_corpus_is_reported_before_any_model_call(
        self,
        isolated_cli,
        monkeypatch: pytest.MonkeyPatch,
    ):
        def refuse(_settings):
            from bulwark.rag.store import StoreError

            msg = "could not connect to the corpus on 127.0.0.1:5433"
            raise StoreError(msg)

        monkeypatch.setattr("bulwark.cli.AdvisoryStore", refuse)

        result = runner.invoke(app, ["brief", "--inventory", str(INVENTORY_PATH)])

        # Checked at the start rather than four nodes in. A corpus that is not
        # up is a setup problem with a two-line fix, and finding that out after
        # twenty minutes of per-item model calls would be unkind.
        assert result.exit_code == 4, result.output
        assert "advisory corpus is not available" in result.output
        assert "docker compose up -d" in result.output

    def test_a_missing_inventory_fails_before_any_feed_is_read(self, isolated_cli, tmp_path):
        result = runner.invoke(app, ["brief", "--inventory", str(tmp_path / "nope.json")])

        assert result.exit_code == 2, result.output
        assert "Inventory error" in result.output
        assert isolated_cli == [], "an unreadable inventory must not cost a feed request"

    def test_the_command_is_registered_with_a_default_request(self):
        result = runner.invoke(app, ["--help"])

        assert "brief" in result.output
