"""The asset schema, the loader's error messages, and generator reproducibility."""

from __future__ import annotations

from datetime import date
from ipaddress import IPv4Address
from pathlib import Path

import pytest
from pydantic import ValidationError

from bulwark.config import Settings
from bulwark.inventory.fixtures import generator
from bulwark.inventory.loader import InventoryError, load_inventory, parse_assets
from bulwark.inventory.schema import UNSCHEDULED, Asset, Service, classify_maintenance_cadence


def make_asset(**overrides: object) -> Asset:
    """A valid asset, with fields overridable per test."""
    defaults: dict[str, object] = {
        "hostname": "acme-test-01",
        "ip": IPv4Address("10.20.0.1"),
        "exposure": "internal",
        "os": "Ubuntu 22.04.4 LTS",
        "software": (),
        "business_tier": "standard",
        "owner_team": "platform-engineering",
        "maintenance_window": "0 2 * * *",
    }
    return Asset(**{**defaults, **overrides})  # type: ignore[arg-type]


class TestService:
    def test_builds_a_pinned_cpe(self):
        service = Service(
            name="Apache HTTP Server",
            version="2.4.49",
            cpe_vendor="apache",
            cpe_product="http_server",
        )
        assert service.to_cpe23() == "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"

    def test_builds_a_version_agnostic_cpe(self):
        service = Service(name="nginx", version="1.20.0", cpe_vendor="f5", cpe_product="nginx")
        assert service.to_cpe23_any_version() == "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"

    def test_carries_the_operating_system_part(self):
        # ASA Software is an operating system in the CPE dictionary, and a
        # correlation keyed on part "a" would miss every one of its CVEs.
        service = Service(
            name="Cisco ASA Software",
            version="9.12.4",
            cpe_vendor="cisco",
            cpe_product="adaptive_security_appliance_software",
            cpe_part="o",
        )
        assert service.to_cpe23().startswith("cpe:2.3:o:cisco:")

    def test_rejects_an_empty_version(self):
        with pytest.raises(ValidationError):
            Service(name="x", version="", cpe_vendor="v", cpe_product="p")


class TestMaintenanceCadence:
    @pytest.mark.parametrize(
        ("window", "expected"),
        [
            ("0 2 * * *", "daily"),
            ("*/15 * * * *", "daily"),
            ("0 3 * * 0", "weekly"),
            ("0 1 * * 6", "weekly"),
            ("0 4 1 * *", "monthly"),
            ("0 23 15 * *", "monthly"),
            (UNSCHEDULED, "unscheduled"),
        ],
    )
    def test_classifies_by_how_often_the_window_comes_around(self, window, expected):
        assert classify_maintenance_cadence(window) == expected

    def test_a_specific_day_of_month_outranks_a_specific_weekday(self):
        # Both constrained: the monthly constraint is the binding one.
        assert classify_maintenance_cadence("0 4 1 * 0") == "monthly"

    def test_asset_exposes_its_cadence(self):
        assert make_asset(maintenance_window="0 4 1 * *").maintenance_cadence == "monthly"


class TestAssetValidation:
    @pytest.mark.parametrize(
        "window", ["0 2 * *", "0 2 * * * *", "not a cron expression", "@daily", ""]
    )
    def test_rejects_a_window_that_is_neither_cron_nor_the_sentinel(self, window):
        with pytest.raises(ValidationError, match="five-field cron"):
            make_asset(maintenance_window=window)

    def test_accepts_the_unscheduled_sentinel(self):
        # "Nobody has negotiated a window for this box" is a real and expensive
        # state, not a missing value.
        assert make_asset(maintenance_window=UNSCHEDULED).maintenance_cadence == "unscheduled"

    @pytest.mark.parametrize("hostname", ["", "UPPERCASE", "-leading", "trailing-", "has space"])
    def test_rejects_an_unusable_hostname(self, hostname):
        with pytest.raises(ValidationError):
            make_asset(hostname=hostname)

    def test_normalises_and_deduplicates_compliance_scopes(self):
        asset = make_asset(compliance_scopes=("PCI", "pci", " sox ", ""))
        assert asset.compliance_scopes == ("pci", "sox")
        assert asset.is_regulated

    def test_an_unregulated_asset_is_not_regulated(self):
        assert not make_asset(compliance_scopes=()).is_regulated

    def test_rejects_a_negative_revenue_dependency(self):
        with pytest.raises(ValidationError):
            make_asset(revenue_dependency_usd_per_hour=-1.0)

    def test_absent_revenue_is_distinct_from_zero(self):
        # "Nobody has costed this" and "this is free" are different claims.
        assert (
            make_asset(revenue_dependency_usd_per_hour=None).revenue_dependency_usd_per_hour is None
        )
        assert (
            make_asset(revenue_dependency_usd_per_hour=0.0).revenue_dependency_usd_per_hour == 0.0
        )


class TestDecommission:
    def test_a_past_date_reads_as_decommissioned(self):
        asset = make_asset(decommission_date=date(2026, 6, 17))
        assert asset.is_decommissioned(date(2026, 8, 1))

    def test_the_date_itself_counts_as_decommissioned(self):
        asset = make_asset(decommission_date=date(2026, 8, 1))
        assert asset.is_decommissioned(date(2026, 8, 1))

    def test_a_future_date_is_a_healthy_record(self):
        asset = make_asset(decommission_date=date(2027, 1, 1))
        assert not asset.is_decommissioned(date(2026, 8, 1))

    def test_no_date_is_never_decommissioned(self):
        assert not make_asset(decommission_date=None).is_decommissioned(date(2099, 1, 1))

    def test_a_past_date_is_still_valid_input(self):
        # Surfacing the overdue host is the point; rejecting it at load time
        # would hide exactly the data-quality problem we want to report.
        make_asset(decommission_date=date(2000, 1, 1))


class TestLoader:
    def test_loads_the_committed_inventory(self):
        assets = load_inventory(generator.INVENTORY_PATH)
        assert len(assets) == 40

    def test_reports_a_missing_file(self, tmp_path: Path):
        with pytest.raises(InventoryError, match="no inventory file at"):
            load_inventory(tmp_path / "absent.json")

    def test_reports_a_directory_as_unreadable(self, tmp_path: Path):
        with pytest.raises(InventoryError, match="could not read inventory"):
            load_inventory(tmp_path)

    def test_reports_the_position_of_a_json_syntax_error(self, tmp_path: Path):
        path = tmp_path / "broken.json"
        path.write_text('[{"hostname": "a",}]', encoding="utf-8")

        with pytest.raises(InventoryError, match=r"not valid JSON \(line 1, column 19\)"):
            load_inventory(path)

    def test_accepts_an_object_with_an_assets_key(self, tmp_path: Path):
        source = tmp_path / "wrapped.json"
        assets = [make_asset().model_dump(mode="json")]
        source.write_text(f'{{"assets": {__import__("json").dumps(assets)}}}', encoding="utf-8")

        assert len(load_inventory(source)) == 1

    def test_rejects_a_document_that_is_not_a_list(self, tmp_path: Path):
        with pytest.raises(InventoryError, match="expected a list of assets"):
            parse_assets(42, source=tmp_path / "x.json")

    def test_rejects_a_non_object_entry(self, tmp_path: Path):
        with pytest.raises(InventoryError, match="asset #1 is a str"):
            parse_assets([make_asset().model_dump(mode="json"), "nope"], source=tmp_path / "x.json")

    def test_names_the_asset_and_the_field_that_failed(self, tmp_path: Path):
        raw = make_asset().model_dump(mode="json")
        raw["exposure"] = "somewhere-else"

        with pytest.raises(InventoryError) as caught:
            parse_assets([raw], source=tmp_path / "inv.json")

        message = str(caught.value)
        assert "asset #0 (acme-test-01)" in message
        assert "exposure" in message

    def test_rejects_duplicate_hostnames(self, tmp_path: Path):
        raw = make_asset().model_dump(mode="json")

        with pytest.raises(InventoryError, match="appears at both asset #0 and asset #1"):
            parse_assets([raw, dict(raw)], source=tmp_path / "inv.json")


class TestGenerator:
    def test_regeneration_is_byte_identical(self):
        # The guarantee the whole evaluation strategy rests on: a committed
        # inventory plus a fixed seed means a result on one machine means the
        # same thing on another.
        committed = generator.INVENTORY_PATH.read_text(encoding="utf-8")
        assert generator.render(generator.build_inventory()) == committed

    def test_produces_the_configured_host_count(self):
        assert len(generator.build_inventory()) == 40

    def test_derives_dates_from_the_as_of_date_not_the_clock(self):
        early = generator.build_inventory(Settings(inventory_as_of_date=date(2020, 1, 1)))
        late = generator.build_inventory(Settings(inventory_as_of_date=date(2030, 1, 1)))

        legacy_early = next(a for a in early if a.hostname == "acme-legacy-crm-01")
        legacy_late = next(a for a in late if a.hostname == "acme-legacy-crm-01")
        assert legacy_early.decommission_date == date(2019, 11, 17)
        assert legacy_late.decommission_date == date(2029, 11, 17)

    def test_a_different_seed_produces_a_different_fleet(self):
        default = generator.build_inventory()
        other = generator.build_inventory(Settings(inventory_seed=1))

        # The designed cases are hand-written and must not move; the filler
        # hosts are sampled and must.
        assert [a.hostname for a in default[:8]] == [a.hostname for a in other[:8]]
        assert [a.exposure for a in default[8:]] != [a.exposure for a in other[8:]]

    def test_addressing_is_total_over_every_exposure_tier(self):
        # _address is typed to take an ExposureTier, so it has to answer for
        # all four — including the one no filler host currently draws.
        addresses = {
            tier: generator._address(tier, 7)
            for tier in ("internet", "dmz", "internal", "airgapped")
        }

        assert str(addresses["internet"]).startswith("203.0.113.")
        assert str(addresses["dmz"]).startswith("198.51.100.")
        assert str(addresses["airgapped"]).startswith("10.90.")
        assert str(addresses["internal"]).startswith("10.20.")
        assert len(set(addresses.values())) == 4

    def test_public_facing_addresses_cannot_route(self):
        # RFC 5737 documentation ranges. A committed inventory that looked like
        # a live target map would be an irresponsible thing to publish.
        for asset in generator.build_inventory():
            if asset.exposure == "internet":
                assert str(asset.ip).startswith("203.0.113.")
            elif asset.exposure == "dmz":
                assert str(asset.ip).startswith("198.51.100.")
            else:
                assert asset.ip.is_private

    def test_every_designed_case_host_is_named_in_the_module_docstring(self):
        # The comment block is the map from case number to hostname. If a host
        # is renamed and the block is not, the map silently rots.
        docstring = generator.__doc__ or ""
        for hostname in (
            "acme-ot-historian-01",
            "acme-edge-fw-01",
            "acme-pci-cardproc-01",
            "acme-analytics-batch-01",
            "acme-web-public-01",
            "acme-web-internal-01",
            "acme-mon-zabbix-01",
            "acme-legacy-crm-01",
        ):
            assert hostname in docstring

    def test_main_writes_the_inventory(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        target = tmp_path / "acme_corp.json"
        monkeypatch.setattr(generator, "INVENTORY_PATH", target)

        generator.main()

        assert len(load_inventory(target)) == 40
