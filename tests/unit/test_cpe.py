"""Version ordering and CPE applicability.

The rule under test throughout is that this layer refuses rather than guesses.
A version comparison that quietly gets the wrong answer is indistinguishable
from a correct one until somebody is breached.
"""

from __future__ import annotations

import pytest

from bulwark.correlate.cpe import (
    MalformedCpeError,
    ProductKey,
    Version,
    VersionParseError,
    cpe_match_applies,
    parse_cpe23,
)
from bulwark.ingest.models import CpeMatch

ANY_HTTPD = "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
PINNED_LOG4J = "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"


class TestVersionParse:
    @pytest.mark.parametrize(
        ("raw", "release", "revision"),
        [
            ("2.4.49", (2, 4, 49), ""),
            ("8.2", (8, 2), ""),
            ("14.0", (14, 0), ""),
            ("2.319", (2, 319), ""),
            ("9.12.4.13", (9, 12, 4, 13), ""),
            ("1.0.1f", (1, 0, 1), "f"),
            ("7", (7,), ""),
            ("v3.1.4", (3, 1, 4), ""),
            ("  1.2.3  ", (1, 2, 3), ""),
        ],
    )
    def test_parses_the_forms_it_claims_to(self, raw, release, revision):
        version = Version.parse(raw)
        assert version.release == release
        assert version.revision == revision

    @pytest.mark.parametrize(
        "raw",
        [
            "",
            "   ",
            "*",  # CPE wildcard
            "-",  # CPE not-applicable
            r"8.2\(2\)",  # Cisco's escaped notation, seen in real NVD bounds
            "xcp3070",  # Tandberg build tag
            "2021-12-13",  # a date where a version belongs
            "10.2.1.14-75sv",  # vendor build suffix
            "2.9.9p2",  # OpenSSH portable release
            "1.0.0-rc1",
            "3.0.0.beta",
            "latest",
        ],
    )
    def test_refuses_what_it_cannot_order(self, raw):
        with pytest.raises(VersionParseError):
            Version.parse(raw)

    def test_the_error_names_the_offending_string(self):
        # The escalation queue is useless if it does not say which string it
        # choked on — the installed version or a bound published by a vendor.
        with pytest.raises(VersionParseError) as caught:
            Version.parse(r"8.2\(2\)")

        assert caught.value.raw == r"8.2\(2\)"
        assert repr(r"8.2\(2\)") in str(caught.value)

    @pytest.mark.parametrize("marker", ["rc", "pre", "dev"])
    def test_refuses_recognised_prerelease_markers(self, marker):
        with pytest.raises(VersionParseError, match="pre-release"):
            Version.parse(f"1.2.3{marker}")

    @pytest.mark.parametrize("word", ["alpha", "beta", "snapshot", "milestone"])
    def test_refuses_longer_words_on_shape_alone(self, word):
        # These never reach the marker check — the suffix pattern accepts at
        # most three letters, so the shape rejects them first.
        with pytest.raises(VersionParseError, match="not dot-separated numerics"):
            Version.parse(f"1.2.3{word}")

    def test_accepts_a_single_letter_as_a_sequential_revision(self):
        # OpenSSL shipped 1.0.1a through 1.0.1u as ordered releases, so a lone
        # trailing letter is a revision rather than a pre-release marker.
        assert Version.parse("1.0.1a").revision == "a"
        assert Version.parse("1.0.1b").revision == "b"


class TestVersionOrdering:
    @pytest.mark.parametrize(
        ("lower", "higher"),
        [
            ("2.4.49", "2.4.52"),
            ("2.4.49", "2.5.0"),
            ("9.9", "9.10"),  # numeric, not lexicographic
            ("1.0.1", "1.0.1f"),  # OpenSSL convention
            ("1.0.1a", "1.0.1b"),
            ("9.12.4", "9.12.4.13"),
            ("2.14.1", "2.17.0"),
        ],
    )
    def test_orders_correctly(self, lower, higher):
        assert Version.parse(lower) < Version.parse(higher)
        assert Version.parse(higher) > Version.parse(lower)

    def test_treats_trailing_zero_segments_as_equal(self):
        assert Version.parse("1.2") == Version.parse("1.2.0")
        assert Version.parse("1.2.0.0") == Version.parse("1.2")

    def test_hashes_consistently_with_equality(self):
        assert hash(Version.parse("1.2")) == hash(Version.parse("1.2.0"))
        assert len({Version.parse("1.2"), Version.parse("1.2.0.0")}) == 1

    def test_comparison_with_another_type_is_not_an_error(self):
        assert Version.parse("1.0") != "1.0"
        with pytest.raises(TypeError):
            _ = Version.parse("1.0") < "1.0"

    def test_str_returns_the_string_it_was_parsed_from(self):
        assert str(Version.parse("  2.4.49 ")) == "2.4.49"


class TestParseCpe23:
    def test_extracts_the_components_it_uses(self):
        cpe = parse_cpe23(PINNED_LOG4J)
        assert cpe.part == "a"
        assert cpe.vendor == "apache"
        assert cpe.product == "log4j"
        assert cpe.version == "2.14.1"
        assert cpe.product_key == ProductKey("a", "apache", "log4j")

    def test_lower_cases_identity_components(self):
        cpe = parse_cpe23("cpe:2.3:O:Cisco:Adaptive_Security_Appliance_Software:*:*:*:*:*:*:*:*")
        assert cpe.product_key == ProductKey("o", "cisco", "adaptive_security_appliance_software")

    @pytest.mark.parametrize(
        "criteria",
        [
            "cpe:/a:apache:http_server:2.4.49",  # CPE 2.2 URI form
            "cpe:2.3:a:apache:http_server",  # truncated
            "apache:http_server:2.4.49",
            "",
        ],
    )
    def test_rejects_anything_that_is_not_a_formatted_string(self, criteria):
        with pytest.raises(MalformedCpeError):
            parse_cpe23(criteria)


class TestCpeMatchApplies:
    def test_a_wildcard_version_with_no_bounds_affects_everything(self):
        applies, reason = cpe_match_applies("2.4.49", CpeMatch(criteria=ANY_HTTPD))
        assert applies
        assert "all versions" in reason

    def test_a_pinned_version_matches_only_itself(self):
        match = CpeMatch(criteria=PINNED_LOG4J)
        assert cpe_match_applies("2.14.1", match)[0]
        assert not cpe_match_applies("2.17.0", match)[0]

    def test_a_pinned_version_tolerates_trailing_zero_differences(self):
        match = CpeMatch(criteria="cpe:2.3:a:postgresql:postgresql:14.0:*:*:*:*:*:*:*")
        assert cpe_match_applies("14", match)[0]

    def test_a_not_vulnerable_statement_never_applies(self):
        # NVD uses these to carve exclusions out of a broader range. Treating
        # one as a match would report a fixed host as vulnerable.
        applies, reason = cpe_match_applies(
            "2.4.49", CpeMatch(criteria=ANY_HTTPD, vulnerable=False)
        )
        assert not applies
        assert "not vulnerable" in reason

    @pytest.mark.parametrize(
        ("installed", "expected"),
        [("2.4.48", False), ("2.4.49", True), ("2.4.51", True), ("2.4.52", False)],
    )
    def test_respects_a_half_open_range(self, installed, expected):
        match = CpeMatch(
            criteria=ANY_HTTPD,
            version_start_including="2.4.49",
            version_end_excluding="2.4.52",
        )
        assert cpe_match_applies(installed, match)[0] is expected

    @pytest.mark.parametrize(
        ("installed", "expected"),
        [("2.4.49", False), ("2.4.50", True), ("2.4.52", True), ("2.4.53", False)],
    )
    def test_respects_an_exclusive_start_and_inclusive_end(self, installed, expected):
        match = CpeMatch(
            criteria=ANY_HTTPD,
            version_start_excluding="2.4.49",
            version_end_including="2.4.52",
        )
        assert cpe_match_applies(installed, match)[0] is expected

    def test_an_upper_bound_alone_is_open_below(self):
        match = CpeMatch(criteria=ANY_HTTPD, version_end_excluding="2.4.52")
        assert cpe_match_applies("1.3.0", match)[0]
        assert not cpe_match_applies("2.4.52", match)[0]

    def test_the_reason_describes_the_bounds_it_checked(self):
        match = CpeMatch(
            criteria=ANY_HTTPD,
            version_start_including="9.10",
            version_end_excluding="9.12.4.13",
        )
        applies, reason = cpe_match_applies("9.12.4", match)

        assert applies
        assert ">= 9.10" in reason
        assert "< 9.12.4.13" in reason

    def test_refuses_rather_than_reporting_no_match_on_an_unparseable_bound(self):
        # An unparsed version is unknown, not safe. Returning False here would
        # silently drop a host that might well be affected.
        match = CpeMatch(criteria=ANY_HTTPD, version_end_excluding=r"8.2\(2\)")
        with pytest.raises(VersionParseError):
            cpe_match_applies("2.4.49", match)

    def test_refuses_on_an_unparseable_installed_version(self):
        with pytest.raises(VersionParseError):
            cpe_match_applies("xcp3070", CpeMatch(criteria=PINNED_LOG4J))
