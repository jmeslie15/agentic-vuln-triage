"""CVSS vector decomposition and NVD record parsing."""

from __future__ import annotations

from datetime import UTC

import pytest
from pydantic import ValidationError

from bulwark.ingest.models import (
    AttackVector,
    CvssV31,
    Impact,
    KEVEntry,
    MalformedVectorError,
    PrivilegesRequired,
    Scope,
    UserInteraction,
    cve_record_from_nvd,
    parse_nvd_timestamp,
)

LOG4SHELL_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
ASA_XSS_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"


class TestCvssV31:
    def test_decomposes_every_base_metric(self):
        cvss = CvssV31.from_vector_string(LOG4SHELL_VECTOR, 10.0, "CRITICAL")

        assert cvss.attack_vector is AttackVector.NETWORK
        assert cvss.privileges_required is PrivilegesRequired.NONE
        assert cvss.user_interaction is UserInteraction.NONE
        assert cvss.scope is Scope.CHANGED
        assert cvss.confidentiality_impact is Impact.HIGH
        assert cvss.base_score == 10.0

    def test_keeps_components_that_a_composite_score_would_lose(self):
        # The whole reason for decomposing: these two differ in ways the base
        # score cannot express, and later stages reason about the difference.
        critical = CvssV31.from_vector_string(LOG4SHELL_VECTOR, 10.0, "CRITICAL")
        moderate = CvssV31.from_vector_string(ASA_XSS_VECTOR, 6.1, "MEDIUM")

        assert critical.user_interaction is UserInteraction.NONE
        assert moderate.user_interaction is UserInteraction.REQUIRED
        assert moderate.integrity_impact is Impact.LOW

    def test_accepts_cvss_30_vectors(self):
        cvss = CvssV31.from_vector_string(
            "CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:L", 4.2, "MEDIUM"
        )
        assert cvss.attack_vector is AttackVector.LOCAL

    @pytest.mark.parametrize(
        "vector",
        [
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # no CVSS prefix
            "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",  # wrong major version
            "",
        ],
    )
    def test_rejects_vectors_that_are_not_v3(self, vector):
        with pytest.raises(MalformedVectorError):
            CvssV31.from_vector_string(vector, 5.0, "MEDIUM")

    def test_rejects_a_vector_missing_a_base_metric(self):
        # Every base metric is mandatory in CVSS v3.1. A half-parsed vector
        # would let a later stage reason about metrics that were never present.
        without_scope = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:H"
        with pytest.raises(MalformedVectorError, match="missing base metrics: S"):
            CvssV31.from_vector_string(without_scope, 9.8, "CRITICAL")

    def test_rejects_an_out_of_range_base_score(self):
        with pytest.raises(ValidationError):
            CvssV31.from_vector_string(LOG4SHELL_VECTOR, 11.0, "CRITICAL")


class TestParseNvdTimestamp:
    def test_treats_a_zoneless_timestamp_as_utc(self):
        parsed = parse_nvd_timestamp("2021-12-10T10:15:09.143")
        assert parsed.tzinfo is UTC

    def test_preserves_an_explicit_offset(self):
        parsed = parse_nvd_timestamp("2021-12-10T10:15:09+02:00")
        assert parsed.utcoffset() is not None
        assert parsed.utcoffset().total_seconds() == 7200


class TestCveRecordFromNvd:
    def test_parses_a_minimal_record(self):
        record = cve_record_from_nvd(
            {
                "id": "CVE-2021-44228",
                "published": "2021-12-10T10:15:09.143",
                "lastModified": "2025-04-03T01:03:51.193",
                "descriptions": [
                    {"lang": "es", "value": "descripción"},
                    {"lang": "en", "value": "JNDI features do not protect against attacker input"},
                ],
            }
        )

        assert record.cve_id == "CVE-2021-44228"
        assert record.description.startswith("JNDI features")
        assert record.cvss is None
        assert record.base_score == 0.0
        assert record.cpe_matches == ()

    def test_flattens_every_configuration_node(self):
        record = cve_record_from_nvd(
            {
                "id": "CVE-2020-3580",
                "published": "2020-10-21T19:15:18.607",
                "lastModified": "2026-08-11T19:42:47.633",
                "descriptions": [{"lang": "en", "value": "cross-site scripting"}],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "criteria": "cpe:2.3:o:a:b:*:*:*:*:*:*:*:*",
                                        "vulnerable": True,
                                    },
                                    {
                                        "criteria": "cpe:2.3:o:a:b:*:*:*:*:*:*:*:*",
                                        "vulnerable": True,
                                        "versionStartIncluding": "9.9",
                                        "versionEndExcluding": "9.9.2.85",
                                    },
                                ]
                            }
                        ]
                    },
                    {"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:c:d:1.0:*:*:*:*:*:*:*"}]}]},
                ],
            }
        )

        assert len(record.cpe_matches) == 3
        assert record.cpe_matches[1].version_end_excluding == "9.9.2.85"
        assert record.cpe_matches[1].has_version_bounds
        assert not record.cpe_matches[0].has_version_bounds

    def test_prefers_the_primary_metric_when_several_are_published(self):
        record = cve_record_from_nvd(
            {
                "id": "CVE-2020-0001",
                "published": "2020-01-01T00:00:00.000",
                "lastModified": "2020-01-02T00:00:00.000",
                "descriptions": [{"lang": "en", "value": "x"}],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "type": "Secondary",
                            "cvssData": {
                                "vectorString": ASA_XSS_VECTOR,
                                "baseScore": 6.1,
                                "baseSeverity": "MEDIUM",
                            },
                        },
                        {
                            "type": "Primary",
                            "cvssData": {
                                "vectorString": LOG4SHELL_VECTOR,
                                "baseScore": 10.0,
                                "baseSeverity": "CRITICAL",
                            },
                        },
                    ]
                },
            }
        )

        assert record.base_score == 10.0

    def test_collects_reference_tags_across_references(self):
        record = cve_record_from_nvd(
            {
                "id": "CVE-2021-41773",
                "published": "2021-10-05T10:15:07.303",
                "lastModified": "2025-01-01T00:00:00.000",
                "descriptions": [{"lang": "en", "value": "path traversal"}],
                "references": [
                    {"url": "https://example.invalid/a", "tags": ["Patch", "Vendor Advisory"]},
                    {"url": "https://example.invalid/b", "tags": ["Exploit"]},
                    {"url": "https://example.invalid/c"},
                ],
            }
        )

        assert record.reference_tags == frozenset({"Patch", "Vendor Advisory", "Exploit"})

    @pytest.mark.parametrize("cve_id", ["CVE-21-44228", "GHSA-jfh8-c2jp-5v3q", "CVE-2021-4"])
    def test_rejects_a_malformed_identifier(self, cve_id):
        with pytest.raises(ValidationError):
            cve_record_from_nvd(
                {
                    "id": cve_id,
                    "published": "2021-01-01T00:00:00.000",
                    "lastModified": "2021-01-01T00:00:00.000",
                    "descriptions": [],
                }
            )


class TestKevEntry:
    @pytest.mark.parametrize("cve_id", ["CVE-21-44228", "log4shell", "CVE-2021"])
    def test_rejects_a_malformed_identifier(self, cve_id):
        with pytest.raises(ValidationError):
            KEVEntry(
                cve_id=cve_id,
                vendor_project="Apache",
                product="Log4j2",
                vulnerability_name="n",
                date_added="2021-12-10",
            )

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [("Known", True), ("known", True), ("Unknown", False), ("", False)],
    )
    def test_normalises_cisas_ransomware_string_to_a_boolean(self, raw, expected):
        entry = KEVEntry(
            cve_id="CVE-2021-44228",
            vendor_project="Apache",
            product="Log4j2",
            vulnerability_name="Apache Log4j2 Remote Code Execution Vulnerability",
            date_added="2021-12-10",
            known_ransomware_campaign_use=(raw.strip().lower() == "known"),
        )
        assert entry.known_ransomware_campaign_use is expected
