"""Validated types for everything Bulwark reads from a public feed.

The CVSS vector is decomposed into its individual metrics rather than kept as a
single base score. Two reasons: the components are what let later stages argue
about *why* something is reachable here (a local-only attack vector on an
air-gapped host is a different conversation from a network one), and the
components cannot be reconstructed from the composite score afterwards.
"""

from __future__ import annotations

import re
from datetime import UTC, date, datetime
from enum import StrEnum
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator

CVE_ID_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")


class AttackVector(StrEnum):
    """CVSS v3.1 AV — where the attacker has to be standing."""

    NETWORK = "NETWORK"
    ADJACENT_NETWORK = "ADJACENT_NETWORK"
    LOCAL = "LOCAL"
    PHYSICAL = "PHYSICAL"


class AttackComplexity(StrEnum):
    """CVSS v3.1 AC — conditions outside the attacker's control."""

    LOW = "LOW"
    HIGH = "HIGH"


class PrivilegesRequired(StrEnum):
    """CVSS v3.1 PR — privileges held before the attack."""

    NONE = "NONE"
    LOW = "LOW"
    HIGH = "HIGH"


class UserInteraction(StrEnum):
    """CVSS v3.1 UI — whether a human has to be fooled into helping."""

    NONE = "NONE"
    REQUIRED = "REQUIRED"


class Scope(StrEnum):
    """CVSS v3.1 S — whether the blast radius leaves the vulnerable component."""

    UNCHANGED = "UNCHANGED"
    CHANGED = "CHANGED"


class Impact(StrEnum):
    """CVSS v3.1 C/I/A — the loss to each security property."""

    NONE = "NONE"
    LOW = "LOW"
    HIGH = "HIGH"


#: Abbreviation used in a vector string, mapped to the enum member it names.
_VECTOR_TOKENS: dict[str, dict[str, str]] = {
    "AV": {"N": "NETWORK", "A": "ADJACENT_NETWORK", "L": "LOCAL", "P": "PHYSICAL"},
    "AC": {"L": "LOW", "H": "HIGH"},
    "PR": {"N": "NONE", "L": "LOW", "H": "HIGH"},
    "UI": {"N": "NONE", "R": "REQUIRED"},
    "S": {"U": "UNCHANGED", "C": "CHANGED"},
    "C": {"N": "NONE", "L": "LOW", "H": "HIGH"},
    "I": {"N": "NONE", "L": "LOW", "H": "HIGH"},
    "A": {"N": "NONE", "L": "LOW", "H": "HIGH"},
}


class MalformedVectorError(ValueError):
    """Raised when a CVSS vector string cannot be parsed into its components.

    Deliberately loud. A silently half-parsed vector would let a later stage
    reason about metrics that were never actually present.
    """


class CvssV31(BaseModel):
    """A CVSS v3.1 base score with every metric kept separately."""

    model_config = ConfigDict(frozen=True)

    vector_string: str
    base_score: float = Field(ge=0.0, le=10.0)
    base_severity: str
    attack_vector: AttackVector
    attack_complexity: AttackComplexity
    privileges_required: PrivilegesRequired
    user_interaction: UserInteraction
    scope: Scope
    confidentiality_impact: Impact
    integrity_impact: Impact
    availability_impact: Impact

    @classmethod
    def from_vector_string(cls, vector: str, base_score: float, base_severity: str) -> Self:
        """Build from a ``CVSS:3.1/AV:N/...`` vector string.

        Raises:
            MalformedVectorError: if the prefix is wrong or a base metric is
                missing. Every base metric is mandatory in CVSS v3.1, so an
                absent one means the input is not what it claims to be.
        """
        parts = vector.split("/")
        if not parts or not parts[0].startswith("CVSS:3."):
            msg = f"not a CVSS v3.x vector string: {vector!r}"
            raise MalformedVectorError(msg)

        found: dict[str, str] = {}
        for part in parts[1:]:
            key, _, value = part.partition(":")
            if key in _VECTOR_TOKENS and value in _VECTOR_TOKENS[key]:
                found[key] = _VECTOR_TOKENS[key][value]

        missing = sorted(set(_VECTOR_TOKENS) - set(found))
        if missing:
            msg = f"CVSS vector {vector!r} is missing base metrics: {', '.join(missing)}"
            raise MalformedVectorError(msg)

        return cls(
            vector_string=vector,
            base_score=base_score,
            base_severity=base_severity,
            attack_vector=AttackVector(found["AV"]),
            attack_complexity=AttackComplexity(found["AC"]),
            privileges_required=PrivilegesRequired(found["PR"]),
            user_interaction=UserInteraction(found["UI"]),
            scope=Scope(found["S"]),
            confidentiality_impact=Impact(found["C"]),
            integrity_impact=Impact(found["I"]),
            availability_impact=Impact(found["A"]),
        )


class CpeMatch(BaseModel):
    """One applicability statement from an NVD configuration node.

    This is the raw material the correlator compares an asset's installed
    version against. The version bounds are kept as the strings NVD published
    them as; interpreting them is the correlator's job, not the parser's.
    """

    model_config = ConfigDict(frozen=True)

    criteria: str
    vulnerable: bool = True
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None

    @property
    def has_version_bounds(self) -> bool:
        """Whether this statement constrains versions at all."""
        return any(
            (
                self.version_start_including,
                self.version_start_excluding,
                self.version_end_including,
                self.version_end_excluding,
            )
        )


class CVERecord(BaseModel):
    """A published CVE as NVD describes it."""

    model_config = ConfigDict(frozen=True)

    cve_id: str
    published: datetime
    last_modified: datetime
    description: str
    source_identifier: str = ""
    cvss: CvssV31 | None = None
    cpe_matches: tuple[CpeMatch, ...] = ()
    #: NVD's own classification of each reference, e.g. ``Patch``,
    #: ``Vendor Advisory``, ``Mitigation``, ``Exploit``. The effort estimator
    #: reads these to work out whether a fix actually exists to install.
    reference_tags: frozenset[str] = frozenset()

    @field_validator("cve_id")
    @classmethod
    def _validate_cve_id(cls, value: str) -> str:
        if not CVE_ID_PATTERN.match(value):
            msg = f"not a well-formed CVE identifier: {value!r}"
            raise ValueError(msg)
        return value

    @property
    def base_score(self) -> float:
        """CVSS base score, or 0.0 when NVD has published no v3.1 metrics.

        Zero rather than ``None`` so that an unscored CVE sorts to the bottom
        instead of crashing the ranking. The CLI reports how many rows this
        applies to, because "we do not know" and "it is harmless" are very
        different claims.
        """
        return self.cvss.base_score if self.cvss else 0.0


class KEVEntry(BaseModel):
    """One row of CISA's Known Exploited Vulnerabilities catalogue.

    This is the closest thing available to ground truth for "actually urgent":
    CISA lists a vulnerability only after exploitation has been observed.
    """

    model_config = ConfigDict(frozen=True)

    cve_id: str
    vendor_project: str
    product: str
    vulnerability_name: str
    date_added: date
    short_description: str = ""
    required_action: str = ""
    due_date: date | None = None
    known_ransomware_campaign_use: bool = False

    @field_validator("cve_id")
    @classmethod
    def _validate_cve_id(cls, value: str) -> str:
        if not CVE_ID_PATTERN.match(value):
            msg = f"not a well-formed CVE identifier: {value!r}"
            raise ValueError(msg)
        return value


class EPSSScore(BaseModel):
    """FIRST's Exploit Prediction Scoring System entry for one CVE.

    ``probability`` is the modelled likelihood of exploitation activity in the
    next 30 days. ``percentile`` is that CVE's rank among all scored CVEs.
    """

    model_config = ConfigDict(frozen=True)

    cve_id: str
    probability: float = Field(ge=0.0, le=1.0)
    percentile: float = Field(ge=0.0, le=1.0)
    score_date: date


class Advisory(BaseModel):
    """Prose advisory text from a vendor or a security-advisory database.

    Defined here so the ingest contract is complete and every source module has
    a return type to name. Nothing in this milestone produces one — the
    advisory corpus and its retrieval arrive with the RAG layer.
    """

    model_config = ConfigDict(frozen=True)

    advisory_id: str
    source: str
    title: str
    body: str
    url: str
    published: datetime
    cve_ids: tuple[str, ...] = ()


def parse_nvd_timestamp(raw: str) -> datetime:
    """Parse an NVD timestamp, which is ISO-8601 without a zone, as UTC.

    NVD publishes wall-clock UTC with no offset. Attaching the zone explicitly
    keeps every datetime in the system aware, so comparisons never depend on
    the machine's locale.
    """
    parsed = datetime.fromisoformat(raw)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _first_v31_metric(metrics: dict[str, Any]) -> dict[str, Any] | None:
    """Return the primary CVSS v3.1 metric block, preferring NVD's own analysis."""
    candidates = metrics.get("cvssMetricV31") or []
    if not candidates:
        return None
    primary = [c for c in candidates if c.get("type") == "Primary"]
    chosen: dict[str, Any] = (primary or candidates)[0]
    return chosen


def cve_record_from_nvd(payload: dict[str, Any]) -> CVERecord:
    """Build a :class:`CVERecord` from one NVD ``vulnerabilities[].cve`` object.

    Tolerant of the parts NVD leaves out — plenty of records carry no v3.1
    metrics and some carry no configurations — but strict about the parts it
    does publish. A vector string that will not parse raises rather than
    silently producing a record with invented metrics.
    """
    cvss: CvssV31 | None = None
    metric = _first_v31_metric(payload.get("metrics", {}))
    if metric is not None:
        data = metric["cvssData"]
        cvss = CvssV31.from_vector_string(
            vector=data["vectorString"],
            base_score=float(data["baseScore"]),
            base_severity=str(data.get("baseSeverity", "")),
        )

    matches: list[CpeMatch] = []
    for configuration in payload.get("configurations", []):
        for node in configuration.get("nodes", []):
            for raw in node.get("cpeMatch", []):
                matches.append(
                    CpeMatch(
                        criteria=raw["criteria"],
                        vulnerable=bool(raw.get("vulnerable", True)),
                        version_start_including=raw.get("versionStartIncluding"),
                        version_start_excluding=raw.get("versionStartExcluding"),
                        version_end_including=raw.get("versionEndIncluding"),
                        version_end_excluding=raw.get("versionEndExcluding"),
                    )
                )

    english = [d for d in payload.get("descriptions", []) if d.get("lang") == "en"]
    description = english[0]["value"] if english else ""

    tags = {tag for ref in payload.get("references", []) for tag in ref.get("tags", [])}

    return CVERecord(
        cve_id=payload["id"],
        published=parse_nvd_timestamp(payload["published"]),
        last_modified=parse_nvd_timestamp(payload["lastModified"]),
        description=description,
        source_identifier=str(payload.get("sourceIdentifier", "")),
        cvss=cvss,
        cpe_matches=tuple(matches),
        reference_tags=frozenset(tags),
    )
