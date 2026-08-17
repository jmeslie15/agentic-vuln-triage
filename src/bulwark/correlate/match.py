"""Pairing assets with the CVEs that actually apply to them.

The output of this module is deliberately more than a list of pairs. Every
finding carries the applicability statement that produced it and a sentence
explaining why the installed version fell inside it, because the second
priority of this whole project — after being right — is being auditable. A
ranking a human cannot check is a ranking a human should not act on.

Three things come out alongside the findings, and all three are reported rather
than swallowed:

* **ambiguous versions** — pairs the parser refused to decide, which a later
  milestone escalates for judgement;
* **excluded assets** — hosts held out of the workload, with the reason;
* **unscored CVEs** — records NVD has published no CVSS v3.1 metrics for.

A run that quietly drops rows is worse than one that says what it dropped.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date

from bulwark.config import Settings, get_settings
from bulwark.correlate.cpe import (
    MalformedCpeError,
    ProductKey,
    VersionParseError,
    cpe_match_applies,
    parse_cpe23,
)
from bulwark.ingest.models import CpeMatch, CVERecord, EPSSScore, KEVEntry
from bulwark.inventory.schema import Asset, Service
from bulwark.observability.tracing import SpanKind, current_span, traced


@dataclass(frozen=True)
class MatchEvidence:
    """Why a CVE was judged to apply to a particular installed service."""

    cpe_criteria: str
    reason: str


@dataclass(frozen=True)
class CorrelatedFinding:
    """One CVE, on one asset, through one installed service.

    The unit the whole system ranks. It is deliberately a CVE-to-asset pair
    rather than a CVE: the same vulnerability on an internet-facing host and on
    an air-gapped one are two different problems with two different answers,
    and collapsing them is exactly the mistake this project exists to avoid.
    """

    asset: Asset
    cve: CVERecord
    service: Service
    evidence: MatchEvidence
    kev_entry: KEVEntry | None = None
    epss: EPSSScore | None = None

    @property
    def in_kev(self) -> bool:
        """Whether CISA has observed this vulnerability being exploited."""
        return self.kev_entry is not None

    @property
    def epss_probability(self) -> float:
        """Modelled 30-day exploitation probability, or 0.0 when unscored.

        EPSS covers almost every published CVE, so an absent score usually
        means the CVE is very new. Treated as zero here and surfaced in the
        run summary rather than being quietly imputed.
        """
        return self.epss.probability if self.epss else 0.0

    @property
    def pair_id(self) -> tuple[str, str]:
        """Stable identity of this pair, used to break ranking ties."""
        return self.cve.cve_id, self.asset.hostname


@dataclass(frozen=True)
class AmbiguousVersion:
    """A comparison the version parser refused to make.

    Not an error. This is the escalation queue: the set of cases where
    mechanical comparison ran out and human or model judgement is required.
    Its size is a real measure of how much of the estate the parser covers.
    """

    hostname: str
    service_name: str
    installed_version: str
    cve_id: str
    cpe_criteria: str
    #: The exact string that could not be ordered. Frequently a bound published
    #: by the vendor rather than the installed version — Cisco writes ranges as
    #: ``8.2\(2\)`` and Tandberg ships build tags like ``xcp3070``. Recording
    #: which of the two failed is the difference between an actionable queue and
    #: a pile of blame pointed at the wrong string.
    offending_version: str
    reason: str


@dataclass(frozen=True)
class ExcludedAsset:
    """An asset deliberately held out of the ranking, and why."""

    hostname: str
    reason: str


@dataclass(frozen=True)
class UnreadableStatement:
    """An applicability statement the CPE parser could not read.

    A statement that cannot be parsed cannot be compared against, so the CVE it
    belongs to is never considered for any asset running that product. That is
    indistinguishable from "this product has no published vulnerabilities" —
    which is why these are counted and named rather than skipped.
    """

    cpe_criteria: str
    cve_id: str


@dataclass(frozen=True)
class UnmatchedProduct:
    """An installed product no published CVE record was retrieved for.

    Usually benign: plenty of software has no published vulnerabilities. But it
    is also exactly what a typo in ``cpe_vendor`` or ``cpe_product`` looks like
    from the inside, and the two are indistinguishable without saying so. A
    misspelled product is assessed against nothing and reports nothing, and the
    host silently appears clean.
    """

    hostname: str
    service_name: str
    installed_version: str
    product_key: str


@dataclass(frozen=True)
class CorrelationResult:
    """Everything one correlation pass produced, including what it did not."""

    findings: tuple[CorrelatedFinding, ...] = ()
    ambiguous: tuple[AmbiguousVersion, ...] = ()
    excluded_assets: tuple[ExcludedAsset, ...] = ()
    unscored_cve_ids: tuple[str, ...] = ()
    assets_considered: int = 0
    #: Applicability statements the CPE parser refused. Never empty silently:
    #: see :class:`UnreadableStatement`.
    unreadable_statements: tuple[UnreadableStatement, ...] = ()
    #: Installed products that matched no retrieved CVE record at all.
    unmatched_products: tuple[UnmatchedProduct, ...] = ()

    @property
    def affected_hostnames(self) -> frozenset[str]:
        """Hostnames carrying at least one finding."""
        return frozenset(finding.asset.hostname for finding in self.findings)

    @property
    def services_assessed(self) -> int:
        """Installed services that were compared against at least one statement."""
        return len({(f.asset.hostname, f.service.name) for f in self.findings}) + len(
            {(a.hostname, a.service_name) for a in self.ambiguous}
        )


@dataclass
class _ProductIndex:
    """CVE applicability statements grouped by the product they name.

    Built once per run. Without it, correlation is every asset's every service
    against every applicability statement of every CVE, which on a real estate
    is minutes of pointless comparison.

    Statements are kept as objects, grouped by CVE, and every one is retained.
    Both of those matter more than they look. A single CVE routinely publishes
    several statements under one identical criteria string, differing only in
    their version bounds — CVE-2020-3580 names six separate Cisco ASA ranges
    that way. Keying on the criteria string instead of the statement collapses
    them to whichever came first, and the ranges that actually cover an
    installed version go missing without a trace.
    """

    by_product: dict[ProductKey, list[tuple[CVERecord, tuple[CpeMatch, ...]]]] = field(
        default_factory=dict
    )
    #: Statements the CPE parser refused, with the CVE each belongs to. Carried
    #: out of the index and into the result rather than dropped here — an
    #: unparseable statement means a CVE that will never be considered for the
    #: product it names, and that has to be visible.
    unreadable: list[UnreadableStatement] = field(default_factory=list)

    @classmethod
    def build(cls, records: Iterable[CVERecord]) -> _ProductIndex:
        """Index applicability statements by product key, then by CVE."""
        grouped: dict[ProductKey, dict[str, list[CpeMatch]]] = defaultdict(
            lambda: defaultdict(list)
        )
        by_cve_id: dict[str, CVERecord] = {}
        unreadable: list[UnreadableStatement] = []

        for record in records:
            by_cve_id[record.cve_id] = record
            for cpe_match in record.cpe_matches:
                try:
                    key = parse_cpe23(cpe_match.criteria).product_key
                except MalformedCpeError:
                    unreadable.append(
                        UnreadableStatement(
                            cpe_criteria=cpe_match.criteria,
                            cve_id=record.cve_id,
                        )
                    )
                    continue
                grouped[key][record.cve_id].append(cpe_match)

        index: dict[ProductKey, list[tuple[CVERecord, tuple[CpeMatch, ...]]]] = {}
        for key, per_cve in grouped.items():
            index[key] = [(by_cve_id[cve_id], tuple(per_cve[cve_id])) for cve_id in sorted(per_cve)]
        return cls(by_product=index, unreadable=unreadable)


def _service_product_key(service: Service) -> ProductKey:
    return ProductKey(service.cpe_part, service.cpe_vendor.lower(), service.cpe_product.lower())


@traced("correlate.match", kind=SpanKind.SCORING)
def correlate(
    assets: Sequence[Asset],
    cve_records: Sequence[CVERecord],
    *,
    kev_entries: Sequence[KEVEntry] = (),
    epss_scores: Sequence[EPSSScore] = (),
    as_of: date | None = None,
    settings: Settings | None = None,
) -> CorrelationResult:
    """Identify which of the supplied CVEs apply to which of the supplied assets.

    Every asset is evaluated. Nothing is sampled and nothing is truncated: a
    triage run that skipped part of the estate to finish sooner would be
    answering a question nobody asked.

    Args:
        assets: The environment, as loaded from a local inventory file.
        cve_records: Published CVE records to correlate against.
        kev_entries: CISA's known-exploited catalogue.
        epss_scores: FIRST exploitation probabilities.
        as_of: Date used to judge whether an asset is past its decommission
            date. Defaults to the configured inventory as-of date so that a
            run over the committed fixture is reproducible.
        settings: Override the process settings, for tests.

    Returns:
        The findings, plus everything that was set aside and why.
    """
    resolved = settings or get_settings()
    reference_date = as_of or resolved.inventory_as_of_date

    kev_by_cve: Mapping[str, KEVEntry] = {entry.cve_id: entry for entry in kev_entries}
    epss_by_cve: Mapping[str, EPSSScore] = {score.cve_id: score for score in epss_scores}
    index = _ProductIndex.build(cve_records)

    findings: list[CorrelatedFinding] = []
    ambiguous: list[AmbiguousVersion] = []
    excluded: list[ExcludedAsset] = []
    unmatched: list[UnmatchedProduct] = []
    considered = 0

    for asset in assets:
        if asset.is_decommissioned(reference_date) and not resolved.include_decommissioned_assets:
            excluded.append(
                ExcludedAsset(
                    hostname=asset.hostname,
                    reason=(
                        f"decommission date {asset.decommission_date} has passed as of "
                        f"{reference_date}; the record is stale or the decommission did not "
                        f"happen, and either way this is a data-quality question rather than "
                        f"patching work"
                    ),
                )
            )
            continue

        considered += 1
        for service in asset.software:
            product_key = _service_product_key(service)
            candidates = index.by_product.get(product_key, [])
            if not candidates:
                # No retrieved CVE record names this product. Benign for
                # software with no published vulnerabilities, and identical
                # from here to a misspelled cpe_vendor or cpe_product — so it
                # is reported rather than assumed to be the benign one.
                unmatched.append(
                    UnmatchedProduct(
                        hostname=asset.hostname,
                        service_name=service.name,
                        installed_version=service.version,
                        product_key=":".join(product_key),
                    )
                )
                continue
            for record, statements in candidates:
                refusals: list[AmbiguousVersion] = []
                matched: MatchEvidence | None = None

                for cpe_match in statements:
                    try:
                        applies, reason = cpe_match_applies(service.version, cpe_match)
                    except VersionParseError as exc:
                        refusals.append(
                            AmbiguousVersion(
                                hostname=asset.hostname,
                                service_name=service.name,
                                installed_version=service.version,
                                cve_id=record.cve_id,
                                cpe_criteria=cpe_match.criteria,
                                offending_version=exc.raw,
                                reason=exc.reason,
                            )
                        )
                        continue

                    if applies:
                        # One statement establishes that the CVE applies to this
                        # service. The remaining statements for the same CVE
                        # describe other affected version ranges and would only
                        # duplicate the row.
                        matched = MatchEvidence(cpe_criteria=cpe_match.criteria, reason=reason)
                        break

                if matched is not None:
                    findings.append(
                        CorrelatedFinding(
                            asset=asset,
                            cve=record,
                            service=service,
                            evidence=matched,
                            kev_entry=kev_by_cve.get(record.cve_id),
                            epss=epss_by_cve.get(record.cve_id),
                        )
                    )
                elif refusals:
                    # Only escalate when nothing else settled the question. A
                    # CVE that matched on one range does not need judgement
                    # because a different range was unparseable.
                    ambiguous.extend(refusals)

    unscored = sorted({f.cve.cve_id for f in findings if f.cve.cvss is None})

    result = CorrelationResult(
        findings=tuple(_deduplicate(findings)),
        ambiguous=tuple(_deduplicate_ambiguous(ambiguous)),
        excluded_assets=tuple(excluded),
        unscored_cve_ids=tuple(unscored),
        assets_considered=considered,
        unreadable_statements=tuple(
            sorted(index.unreadable, key=lambda s: (s.cve_id, s.cpe_criteria))
        ),
        unmatched_products=tuple(
            sorted(unmatched, key=lambda p: (p.hostname, p.service_name)),
        ),
    )

    # Every one of these is a count of something that did *not* reach the
    # findings list. The identification-coverage rule says a record either
    # reaches the output or appears in a list of what did not and why; putting
    # those counts on the span is what lets a run be checked against that rule
    # without re-reading its output.
    tracked = current_span()
    if tracked is not None:
        tracked.annotate(
            assets_in=len(assets),
            assets_considered=result.assets_considered,
            cve_records_in=len(cve_records),
            findings=len(result.findings),
            ambiguous=len(result.ambiguous),
            excluded_assets=len(result.excluded_assets),
            unscored_cves=len(result.unscored_cve_ids),
            unreadable_statements=len(result.unreadable_statements),
            unmatched_products=len(result.unmatched_products),
        )

    return result


def _deduplicate(findings: Sequence[CorrelatedFinding]) -> list[CorrelatedFinding]:
    """Collapse repeats of the same CVE on the same host to one row.

    A host can run two services that both map to the same product — a package
    and a bundled copy, say — and NVD can name the same CVE through several
    applicability statements. The pair is still one problem and one fix.
    Ordered by ``(cve_id, hostname)`` so the result never depends on how a
    dictionary happened to iterate.
    """
    unique: dict[tuple[str, str], CorrelatedFinding] = {}
    for finding in findings:
        unique.setdefault(finding.pair_id, finding)
    return [unique[key] for key in sorted(unique)]


def _deduplicate_ambiguous(entries: Sequence[AmbiguousVersion]) -> list[AmbiguousVersion]:
    """Collapse and order the escalation queue deterministically."""
    unique: dict[tuple[str, str, str], AmbiguousVersion] = {}
    for entry in entries:
        unique.setdefault((entry.cve_id, entry.hostname, entry.installed_version), entry)
    return [unique[key] for key in sorted(unique)]
