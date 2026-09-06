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
from bulwark.inventory.components import Component, Repository
from bulwark.inventory.schema import Asset, Service
from bulwark.observability.tracing import SpanKind, current_span, traced
from bulwark.reachability.verdict import ReachabilityAssessment, ReachabilityVerdict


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
    #: Whether the vulnerable code runs here, filled in by
    #: :func:`~bulwark.reachability.annotate.annotate_findings` after
    #: correlation. ``None`` on every finding this correlation produced, and on
    #: every finding for software that came from a host rather than a
    #: repository — correlation is pure and reads no source tree.
    code_reachability: ReachabilityAssessment | None = None
    #: The dependency this finding came from, when it came from a repository
    #: rather than a host. Carried because the remediation for a transitive
    #: component is an upgrade of its parent, and a ticket that names the child
    #: describes work the team cannot do.
    component: Component | None = None

    @property
    def code_reachability_verdict(self) -> ReachabilityVerdict:
        """The verdict, defaulting to ``UNDETERMINED`` when none was reached.

        ``UNDETERMINED`` scores at 1.0, so a finding nobody has assessed for
        code reachability is priced exactly as it was before code reachability
        existed. Defaulting the other way would make every unassessed finding
        cheaper, which is the failure this whole ladder is arranged to avoid.
        """
        if self.code_reachability is None:
            return ReachabilityVerdict.UNDETERMINED
        return self.code_reachability.verdict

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
class ComponentOrigin:
    """Which repository put a component onto a host.

    The link back from a finding to the tree that explains it. A finding is a
    CVE-to-host pair and stays one; this says which repository deployed to that
    host declares the package, so a reachability verdict can be asked for and
    attributed. Kept beside the findings rather than inside them because one
    host can receive the same package from two repositories with two different
    verdicts, and a single field on the finding could only hold one.
    """

    hostname: str
    repository: str
    component: Component


@dataclass(frozen=True)
class UnmappedComponent:
    """A dependency with no CPE name, and therefore no route to a CVE record.

    The identification-coverage rule applied to the dependency graph: a
    component either reaches the correlation or is named here. Without this a
    package nobody has mapped is indistinguishable from a package with no
    published vulnerabilities, and the estate looks healthier than it is.
    """

    repository: str
    package: str
    version: str
    ecosystem: str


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
    #: Which repository contributed each component-derived service, so a
    #: finding can be traced to a tree and asked whether the code runs.
    component_origins: tuple[ComponentOrigin, ...] = ()
    #: Dependencies carrying no CPE name, named rather than dropped.
    unmapped_components: tuple[UnmappedComponent, ...] = ()
    #: Repositories in an ecosystem this build has no parser for, by name.
    #: Never a silent omission: see :class:`UnmappedComponent`.
    unreadable_repositories: tuple[str, ...] = ()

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
def _component_service(component: Component, settings: Settings) -> Service | None:
    """Render a dependency as installed software, or ``None`` if unmappable.

    A component that ships in a deployed artefact *is* software running on the
    host, and expressing it as a :class:`~bulwark.inventory.schema.Service`
    means the version comparison, the CPE matching and every downstream scoring
    step work unchanged rather than being reimplemented for dependencies.

    ``None`` when no CPE name is known. The caller reports it; it is never
    silently dropped, and no CPE is ever invented for it.
    """
    names = component.cpe_vendor, component.cpe_product
    if not all(names):
        mapped = settings.cpe_names_by_package.get(component.normalised_package)
        if mapped is None:
            return None
        names = mapped
    vendor, product = names
    return Service(
        name=component.package,
        version=component.version,
        cpe_vendor=str(vendor),
        cpe_product=str(product),
        cpe_part="a",
    )


def _repository_software(
    repositories: Sequence[Repository],
    assets: Sequence[Asset],
    settings: Settings,
) -> tuple[
    dict[str, list[Service]],
    list[ComponentOrigin],
    list[UnmappedComponent],
    list[str],
]:
    """Distribute each repository's components onto the hosts it deploys to.

    A component inherits the exposure, tier, revenue and owning team of the
    host it lands on, which is how the whole business layer keeps working
    without learning what a repository is.

    Returns:
        Services by hostname, the origins that link them back to a repository,
        the components that could not be mapped to a CPE, and the repositories
        whose ecosystem has no parser — the last three so that everything the
        correlation could not use is named rather than absent.
    """
    known_hosts = {asset.hostname for asset in assets}
    software: dict[str, list[Service]] = {}
    origins: list[ComponentOrigin] = []
    unmapped: list[UnmappedComponent] = []
    unreadable: list[str] = []

    for repository in repositories:
        if repository.unreadable:
            unreadable.append(repository.name)
            continue
        for component in repository.components:
            service = _component_service(component, settings)
            if service is None:
                unmapped.append(
                    UnmappedComponent(
                        repository=repository.name,
                        package=component.package,
                        version=component.version,
                        ecosystem=component.ecosystem,
                    )
                )
                continue
            for hostname in repository.deployed_to:
                # A repository naming a host the inventory does not have is a
                # data-quality problem, not a finding. Silently correlating it
                # against nothing would hide the broken reference.
                if hostname not in known_hosts:
                    continue
                software.setdefault(hostname, []).append(service)
                origins.append(
                    ComponentOrigin(
                        hostname=hostname,
                        repository=repository.name,
                        component=component,
                    )
                )

    return software, origins, unmapped, sorted(unreadable)


def correlate(
    assets: Sequence[Asset],
    cve_records: Sequence[CVERecord],
    *,
    repositories: Sequence[Repository] = (),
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
        repositories: Source trees whose dependencies also run on those hosts.
            Each component is correlated as software on every host the
            repository deploys to. Empty — the default — makes this function
            behave exactly as it did before repositories existed, which is what
            keeps an inventory of hosts alone byte-identical.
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

    repository_software, origins, unmapped, unreadable_repos = _repository_software(
        repositories, assets, resolved
    )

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
        # Installed services first, then whatever the repositories deployed
        # here contribute. Both are software present on this host; the only
        # difference is which file said so.
        for service in (*asset.software, *repository_software.get(asset.hostname, ())):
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
        component_origins=tuple(
            sorted(origins, key=lambda o: (o.hostname, o.repository, o.component.package))
        ),
        unmapped_components=tuple(
            sorted(unmapped, key=lambda c: (c.repository, c.package)),
        ),
        unreadable_repositories=tuple(unreadable_repos),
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
            repositories_in=len(repositories),
            component_origins=len(result.component_origins),
            unmapped_components=len(result.unmapped_components),
            unreadable_repositories=len(result.unreadable_repositories),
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
