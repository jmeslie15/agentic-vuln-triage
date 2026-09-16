"""Attaching a code reachability verdict to each correlated finding.

Kept out of :mod:`bulwark.correlate.match` deliberately. Correlation is pure —
it reads records and an inventory and touches no filesystem — and reading source
trees is I/O. Separating them means the correlation stays testable without a
tree on disk, and it keeps the one operation that can be slow on a large
repository out of the hot path of everything that only wants findings.

**Only component-derived findings are assessed, and that is the whole safety
property of this module.** A host running nginx has no repository declaring
nginx, so asking the dependency graph about it would return ``ABSENT`` and
discount a real finding by a factor of ten for no reason other than that the
question did not apply. Findings whose software came from a host stay
``UNDETERMINED`` at a multiplier of 1.0, which is why an inventory carrying no
repositories produces byte-identical output.

**The most conservative reading wins.** Where several repositories on one host
declare the same package, the verdict taken is the one with the highest
multiplier, not the one with the strongest claim about the code. They are
usually the same verdict; where they differ it is because one repository could
not be read, and not knowing must never be overruled by another repository's
confident ``DECLARED``.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from bulwark.config import Settings, get_settings
from bulwark.correlate.match import ComponentOrigin, CorrelatedFinding, CorrelationResult
from bulwark.inventory.components import Repository, normalise_package_name
from bulwark.observability.tracing import SpanKind, current_span, traced
from bulwark.reachability.verdict import ReachabilityAssessment, assess_reachability
from bulwark.scoring.exposure import assessed_code_reachability_multiplier


def _multiplier_rank(assessment: ReachabilityAssessment, settings: Settings) -> float:
    """How expensive this assessment leaves the finding.

    Ranked by the multiplier the loss model will actually apply, from the same
    function, rather than by an enum ordering or a second reading of the
    configuration. That keeps "the most conservative reading wins" true by
    construction: a package one repository on the host uses only in its tests
    and another ships loses to the one that ships, because that is the reading
    that prices higher.
    """
    return assessed_code_reachability_multiplier(assessment, settings)


@traced("reachability.annotate", kind=SpanKind.TOOL)
def annotate_findings(
    result: CorrelationResult,
    repositories: Sequence[Repository],
    *,
    inventory_root: Path | None = None,
    settings: Settings | None = None,
) -> CorrelationResult:
    """Return the correlation with a reachability verdict on every finding it applies to.

    Args:
        result: The correlation to annotate. Not mutated; a new result is
            returned, because a finding is frozen and the ranking must never
            see one change underneath it.
        repositories: The repositories the environment describes.
        inventory_root: Directory that repository ``root_path`` values are
            relative to, normally the inventory file's own directory.
        settings: Override the process settings, for tests.

    Returns:
        A result whose findings carry an assessment wherever the question
        applied, and ``None`` — meaning ``UNDETERMINED`` — wherever it did not.
    """
    resolved = settings or get_settings()
    if not repositories or not result.component_origins:
        return result

    by_name = {repository.name: repository for repository in repositories}
    origins_by_pair: dict[tuple[str, str], list[ComponentOrigin]] = {}
    for origin in result.component_origins:
        key = (origin.hostname, origin.component.normalised_package)
        origins_by_pair.setdefault(key, []).append(origin)

    # One assessment per (repository, package) rather than per finding. The
    # same package on three hosts is one tree read, not three, and the verdict
    # is a property of the tree.
    cache: dict[tuple[str, str, str], ReachabilityAssessment] = {}
    annotated: list[CorrelatedFinding] = []
    assessed = 0

    for finding in result.findings:
        package = normalise_package_name(finding.service.name, "pypi")
        origins = origins_by_pair.get((finding.asset.hostname, package))
        if not origins:
            # Software this host has for some reason other than a repository.
            # The dependency graph has nothing to say about it, and saying
            # ABSENT would be answering a question nobody asked.
            annotated.append(finding)
            continue

        candidates: list[ReachabilityAssessment] = []
        for origin in origins:
            repository = by_name.get(origin.repository)
            if repository is None:
                continue
            cache_key = (repository.name, origin.component.package, finding.cve.cve_id)
            if cache_key not in cache:
                cache[cache_key] = assess_reachability(
                    repository,
                    origin.component.package,
                    advisory_text=finding.cve.description,
                    inventory_root=inventory_root,
                    settings=resolved,
                )
            candidates.append(cache[cache_key])

        if not candidates:
            annotated.append(finding)
            continue

        assessed += 1
        best = max(candidates, key=lambda item: _multiplier_rank(item, resolved))
        chosen = next(
            (origin for origin in origins if origin.repository == best.repository),
            origins[0],
        )
        assessed_finding = replace(
            finding,
            code_reachability=best,
            component=chosen.component,
        )
        annotated.append(assessed_finding)

    span = current_span()
    if span is not None:
        span.annotate(
            findings_in=len(result.findings),
            findings_assessed=assessed,
            trees_read=len({(name, package) for name, package, _ in cache}),
        )

    return replace(result, findings=tuple(annotated))
