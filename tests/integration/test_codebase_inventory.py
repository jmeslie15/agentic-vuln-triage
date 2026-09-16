"""The dependency graph end to end, against the frozen snapshot.

Three properties here cannot be checked in a unit test, and each of them is an
acceptance criterion.

**An inventory with no repositories is unchanged.** The whole milestone is
additive or it is a regression, and the only honest way to show that is to run
the previous inventory through the new code and compare the output to itself.

**The verdict reaches the ranking.** A verdict that is computed, reported and
then not multiplied into anything is a fixture with a nice API. This asserts on
the dollars.

**The evidence resolves against the tree on disk.** Independent of the code
that produced it, re-reading the file, on the same pattern the harness uses for
citations: a validator and the thing it validates share a code path.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from evals.golden import GoldenSnapshot

from bulwark.agents.supervisor import _suppressing_factor
from bulwark.correlate.match import correlate
from bulwark.inventory.fixtures import repos
from bulwark.inventory.fixtures.generator import INVENTORY_PATH, build_inventory
from bulwark.inventory.loader import load_environment, load_inventory
from bulwark.reachability.annotate import annotate_findings
from bulwark.reachability.verdict import (
    DEVELOPMENT_SCOPE_CAVEAT,
    IMPORT_ANALYSIS_CAVEAT,
    ReachabilityVerdict,
)
from bulwark.scoring.effort import estimate_effort
from bulwark.scoring.financial import estimate_loss
from bulwark.scoring.risk import rank
from bulwark.tools.score_calculator import explain_score

SNAPSHOT_ID = "2026-08-01"

#: The four CVEs the fixture repositories are built around. Real records,
#: fetched from NVD into the snapshot, not written by hand.
PYYAML = "CVE-2020-14343"
CERTIFI = "CVE-2023-37920"
REQUESTS = "CVE-2023-32681"
PY = "CVE-2022-42969"


@pytest.fixture(scope="module")
def snapshot() -> GoldenSnapshot:
    return GoldenSnapshot.load(SNAPSHOT_ID)


def correlated(snapshot: GoldenSnapshot, inventory: Path, *, annotate: bool = True):
    """Correlate one inventory, optionally annotating it with verdicts."""
    environment = load_environment(inventory)
    result = correlate(
        environment.assets,
        list(snapshot.cve_records),
        repositories=list(environment.repositories),
        kev_entries=list(snapshot.kev_entries),
        epss_scores=list(snapshot.epss_scores),
    )
    if annotate:
        result = annotate_findings(
            result, environment.repositories, inventory_root=environment.root
        )
    return environment, result


def finding_for(result, cve_id: str, hostname: str):
    for finding in result.findings:
        if finding.cve.cve_id == cve_id and finding.asset.hostname == hostname:
            return finding
    msg = f"no finding for {cve_id} on {hostname}"
    raise AssertionError(msg)


class TestTheHostOnlyInventoryIsUnchanged:
    """Acceptance criterion: byte-identical output with no repositories."""

    def test_no_repositories_means_no_verdicts(self, snapshot: GoldenSnapshot) -> None:
        _, result = correlated(snapshot, INVENTORY_PATH)
        assert result.component_origins == ()
        assert result.unreadable_repositories == ()
        assert all(finding.code_reachability is None for finding in result.findings)

    def test_every_finding_prices_at_the_unknown_multiplier(self, snapshot: GoldenSnapshot) -> None:
        """``UNDETERMINED`` is 1.0, so nothing moved."""
        _, result = correlated(snapshot, INVENTORY_PATH)
        for finding in result.findings:
            estimate = estimate_loss(finding, estimate_effort(finding.cve, [finding.asset]))
            assert estimate.code_reachability == 1.0
            assert estimate.code_reachability_verdict == "undetermined"

    def test_the_ranking_is_identical_with_and_without_annotation(
        self, snapshot: GoldenSnapshot
    ) -> None:
        _, plain = correlated(snapshot, INVENTORY_PATH, annotate=False)
        _, annotated = correlated(snapshot, INVENTORY_PATH, annotate=True)
        assert [b.cve_id for _, b in rank(plain.findings)] == [
            b.cve_id for _, b in rank(annotated.findings)
        ]

    def test_the_analyst_is_handed_the_same_figures(self, snapshot: GoldenSnapshot) -> None:
        """No code reachability line reaches the analyst for a pair nobody assessed."""
        _, result = correlated(snapshot, INVENTORY_PATH)
        for finding in result.findings:
            explanation = explain_score(
                finding.cve.cve_id, finding.asset.hostname, findings=result.findings
            )
            assert explanation is not None
            assert "code reachability" not in explanation.render()

    def test_the_shipped_inventory_still_loads_as_assets(self) -> None:
        """``load_inventory`` is unchanged for every caller that wanted hosts."""
        assets = load_inventory(INVENTORY_PATH)
        assert len(assets) == 40


class TestTheFixtureIsRegeneratedIdentically:
    def test_the_tree_is_byte_identical(self, tmp_path: Path) -> None:
        """A fixture that differs between machines makes every number unreproducible."""
        written = repos.write_tree(tmp_path)
        for path in written:
            committed = repos.REPOS_DIR / path.relative_to(tmp_path)
            assert committed.read_bytes() == path.read_bytes(), committed

    def test_the_inventory_is_byte_identical(self) -> None:
        rendered = repos.render(build_inventory(), repos.build_repositories())
        assert rendered == repos.INVENTORY_PATH.read_text(encoding="utf-8")

    def test_the_inventory_carries_no_absolute_path(self) -> None:
        """An inventory naming ``/Users/...`` is not portable and not committable."""
        payload = json.loads(repos.INVENTORY_PATH.read_text(encoding="utf-8"))
        for repository in payload["repositories"]:
            assert not repository["root_path"].startswith("/")


class TestTheFiveDesignedCases:
    def test_case_3_symbol_referenced_tops_the_pair(self, snapshot: GoldenSnapshot) -> None:
        _, result = correlated(snapshot, repos.INVENTORY_PATH)
        finding = finding_for(result, PYYAML, "acme-web-public-01")
        assert finding.code_reachability_verdict is ReachabilityVerdict.SYMBOL_REFERENCED
        assert finding.code_reachability is not None
        assert finding.code_reachability.locations == ("src/checkout/config.py:15",)

    def test_case_2_transitive_and_unimported_is_discounted(self, snapshot: GoldenSnapshot) -> None:
        """The 9.8 the milestone exists to demote, measured in dollars."""
        _, result = correlated(snapshot, repos.INVENTORY_PATH)
        finding = finding_for(result, CERTIFI, "acme-pci-cardproc-01")
        assert finding.code_reachability_verdict is ReachabilityVerdict.DECLARED
        assert finding.cve.base_score == 9.8

        effort = estimate_effort(finding.cve, [finding.asset])
        assessed = estimate_loss(finding, effort)
        unassessed = estimate_loss(
            finding, effort, code_reachability_verdict=ReachabilityVerdict.UNDETERMINED
        )
        assert assessed.risk_reduction_per_engineer_hour < (
            unassessed.risk_reduction_per_engineer_hour
        )
        assert assessed.code_reachability == 0.25

    def test_case_2_names_the_parent_to_upgrade(self, snapshot: GoldenSnapshot) -> None:
        """Advising an upgrade of certifi describes work the team cannot do."""
        _, result = correlated(snapshot, repos.INVENTORY_PATH)
        finding = finding_for(result, CERTIFI, "acme-pci-cardproc-01")
        assert finding.component is not None
        assert finding.component.required_by == ("requests",)

    def test_case_4_no_symbol_in_the_advisory_caps_the_verdict(
        self, snapshot: GoldenSnapshot
    ) -> None:
        """One advisory, two repositories, two verdicts."""
        _, result = correlated(snapshot, repos.INVENTORY_PATH)
        imported = finding_for(result, CERTIFI, "acme-web-public-01")
        declared = finding_for(result, CERTIFI, "acme-pci-cardproc-01")
        assert imported.code_reachability_verdict is ReachabilityVerdict.IMPORTED
        assert declared.code_reachability_verdict is ReachabilityVerdict.DECLARED
        assert imported.code_reachability is not None
        assert imported.code_reachability.symbols_sought == ()

    def test_case_1_development_scope_is_priced_not_merely_recorded(
        self, snapshot: GoldenSnapshot
    ) -> None:
        """Imported by its own tests, and still not production work.

        Until the M6c acceptance walk this asserted only that the scope was
        visible, beside a DECLARED verdict. That passed because nothing in the
        fixture imported ``py`` — the discount came from the import verdict and
        the scope priced nothing. One test module importing it read IMPORTED at
        0.9. The fixture now carries that module, so this can only pass on the
        grouping.
        """
        _, result = correlated(snapshot, repos.INVENTORY_PATH)
        finding = finding_for(result, PY, "acme-analytics-batch-01")
        assert finding.component is not None
        assert finding.component.scope.value == "development"
        assert finding.code_reachability_verdict is ReachabilityVerdict.IMPORTED
        assessment = finding.code_reachability
        assert assessment is not None
        assert assessment.development_only
        assert assessment.locations == ("tests/test_render.py:3",)
        assert assessment.development_scope_locations == ("pyproject.toml:14",)

        estimate = estimate_loss(finding, estimate_effort(finding.cve, [finding.asset]))
        assert estimate.code_reachability == 0.1
        assert estimate.code_reachability_development_only

    def test_case_1_the_analyst_is_shown_the_factor_behind_the_price(
        self, snapshot: GoldenSnapshot
    ) -> None:
        _, result = correlated(snapshot, repos.INVENTORY_PATH)
        explanation = explain_score(PY, "acme-analytics-batch-01", findings=result.findings)
        assert explanation is not None
        assert (
            "code reachability: imported, development dependency that does not ship (0.10)"
            in explanation.render()
        )

    def test_case_1_the_brief_says_why(self, snapshot: GoldenSnapshot) -> None:
        """The reason names the grouping, the test import, and both caveats."""
        _, result = correlated(snapshot, repos.INVENTORY_PATH)
        finding = finding_for(result, PY, "acme-analytics-batch-01")
        (breakdown,) = [b for _, b in rank([finding])]
        reason = _suppressing_factor(breakdown, finding.code_reachability, finding.component)
        assert "development only at pyproject.toml:14" in reason
        assert "tests/test_render.py:3" in reason
        assert DEVELOPMENT_SCOPE_CAVEAT in reason
        assert IMPORT_ANALYSIS_CAVEAT in reason

    def test_case_5_the_unreadable_repository_is_named(self, snapshot: GoldenSnapshot) -> None:
        _, result = correlated(snapshot, repos.INVENTORY_PATH)
        assert result.unreadable_repositories == ("acme-edge-router",)

    def test_dependencies_with_no_cpe_are_named(self, snapshot: GoldenSnapshot) -> None:
        """The identification-coverage rule, applied to the dependency graph."""
        _, result = correlated(snapshot, repos.INVENTORY_PATH)
        unmapped = {item.package for item in result.unmapped_components}
        assert "pytest" in unmapped

    def test_a_symbol_the_tree_never_names_stays_imported(self, snapshot: GoldenSnapshot) -> None:
        _, result = correlated(snapshot, repos.INVENTORY_PATH)
        finding = finding_for(result, REQUESTS, "acme-pci-cardproc-01")
        assert finding.code_reachability_verdict is ReachabilityVerdict.IMPORTED
        assert finding.code_reachability is not None
        assert finding.code_reachability.symbols_sought == ("rebuild_proxies",)


class TestEvidenceResolvesAgainstTheTree:
    def test_every_cited_line_says_what_the_run_claimed(self, snapshot: GoldenSnapshot) -> None:
        environment, result = correlated(snapshot, repos.INVENTORY_PATH)
        roots = {r.name: r.root_path for r in environment.repositories}
        checked = 0
        assert environment.root is not None
        for finding in result.findings:
            assessment = finding.code_reachability
            if assessment is None or assessment.verdict is ReachabilityVerdict.UNDETERMINED:
                continue
            assert assessment.evidence, assessment
            root = environment.root / roots[assessment.repository]
            for evidence in assessment.evidence + assessment.development_scope_evidence:
                lines = (root / evidence.path).read_text(encoding="utf-8").splitlines()
                assert lines[evidence.line - 1].strip() == evidence.excerpt
                checked += 1
        assert checked > 0

    def test_host_software_is_never_assessed_against_the_dependency_graph(
        self, snapshot: GoldenSnapshot
    ) -> None:
        """Asking the graph about nginx would return ABSENT and discount it tenfold."""
        _, result = correlated(snapshot, repos.INVENTORY_PATH)
        for finding in result.findings:
            if finding.code_reachability is None:
                continue
            assert finding.component is not None
            assert finding.component.package == finding.service.name


class TestTheCasesHoldAgainstAScriptedRun:
    def test_every_code_reachability_case_holds_offline(self, golden_snapshot, graph_settings):
        """Dry-run the dependency-graph cases with a scripted model.

        Everything these five cases assert — verdicts, cited lines, the
        deprioritized set and its reasons, the gaps — is computed without a
        model, so a scripted backend exercises all of it honestly, in seconds
        rather than the ~400 a live run of the group takes.

        It also holds the runner to the brief. ``flatten`` rebuilt each
        deprioritized reason from the breakdown alone, which silently dropped
        every code reachability reason from the contract the cases grade, while
        the brief and the page printed them. ``corr-012`` asserts one of those
        reasons, so a runner that drifts from the brief again fails here.
        """
        from evals.cases import load_cases
        from evals.graders.deterministic import grade_deterministic
        from evals.runner import TriageRunner, resolve_inventory

        from tests.integration.conftest import CitingBackend

        cases = [case for case in load_cases() if case.inventory == "acme_repos.json"]
        assert {case.id for case in cases} == {
            "corr-009",
            "corr-010",
            "corr-011",
            "corr-012",
            "corr-013",
        }
        (request,) = {case.request for case in cases}

        output = TriageRunner(
            snapshot=golden_snapshot,
            backend=CitingBackend(),
            settings=graph_settings,
            inventory_path=resolve_inventory("acme_repos.json"),
        ).run(request)

        failures = [
            f"{case.id}/{check.name}: {check.detail}"
            for case in cases
            for check in grade_deterministic(
                case_id=case.id,
                expected=case.expected,
                output=output,
                snapshot=golden_snapshot,
            ).failures
        ]
        assert not failures, "cases failing against a scripted run:\n" + "\n".join(failures)
