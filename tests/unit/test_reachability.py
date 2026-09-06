"""Verdicts, the evidence they cannot be stated without, and the unknown case.

Four assertions here are acceptance criteria in their own right.

**Evidence is structural.** ``ReachabilityEvidence`` has no constructor that
yields a location without a path and a line, and a positive verdict has none
that yields it without evidence. Both are tested by trying.

**``UNDETERMINED`` is 1.0.** Not knowing must never be cheaper than knowing the
worst, or the cheapest way to clear the board is to break the parser.

**No model is reachable from this package.** Asserted by inspecting the import
graph of the shipped modules rather than by convention, because the convention
is exactly what a future change would break silently.

**The advisory has to name the symbol.** A tree that calls a function is
``SYMBOL_REFERENCED`` only when the advisory blamed that function; otherwise it
is ``IMPORTED``, and the difference is the line between evidence and invention.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from pydantic import ValidationError

import bulwark.reachability
from bulwark.config import get_settings
from bulwark.inventory.components import Repository
from bulwark.inventory.fixtures import repos
from bulwark.reachability.imports import (
    RepositoryReadError,
    build_import_graph,
    import_names_for,
    sites_importing,
)
from bulwark.reachability.symbols import symbols_named_by
from bulwark.reachability.verdict import (
    IMPORT_ANALYSIS_CAVEAT,
    ReachabilityAssessment,
    ReachabilityEvidence,
    ReachabilityVerdict,
    assess_reachability,
)
from bulwark.scoring.exposure import (
    UnknownReachabilityVerdictError,
    code_reachability_multiplier,
)

#: The real advisory prose, quoted from the NVD records in the golden snapshot.
#: Written out here rather than loaded so these tests stay offline and so a
#: reader can see exactly what the extractor is being asked to read.
PYYAML_ADVISORY = (
    "A vulnerability was discovered in the PyYAML library in versions before 5.4, where "
    "it is susceptible to arbitrary code execution when it processes untrusted YAML "
    "files through the full_load method or with the FullLoader loader."
)
CERTIFI_ADVISORY = (
    "Certifi is a curated collection of Root Certificates for validating the "
    "trustworthiness of SSL certificates. Certifi prior to version 2023.07.22 "
    'recognizes "e-Tugra" root certificates.'
)
REQUESTS_ADVISORY = (
    "Requests has been leaking Proxy-Authorization headers to destination servers when "
    "redirected to an HTTPS endpoint. This is a product of how we use `rebuild_proxies` "
    "to reattach the `Proxy-Authorization` header to requests."
)


@pytest.fixture(scope="module")
def repositories() -> dict[str, Repository]:
    """The committed fixture repositories, by name."""
    return {repository.name: repository for repository in repos.build_repositories()}


def assess(
    repositories: dict[str, Repository],
    repository: str,
    package: str,
    advisory: str = "",
) -> ReachabilityAssessment:
    return assess_reachability(
        repositories[repository],
        package,
        advisory_text=advisory,
        inventory_root=repos.FIXTURES_DIR,
    )


class TestEvidenceIsStructural:
    def test_evidence_needs_a_path_and_a_line(self) -> None:
        with pytest.raises(ValidationError):
            ReachabilityEvidence(line=1, excerpt="x")  # type: ignore[call-arg]
        with pytest.raises(ValidationError):
            ReachabilityEvidence(path="a.py", excerpt="x")  # type: ignore[call-arg]

    def test_lines_are_one_based(self) -> None:
        with pytest.raises(ValidationError):
            ReachabilityEvidence(path="a.py", line=0, excerpt="x")

    def test_absolute_paths_are_refused(self) -> None:
        """An absolute path leaks the run's machine into a ticket."""
        with pytest.raises(ValidationError, match="is absolute"):
            ReachabilityEvidence(path="/etc/passwd", line=1, excerpt="x")

    def test_paths_may_not_escape_the_tree(self) -> None:
        with pytest.raises(ValidationError, match="escapes the repository"):
            ReachabilityEvidence(path="../secrets.py", line=1, excerpt="x")

    @pytest.mark.parametrize(
        "verdict",
        [
            ReachabilityVerdict.ABSENT,
            ReachabilityVerdict.DECLARED,
            ReachabilityVerdict.IMPORTED,
            ReachabilityVerdict.SYMBOL_REFERENCED,
        ],
    )
    def test_a_positive_verdict_cannot_be_stated_without_evidence(
        self, verdict: ReachabilityVerdict
    ) -> None:
        with pytest.raises(ValidationError, match="carries no evidence"):
            ReachabilityAssessment(
                repository="r",
                package="p",
                ecosystem="pypi",
                verdict=verdict,
                symbols_sought=("f",),
            )

    def test_undetermined_must_say_what_was_missing(self) -> None:
        with pytest.raises(ValidationError, match="gives no reason"):
            ReachabilityAssessment(
                repository="r",
                package="p",
                ecosystem="pypi",
                verdict=ReachabilityVerdict.UNDETERMINED,
            )

    def test_a_reached_verdict_may_not_carry_a_reason(self) -> None:
        """A stale sentence waiting to contradict the verdict beside it."""
        with pytest.raises(ValidationError, match="stale sentence"):
            ReachabilityAssessment(
                repository="r",
                package="p",
                ecosystem="pypi",
                verdict=ReachabilityVerdict.DECLARED,
                evidence=(ReachabilityEvidence(path="poetry.lock", line=1, excerpt="x"),),
                undetermined_reason="something",
            )

    def test_symbol_referenced_needs_a_symbol(self) -> None:
        """Without one the honest verdict is IMPORTED."""
        with pytest.raises(ValidationError, match="names no symbol"):
            ReachabilityAssessment(
                repository="r",
                package="p",
                ecosystem="pypi",
                verdict=ReachabilityVerdict.SYMBOL_REFERENCED,
                evidence=(ReachabilityEvidence(path="a.py", line=1, excerpt="x"),),
            )


class TestMultipliers:
    def test_undetermined_is_one(self) -> None:
        """Not knowing is not evidence of safety."""
        assert code_reachability_multiplier(ReachabilityVerdict.UNDETERMINED) == 1.0

    def test_no_verdict_is_cheaper_than_undetermined(self) -> None:
        """Otherwise the cheapest way to clear the board is to break the parser."""
        unknown = code_reachability_multiplier(ReachabilityVerdict.UNDETERMINED)
        for verdict in ReachabilityVerdict:
            assert code_reachability_multiplier(verdict) <= unknown

    def test_the_ladder_is_monotone(self) -> None:
        """A stronger claim about the code never discounts it further."""
        ordered = [
            ReachabilityVerdict.ABSENT,
            ReachabilityVerdict.DECLARED,
            ReachabilityVerdict.IMPORTED,
            ReachabilityVerdict.SYMBOL_REFERENCED,
        ]
        values = [code_reachability_multiplier(verdict) for verdict in ordered]
        assert values == sorted(values)

    def test_nothing_is_zero(self) -> None:
        """Zero would claim certainty this analysis has not earned."""
        for verdict in ReachabilityVerdict:
            assert code_reachability_multiplier(verdict) > 0.0

    def test_an_unconfigured_verdict_raises(self) -> None:
        stripped = get_settings().model_copy(update={"code_reachability_multipliers": {}})
        with pytest.raises(UnknownReachabilityVerdictError, match="no code reachability"):
            code_reachability_multiplier(ReachabilityVerdict.DECLARED, stripped)


class TestSymbolExtraction:
    def test_prose_without_backticks_is_still_read(self) -> None:
        """NVD descriptions are frequently unformatted."""
        assert "full_load" in symbols_named_by(PYYAML_ADVISORY)
        assert "FullLoader" in symbols_named_by(PYYAML_ADVISORY)

    def test_an_advisory_naming_no_code_yields_nothing(self) -> None:
        assert symbols_named_by(CERTIFI_ADVISORY) == ()

    def test_backticked_identifiers_are_read(self) -> None:
        assert symbols_named_by(REQUESTS_ADVISORY) == ("rebuild_proxies",)

    def test_a_version_string_is_not_a_symbol(self) -> None:
        assert symbols_named_by("Affected in 2.30.0 and earlier.") == ()

    def test_empty_text_yields_nothing(self) -> None:
        assert symbols_named_by("") == ()


class TestImportGraph:
    def test_a_missing_tree_raises_rather_than_reading_as_empty(self) -> None:
        """An empty tree yields DECLARED for everything, which is a claim."""
        with pytest.raises(RepositoryReadError, match="no repository tree"):
            build_import_graph(Path("/nonexistent/acme"))

    def test_import_names_use_the_configured_exception(self) -> None:
        """``PyYAML`` is imported as ``yaml`` and nothing in the name says so."""
        assert import_names_for("pyyaml", "pypi") == ("yaml",)
        assert import_names_for("PyYAML", "pypi") == ("yaml",)

    def test_import_names_fall_back_to_the_normalised_name(self) -> None:
        assert import_names_for("charset-normalizer", "pypi") == ("charset_normalizer",)

    def test_an_unreadable_ecosystem_has_no_import_names(self) -> None:
        assert import_names_for("gorilla/mux", "go") == ()

    def test_relative_imports_are_not_dependencies(self, tmp_path: Path) -> None:
        """``from . import helpers`` names a sibling, never a package."""
        (tmp_path / "a.py").write_text("from . import helpers\nfrom .x import y\n")
        graph = build_import_graph(tmp_path)
        assert graph.sites == ()

    def test_vendored_directories_are_not_this_repository(self, tmp_path: Path) -> None:
        """Otherwise every transitive dependency reads as IMPORTED."""
        vendored = tmp_path / ".venv" / "lib"
        vendored.mkdir(parents=True)
        (vendored / "mod.py").write_text("import yaml\n")
        (tmp_path / "own.py").write_text("import json\n")
        graph = build_import_graph(tmp_path)
        assert graph.imported_modules() == frozenset({"json"})

    def test_an_unparseable_file_is_reported_not_skipped(self, tmp_path: Path) -> None:
        """A syntax error must not silently delete that file's imports."""
        (tmp_path / "broken.py").write_text("def f(\n")
        (tmp_path / "fine.py").write_text("import yaml\n")
        graph = build_import_graph(tmp_path)
        assert graph.unreadable_files == ("broken.py",)
        assert graph.files_read == 1

    def test_sites_carry_the_line_they_claim(self, tmp_path: Path) -> None:
        (tmp_path / "m.py").write_text("# header\n\nimport yaml\n")
        graph = build_import_graph(tmp_path)
        site = sites_importing(graph, "pyyaml", "pypi")[0]
        assert (site.path, site.line, site.excerpt) == ("m.py", 3, "import yaml")


class TestVerdictsOnTheFixture:
    """The five designed cases, against the committed tree."""

    def test_case_3_symbol_referenced(self, repositories: dict[str, Repository]) -> None:
        assessment = assess(repositories, "acme-checkout", "pyyaml", PYYAML_ADVISORY)
        assert assessment.verdict is ReachabilityVerdict.SYMBOL_REFERENCED
        assert assessment.locations == ("src/checkout/config.py:15",)

    def test_case_4_imported_when_the_advisory_names_no_symbol(
        self, repositories: dict[str, Repository]
    ) -> None:
        """``certifi.where()`` is called; the advisory blames no function."""
        assessment = assess(repositories, "acme-checkout", "certifi", CERTIFI_ADVISORY)
        assert assessment.verdict is ReachabilityVerdict.IMPORTED
        assert assessment.symbols_sought == ()
        assert assessment.locations == ("src/checkout/client.py:5",)

    def test_case_2_declared_transitive_never_imported(
        self, repositories: dict[str, Repository]
    ) -> None:
        assessment = assess(repositories, "acme-billing-batch", "certifi", CERTIFI_ADVISORY)
        assert assessment.verdict is ReachabilityVerdict.DECLARED
        assert assessment.locations == ("poetry.lock:5",)

    def test_case_1_development_scope_package(self, repositories: dict[str, Repository]) -> None:
        assessment = assess(repositories, "acme-reporting", "py")
        assert assessment.verdict is ReachabilityVerdict.DECLARED
        component = repositories["acme-reporting"].component_for("py")
        assert component is not None
        assert component.scope.value == "development"

    def test_case_5_unreadable_ecosystem(self, repositories: dict[str, Repository]) -> None:
        assessment = assess(repositories, "acme-edge-router", "pyyaml", PYYAML_ADVISORY)
        assert assessment.verdict is ReachabilityVerdict.UNDETERMINED
        assert assessment.undetermined_reason is not None
        assert "go" in assessment.undetermined_reason
        assert code_reachability_multiplier(assessment.verdict) == 1.0

    def test_a_symbol_the_tree_never_names_stays_imported(
        self, repositories: dict[str, Repository]
    ) -> None:
        """``rebuild_proxies`` is internal to requests and nobody calls it."""
        assessment = assess(repositories, "acme-billing-batch", "requests", REQUESTS_ADVISORY)
        assert assessment.verdict is ReachabilityVerdict.IMPORTED
        assert assessment.symbols_sought == ("rebuild_proxies",)

    def test_absent_cites_where_it_looked(self, repositories: dict[str, Repository]) -> None:
        assessment = assess(repositories, "acme-reporting", "certifi", CERTIFI_ADVISORY)
        assert assessment.verdict is ReachabilityVerdict.ABSENT
        assert assessment.locations == ("poetry.lock:4",)

    def test_every_verdict_carries_evidence_or_is_undetermined(
        self, repositories: dict[str, Repository]
    ) -> None:
        for repository in repositories.values():
            for package in ("pyyaml", "certifi", "requests", "py", "django"):
                assessment = assess(repositories, repository.name, package, PYYAML_ADVISORY)
                if assessment.verdict is ReachabilityVerdict.UNDETERMINED:
                    assert assessment.undetermined_reason
                else:
                    assert assessment.evidence

    def test_every_citation_resolves_to_the_line_it_claims(
        self, repositories: dict[str, Repository]
    ) -> None:
        """The check the harness makes independently, made here too."""
        for repository in repositories.values():
            for package, advisory in (
                ("pyyaml", PYYAML_ADVISORY),
                ("certifi", CERTIFI_ADVISORY),
                ("requests", REQUESTS_ADVISORY),
            ):
                assessment = assess(repositories, repository.name, package, advisory)
                root = repos.FIXTURES_DIR / repository.root_path
                for evidence in assessment.evidence:
                    lines = (root / evidence.path).read_text().splitlines()
                    assert lines[evidence.line - 1].strip() == evidence.excerpt


class TestTheCaveatTravelsWithTheVerdict:
    def test_declared_says_no_import_was_found(self, repositories: dict[str, Repository]) -> None:
        """Not "this code cannot run"."""
        assessment = assess(repositories, "acme-billing-batch", "certifi", CERTIFI_ADVISORY)
        described = assessment.describe()
        assert "no import of it found" in described
        assert IMPORT_ANALYSIS_CAVEAT in described

    def test_the_caveat_names_what_it_cannot_see(self) -> None:
        for missed in ("dynamic imports", "reflection", "plugin entry", "framework"):
            assert missed in IMPORT_ANALYSIS_CAVEAT


class TestNoModelIsReachable:
    def test_the_package_imports_no_model_backend(self) -> None:
        """The verdicts are ``ast``, not a judgement. Checked, not promised."""
        package = Path(bulwark.reachability.__file__).parent
        forbidden = {"bulwark.agents", "openai", "langchain", "langgraph", "httpx"}
        for module in sorted(package.glob("*.py")):
            tree = ast.parse(module.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names: list[str] = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module]
                for name in names:
                    assert not any(name.startswith(bad) for bad in forbidden), (
                        f"{module.name} imports {name}; nothing in reachability/ may reach a model"
                    )
