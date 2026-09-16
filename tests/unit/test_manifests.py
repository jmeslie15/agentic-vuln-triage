"""Lockfile and SBOM ingest, and the equivalence between them.

The load-bearing test here is :meth:`TestEquivalence.test_cyclonedx_matches_the_lockfile`.
Everything else checks one parser; that one checks that the two parsers agree,
which is the only way to catch an SBOM path that quietly classifies every
dependency as runtime. Such a path passes every test written against it alone,
because a fixture built for it agrees with it by construction — the lesson M6b
paid for, applied to a second pair of implementations of one fact.
"""

from __future__ import annotations

import json

import pytest

from bulwark.inventory.components import Component, DependencyDepth, DependencyScope
from bulwark.inventory.manifests import (
    ManifestError,
    locate_dependency_table,
    locate_development_declaration,
    locate_package,
    parse_poetry_lock,
    scope_for_group,
)
from bulwark.inventory.sbom import SbomError, parse_cyclonedx, parse_spdx

PROJECT = """[project]
name = "acme"
version = "1.0.0"
dependencies = ["requests>=2.30.0"]

[tool.poetry.group.dev.dependencies]
pytest = "7.4.0"
"""

LOCK = """[[package]]
name = "certifi"
version = "2023.5.7"
groups = ["main"]

[[package]]
name = "pytest"
version = "7.4.0"
groups = ["dev"]

[[package]]
name = "requests"
version = "2.30.0"
groups = ["main"]

[package.dependencies]
certifi = ">=2017.4.17"
"""


def by_package(components: tuple[Component, ...]) -> dict[str, Component]:
    return {component.package: component for component in components}


class TestPoetryLock:
    def test_depth_comes_from_the_project_manifest(self) -> None:
        """The lock cannot tell direct from transitive; the manifest can."""
        components = by_package(parse_poetry_lock(LOCK, PROJECT))
        assert components["requests"].depth is DependencyDepth.DIRECT
        assert components["certifi"].depth is DependencyDepth.TRANSITIVE
        assert components["certifi"].required_by == ("requests",)

    def test_development_group_is_not_runtime(self) -> None:
        components = by_package(parse_poetry_lock(LOCK, PROJECT))
        assert components["pytest"].scope is DependencyScope.DEVELOPMENT
        assert components["requests"].scope is DependencyScope.RUNTIME

    def test_the_old_category_spelling_is_read_too(self) -> None:
        """Poetry wrote ``category`` up to 1.4 and ``groups`` from 1.5.

        Reading only one spelling would classify every package in a lockfile
        written by the other version as runtime, which deletes the distinction
        the ranking rests on while looking like it worked.
        """
        old_style = LOCK.replace('groups = ["dev"]', 'category = "dev"').replace(
            'groups = ["main"]', 'category = "main"'
        )
        components = by_package(parse_poetry_lock(old_style, PROJECT))
        assert components["pytest"].scope is DependencyScope.DEVELOPMENT
        assert components["requests"].scope is DependencyScope.RUNTIME

    def test_a_lock_with_no_packages_is_an_error(self) -> None:
        """An empty component list reads as a repository that depends on nothing."""
        with pytest.raises(ManifestError, match="no \\[\\[package\\]\\] entries"):
            parse_poetry_lock('[metadata]\nlock-version = "2.1"\n', PROJECT)

    def test_an_orphan_entry_is_an_error(self) -> None:
        """A component with no route into the tree has no actionable fix."""
        orphaned = LOCK.replace('[package.dependencies]\ncertifi = ">=2017.4.17"\n', "")
        with pytest.raises(ManifestError, match="no route into the tree"):
            parse_poetry_lock(orphaned, PROJECT)

    def test_malformed_toml_is_named_as_such(self) -> None:
        with pytest.raises(ManifestError, match="not valid TOML"):
            parse_poetry_lock("[[package]\nname =", PROJECT)

    def test_a_package_named_for_runtime_and_in_a_development_group_ships(self) -> None:
        """The widest declaration governs.

        The development group used to be read last and overwrite the runtime
        declaration. That priced nothing while scope was only recorded, and it
        became a discount on shipped code the moment scope counted.
        """
        both = PROJECT + 'requests = "2.30.0"\n'
        components = by_package(parse_poetry_lock(LOCK, both))
        assert components["requests"].scope is DependencyScope.RUNTIME

    def test_an_extra_that_is_also_a_development_dependency_may_ship(self) -> None:
        """Nobody can say from the manifest whether the extra is installed."""
        project = PROJECT.replace(
            'dependencies = ["requests>=2.30.0"]',
            'dependencies = ["requests>=2.30.0"]\n\n[project.optional-dependencies]\n'
            'testing = ["pytest>=7.4.0"]',
        )
        components = by_package(parse_poetry_lock(LOCK, project))
        assert components["pytest"].scope is DependencyScope.OPTIONAL

    @pytest.mark.parametrize("group", ["dev", "test", "lint", "docs", "DEVELOPMENT"])
    def test_development_group_names(self, group: str) -> None:
        assert scope_for_group(group) is DependencyScope.DEVELOPMENT

    @pytest.mark.parametrize("group", ["main", "prod", "runtime"])
    def test_everything_else_is_runtime(self, group: str) -> None:
        """The safe direction: assuming a group ships over-prioritizes."""
        assert scope_for_group(group) is DependencyScope.RUNTIME


class TestManifestLocations:
    def test_a_declared_package_cites_its_name_line(self) -> None:
        found = locate_package(LOCK, "certifi")
        assert found is not None
        line, excerpt = found
        assert LOCK.splitlines()[line - 1].strip() == excerpt
        assert excerpt == 'name = "certifi"'

    def test_a_missing_package_returns_none(self) -> None:
        assert locate_package(LOCK, "django") is None

    def test_the_table_header_is_the_evidence_for_a_negative(self) -> None:
        """A negative is unfalsifiable without saying where you looked."""
        found = locate_dependency_table(LOCK)
        assert found == (1, "[[package]]")


class TestDevelopmentDeclarations:
    """The line behind a development grouping, cited from where the scope was read."""

    @staticmethod
    def _transitive(package: str = "iniconfig") -> Component:
        return Component(
            package=package,
            version="2.0.0",
            ecosystem="pypi",
            scope=DependencyScope.DEVELOPMENT,
            depth=DependencyDepth.TRANSITIVE,
            required_by=("pytest",),
        )

    def test_a_direct_dependency_cites_its_entry_in_the_group_table(self) -> None:
        pytest_component = by_package(parse_poetry_lock(LOCK, PROJECT))["pytest"]
        found = locate_development_declaration(PROJECT, LOCK, pytest_component)
        assert found == ("pyproject.toml", 7, 'pytest = "7.4.0"')

    def test_a_transitive_dependency_cites_its_own_lock_entry(self) -> None:
        """Not the first ``groups = ["dev"]`` in the file, which is pytest's."""
        lock = LOCK + '\n[[package]]\nname = "iniconfig"\nversion = "2.0.0"\ngroups = ["dev"]\n'
        found = locate_development_declaration(PROJECT, lock, self._transitive())
        assert found is not None
        path, line, excerpt = found
        assert (path, excerpt) == ("poetry.lock", 'groups = ["dev"]')
        assert lock.splitlines()[line - 2] == 'version = "2.0.0"'

    def test_the_old_category_spelling_is_cited_too(self) -> None:
        lock = '[[package]]\nname = "iniconfig"\nversion = "2.0.0"\ncategory = "dev"\n'
        assert locate_development_declaration(PROJECT, lock, self._transitive()) == (
            "poetry.lock",
            4,
            'category = "dev"',
        )

    def test_an_entry_also_in_a_runtime_group_has_no_such_line(self) -> None:
        """Checked by the locator itself, not only by the scope the caller passes."""
        lock = '[[package]]\nname = "iniconfig"\nversion = "2.0.0"\ngroups = ["main", "dev"]\n'
        assert locate_development_declaration(PROJECT, lock, self._transitive()) is None

    def test_a_runtime_component_has_no_such_line(self) -> None:
        requests_component = by_package(parse_poetry_lock(LOCK, PROJECT))["requests"]
        assert locate_development_declaration(PROJECT, LOCK, requests_component) is None

    def test_a_field_inside_a_sub_table_is_not_the_entry_s_own(self) -> None:
        """``[package.dependencies]`` lists packages, not the entry's groups."""
        lock = (
            '[[package]]\nname = "iniconfig"\nversion = "2.0.0"\n\n'
            '[package.dependencies]\ngroups = "dev"\n'
        )
        assert locate_development_declaration(PROJECT, lock, self._transitive()) is None

    def test_a_multi_line_array_is_not_cited_and_does_not_raise(self) -> None:
        """Not locating the line only means nothing is discounted."""
        lock = '[[package]]\nname = "iniconfig"\nversion = "2.0.0"\ngroups = [\n  "dev",\n]\n'
        assert locate_development_declaration(PROJECT, lock, self._transitive()) is None


def cyclonedx_for(components: tuple[Component, ...]) -> str:
    """Render components as a CycloneDX 1.5 document.

    Built from the lockfile's own parse output so the two documents genuinely
    describe one tree. Writing the SBOM by hand would let it drift into
    agreeing with whatever the SBOM parser happens to do.
    """
    return json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"bom-ref": "root", "name": "acme", "type": "application"}},
            "components": [
                {
                    "bom-ref": component.package,
                    "type": "library",
                    "name": component.package,
                    "version": component.version,
                    "purl": f"pkg:pypi/{component.package}@{component.version}",
                    "properties": [
                        {
                            "name": "cdx:poetry:group",
                            "value": (
                                "dev" if component.scope is DependencyScope.DEVELOPMENT else "main"
                            ),
                        }
                    ],
                }
                for component in components
            ],
            "dependencies": [
                {
                    "ref": "root",
                    "dependsOn": [
                        c.package for c in components if c.depth is DependencyDepth.DIRECT
                    ],
                },
                *[
                    {
                        "ref": parent,
                        "dependsOn": [c.package for c in components if parent in c.required_by],
                    }
                    for parent in sorted({p for c in components for p in c.required_by})
                ],
            ],
        }
    )


def spdx_for(components: tuple[Component, ...]) -> str:
    """Render the same components as an SPDX 2.3 document."""
    relationships: list[dict[str, str]] = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-root",
        }
    ]
    for component in components:
        if component.depth is DependencyDepth.DIRECT:
            relationships.append(
                {
                    "spdxElementId": f"SPDXRef-{component.package}",
                    "relationshipType": (
                        "DEV_DEPENDENCY_OF"
                        if component.scope is DependencyScope.DEVELOPMENT
                        else "RUNTIME_DEPENDENCY_OF"
                    ),
                    "relatedSpdxElement": "SPDXRef-root",
                }
            )
        for parent in component.required_by:
            relationships.append(
                {
                    "spdxElementId": f"SPDXRef-{parent}",
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": f"SPDXRef-{component.package}",
                }
            )
    return json.dumps(
        {
            "spdxVersion": "SPDX-2.3",
            "packages": [
                {
                    "SPDXID": f"SPDXRef-{component.package}",
                    "name": component.package,
                    "versionInfo": component.version,
                    "externalRefs": [
                        {
                            "referenceCategory": "PACKAGE-MANAGER",
                            "referenceType": "purl",
                            "referenceLocator": (
                                f"pkg:pypi/{component.package}@{component.version}"
                            ),
                        }
                    ],
                }
                for component in components
            ],
            "relationships": relationships,
        }
    )


class TestEquivalence:
    """One tree, three formats, one answer."""

    def test_cyclonedx_matches_the_lockfile(self) -> None:
        from_lock = parse_poetry_lock(LOCK, PROJECT)
        from_sbom = parse_cyclonedx(cyclonedx_for(from_lock))
        assert from_sbom == from_lock

    def test_spdx_matches_the_lockfile(self) -> None:
        from_lock = parse_poetry_lock(LOCK, PROJECT)
        from_sbom = parse_spdx(spdx_for(from_lock))
        assert from_sbom == from_lock


class TestSbomRefusals:
    def test_a_component_with_no_purl_is_an_error(self) -> None:
        """A guessed ecosystem correlates a package against another language's CVEs."""
        document = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "metadata": {"component": {"bom-ref": "root", "name": "acme"}},
                "components": [{"bom-ref": "x", "name": "x", "version": "1.0"}],
                "dependencies": [{"ref": "root", "dependsOn": ["x"]}],
            }
        )
        with pytest.raises(SbomError, match="no usable package URL"):
            parse_cyclonedx(document)

    def test_a_document_with_no_root_is_an_error(self) -> None:
        """Without a root, every package looks direct and the advice is unactionable."""
        document = json.dumps(
            {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [], "metadata": {}}
        )
        with pytest.raises(SbomError, match=r"names no metadata\.component bom-ref"):
            parse_cyclonedx(document)

    def test_a_non_cyclonedx_document_is_refused(self) -> None:
        with pytest.raises(SbomError, match="not a CycloneDX document"):
            parse_cyclonedx(json.dumps({"spdxVersion": "SPDX-2.3"}))

    def test_a_non_spdx_document_is_refused(self) -> None:
        with pytest.raises(SbomError, match=r"not an SPDX 2\.x document"):
            parse_spdx(json.dumps({"bomFormat": "CycloneDX"}))

    def test_malformed_json_is_named_as_such(self) -> None:
        with pytest.raises(SbomError, match="not valid JSON"):
            parse_cyclonedx("{")
