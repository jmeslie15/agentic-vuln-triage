"""The dependency schema, and the three things it refuses to represent.

The refusals are the point. A transitive component with no parent describes an
upgrade nobody can perform; a repository holding two ecosystems is a parse
error wearing the shape of a result; and a repository in an ecosystem with no
parser carrying components means components came from somewhere other than a
manifest. All three would produce output that looks like an answer, which is
why they raise here rather than being checked at the point of use.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from bulwark.inventory.components import (
    READABLE_ECOSYSTEMS,
    Component,
    DependencyDepth,
    DependencyScope,
    Repository,
    normalise_package_name,
)


def make_component(
    package: str = "jinja2",
    version: str = "3.1.2",
    *,
    ecosystem: str = "pypi",
    scope: DependencyScope = DependencyScope.RUNTIME,
    depth: DependencyDepth = DependencyDepth.DIRECT,
    required_by: tuple[str, ...] = (),
) -> Component:
    """A component with the boring fields filled in."""
    return Component(
        package=package,
        version=version,
        ecosystem=ecosystem,
        scope=scope,
        depth=depth,
        required_by=required_by,
    )


class TestNormalisation:
    """PEP 503 says these are one package; comparing raw strings says four."""

    @pytest.mark.parametrize("written", ["PyYAML", "pyyaml", "PYYAML"])
    def test_case_is_not_significant(self, written: str) -> None:
        assert normalise_package_name(written, "pypi") == "pyyaml"

    @pytest.mark.parametrize(
        "written",
        ["charset_normalizer", "charset-normalizer", "charset.normalizer", "Charset__Normalizer"],
    )
    def test_separator_runs_collapse_to_one_hyphen(self, written: str) -> None:
        assert normalise_package_name(written, "pypi") == "charset-normalizer"

    def test_a_separator_is_not_invented_where_there_is_none(self) -> None:
        """PEP 503 folds separators; it does not insert them.

        ``jinja2`` and ``jinja-2`` normalise differently and really are two
        different package names. A normaliser that collapsed them would merge
        two projects, which is worse than not merging at all.
        """
        assert normalise_package_name("jinja2", "pypi") == "jinja2"
        assert normalise_package_name("jinja_2", "pypi") == "jinja-2"

    def test_other_ecosystems_are_left_alone(self) -> None:
        """Guessing a normalisation would merge genuinely distinct packages."""
        assert normalise_package_name("Foo_Bar", "npm") == "Foo_Bar"
        assert normalise_package_name("Foo_Bar", "maven") == "Foo_Bar"

    def test_lookup_uses_the_canonical_form(self) -> None:
        repository = Repository(
            name="r",
            root_path="r",
            ecosystem="pypi",
            owner_team="t",
            components=(make_component("PyYAML", "5.3.1"),),
        )
        assert repository.component_for("pyyaml") is not None
        assert repository.component_for("PyYAML") is not None
        # ``py_yaml`` normalises to ``py-yaml``, which is a different package.
        assert repository.component_for("py_yaml") is None
        assert repository.component_for("pyyaml2") is None


class TestComponentRefusals:
    def test_transitive_must_name_a_parent(self) -> None:
        """Otherwise the remediation is an upgrade nobody can perform."""
        with pytest.raises(ValidationError, match="names no parent"):
            make_component(depth=DependencyDepth.TRANSITIVE)

    def test_direct_must_not_name_a_parent(self) -> None:
        with pytest.raises(ValidationError, match="is upgraded there"):
            make_component(depth=DependencyDepth.DIRECT, required_by=("requests",))

    def test_transitive_with_a_parent_is_accepted(self) -> None:
        component = make_component(
            "certifi",
            "2023.5.7",
            depth=DependencyDepth.TRANSITIVE,
            required_by=("requests",),
        )
        assert component.required_by == ("requests",)

    def test_ecosystem_is_required_and_never_defaulted(self) -> None:
        """A version string's shape must never be read as an ecosystem."""
        with pytest.raises(ValidationError):
            Component(
                package="jinja2",
                version="3.1.2",
                scope=DependencyScope.RUNTIME,  # type: ignore[call-arg]
                depth=DependencyDepth.DIRECT,
            )

    def test_no_cpe_is_representable(self) -> None:
        """``None`` is honest. A lockfile does not publish CPE names."""
        component = make_component()
        assert component.cpe_vendor is None
        assert component.cpe_product is None


class TestRepositoryRefusals:
    def test_mixed_ecosystems_are_a_parse_error(self) -> None:
        with pytest.raises(ValidationError, match="carries components from"):
            Repository(
                name="r",
                root_path="r",
                ecosystem="pypi",
                owner_team="t",
                components=(make_component(ecosystem="npm"),),
            )

    def test_unreadable_ecosystem_cannot_carry_components(self) -> None:
        """Components can only come from an ecosystem that was actually read."""
        with pytest.raises(ValidationError, match="no parser in this build"):
            Repository(
                name="r",
                root_path="r",
                ecosystem="go",
                owner_team="t",
                components=(make_component(ecosystem="go"),),
            )

    def test_unreadable_is_decided_by_the_readable_set(self) -> None:
        readable = Repository(name="r", root_path="r", ecosystem="pypi", owner_team="t")
        unreadable = Repository(name="r", root_path="r", ecosystem="go", owner_team="t")
        assert not readable.unreadable
        assert unreadable.unreadable
        assert "pypi" in READABLE_ECOSYSTEMS
        assert "go" not in READABLE_ECOSYSTEMS

    def test_a_repository_with_no_components_is_valid(self) -> None:
        """Case 5: the Go repository is a real row, not an omission."""
        repository = Repository(
            name="acme-edge-router",
            root_path="acme_repos/acme-edge-router",
            ecosystem="go",
            owner_team="network-engineering",
            deployed_to=("acme-edge-fw-01",),
        )
        assert repository.components == ()
        assert repository.unreadable
