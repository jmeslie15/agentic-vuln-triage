"""What a repository depends on, as distinct from what a host has installed.

A :class:`~bulwark.inventory.schema.Service` says *this version is installed on
this host*. A :class:`Component` says *this package version is a dependency of
this repository, at this depth, in this scope*. Both are true at once and
neither replaces the other: the host answers "could an attacker reach the
machine", the repository answers "does the vulnerable code ship at all".

**Nothing here is named for a Python concept.** The first ecosystem read is
PyPI, but a version string is an opaque token rather than a PEP 440 release,
``ecosystem`` is always carried explicitly rather than assumed, and a second
ecosystem is a new parser against this schema rather than a new schema. The
alternative — four half-parsed ecosystems — produces four sets of wrong answers
with no way to tell which.
"""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator


class DependencyScope(StrEnum):
    """Where in the lifecycle a dependency is actually present.

    The distinction the ranking rests on. A vulnerable linter is not a
    production exposure, and treating a lockfile as a deployment manifest is
    the single most common way a dependency ranking wastes a team's week.
    """

    RUNTIME = "runtime"
    """Ships in the deployed artefact."""

    DEVELOPMENT = "development"
    """Test, lint and build tooling. Present in the repository, absent from
    whatever runs in production."""

    OPTIONAL = "optional"
    """Behind an extra nobody has necessarily installed. Deliberately not
    folded into ``DEVELOPMENT``: an optional extra may well be installed in
    production, and the honest statement is that this manifest does not say."""


class DependencyDepth(StrEnum):
    """Whether the project asked for this dependency or inherited it."""

    DIRECT = "direct"
    """Named in the project's own manifest."""

    TRANSITIVE = "transitive"
    """Pulled in by something else. The fix is an upgrade of the parent, which
    is a different piece of work from upgrading the package itself, and often a
    much larger one."""


#: Ecosystems whose manifests this system can currently read. Everything else
#: is reported unassessed by name rather than omitted — a repository that
#: silently contributes nothing reads as a repository with no exposure, which
#: is the failure mode this project treats as most dangerous.
READABLE_ECOSYSTEMS = frozenset({"pypi"})

#: A package name, kept deliberately permissive. Ecosystems disagree about what
#: is legal — npm allows a leading ``@scope/``, Maven uses coordinates with a
#: colon — so this rejects only whitespace and emptiness, which are wrong
#: everywhere, and leaves ecosystem-specific validation to the parser that
#: knows the ecosystem.
_PACKAGE_PATTERN = re.compile(r"^\S+$")


def normalise_package_name(package: str, ecosystem: str) -> str:
    """Return the canonical form of a package name within its ecosystem.

    PyPI treats runs of ``-``, ``_`` and ``.`` as equivalent and is
    case-insensitive (PEP 503), so ``Jinja2``, ``jinja2`` and ``jinja-2`` are
    one package and a lockfile and an SBOM describing the same tree may spell
    it either way. Comparing the raw strings would produce two components for
    one dependency, and a CVE matching only one of them.

    Any other ecosystem is returned unchanged. Guessing a normalisation for an
    ecosystem whose rules are not implemented would silently merge two packages
    that are genuinely distinct, which is worse than not merging at all.
    """
    if ecosystem != "pypi":
        return package
    return re.sub(r"[-_.]+", "-", package).lower()


class Component(BaseModel):
    """One package version a repository depends on."""

    model_config = ConfigDict(frozen=True)

    package: str = Field(min_length=1, pattern=_PACKAGE_PATTERN.pattern)
    version: str = Field(min_length=1)

    #: Always carried, never inferred from the shape of the version string.
    ecosystem: str = Field(min_length=1)

    scope: DependencyScope
    depth: DependencyDepth

    #: The direct dependency that brought a transitive one in. Empty for direct
    #: dependencies. Needed because the fix for a transitive CVE is an upgrade
    #: of its parent, which is a different piece of work — advising "upgrade
    #: urllib3" when urllib3 is pinned by requests is advice nobody can action.
    required_by: tuple[str, ...] = ()

    #: ``None`` is honest. A lockfile does not publish CPE names, and inventing
    #: a vendor to make a correlation succeed manufactures a finding.
    cpe_vendor: str | None = None
    cpe_product: str | None = None

    @property
    def normalised_package(self) -> str:
        """The package name in its ecosystem's canonical form."""
        return normalise_package_name(self.package, self.ecosystem)

    @model_validator(mode="after")
    def _validate_parentage(self) -> Self:
        """A transitive dependency must name what pulled it in.

        Without this the ranking can produce an item whose remediation is
        unactionable: "upgrade this package" for a package the project cannot
        upgrade directly. Enforced in the schema rather than checked at the
        point of use, because every consumer would otherwise have to remember.
        """
        if self.depth is DependencyDepth.TRANSITIVE and not self.required_by:
            msg = (
                f"transitive component {self.package!r} names no parent; the fix for a "
                f"transitive dependency is an upgrade of whatever requires it, so a "
                f"transitive component with no parent describes work nobody can do"
            )
            raise ValueError(msg)
        if self.depth is DependencyDepth.DIRECT and self.required_by:
            msg = (
                f"direct component {self.package!r} names parents {self.required_by!r}; "
                f"a dependency named in the project's own manifest is upgraded there"
            )
            raise ValueError(msg)
        return self


class Repository(BaseModel):
    """A source tree whose artefacts run on named hosts.

    The join back to :class:`~bulwark.inventory.schema.Asset` is ``deployed_to``
    and it carries the whole business layer with it: a component inherits the
    exposure, tier, revenue and owning team of whatever it is deployed onto, so
    nothing in the financial model has to learn about repositories.

    ``Asset`` is not modified by any of this. A repository references hosts by
    hostname; a host knows nothing about repositories. An inventory carrying no
    repositories therefore behaves exactly as it did before this existed.
    """

    model_config = ConfigDict(frozen=True)

    name: str = Field(min_length=1)

    #: Path to the repository root on this machine, resolved by the loader
    #: relative to the inventory file. Read-only and local: this project does
    #: not clone, fetch, or become a place where strangers store a private
    #: tree. See ``DISCLAIMER.md``.
    root_path: str = Field(min_length=1)

    #: Repo-relative path to the manifest the components were read from. Empty
    #: when the ecosystem could not be read, which is the case ``unreadable``
    #: exists to report.
    manifest_path: str = ""

    #: The ecosystem of this repository's manifest. Carried even when it cannot
    #: be read, because "this is a Go repository we did not assess" is a far
    #: more useful statement than "this repository has no components".
    ecosystem: str = Field(min_length=1)

    components: tuple[Component, ...] = ()

    #: Hosts running what this repository builds.
    deployed_to: tuple[str, ...] = ()

    owner_team: str = Field(min_length=1)

    @property
    def unreadable(self) -> bool:
        """Whether this repository's ecosystem has no parser in this build."""
        return self.ecosystem not in READABLE_ECOSYSTEMS

    @model_validator(mode="after")
    def _validate_ecosystem_agreement(self) -> Self:
        """Every component must belong to the repository's ecosystem.

        A repository holding components from two ecosystems is either a parsing
        error or a polyglot tree this build cannot describe. Both are worth an
        exception rather than a mixed result nobody notices.
        """
        foreign = sorted({c.ecosystem for c in self.components if c.ecosystem != self.ecosystem})
        if foreign:
            msg = (
                f"repository {self.name!r} is {self.ecosystem!r} but carries components "
                f"from {foreign}; a mixed repository is a parse error rather than a result"
            )
            raise ValueError(msg)
        if self.unreadable and self.components:
            msg = (
                f"repository {self.name!r} is in ecosystem {self.ecosystem!r}, which has "
                f"no parser in this build, yet carries {len(self.components)} components; "
                f"components can only come from an ecosystem that was actually read"
            )
            raise ValueError(msg)
        return self

    def component_for(self, package: str) -> Component | None:
        """Return the component matching ``package``, comparing canonically.

        Returns ``None`` when the package is not a dependency of this
        repository, which is a real answer and the basis of the ``ABSENT``
        verdict rather than an error.
        """
        wanted = normalise_package_name(package, self.ecosystem)
        for component in self.components:
            if component.normalised_package == wanted:
                return component
        return None
