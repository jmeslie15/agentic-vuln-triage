"""CycloneDX and SPDX ingest, producing the same components a lockfile does.

An SBOM is the format a company that already has one will hand over, and it is
the reason this milestone is not Poetry-shaped: the schema in
``components.py`` is the contract, and CycloneDX, SPDX and ``poetry.lock`` are
three parsers against it. A CycloneDX document and a lockfile describing the
same tree must produce the same components, and the unit suite asserts exactly
that — an SBOM path that quietly classified every dependency as runtime would
look like it worked while removing the distinction the ranking rests on.

Two things neither format states directly, and how each is recovered:

**Depth** comes from the dependency graph, not from a field. A package the
document's root component depends on is direct; anything else is transitive and
carries the parents that require it, because upgrading a transitive dependency
means upgrading whatever pinned it.

**Scope propagates down the graph.** A test-only tool's own dependencies are
also test-only, and neither format marks them. The rule is that a component
inherits the widest scope among the roots that reach it — runtime beats
development — which is the same answer Poetry writes into ``groups`` and the
safe direction to be wrong in, since it over-prioritizes rather than making
work disappear.
"""

from __future__ import annotations

import json
from collections import deque
from typing import Any
from urllib.parse import unquote

from bulwark.inventory.components import (
    Component,
    DependencyDepth,
    DependencyScope,
    normalise_package_name,
)
from bulwark.inventory.manifests import scope_for_group

#: Property names under which CycloneDX producers record a Python dependency
#: group. There is no standardised field for it, so the ones seen in practice
#: are read and an unrecognised document falls back to propagation.
_GROUP_PROPERTY_NAMES = (
    "cdx:poetry:group",
    "cdx:python:package:group",
    "cdx:pipenv:package:category",
)

#: SPDX relationship types that make a package a direct dependency of whatever
#: it is related to, and the scope each implies.
_SPDX_DIRECT_RELATIONSHIPS = {
    "DEPENDS_ON": DependencyScope.RUNTIME,
    "RUNTIME_DEPENDENCY_OF": DependencyScope.RUNTIME,
    "DEV_DEPENDENCY_OF": DependencyScope.DEVELOPMENT,
    "TEST_DEPENDENCY_OF": DependencyScope.DEVELOPMENT,
    "BUILD_DEPENDENCY_OF": DependencyScope.DEVELOPMENT,
    "OPTIONAL_DEPENDENCY_OF": DependencyScope.OPTIONAL,
}

#: Relationships whose direction is reversed: ``A DEV_DEPENDENCY_OF B`` means B
#: requires A, where ``A DEPENDS_ON B`` means A requires B. Getting this
#: backwards inverts the whole graph, so it is a named set rather than an
#: assumption in a branch.
_SPDX_REVERSED = frozenset(_SPDX_DIRECT_RELATIONSHIPS) - {"DEPENDS_ON"}


class SbomError(ValueError):
    """An SBOM is malformed, or is not a format this build reads."""


def _purl_ecosystem(purl: str) -> str | None:
    """Return the ecosystem named by a package URL, or ``None``.

    ``pkg:pypi/jinja2@3.1.2`` is PyPI. The type segment is the whole of what is
    read: guessing an ecosystem from a version string's shape is how a Go
    module ends up correlated against a Python CVE.
    """
    if not purl.startswith("pkg:"):
        return None
    remainder = purl[len("pkg:") :]
    ecosystem, _, rest = remainder.partition("/")
    return unquote(ecosystem).lower() if rest else None


def _propagate_scopes(
    roots: dict[str, DependencyScope],
    edges: dict[str, tuple[str, ...]],
) -> dict[str, DependencyScope]:
    """Push each root's scope down the dependency graph, widest wins.

    Breadth-first with a visited set per scope, so a cycle in the graph — which
    a real lockfile can contain — terminates instead of hanging.
    """
    resolved: dict[str, DependencyScope] = {}
    # Widest first, so that a package reached as runtime is never later
    # downgraded by a development path that also reaches it.
    order = (DependencyScope.RUNTIME, DependencyScope.DEVELOPMENT, DependencyScope.OPTIONAL)
    for scope in order:
        queue = deque(ref for ref, root_scope in roots.items() if root_scope is scope)
        seen: set[str] = set()
        while queue:
            ref = queue.popleft()
            if ref in seen:
                continue
            seen.add(ref)
            resolved.setdefault(ref, scope)
            queue.extend(edges.get(ref, ()))
    return resolved


def _components_from_graph(
    packages: dict[str, tuple[str, str, str]],
    roots: dict[str, DependencyScope],
    edges: dict[str, tuple[str, ...]],
) -> tuple[Component, ...]:
    """Assemble components from a resolved graph.

    Args:
        packages: Reference to ``(name, version, ecosystem)``.
        roots: References the document's root component depends on, and the
            scope each was declared at.
        edges: Reference to the references it depends on.

    Returns:
        Components sorted by package name.
    """
    scopes = _propagate_scopes(roots, edges)

    parents: dict[str, set[str]] = {}
    for parent_ref, children in edges.items():
        if parent_ref not in packages:
            continue
        parent_name = packages[parent_ref][0]
        for child in children:
            parents.setdefault(child, set()).add(parent_name)

    components: list[Component] = []
    for ref, (name, version, ecosystem) in packages.items():
        is_direct = ref in roots
        # A package nothing reaches is not reported as scope-less; it is
        # reported as runtime, because an unreachable node in a dependency
        # graph means the document is incomplete and the safe reading of an
        # incomplete document is the one that keeps the work visible.
        scope = roots[ref] if is_direct else scopes.get(ref, DependencyScope.RUNTIME)
        required_by = () if is_direct else tuple(sorted(parents.get(ref, ())))
        if not is_direct and not required_by:
            msg = (
                f"package {name!r} is in the document but nothing depends on it and the "
                f"root does not require it; the dependency graph is incomplete, and a "
                f"component with no route into the tree has no actionable remediation"
            )
            raise SbomError(msg)
        components.append(
            Component(
                package=name,
                version=version,
                ecosystem=ecosystem,
                scope=scope,
                depth=DependencyDepth.DIRECT if is_direct else DependencyDepth.TRANSITIVE,
                required_by=required_by,
            )
        )

    return tuple(sorted(components, key=lambda component: component.package))


def _decode(text: str) -> dict[str, Any]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        msg = f"SBOM is not valid JSON (line {exc.lineno}, column {exc.colno}): {exc.msg}"
        raise SbomError(msg) from exc
    if not isinstance(payload, dict):
        msg = f"SBOM must be a JSON object, got {type(payload).__name__}"
        raise SbomError(msg)
    return payload


def _cyclonedx_group(component: dict[str, Any]) -> str | None:
    """Read the dependency group a CycloneDX component declares, if any."""
    properties = component.get("properties")
    if not isinstance(properties, list):
        return None
    for entry in properties:
        if isinstance(entry, dict) and entry.get("name") in _GROUP_PROPERTY_NAMES:
            value = entry.get("value")
            if isinstance(value, str) and value:
                return value
    return None


def parse_cyclonedx(text: str) -> tuple[Component, ...]:
    """Parse a CycloneDX 1.5 JSON document into components.

    Raises:
        SbomError: if the document is not CycloneDX, names no root component,
            or describes a package with no package URL to identify it by.
    """
    payload = _decode(text)
    if payload.get("bomFormat") != "CycloneDX":
        msg = f"not a CycloneDX document: bomFormat is {payload.get('bomFormat')!r}"
        raise SbomError(msg)

    metadata = payload.get("metadata")
    root_component = metadata.get("component") if isinstance(metadata, dict) else None
    root_ref = root_component.get("bom-ref") if isinstance(root_component, dict) else None
    if not isinstance(root_ref, str) or not root_ref:
        msg = (
            "CycloneDX document names no metadata.component bom-ref; without a root "
            "there is no way to tell a direct dependency from a transitive one, and "
            "reporting every package as direct would advise unactionable upgrades"
        )
        raise SbomError(msg)

    packages: dict[str, tuple[str, str, str]] = {}
    declared_groups: dict[str, str] = {}
    optional_refs: set[str] = set()

    for component in payload.get("components", []) or []:
        if not isinstance(component, dict):
            continue
        ref = component.get("bom-ref")
        name = component.get("name")
        version = component.get("version")
        purl = component.get("purl", "")
        if not isinstance(ref, str) or not isinstance(name, str) or not isinstance(version, str):
            msg = f"CycloneDX component is missing bom-ref, name or version: {component!r}"
            raise SbomError(msg)
        ecosystem = _purl_ecosystem(purl) if isinstance(purl, str) else None
        if ecosystem is None:
            msg = (
                f"CycloneDX component {name!r} carries no usable package URL; the "
                f"ecosystem is read from the purl rather than guessed, because a "
                f"guessed ecosystem correlates a package against another language's CVEs"
            )
            raise SbomError(msg)
        packages[ref] = (normalise_package_name(name, ecosystem), version, ecosystem)
        group = _cyclonedx_group(component)
        if group:
            declared_groups[ref] = group
        if component.get("scope") == "optional":
            optional_refs.add(ref)

    edges: dict[str, tuple[str, ...]] = {}
    for dependency in payload.get("dependencies", []) or []:
        if not isinstance(dependency, dict):
            continue
        ref = dependency.get("ref")
        depends_on = dependency.get("dependsOn", []) or []
        if isinstance(ref, str) and isinstance(depends_on, list):
            edges[ref] = tuple(child for child in depends_on if isinstance(child, str))

    roots: dict[str, DependencyScope] = {}
    for ref in edges.get(root_ref, ()):
        if ref not in packages:
            continue
        if ref in optional_refs:
            roots[ref] = DependencyScope.OPTIONAL
        elif ref in declared_groups:
            roots[ref] = scope_for_group(declared_groups[ref])
        else:
            roots[ref] = DependencyScope.RUNTIME

    components = _components_from_graph(packages, roots, edges)

    # An explicit group on a transitive component overrides propagation: the
    # producer knew something the graph does not say, and a stated fact beats
    # an inferred one. Optional stays optional — "behind an extra" is a claim
    # about installation, and a group name does not contradict it.
    by_package = {packages[ref][0]: ref for ref in packages}
    adjusted: list[Component] = []
    for component in components:
        ref = by_package.get(component.package)
        override = (
            component.depth is DependencyDepth.TRANSITIVE
            and ref is not None
            and ref in declared_groups
            and ref not in optional_refs
        )
        if override and ref is not None:
            adjusted.append(
                component.model_copy(update={"scope": scope_for_group(declared_groups[ref])})
            )
        else:
            adjusted.append(component)

    return tuple(sorted(adjusted, key=lambda component: component.package))


def parse_spdx(text: str) -> tuple[Component, ...]:
    """Parse an SPDX 2.3 JSON document into components.

    Raises:
        SbomError: if the document is not SPDX, describes no root package, or
            names a package with no package URL.
    """
    payload = _decode(text)
    version = payload.get("spdxVersion")
    if not isinstance(version, str) or not version.startswith("SPDX-2."):
        msg = f"not an SPDX 2.x document: spdxVersion is {version!r}"
        raise SbomError(msg)

    packages: dict[str, tuple[str, str, str]] = {}
    for package in payload.get("packages", []) or []:
        if not isinstance(package, dict):
            continue
        spdx_id = package.get("SPDXID")
        name = package.get("name")
        package_version = package.get("versionInfo")
        if not isinstance(spdx_id, str) or not isinstance(name, str):
            msg = f"SPDX package is missing SPDXID or name: {package!r}"
            raise SbomError(msg)
        ecosystem = _spdx_ecosystem(package)
        if ecosystem is None:
            # The document's own root package describes the project, not a
            # dependency, and legitimately carries no purl. It is recorded as
            # a reference so relationships resolve, and never as a component.
            continue
        if not isinstance(package_version, str) or not package_version:
            msg = f"SPDX package {name!r} carries no versionInfo"
            raise SbomError(msg)
        packages[spdx_id] = (normalise_package_name(name, ecosystem), package_version, ecosystem)

    root_ref = _spdx_root(payload)
    edges: dict[str, tuple[str, ...]] = {}
    roots: dict[str, DependencyScope] = {}

    for relationship in payload.get("relationships", []) or []:
        if not isinstance(relationship, dict):
            continue
        kind = relationship.get("relationshipType")
        source = relationship.get("spdxElementId")
        target = relationship.get("relatedSpdxElement")
        if kind not in _SPDX_DIRECT_RELATIONSHIPS:
            continue
        if not isinstance(source, str) or not isinstance(target, str):
            continue
        parent, child = (target, source) if kind in _SPDX_REVERSED else (source, target)
        if parent == root_ref:
            if child in packages:
                roots[child] = _SPDX_DIRECT_RELATIONSHIPS[str(kind)]
        else:
            edges[parent] = (*edges.get(parent, ()), child)

    if not roots:
        msg = (
            f"SPDX document describes {root_ref!r} but relates no package to it; without "
            f"a root there is no way to tell a direct dependency from a transitive one"
        )
        raise SbomError(msg)

    return _components_from_graph(packages, roots, edges)


def _spdx_ecosystem(package: dict[str, Any]) -> str | None:
    """Read a package's ecosystem from its purl external reference."""
    for reference in package.get("externalRefs", []) or []:
        if not isinstance(reference, dict):
            continue
        if reference.get("referenceType") != "purl":
            continue
        locator = reference.get("referenceLocator")
        if isinstance(locator, str):
            return _purl_ecosystem(locator)
    return None


def _spdx_root(payload: dict[str, Any]) -> str:
    """Return the element the document describes.

    Read from a ``DESCRIBES`` relationship, falling back to
    ``documentDescribes``. Both are legal SPDX and producers differ.
    """
    for relationship in payload.get("relationships", []) or []:
        if isinstance(relationship, dict) and relationship.get("relationshipType") == "DESCRIBES":
            related = relationship.get("relatedSpdxElement")
            if isinstance(related, str):
                return related
    describes = payload.get("documentDescribes")
    if isinstance(describes, list) and describes and isinstance(describes[0], str):
        return describes[0]
    msg = (
        "SPDX document says what it describes neither by a DESCRIBES relationship nor by "
        "documentDescribes; the root is what makes a dependency direct"
    )
    raise SbomError(msg)
