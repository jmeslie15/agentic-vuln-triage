"""Reading a lockfile into components, without resolving anything.

A lockfile is already a resolved dependency graph: it names every package, its
exact version, and what required it. This module reads that graph and nothing
else. It does not consult an index, contact a registry, or run the packaging
tool — an offline, read-only parse of a committed file, on the same terms as
the inventory loader.

**Poetry only, and Python only, this milestone.** The parser is the
ecosystem-specific part and the schema is not: adding npm means adding a
function here that yields :class:`~bulwark.inventory.components.Component`, not
changing what a component is. Four half-parsed ecosystems produce four sets of
wrong answers and no way to tell which, so a repository whose ecosystem has no
parser is reported unassessed by name rather than read badly.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

from bulwark.inventory.components import (
    Component,
    DependencyDepth,
    DependencyScope,
    normalise_package_name,
)

#: The ecosystem every component in this module belongs to.
PYPI = "pypi"

#: Poetry's lockfile and the project manifest that says which of its entries
#: the project actually asked for. Both are needed: the lock alone cannot
#: distinguish a direct dependency from one of its children, and a graph that
#: guesses would advise upgrading a package the project cannot upgrade.
LOCK_FILENAME = "poetry.lock"
PROJECT_FILENAME = "pyproject.toml"

#: Dependency-group names that mean "not in the deployed artefact". Poetry
#: names groups freely, so this is a convention rather than a schema, and the
#: default is deliberately ``RUNTIME``: assuming a group ships is the safe
#: direction to be wrong in, because it over-prioritizes rather than making
#: work disappear.
_DEVELOPMENT_GROUPS = frozenset({"dev", "develop", "development", "test", "tests", "lint", "docs"})


class ManifestError(ValueError):
    """A manifest is missing, malformed, or does not say what it must.

    Raised rather than degraded into an empty component list. An empty list
    means "this repository depends on nothing", which reads as a clean
    repository and is the failure this project treats as most dangerous.
    """


def scope_for_group(group: str) -> DependencyScope:
    """Map a dependency-group name onto a scope."""
    return (
        DependencyScope.DEVELOPMENT
        if group.strip().lower() in _DEVELOPMENT_GROUPS
        else DependencyScope.RUNTIME
    )


#: How much of a deployment each scope may reach, widest first. Where a package
#: is declared more than once the widest declaration governs: named for runtime
#: and again in a development group, it ships; behind an extra and in a
#: development group, it may ship. Taking the narrower reading deletes real work.
_SCOPE_BREADTH = {
    DependencyScope.RUNTIME: 2,
    DependencyScope.OPTIONAL: 1,
    DependencyScope.DEVELOPMENT: 0,
}


def _widest(current: DependencyScope | None, declared: DependencyScope) -> DependencyScope:
    """Combine a new declaration of a package with what was already read."""
    if current is None or _SCOPE_BREADTH[declared] > _SCOPE_BREADTH[current]:
        return declared
    return current


def _direct_dependencies(project: dict[str, object]) -> dict[str, DependencyScope]:
    """Return the packages the project itself names, and the scope of each.

    Reads both spellings, because a repository may use either: PEP 621's
    ``[project] dependencies`` plus ``optional-dependencies``, and Poetry's own
    ``[tool.poetry.group.<name>.dependencies``. A project using both is read as
    the union, which is what a resolver would do, and a package declared in
    more than one place takes its widest scope.
    """
    direct: dict[str, DependencyScope] = {}

    def declare(name: str, scope: DependencyScope) -> None:
        direct[name] = _widest(direct.get(name), scope)

    project_table = project.get("project")
    if isinstance(project_table, dict):
        for requirement in project_table.get("dependencies", []) or []:
            if isinstance(requirement, str):
                declare(_requirement_name(requirement), DependencyScope.RUNTIME)
        optional = project_table.get("optional-dependencies")
        if isinstance(optional, dict):
            for requirements in optional.values():
                for requirement in requirements or []:
                    if isinstance(requirement, str):
                        declare(_requirement_name(requirement), DependencyScope.OPTIONAL)

    tool = project.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if isinstance(poetry, dict):
        for name in poetry.get("dependencies", {}) or {}:
            if name.lower() != "python":
                declare(normalise_package_name(str(name), PYPI), DependencyScope.RUNTIME)
        groups = poetry.get("group")
        if isinstance(groups, dict):
            for group_name, group in groups.items():
                if not isinstance(group, dict):
                    continue
                scope = scope_for_group(str(group_name))
                for name in group.get("dependencies", {}) or {}:
                    declare(normalise_package_name(str(name), PYPI), scope)

    return direct


def _requirement_name(requirement: str) -> str:
    """Return the package name from a PEP 508 requirement string.

    Only the name is wanted. The version constraint is the *asked-for* range
    and the lockfile already carries the *resolved* version, which is the one
    an installed artefact actually contains.
    """
    for separator in ("[", "<", ">", "=", "!", "~", ";", " ", "("):
        requirement = requirement.split(separator, 1)[0]
    name = requirement.strip()
    if not name:
        msg = f"could not read a package name from requirement {requirement!r}"
        raise ManifestError(msg)
    return normalise_package_name(name, PYPI)


def _lock_groups(entry: dict[str, object]) -> tuple[str, ...]:
    """Return the dependency groups a locked package belongs to.

    Poetry has spelled this two ways. Up to 1.4 each entry carried
    ``category = "main"``; from 1.5 it carries ``groups = ["main", "dev"]``.
    Both are read, because a repository is locked by whichever version its
    developers had, and reading only one spelling would silently classify every
    package in the other as runtime.
    """
    groups = entry.get("groups")
    if isinstance(groups, list) and groups:
        return tuple(str(group) for group in groups)
    category = entry.get("category")
    if isinstance(category, str) and category:
        return (category,)
    return ("main",)


def _scope_for_entry(
    entry: dict[str, object],
    direct: dict[str, DependencyScope],
) -> DependencyScope:
    """Decide a locked package's scope.

    ``optional = true`` in the lock means the package sits behind an extra, and
    that governs: the manifest genuinely does not say whether anybody installed
    it. Otherwise the widest group wins — a package in both ``main`` and
    ``dev`` ships, and calling it development-only would delete real work.
    """
    name = normalise_package_name(str(entry.get("name", "")), PYPI)
    if entry.get("optional") is True and direct.get(name) is not DependencyScope.RUNTIME:
        return DependencyScope.OPTIONAL
    scopes = {scope_for_group(group) for group in _lock_groups(entry)}
    if DependencyScope.RUNTIME in scopes:
        return DependencyScope.RUNTIME
    return DependencyScope.DEVELOPMENT


def _parents(entries: list[dict[str, object]]) -> dict[str, tuple[str, ...]]:
    """Build the reverse dependency map: package -> what requires it."""
    parents: dict[str, set[str]] = {}
    for entry in entries:
        parent = normalise_package_name(str(entry.get("name", "")), PYPI)
        dependencies = entry.get("dependencies")
        if not isinstance(dependencies, dict):
            continue
        for child in dependencies:
            parents.setdefault(normalise_package_name(str(child), PYPI), set()).add(parent)
    return {name: tuple(sorted(values)) for name, values in parents.items()}


def parse_poetry_lock(lock_text: str, project_text: str) -> tuple[Component, ...]:
    """Parse a ``poetry.lock`` and its ``pyproject.toml`` into components.

    Args:
        lock_text: Contents of the lockfile.
        project_text: Contents of the project manifest, which is what says
            which locked packages the project asked for directly.

    Returns:
        Components sorted by package name, which makes the output stable and
        therefore diffable between runs.

    Raises:
        ManifestError: if either document is not valid TOML, or the lock has no
            ``package`` array at all.
    """
    try:
        lock = tomllib.loads(lock_text)
        project = tomllib.loads(project_text)
    except tomllib.TOMLDecodeError as exc:
        msg = f"manifest is not valid TOML: {exc}"
        raise ManifestError(msg) from exc

    raw_entries = lock.get("package")
    if not isinstance(raw_entries, list):
        msg = (
            "lockfile has no [[package]] entries; an empty component list would read as "
            "a repository that depends on nothing, which is a claim rather than a parse"
        )
        raise ManifestError(msg)

    entries = [entry for entry in raw_entries if isinstance(entry, dict)]
    direct = _direct_dependencies(project)
    parents = _parents(entries)

    # Checked before any component is built, so the error names the file-level
    # disagreement rather than surfacing as a per-component validation failure
    # about a parent. Both are correct; only one tells the reader that the lock
    # and the project manifest describe different trees.
    orphans = sorted(
        canonical
        for entry in entries
        if (canonical := normalise_package_name(str(entry.get("name", "")), PYPI))
        and canonical not in direct
        and canonical not in parents
    )
    if orphans:
        msg = (
            f"lockfile entries {orphans} are in neither the project manifest nor any "
            f"package's dependencies; the lock and the manifest disagree, and a component "
            f"with no route into the tree has no actionable remediation"
        )
        raise ManifestError(msg)

    components: list[Component] = []
    for entry in entries:
        name = str(entry.get("name", "")).strip()
        version = str(entry.get("version", "")).strip()
        if not name or not version:
            msg = f"lockfile entry is missing a name or a version: {entry!r}"
            raise ManifestError(msg)

        canonical = normalise_package_name(name, PYPI)
        is_direct = canonical in direct
        components.append(
            Component(
                package=canonical,
                version=version,
                ecosystem=PYPI,
                scope=direct[canonical] if is_direct else _scope_for_entry(entry, direct),
                depth=DependencyDepth.DIRECT if is_direct else DependencyDepth.TRANSITIVE,
                required_by=() if is_direct else parents.get(canonical, ()),
            )
        )

    return tuple(sorted(components, key=lambda component: component.package))


def read_python_manifest(root: Path) -> tuple[str, tuple[Component, ...]]:
    """Read a repository's Poetry manifest from disk.

    Args:
        root: Repository root on this machine, read-only.

    Returns:
        The repo-relative lockfile path and the components it declares.

    Raises:
        ManifestError: if either file is missing or unreadable. Missing is an
            error rather than an empty result for the reason stated on the
            exception: a repository that depends on nothing is a claim.
    """
    lock_path = root / LOCK_FILENAME
    project_path = root / PROJECT_FILENAME
    for path in (lock_path, project_path):
        if not path.is_file():
            msg = f"no {path.name} at {path}; a Python repository is read from both files"
            raise ManifestError(msg)

    try:
        lock_text = lock_path.read_text(encoding="utf-8")
        project_text = project_path.read_text(encoding="utf-8")
    except OSError as exc:
        msg = f"could not read the manifest under {root}: {exc}"
        raise ManifestError(msg) from exc

    return LOCK_FILENAME, parse_poetry_lock(lock_text, project_text)


def locate_package(lock_text: str, package: str) -> tuple[int, str] | None:
    """Find the line in a lockfile that declares a package.

    Returns the ``name = "..."`` line rather than the ``[[package]]`` header,
    because the name is what a reader checking the evidence is looking for and
    a bare header could belong to any entry.

    Returns ``None`` when the package is not in the lock, which is the
    ``ABSENT`` case and a real answer.
    """
    wanted = normalise_package_name(package, PYPI)
    for number, line in enumerate(lock_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped.startswith("name ="):
            continue
        _, _, value = stripped.partition("=")
        name = value.strip().strip('"').strip("'")
        if name and normalise_package_name(name, PYPI) == wanted:
            return number, stripped
    return None


def locate_dependency_table(lock_text: str) -> tuple[int, str] | None:
    """Find where the table of locked packages begins.

    This is the evidence for a negative. "The package is not a dependency" is
    unfalsifiable without saying where the search happened, so ``ABSENT`` cites
    the first ``[[package]]`` header: a real line, in a real file, naming the
    table that was read.
    """
    for number, line in enumerate(lock_text.splitlines(), start=1):
        if line.strip() == "[[package]]":
            return number, line.strip()
    return None


def locate_development_declaration(
    project_text: str,
    lock_text: str,
    component: Component,
) -> tuple[str, int, str] | None:
    """Find the line that places a package in development groups alone.

    Cites the file the scope was actually read from, so that the evidence and
    the parse cannot describe two different things: the project manifest for a
    direct dependency, where its entry sits in a development group's table, and
    the lockfile for a transitive one, where its entry's ``groups`` line — or
    ``category`` in a lock written before Poetry 1.5 — names development groups
    only.

    Returns ``None`` for everything else: a runtime or optional package, or a
    declaration spelled in a form this does not read. The caller then discounts
    nothing. A scope claim that cannot be pointed at is not one this system
    makes.

    Returns:
        The repo-relative path, the one-based line number and the stripped line.
    """
    if component.scope is not DependencyScope.DEVELOPMENT:
        return None
    wanted = normalise_package_name(component.package, PYPI)
    if component.depth is DependencyDepth.DIRECT:
        in_table = _locate_in_development_table(project_text, wanted)
        return None if in_table is None else (PROJECT_FILENAME, *in_table)
    in_lock = _locate_development_groups(lock_text, wanted)
    return None if in_lock is None else (LOCK_FILENAME, *in_lock)


def _locate_in_development_table(project_text: str, wanted: str) -> tuple[int, str] | None:
    """The entry for a package inside a development group's dependency table."""
    in_development_table = False
    for number, line in enumerate(project_text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("["):
            parts = [part.strip().strip('"').strip("'") for part in stripped.strip("[]").split(".")]
            in_development_table = (
                not stripped.startswith("[[")
                and len(parts) == 5
                and parts[:3] == ["tool", "poetry", "group"]
                and parts[4] == "dependencies"
                and scope_for_group(parts[3]) is DependencyScope.DEVELOPMENT
            )
            continue
        if not in_development_table or stripped.startswith("#") or "=" not in stripped:
            continue
        key = stripped.split("=", 1)[0].strip().strip('"').strip("'")
        if key and normalise_package_name(key, PYPI) == wanted:
            return number, stripped
    return None


def _locate_development_groups(lock_text: str, wanted: str) -> tuple[int, str] | None:
    """The line of a lock entry naming its groups, when every one is a development group.

    Reads the same fields, in the same order of preference, as
    :func:`_lock_groups`: ``groups`` where the entry has one, ``category``
    otherwise.
    """
    entry: list[tuple[int, str]] = []
    entries: list[list[tuple[int, str]]] = []
    for number, line in enumerate(lock_text.splitlines(), start=1):
        stripped = line.strip()
        if stripped == "[[package]]":
            entry = []
            entries.append(entry)
            continue
        if stripped.startswith("[") and not stripped.startswith("[package."):
            entry = []
            continue
        entry.append((number, stripped))

    for lines in entries:
        fields: dict[str, tuple[int, str]] = {}
        for number, stripped in lines:
            if stripped.startswith("["):
                # A sub-table such as ``[package.dependencies]``: the entry's
                # own fields are all above it.
                break
            key, separator, _ = stripped.partition("=")
            if separator:
                fields.setdefault(key.strip(), (number, stripped))
        name = fields.get("name")
        if name is None:
            continue
        value = _single_line_value(name[1], "name")
        if not isinstance(value, str) or normalise_package_name(value, PYPI) != wanted:
            continue
        for key in ("groups", "category"):
            if key not in fields:
                continue
            number, stripped = fields[key]
            declared = _single_line_value(stripped, key)
            groups = declared if isinstance(declared, list) else [declared]
            if groups and all(
                isinstance(group, str) and scope_for_group(group) is DependencyScope.DEVELOPMENT
                for group in groups
            ):
                return number, stripped
            return None
        return None
    return None


def _single_line_value(line: str, key: str) -> object:
    """Parse one ``key = value`` line, or return ``None`` if it does not stand alone.

    A value spread over several lines — a hand-edited multi-line array — does
    not parse on its own. That is reported as "no line found" rather than
    raised: the whole lock has already parsed, so the file is sound, and the
    only consequence of not locating the line is that nothing is discounted.
    """
    try:
        return tomllib.loads(line).get(key)
    except tomllib.TOMLDecodeError:
        return None
