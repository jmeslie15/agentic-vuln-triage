"""The module import graph of a source tree, parsed rather than executed.

Pure standard-library ``ast``. Nothing here imports the tree it is reading,
executes it, or asks a model about it: a file is text, it is parsed, and the
import statements in it are recorded with the line they appear on. Reading a
committed tree to answer "is this dependency used" is the same act as reading a
committed inventory to answer "is this version installed" — nothing is probed
and nothing is run.

**A file that cannot be parsed is reported, never skipped.** A syntax error in
one module must not quietly remove that module's imports from the graph and
turn an ``IMPORTED`` into a ``DECLARED``, because that mistake makes work
disappear. :attr:`ImportGraph.unreadable_files` carries them by name and the
consumer turns them into ``UNDETERMINED``.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

from bulwark.config import Settings, get_settings
from bulwark.inventory.components import normalise_package_name


class RepositoryReadError(OSError):
    """The repository root is missing or is not a directory.

    Raised rather than treated as an empty tree. An empty tree yields
    ``DECLARED`` for everything, which reads as "nothing here is used" — a
    confident claim built on having read nothing at all.
    """


@dataclass(frozen=True)
class ImportSite:
    """One import statement, and where it is."""

    #: The top-level module imported, e.g. ``yaml`` from ``import yaml.parser``.
    module: str
    #: Repo-relative path of the file containing the statement.
    path: str
    #: One-based line number of the statement.
    line: int
    #: The statement's source line, stripped. Carried so the claim can be
    #: checked against the file by something other than this parser.
    excerpt: str


@dataclass(frozen=True)
class ImportGraph:
    """Every import in a tree, indexed by the top-level module imported."""

    #: Repository root, absolute, as read.
    root: Path
    #: Import sites, in a stable order: by path, then by line.
    sites: tuple[ImportSite, ...]
    #: Source files successfully parsed.
    files_read: int
    #: Files that could not be parsed or decoded, repo-relative, sorted. Never
    #: empty-and-ignored: a consumer that finds no import of a package while
    #: this is non-empty does not know that the package is unimported.
    unreadable_files: tuple[str, ...] = ()

    def sites_for_module(self, module: str) -> tuple[ImportSite, ...]:
        """Every site importing a given top-level module."""
        return tuple(site for site in self.sites if site.module == module)

    def imported_modules(self) -> frozenset[str]:
        """The set of top-level modules this tree imports."""
        return frozenset(site.module for site in self.sites)


def import_names_for(
    package: str,
    ecosystem: str,
    settings: Settings | None = None,
) -> tuple[str, ...]:
    """Return the module names a package is imported under.

    The distribution name and the import name are frequently different and the
    difference is not derivable: ``PyYAML`` is imported as ``yaml``, ``Pillow``
    as ``PIL``, ``beautifulsoup4`` as ``bs4``. Guessing wrong in the direction
    of "no import found" silently deprioritizes a real exposure, so the known
    exceptions are configured explicitly in ``config.py`` and the fallback —
    the normalised name with separators as underscores — is only ever used for
    packages nobody has recorded an exception for.

    Returns a tuple because one distribution can provide several importable
    modules.
    """
    resolved = settings or get_settings()
    if ecosystem != "pypi":
        return ()
    canonical = normalise_package_name(package, ecosystem)
    override = resolved.import_names_by_package.get(canonical)
    if override:
        return tuple(override)
    return (canonical.replace("-", "_"),)


def _is_excluded(relative: Path, settings: Settings) -> bool:
    """Whether a path lies under a directory that is not this project's code.

    Vendored trees, build output and virtual environments are other people's
    source. Counting an import inside ``.venv`` as this repository importing a
    package would mark every transitive dependency ``IMPORTED``, which would
    make the verdict ladder describe the dependency graph rather than the code.
    """
    excluded = set(settings.reachability_excluded_directories)
    return any(part in excluded for part in relative.parts[:-1])


def _iter_source_files(root: Path, settings: Settings) -> Iterator[Path]:
    """Yield the tree's own source files, in a deterministic order."""
    for path in sorted(root.rglob("*.py")):
        relative = path.relative_to(root)
        if _is_excluded(relative, settings):
            continue
        if path.is_file():
            yield path


def _top_level(module: str) -> str:
    """``a.b.c`` names the distribution providing ``a``."""
    return module.split(".", 1)[0]


def _sites_in_file(
    tree: ast.Module,
    lines: list[str],
    relative: str,
) -> Iterator[ImportSite]:
    """Yield an import site for every top-level module a file imports."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules = [_top_level(alias.name) for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            # ``level > 0`` is a relative import: ``from . import helpers``
            # names a sibling module inside this repository, never a
            # dependency. Recording it would let a package be "imported" by a
            # coincidence of naming.
            if node.level > 0 or node.module is None:
                continue
            modules = [_top_level(node.module)]
        else:
            continue

        excerpt = lines[node.lineno - 1].strip() if node.lineno <= len(lines) else ""
        for module in modules:
            if module:
                yield ImportSite(
                    module=module,
                    path=relative,
                    line=node.lineno,
                    excerpt=excerpt,
                )


def build_import_graph(root: Path, settings: Settings | None = None) -> ImportGraph:
    """Parse every source file under ``root`` and record its imports.

    Args:
        root: Repository root on this machine, read-only.
        settings: Override the process settings, for tests.

    Returns:
        The graph, with unparseable files named rather than dropped.

    Raises:
        RepositoryReadError: if ``root`` is missing or is not a directory.
    """
    resolved = settings or get_settings()
    if not root.is_dir():
        msg = (
            f"no repository tree at {root}; an unreadable tree is reported as "
            f"UNDETERMINED rather than read as a tree with no imports in it"
        )
        raise RepositoryReadError(msg)

    sites: list[ImportSite] = []
    unreadable: list[str] = []
    files_read = 0

    for path in _iter_source_files(root, resolved):
        relative = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            unreadable.append(relative)
            continue
        try:
            tree = ast.parse(text, filename=relative)
        except SyntaxError:
            # Reported, not skipped. A file this parser cannot read may import
            # the package, and pretending otherwise turns "we could not tell"
            # into "it is not used".
            unreadable.append(relative)
            continue

        files_read += 1
        sites.extend(_sites_in_file(tree, text.splitlines(), relative))

    sites.sort(key=lambda site: (site.path, site.line, site.module))
    return ImportGraph(
        root=root,
        sites=tuple(sites),
        files_read=files_read,
        unreadable_files=tuple(sorted(unreadable)),
    )


def sites_importing(
    graph: ImportGraph,
    package: str,
    ecosystem: str,
    settings: Settings | None = None,
) -> tuple[ImportSite, ...]:
    """Every place a tree imports a given package, under any of its module names."""
    names = set(import_names_for(package, ecosystem, settings))
    return tuple(site for site in graph.sites if site.module in names)


def is_test_code(path: str, ecosystem: str, settings: Settings | None = None) -> bool:
    """Whether a repo-relative path holds code that runs under a test runner.

    Decided by the conventions the ecosystem's own test runner collects by, as
    configured in ``config.py``: a directory named for tests anywhere above the
    file, or a filename the runner would collect. Nothing else counts, because
    the two errors are not symmetric. Shipped code mistaken for test code lets
    a development grouping discount work that runs in production; test code
    mistaken for shipped code only keeps an item on the list.
    """
    resolved = settings or get_settings()
    relative = PurePosixPath(path)
    directories = set(resolved.test_code_directories)
    if any(part in directories for part in relative.parts[:-1]):
        return True
    patterns = resolved.test_code_filename_patterns.get(ecosystem, ())
    return any(fnmatchcase(relative.name, pattern) for pattern in patterns)
