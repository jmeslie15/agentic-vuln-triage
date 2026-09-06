"""Whether the vulnerable code runs at all, and the evidence for saying so.

Four verdicts, each a strictly stronger claim than the last, plus an explicit
inability to answer. The point of the ladder is that a reader can see exactly
how strong the claim is without reading the code that produced it.

**Evidence is not optional and not separable**, on the same terms as
:class:`~bulwark.rag.retrieve.CitedChunk`: there is no constructor that yields a
positive verdict without a repo-relative path and a line number. A verdict that
cannot carry evidence is :attr:`ReachabilityVerdict.UNDETERMINED`, which is a
real answer and is reported as one.

**No model produces any of this.** The verdicts come from ``ast`` and from
reading manifests. A model may explain a verdict to a reader; it never decides
one, exactly as it never does arithmetic — see
``docs/adr/0003-deterministic-scoring-split.md`` and
``docs/adr/0006-code-reachability-as-a-second-factor.md``.

**What this analysis cannot see, stated wherever it is used.** Import-level
reachability misses dynamic dispatch, ``importlib`` and other runtime imports,
reflection, plugin entry points wired by packaging metadata, template and
configuration-driven calls, and anything a framework invokes on your behalf.
:attr:`~ReachabilityVerdict.DECLARED` therefore means *no import was found*, and
never *this code cannot run*. A verdict that overstates itself is worse than no
verdict at all, because it deprioritizes real work with a confident sentence.
"""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from bulwark.config import Settings, get_settings
from bulwark.inventory.components import READABLE_ECOSYSTEMS, Repository
from bulwark.inventory.manifests import (
    LOCK_FILENAME,
    locate_dependency_table,
    locate_package,
)
from bulwark.reachability.imports import (
    RepositoryReadError,
    build_import_graph,
    import_names_for,
    sites_importing,
)
from bulwark.reachability.symbols import find_symbol_references, symbols_named_by


class ReachabilityVerdict(StrEnum):
    """How close the vulnerable code is to actually executing."""

    ABSENT = "absent"
    """The package is in no manifest this repository declares."""

    DECLARED = "declared"
    """In the manifest, imported nowhere in the tree that was read. Means no
    import was found — not that the code cannot run."""

    IMPORTED = "imported"
    """Some module in the repository imports the package."""

    SYMBOL_REFERENCED = "symbol_referenced"
    """The specific symbol the advisory names is referenced by name."""

    UNDETERMINED = "undetermined"
    """The tree could not be read, the ecosystem has no parser, or the advisory
    names no symbol to look for. Not knowing is not evidence of safety, and
    this verdict scores at a multiplier of 1.0 for exactly that reason."""


#: The verdicts that assert something positive about the code, and therefore
#: cannot be stated without a path and a line.
_REQUIRE_EVIDENCE = frozenset(
    {
        ReachabilityVerdict.ABSENT,
        ReachabilityVerdict.DECLARED,
        ReachabilityVerdict.IMPORTED,
        ReachabilityVerdict.SYMBOL_REFERENCED,
    }
)

#: The sentence every consumer must put beside a verdict used to deprioritize
#: work. Defined once, here, rather than written out at each call site: the
#: caveat drifting away from the claim it qualifies is precisely how a hedged
#: statement becomes an overstated one.
IMPORT_ANALYSIS_CAVEAT = (
    "Import-level analysis: it reads imports and symbol references in the "
    "committed tree. It cannot see dynamic imports, reflection, plugin entry "
    "points, or calls a framework makes on your behalf, so an unimported "
    "dependency is one with no import found rather than one proven unused."
)


class ReachabilityEvidence(BaseModel):
    """A specific, checkable location in a repository.

    ``excerpt`` is the verbatim source line, carried so that the claim can be
    checked against the tree by something other than the code that made it.
    The eval harness re-reads the file and compares, exactly as it re-resolves
    citations rather than trusting the researcher's own validator: a validator
    and the thing it validates sharing a code path can agree with each other
    while both being wrong.
    """

    model_config = ConfigDict(frozen=True)

    #: Repo-relative, always. An absolute path would leak the machine the run
    #: happened on into a ticket, and could not be checked on another one.
    path: str = Field(min_length=1)

    #: One-based, as every editor and every traceback counts them.
    line: int = Field(ge=1)

    #: The line itself, stripped of surrounding whitespace.
    excerpt: str = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_path_is_relative(self) -> Self:
        if self.path.startswith("/") or self.path.startswith("~"):
            msg = (
                f"reachability evidence path {self.path!r} is absolute; evidence must be "
                f"repo-relative so it means the same thing on another machine"
            )
            raise ValueError(msg)
        if ".." in self.path.split("/"):
            msg = (
                f"reachability evidence path {self.path!r} escapes the repository; "
                f"evidence must name a location inside the tree that was read"
            )
            raise ValueError(msg)
        return self

    def __str__(self) -> str:
        """Render as ``path:line``, the form every editor and log already uses."""
        return f"{self.path}:{self.line}"


class ReachabilityAssessment(BaseModel):
    """One package, in one repository, with the verdict and its evidence."""

    model_config = ConfigDict(frozen=True)

    repository: str = Field(min_length=1)
    package: str = Field(min_length=1)
    ecosystem: str = Field(min_length=1)

    verdict: ReachabilityVerdict

    #: Where the claim can be checked. Never empty for a positive verdict; the
    #: model validator below is what makes that structural rather than a
    #: convention every caller has to remember.
    evidence: tuple[ReachabilityEvidence, ...] = ()

    #: The manifests actually consulted, repo-relative. Carried for every
    #: verdict, because "we looked here and it was not there" is the entire
    #: content of ``ABSENT`` and is unfalsifiable without it.
    manifests_read: tuple[str, ...] = ()

    #: The symbols the advisory named, if any. Empty means the advisory named
    #: none, which caps the verdict at ``IMPORTED`` — inventing a symbol to
    #: reach ``SYMBOL_REFERENCED`` would be manufacturing precision the
    #: advisory does not support.
    symbols_sought: tuple[str, ...] = ()

    #: Why no verdict could be reached. Required for ``UNDETERMINED`` and
    #: forbidden otherwise, so that the reason cannot go stale beside a verdict
    #: that no longer needs it.
    undetermined_reason: str | None = None

    @model_validator(mode="after")
    def _validate_evidence(self) -> Self:
        if self.verdict in _REQUIRE_EVIDENCE and not self.evidence:
            msg = (
                f"verdict {self.verdict.value!r} for {self.package!r} in "
                f"{self.repository!r} carries no evidence; a claim about code that "
                f"cannot name a path and a line is UNDETERMINED, which is a real "
                f"answer, and not a weaker version of this one"
            )
            raise ValueError(msg)
        if self.verdict is ReachabilityVerdict.UNDETERMINED and not self.undetermined_reason:
            msg = (
                f"UNDETERMINED verdict for {self.package!r} in {self.repository!r} gives "
                f"no reason; what was missing is the whole content of this verdict"
            )
            raise ValueError(msg)
        if self.verdict is not ReachabilityVerdict.UNDETERMINED and self.undetermined_reason:
            msg = (
                f"verdict {self.verdict.value!r} for {self.package!r} carries an "
                f"undetermined_reason; a reason beside a verdict that was reached is a "
                f"stale sentence waiting to contradict it"
            )
            raise ValueError(msg)
        if self.verdict is ReachabilityVerdict.SYMBOL_REFERENCED and not self.symbols_sought:
            msg = (
                f"SYMBOL_REFERENCED for {self.package!r} in {self.repository!r} names no "
                f"symbol; the verdict is a claim about a specific symbol the advisory "
                f"identified, and without one the honest verdict is IMPORTED"
            )
            raise ValueError(msg)
        return self

    @property
    def locations(self) -> tuple[str, ...]:
        """Every piece of evidence rendered as ``path:line``."""
        return tuple(str(item) for item in self.evidence)

    def describe(self) -> str:
        """One line a human can read, with the caveat attached where it matters.

        The caveat rides along with ``DECLARED`` and ``ABSENT`` specifically,
        because those are the two verdicts that make work go away.
        """
        if self.verdict is ReachabilityVerdict.UNDETERMINED:
            return (
                f"{self.package}: not determined in {self.repository} — {self.undetermined_reason}"
            )
        where = ", ".join(self.locations)
        if self.verdict is ReachabilityVerdict.SYMBOL_REFERENCED:
            symbols = ", ".join(self.symbols_sought)
            return (
                f"{self.package}: the symbol the advisory names ({symbols}) is "
                f"referenced in {self.repository} at {where}"
            )
        if self.verdict is ReachabilityVerdict.IMPORTED:
            return f"{self.package}: imported in {self.repository} at {where}"
        if self.verdict is ReachabilityVerdict.DECLARED:
            return (
                f"{self.package}: declared in {self.repository} at {where}, with no "
                f"import of it found anywhere in the tree. {IMPORT_ANALYSIS_CAVEAT}"
            )
        return (
            f"{self.package}: not a dependency of {self.repository}; searched "
            f"{where}. {IMPORT_ANALYSIS_CAVEAT}"
        )


def assess_reachability(
    repository: Repository,
    package: str,
    *,
    advisory_text: str = "",
    inventory_root: Path | None = None,
    settings: Settings | None = None,
) -> ReachabilityAssessment:
    """Decide how close a package's code is to running in one repository.

    Pure analysis of committed files: the manifest is parsed, the tree is
    parsed, and the verdict follows. No model is consulted at any point.

    Args:
        repository: The repository to assess, carrying its ecosystem and the
            components already read from its manifest.
        package: The package the advisory is about.
        advisory_text: The advisory's own words, from which symbol names are
            extracted. Empty caps the verdict at ``IMPORTED``, because a
            symbol nobody named cannot be looked for.
        inventory_root: Directory that ``repository.root_path`` is relative to,
            normally the inventory file's own directory. Absolute roots ignore
            it.
        settings: Override the process settings, for tests.

    Returns:
        The assessment. Every path in its evidence is repo-relative and every
        line points at something that was actually read.
    """
    resolved = settings or get_settings()

    if repository.unreadable:
        return ReachabilityAssessment(
            repository=repository.name,
            package=package,
            ecosystem=repository.ecosystem,
            verdict=ReachabilityVerdict.UNDETERMINED,
            undetermined_reason=(
                f"{repository.name} is a {repository.ecosystem!r} repository and this "
                f"build reads {sorted(READABLE_ECOSYSTEMS)} only, so nothing about "
                f"whether this code runs has been established either way"
            ),
        )

    root = Path(repository.root_path)
    if not root.is_absolute() and inventory_root is not None:
        root = inventory_root / root

    manifest_path = repository.manifest_path or LOCK_FILENAME
    manifests_read = (manifest_path,)
    try:
        lock_text = (root / manifest_path).read_text(encoding="utf-8")
    except OSError as exc:
        return ReachabilityAssessment(
            repository=repository.name,
            package=package,
            ecosystem=repository.ecosystem,
            verdict=ReachabilityVerdict.UNDETERMINED,
            manifests_read=manifests_read,
            undetermined_reason=(f"could not read {manifest_path} under {repository.name}: {exc}"),
        )

    component = repository.component_for(package)
    if component is None:
        table = locate_dependency_table(lock_text)
        if table is None:
            return ReachabilityAssessment(
                repository=repository.name,
                package=package,
                ecosystem=repository.ecosystem,
                verdict=ReachabilityVerdict.UNDETERMINED,
                manifests_read=manifests_read,
                undetermined_reason=(
                    f"{manifest_path} in {repository.name} declares no package table, so "
                    f"the absence of {package} from it establishes nothing"
                ),
            )
        line, excerpt = table
        return ReachabilityAssessment(
            repository=repository.name,
            package=package,
            ecosystem=repository.ecosystem,
            verdict=ReachabilityVerdict.ABSENT,
            evidence=(ReachabilityEvidence(path=manifest_path, line=line, excerpt=excerpt),),
            manifests_read=manifests_read,
        )

    declaration = locate_package(lock_text, package)
    if declaration is None:
        return ReachabilityAssessment(
            repository=repository.name,
            package=package,
            ecosystem=repository.ecosystem,
            verdict=ReachabilityVerdict.UNDETERMINED,
            manifests_read=manifests_read,
            undetermined_reason=(
                f"{package} is among {repository.name}'s parsed components but no line of "
                f"{manifest_path} declares it; the manifest and the parse disagree"
            ),
        )
    declared_line, declared_excerpt = declaration
    manifest_evidence = ReachabilityEvidence(
        path=manifest_path, line=declared_line, excerpt=declared_excerpt
    )

    try:
        graph = build_import_graph(root, resolved)
    except RepositoryReadError as exc:
        return ReachabilityAssessment(
            repository=repository.name,
            package=package,
            ecosystem=repository.ecosystem,
            verdict=ReachabilityVerdict.UNDETERMINED,
            manifests_read=manifests_read,
            undetermined_reason=str(exc),
        )

    import_sites = sites_importing(graph, package, repository.ecosystem, resolved)
    symbols = symbols_named_by(advisory_text, resolved) if advisory_text else ()

    if not import_sites:
        if graph.unreadable_files:
            # The distinction that matters: "no import found in a tree we read"
            # is DECLARED, and "no import found in a tree we could not fully
            # read" is not knowing. Collapsing the second into the first is how
            # a parse error silently deletes a real exposure.
            return ReachabilityAssessment(
                repository=repository.name,
                package=package,
                ecosystem=repository.ecosystem,
                verdict=ReachabilityVerdict.UNDETERMINED,
                manifests_read=manifests_read,
                symbols_sought=symbols,
                undetermined_reason=(
                    f"no import of {package} was found in {repository.name}, but "
                    f"{len(graph.unreadable_files)} file(s) could not be parsed "
                    f"({', '.join(graph.unreadable_files)}), so the absence is not "
                    f"established"
                ),
            )
        return ReachabilityAssessment(
            repository=repository.name,
            package=package,
            ecosystem=repository.ecosystem,
            verdict=ReachabilityVerdict.DECLARED,
            evidence=(manifest_evidence,),
            manifests_read=manifests_read,
            symbols_sought=symbols,
        )

    module_names = frozenset(import_names_for(package, repository.ecosystem, resolved))
    references = find_symbol_references(root, module_names, symbols, resolved) if symbols else ()

    if references:
        return ReachabilityAssessment(
            repository=repository.name,
            package=package,
            ecosystem=repository.ecosystem,
            verdict=ReachabilityVerdict.SYMBOL_REFERENCED,
            evidence=tuple(
                ReachabilityEvidence(path=ref.path, line=ref.line, excerpt=ref.excerpt)
                for ref in references
            ),
            manifests_read=manifests_read,
            symbols_sought=symbols,
        )

    return ReachabilityAssessment(
        repository=repository.name,
        package=package,
        ecosystem=repository.ecosystem,
        verdict=ReachabilityVerdict.IMPORTED,
        evidence=tuple(
            ReachabilityEvidence(path=site.path, line=site.line, excerpt=site.excerpt)
            for site in import_sites
        ),
        manifests_read=manifests_read,
        symbols_sought=symbols,
    )
