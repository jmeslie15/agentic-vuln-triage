"""References to a named symbol, resolved through the local import bindings.

``IMPORTED`` says a repository imports the package. ``SYMBOL_REFERENCED`` says
it names the specific thing the advisory blames, which is a strictly stronger
claim and the one that puts an item at the top of the ranking. The gap between
them is real and common: CVE-2020-14343 is about ``yaml.load`` with the unsafe
loader, and a tree that only ever calls ``yaml.safe_load`` imports the package
without going near the flaw.

Two rules keep this from inventing precision.

**The advisory has to name the symbol.** :func:`symbols_named_by` extracts only
what an advisory states in a form that is unambiguously code — a backticked or
parenthesised identifier — and returns nothing when the prose merely describes
the flaw. No symbols means the verdict is capped at ``IMPORTED``, which is
:attr:`~bulwark.reachability.verdict.ReachabilityVerdict.IMPORTED` meaning
exactly what it says.

**A bare name has to be bound to the package.** ``load(...)`` is a reference to
the vulnerable symbol only if this file wrote ``from yaml import load``. Without
that check, any project with a function called ``load`` would be top of the
ranking for somebody else's CVE.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from bulwark.config import Settings, get_settings
from bulwark.reachability.imports import ImportSite, _iter_source_files


@dataclass(frozen=True)
class SymbolReference:
    """One place a tree names a symbol belonging to a package."""

    #: The symbol as the advisory named it, e.g. ``yaml.load`` or ``load``.
    symbol: str
    #: How this file reached it, e.g. ``yaml.load`` or ``load`` after a
    #: ``from`` import. Kept distinct from ``symbol`` because the two differ
    #: whenever the file aliased the import, and a ticket that quotes the
    #: advisory's spelling at a line using another one is unreadable.
    reference: str
    path: str
    line: int
    excerpt: str

    def as_import_site(self) -> ImportSite:
        """Render as an import site, for callers that hold both uniformly."""
        return ImportSite(
            module=self.reference.split(".", 1)[0],
            path=self.path,
            line=self.line,
            excerpt=self.excerpt,
        )


#: A symbol as an advisory writes one when it means code rather than prose:
#: backticked, or a dotted or called identifier. Requiring one of these forms is
#: what stops "the parser" and "affected function" becoming symbol names.
_BACKTICKED = re.compile(r"`([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\(?\)?`")
_CALLED = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+)\s*\(\s*\)")
_QUALIFIED = re.compile(r"\b([a-z_][a-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+)\b")

#: The nouns an advisory uses when it is naming code in running prose. NVD
#: descriptions are frequently unformatted — CVE-2020-14343 says "through the
#: full_load method" with no backticks anywhere — so requiring a code-shaped
#: identifier *and* an explicit statement that it is a method or a class
#: recovers those without widening the extractor to any word at all.
_ROLE_NOUNS = r"(?:method|function|constructor|class|loader|parser|parameter|argument|call|API)"

#: ``full_load`` in "the full_load method". The underscore is what makes the
#: token code rather than English; the role noun is what makes it a name rather
#: than a coincidence. Both are required.
_SNAKE_ROLE = re.compile(rf"\b([a-z_][a-z0-9_]*_[a-z0-9_]+)\s+{_ROLE_NOUNS}\b")

#: ``FullLoader`` in "with the FullLoader loader". Same reasoning, for the
#: naming convention classes use.
_CAMEL_ROLE = re.compile(rf"\b([A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+)\s+{_ROLE_NOUNS}\b")

#: Words that match the identifier grammar and are never a symbol. Kept short
#: and specific: a long blocklist is a sign the extractor is too permissive,
#: and the cost of a false symbol is a verdict that overstates itself.
_NOT_SYMBOLS = frozenset(
    {
        "e.g",
        "i.e",
        "etc",
        "vs",
        "no",
        "cf",
    }
)


def symbols_named_by(text: str, settings: Settings | None = None) -> tuple[str, ...]:
    """Extract the symbols an advisory names, conservatively and in order.

    Returns an empty tuple whenever the advisory describes a flaw without
    naming code for it, which is the common case and a correct answer. The
    caller must treat empty as "cap the verdict at ``IMPORTED``" rather than as
    "look for nothing and conclude nothing is used".

    Deterministic and model-free: the same description yields the same symbols
    on every machine, which is what lets the eval baseline hold.
    """
    _ = settings or get_settings()
    found: list[str] = []
    for pattern in (_BACKTICKED, _CALLED, _QUALIFIED, _SNAKE_ROLE, _CAMEL_ROLE):
        for match in pattern.finditer(text):
            symbol = match.group(1).rstrip("()")
            lowered = symbol.lower()
            if lowered in _NOT_SYMBOLS or symbol in found:
                continue
            # A version string reads as a dotted identifier and is not one.
            if any(part.isdigit() for part in symbol.split(".")):
                continue
            found.append(symbol)
    return tuple(found)


def _dotted(node: ast.expr) -> str | None:
    """Render an ``a.b.c`` attribute chain as a string, or ``None``.

    Anything with a subscript, call or literal in the chain returns ``None``.
    ``registry["yaml"].load`` may well be the vulnerable call, but this
    analysis cannot say so, and guessing would be exactly the invented
    precision the verdict ladder exists to avoid.
    """
    parts: list[str] = []
    current: ast.expr = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if not isinstance(current, ast.Name):
        return None
    parts.append(current.id)
    return ".".join(reversed(parts))


@dataclass(frozen=True)
class _Bindings:
    """What the names in one file refer to, as far as its imports say.

    ``modules`` maps a local name to the package module it aliases, from
    ``import yaml as y``. ``symbols`` maps a local name to the dotted symbol it
    was imported as, from ``from yaml import load as ld``.
    """

    modules: dict[str, str]
    symbols: dict[str, str]


def _bindings_for(tree: ast.Module, module_names: frozenset[str]) -> _Bindings:
    """Resolve the file's imports of the package under scrutiny."""
    modules: dict[str, str] = {}
    symbols: dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top in module_names:
                    modules[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0 or node.module is None:
                continue
            if node.module.split(".", 1)[0] not in module_names:
                continue
            for alias in node.names:
                symbols[alias.asname or alias.name] = f"{node.module}.{alias.name}"

    return _Bindings(modules=modules, symbols=symbols)


def _matches(resolved: str, wanted: str) -> bool:
    """Whether a resolved dotted reference is the symbol the advisory named.

    The advisory may write the symbol fully qualified (``yaml.load``) or bare
    (``load``). A bare name matches on the final component only, and only
    because the caller has already established that the name is bound to this
    package — the binding is what makes a one-word match safe.
    """
    if resolved == wanted:
        return True
    return resolved.endswith(f".{wanted}") or resolved.split(".")[-1] == wanted.split(".")[-1]


def _references_in_file(
    tree: ast.Module,
    lines: list[str],
    relative: str,
    module_names: frozenset[str],
    symbols: tuple[str, ...],
) -> list[SymbolReference]:
    """Find every reference to one of ``symbols`` that resolves to the package."""
    bindings = _bindings_for(tree, module_names)
    if not bindings.modules and not bindings.symbols:
        return []

    found: list[SymbolReference] = []
    for node in ast.walk(tree):
        resolved: str | None = None
        if isinstance(node, ast.Attribute):
            dotted = _dotted(node)
            if dotted is None:
                continue
            head, _, rest = dotted.partition(".")
            if head in bindings.modules and rest:
                resolved = f"{bindings.modules[head]}.{rest}"
            reference = dotted
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id in bindings.symbols:
                resolved = bindings.symbols[node.id]
            reference = node.id
        else:
            continue

        if resolved is None:
            continue
        for symbol in symbols:
            if _matches(resolved, symbol):
                excerpt = lines[node.lineno - 1].strip() if node.lineno <= len(lines) else ""
                found.append(
                    SymbolReference(
                        symbol=symbol,
                        reference=reference,
                        path=relative,
                        line=node.lineno,
                        excerpt=excerpt,
                    )
                )
                break
    return found


def find_symbol_references(
    root: Path,
    module_names: frozenset[str],
    symbols: tuple[str, ...],
    settings: Settings | None = None,
) -> tuple[SymbolReference, ...]:
    """Find references to ``symbols``, bound to ``module_names``, under ``root``.

    Args:
        root: Repository root, read-only.
        module_names: The modules the package is importable as.
        symbols: Symbols the advisory named. Empty yields no references, which
            is the honest result rather than a reason to widen the search.
        settings: Override the process settings, for tests.

    Returns:
        References in a stable order: by path, then by line.
    """
    resolved_settings = settings or get_settings()
    if not symbols or not module_names:
        return ()

    references: list[SymbolReference] = []
    for path in _iter_source_files(root, resolved_settings):
        relative = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=relative)
        except (OSError, UnicodeDecodeError, SyntaxError):
            # Already counted by the import graph, which is what turns an
            # unreadable file into UNDETERMINED. Silently ignored here so the
            # same file is not reported twice.
            continue
        references.extend(
            _references_in_file(tree, text.splitlines(), relative, module_names, symbols)
        )

    references.sort(key=lambda ref: (ref.path, ref.line, ref.symbol))
    return tuple(references)


__all__ = [
    "SymbolReference",
    "find_symbol_references",
    "symbols_named_by",
]
