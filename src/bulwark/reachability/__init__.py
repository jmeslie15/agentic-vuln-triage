"""Whether the vulnerable code runs, as a second and independent factor.

``scoring/exposure.py`` asks whether an attacker can get to the host. This asks
whether the flawed code is there to be reached at all. The two are independent
— an internet-facing box running a library it never imports, an air-gapped box
calling the vulnerable function on every request — and they multiply. See
``docs/adr/0006-code-reachability-as-a-second-factor.md``.

Everything here is deterministic and model-free. The tree is parsed with
``ast``; nothing is executed, imported, probed or fetched. Reading a committed
tree to answer "is this dependency used" is the same act as reading a committed
inventory to answer "is this version installed".

``annotate_findings`` is deliberately **not** re-exported here. It imports
:mod:`bulwark.correlate.match`, which in turn imports the verdict types from
this package, so pulling it into this module's import would make importing a
verdict type require a fully initialised correlation module. Import it from
:mod:`bulwark.reachability.annotate` directly.
"""

from bulwark.reachability.imports import (
    ImportGraph,
    ImportSite,
    RepositoryReadError,
    build_import_graph,
    import_names_for,
    sites_importing,
)
from bulwark.reachability.symbols import (
    SymbolReference,
    find_symbol_references,
    symbols_named_by,
)
from bulwark.reachability.verdict import (
    IMPORT_ANALYSIS_CAVEAT,
    ReachabilityAssessment,
    ReachabilityEvidence,
    ReachabilityVerdict,
    assess_reachability,
)

__all__ = [
    "IMPORT_ANALYSIS_CAVEAT",
    "ImportGraph",
    "ImportSite",
    "ReachabilityAssessment",
    "ReachabilityEvidence",
    "ReachabilityVerdict",
    "RepositoryReadError",
    "SymbolReference",
    "assess_reachability",
    "build_import_graph",
    "find_symbol_references",
    "import_names_for",
    "sites_importing",
    "symbols_named_by",
]
