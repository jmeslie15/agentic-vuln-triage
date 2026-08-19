"""Identification: which published CVEs actually apply to this environment.

This layer answers the first of the three questions Bulwark exists to answer,
and it answers it in pure Python. CPE identity and version-range comparison are
mechanical problems with correct answers, and a language model is the wrong
tool for a problem that has a correct answer.

Where the mechanical answer runs out — a version string the parser cannot
order, which happens more often than version-numbering conventions would
suggest — the pair is recorded as ambiguous rather than guessed at. That list
is a deliberate output, not an error log: it is the exact set of cases a later
milestone escalates for judgement, and its size over time says something real
about how good the parser is.
"""

from bulwark.correlate.cpe import (
    Cpe23,
    ProductKey,
    Version,
    VersionParseError,
    cpe_match_applies,
    parse_cpe23,
    unescape_cpe_component,
)
from bulwark.correlate.match import (
    AmbiguousVersion,
    CorrelatedFinding,
    CorrelationResult,
    ExcludedAsset,
    MatchEvidence,
    correlate,
)

__all__ = [
    "AmbiguousVersion",
    "CorrelatedFinding",
    "CorrelationResult",
    "Cpe23",
    "ExcludedAsset",
    "MatchEvidence",
    "ProductKey",
    "Version",
    "VersionParseError",
    "correlate",
    "cpe_match_applies",
    "parse_cpe23",
    "unescape_cpe_component",
]
