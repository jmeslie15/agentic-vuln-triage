"""CPE 2.3 identity and version-range comparison.

The design rule for this module is that it refuses rather than guesses. A
version comparison that quietly gets the wrong answer produces a finding
against a host that was never affected, or — worse — silence about a host that
was. Both are indistinguishable from correct output until somebody is breached,
so anything this parser cannot order with confidence is rejected loudly and
handed upward as ambiguous.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering
from typing import NamedTuple

from bulwark.ingest.models import CpeMatch

#: A CPE 2.3 formatted string has exactly thirteen colon-separated components:
#: the "cpe" literal, the version "2.3", then eleven attributes.
_CPE_COMPONENT_COUNT = 13

#: Attributes NVD uses to mean "any value" and "not applicable".
_ANY = "*"
_NOT_APPLICABLE = "-"

#: A version this parser is willing to order: dot-separated numbers, optionally
#: with a single trailing alphabetic revision on the final segment. Covers the
#: overwhelming majority of real version strings, including the OpenSSL
#: convention (``1.0.1f``) and long build numbers (``2.319``).
_VERSION_PATTERN = re.compile(r"^v?(\d+(?:\.\d+)*)([a-z]{1,3})?$", re.IGNORECASE)

#: Suffixes that mean "this is not the release itself". Their ordering relative
#: to the release is convention-dependent — semver says ``1.0.0-rc1`` precedes
#: ``1.0.0``, plenty of vendors disagree — so they are refused outright rather
#: than ordered on a coin flip.
#:
#: Only two- and three-character markers appear here, and that is not an
#: oversight: the suffix pattern above accepts at most three letters, so longer
#: words like "alpha" or "snapshot" are already refused for not matching the
#: shape at all. Listing them here too would be configuration that can never be
#: reached.
#:
#: Two characters is also what separates a marker from a sequential revision.
#: OpenSSL shipped 1.0.1a through 1.0.1u as ordered releases, so a single
#: trailing letter is treated as a revision rather than a refusal.
_PRERELEASE_MARKERS = frozenset({"rc", "pre", "dev"})


class VersionParseError(ValueError):
    """A version string cannot be ordered with confidence.

    Carries the offending string so the caller can report exactly which
    comparison it declined to make.
    """

    def __init__(self, raw: str, reason: str) -> None:
        """Record the unparseable string and why it was refused."""
        self.raw = raw
        self.reason = reason
        super().__init__(f"cannot order version {raw!r}: {reason}")


@total_ordering
@dataclass(frozen=True)
class Version:
    """An orderable software version.

    Attributes:
        release: The numeric components, most significant first.
        revision: A trailing alphabetic revision, lower-cased, or the empty
            string. Ordered after the bare release, following the convention
            OpenSSL established: ``1.0.1f`` is newer than ``1.0.1``.
        raw: The string this was parsed from, preserved for reporting.
    """

    release: tuple[int, ...]
    revision: str
    raw: str

    @classmethod
    def parse(cls, raw: str) -> Version:
        """Parse a version string.

        Raises:
            VersionParseError: if the string is empty, is a CPE wildcard,
                carries a pre-release marker, or is not dot-separated numerics
                with at most a trailing alphabetic revision.
        """
        candidate = raw.strip()
        if not candidate:
            msg = "empty"
            raise VersionParseError(raw, msg)
        if candidate in {_ANY, _NOT_APPLICABLE}:
            msg = "CPE wildcard, not a concrete version"
            raise VersionParseError(raw, msg)

        match = _VERSION_PATTERN.match(candidate)
        if match is None:
            msg = "not dot-separated numerics with an optional trailing revision"
            raise VersionParseError(raw, msg)

        revision = (match.group(2) or "").lower()
        if revision in _PRERELEASE_MARKERS:
            msg = f"trailing {revision!r} may be a pre-release marker; ordering is ambiguous"
            raise VersionParseError(raw, msg)

        release = tuple(int(part) for part in match.group(1).split("."))
        return cls(release=release, revision=revision, raw=candidate)

    def _comparison_key(self, width: int) -> tuple[tuple[int, ...], str]:
        padded = self.release + (0,) * (width - len(self.release))
        return padded, self.revision

    def __eq__(self, other: object) -> bool:
        """Compare on value, treating ``1.2`` and ``1.2.0`` as the same release."""
        if not isinstance(other, Version):
            return NotImplemented
        width = max(len(self.release), len(other.release))
        return self._comparison_key(width) == other._comparison_key(width)

    def __lt__(self, other: object) -> bool:
        """Order by numeric release, then by trailing revision."""
        if not isinstance(other, Version):
            return NotImplemented
        width = max(len(self.release), len(other.release))
        return self._comparison_key(width) < other._comparison_key(width)

    def __hash__(self) -> int:
        """Hash consistently with equality by trimming trailing zero segments."""
        trimmed = list(self.release)
        while trimmed and trimmed[-1] == 0:
            trimmed.pop()
        return hash((tuple(trimmed), self.revision))

    def __str__(self) -> str:
        """Return the string this version was parsed from."""
        return self.raw


class ProductKey(NamedTuple):
    """The part of a CPE that identifies a product, ignoring version."""

    part: str
    vendor: str
    product: str


@dataclass(frozen=True)
class Cpe23:
    """The components of a CPE 2.3 formatted string that Bulwark uses."""

    part: str
    vendor: str
    product: str
    version: str

    @property
    def product_key(self) -> ProductKey:
        """The version-independent identity of this product."""
        return ProductKey(self.part, self.vendor, self.product)


class MalformedCpeError(ValueError):
    """A CPE string does not have the CPE 2.3 formatted-string shape."""


def unescape_cpe_component(value: str) -> str:
    r"""Remove CPE 2.3's backslash escaping from one component.

    The inverse of :func:`bulwark.inventory.schema.escape_cpe_component`. CPE
    escapes reserved characters inside a component, so Cisco's ``8.2(2)``
    arrives from NVD as ``8.2\(2\)`` — the backslashes are syntax, not part of
    the version anyone typed.

    Used for *presentation to a reader*, never for comparison: nothing here
    becomes orderable by unescaping it, which was measured at M1 (0 of 42
    distinct refused bounds). The escalation queue still reports the verbatim
    published string, as an M1 test asserts. What this is for is showing a
    human — or a model — the version the vendor actually wrote alongside it.
    """
    result: list[str] = []
    escaped = False
    for character in value:
        if escaped:
            result.append(character)
            escaped = False
        elif character == "\\":
            escaped = True
        else:
            result.append(character)
    if escaped:
        # A trailing lone backslash is not an escape of anything. Keeping it is
        # more honest than silently dropping a character the vendor published.
        result.append("\\")
    return "".join(result)


def split_cpe_components(criteria: str) -> list[str]:
    r"""Split a CPE 2.3 formatted string on its *unescaped* colons.

    CPE 2.3 (NIST IR 7695) escapes special characters inside a component with a
    backslash, so a colon that is part of a product name arrives as ``\:``. A
    plain ``criteria.split(":")`` therefore over-splits any such string and
    produces fourteen components where there should be thirteen.

    This is not a hypothetical. NVD publishes
    ``cpe:2.3:a:cisco:dna_spaces\:_connector:*:*:*:*:*:*:*:*``, and against the
    committed inventory's product set exactly one statement was being rejected
    for this reason — and rejected *silently*, which is the part that mattered:
    a dropped applicability statement is indistinguishable from a product with
    no published vulnerabilities.

    Escapes are consumed here rather than preserved, so the component this
    returns is the literal text: ``dna_spaces:_connector``. That is what the
    product key has to hold for an inventory entry naming the same product to
    match it.
    """
    components: list[str] = []
    current: list[str] = []
    index = 0

    while index < len(criteria):
        character = criteria[index]
        if character == "\\" and index + 1 < len(criteria):
            # An escape and whatever it escapes are one literal character.
            current.append(criteria[index + 1])
            index += 2
            continue
        if character == ":":
            components.append("".join(current))
            current = []
            index += 1
            continue
        current.append(character)
        index += 1

    components.append("".join(current))
    return components


def parse_cpe23(criteria: str) -> Cpe23:
    """Parse a CPE 2.3 formatted string.

    Only the first five components are interpreted. The rest — update, edition,
    language, and the software-platform attributes — are real, but NVD's
    applicability data expresses version constraints through the explicit
    range fields rather than through them, and pretending to use them would be
    precision this system has not earned.

    Raises:
        MalformedCpeError: if the string is not a CPE 2.3 formatted string.
    """
    components = split_cpe_components(criteria)
    if len(components) != _CPE_COMPONENT_COUNT or components[0] != "cpe" or components[1] != "2.3":
        msg = f"not a CPE 2.3 formatted string: {criteria!r}"
        raise MalformedCpeError(msg)

    return Cpe23(
        part=components[2].lower(),
        vendor=components[3].lower(),
        product=components[4].lower(),
        version=components[5],
    )


def _bound_check(
    installed: Version,
    raw_bound: str | None,
    *,
    compare: str,
) -> tuple[bool, str]:
    """Evaluate one version bound, returning the verdict and a description."""
    if raw_bound is None:
        return True, ""
    bound = Version.parse(raw_bound)
    match compare:
        case ">=":
            return installed >= bound, f">= {raw_bound}"
        case ">":
            return installed > bound, f"> {raw_bound}"
        case "<=":
            return installed <= bound, f"<= {raw_bound}"
        case _:
            return installed < bound, f"< {raw_bound}"


def cpe_match_applies(installed_version: str, cpe_match: CpeMatch) -> tuple[bool, str]:
    """Decide whether an installed version falls inside one applicability statement.

    Args:
        installed_version: The version recorded in the inventory.
        cpe_match: One applicability statement from an NVD configuration node.

    Returns:
        A ``(applies, reason)`` pair. The reason is written for a human reading
        the triage output and is carried through to the finding, because a
        ranking nobody can audit is a ranking nobody should act on.

    Raises:
        VersionParseError: if the installed version or a bound cannot be
            ordered. The caller records the pair as ambiguous; it must not
            treat the failure as "does not apply", because an unparsed version
            is unknown, not safe.
    """
    if not cpe_match.vulnerable:
        return False, "applicability statement is marked not vulnerable"

    criteria = parse_cpe23(cpe_match.criteria)

    if cpe_match.has_version_bounds:
        installed = Version.parse(installed_version)
        checks = (
            _bound_check(installed, cpe_match.version_start_including, compare=">="),
            _bound_check(installed, cpe_match.version_start_excluding, compare=">"),
            _bound_check(installed, cpe_match.version_end_including, compare="<="),
            _bound_check(installed, cpe_match.version_end_excluding, compare="<"),
        )
        described = ", ".join(text for _, text in checks if text)
        if all(passed for passed, _ in checks):
            return True, f"installed {installed_version} satisfies {described}"
        return False, f"installed {installed_version} is outside {described}"

    if criteria.version in {_ANY, _NOT_APPLICABLE}:
        return True, f"all versions of {criteria.product} are affected"

    installed = Version.parse(installed_version)
    pinned = Version.parse(criteria.version)
    if installed == pinned:
        return True, f"installed {installed_version} is the affected version {criteria.version}"
    return False, f"installed {installed_version} is not the affected version {criteria.version}"
