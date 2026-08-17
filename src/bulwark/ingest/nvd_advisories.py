"""CVE records rendered as advisories, so the corpus can cite what it correlates.

This module exists because of a gap found by the evaluation harness, and the
gap is worth recording rather than quietly closing.

The corpus was seeded from GHSA and three vendor RSS feeds. Between them they
covered 1,208 CVEs and **none** of the 68 that the committed inventory is
actually vulnerable to. Three reasons compounded: Red Hat's feed names no CVE
identifier in any entry, GHSA was seeded unauthenticated and so reached 30
advisories rather than the full in-scope set, and vendor RSS carries only
recent advisories — Red Hat's window is three days — while the estate's real
exposure runs back to 2014. The result was a system that correctly abstained on
every vulnerability it had identified, which is honest and useless.

NVD closes it. Every CVE the correlation layer matches came *from* an NVD
record, so rendering those records as advisories guarantees that anything
identified is also citable, and it needs no API key. The citation points at
``nvd.nist.gov/vuln/detail/<id>``, which is the canonical public page for the
record and resolves for every one of them.

**This does not make the corpus complete, and it should not.** An NVD record
carries a description and a reference list, not the remediation prose a vendor
advisory carries. A question about *how* to fix something still depends on
vendor coverage and will still abstain where that coverage is missing — which
is the correct answer, and which the abstention eval cases depend on. The point
here is a floor, not a ceiling: identification and assessment become citable,
remediation guidance stays as good as the vendor feeds are.
"""

from __future__ import annotations

from collections.abc import Sequence

from bulwark.ingest.models import Advisory, CVERecord

#: Source label these advisories carry. Distinct from ``ghsa`` and the vendor
#: names so that corpus composition stays readable, and so a citation's origin
#: is obvious from the chunk rather than from its URL.
SOURCE = "nvd"

#: The canonical public page for a CVE record.
DETAIL_URL = "https://nvd.nist.gov/vuln/detail/{cve_id}"

#: Reference tags worth calling out in their own line. NVD tags references by
#: what they are, and these three are the ones that change a triage decision:
#: whether a patch exists, whether exploit code is public, and whether the
#: vendor has said anything at all.
NOTABLE_TAGS = ("Patch", "Exploit", "Vendor Advisory", "Third Party Advisory", "Mitigation")


def _cvss_section(record: CVERecord) -> str:
    """The severity metrics, written out rather than left as a vector string.

    ``AV:N/AC:L/PR:N/UI:N`` is precise and unreadable, and it retrieves badly:
    an analyst asking "which of these needs no authentication" is not going to
    match on ``PR:N``. Both forms are kept — the vector for exactness, the
    prose for retrieval.
    """
    cvss = record.cvss
    if cvss is None:
        return (
            "No CVSS v3.1 base score has been published for this record. "
            "Severity is unscored, which is not the same as low."
        )

    return "\n".join(
        [
            f"CVSS v3.1 base score {cvss.base_score} ({cvss.base_severity}).",
            f"Vector: {cvss.vector_string}",
            "",
            f"Attack vector: {cvss.attack_vector}. "
            f"Attack complexity: {cvss.attack_complexity}. "
            f"Privileges required: {cvss.privileges_required}. "
            f"User interaction: {cvss.user_interaction}. "
            f"Scope: {cvss.scope}.",
            f"Impact — confidentiality: {cvss.confidentiality_impact}, "
            f"integrity: {cvss.integrity_impact}, "
            f"availability: {cvss.availability_impact}.",
        ]
    )


def _affected_section(record: CVERecord) -> str:
    """The applicability statements, as prose a retrieval query can match.

    Capped, because a widely-affected product can carry hundreds of these and a
    chunk that is nothing but CPE strings retrieves for every query and answers
    none of them. The cap is stated in the text rather than silently applied:
    the identification-coverage rule says a statement either reaches the output
    or is accounted for, and a reader who sees "showing 20 of 340" knows to go
    to the record itself.
    """
    matches = [match for match in record.cpe_matches if match.vulnerable]
    if not matches:
        return "This record publishes no machine-readable applicability statements."

    shown = matches[:20]
    lines = []
    for match in shown:
        bounds = []
        if match.version_start_including:
            bounds.append(f"from {match.version_start_including} inclusive")
        if match.version_start_excluding:
            bounds.append(f"after {match.version_start_excluding}")
        if match.version_end_including:
            bounds.append(f"up to and including {match.version_end_including}")
        if match.version_end_excluding:
            bounds.append(f"before {match.version_end_excluding}")
        suffix = f" — affected {', '.join(bounds)}" if bounds else " — all versions affected"
        lines.append(f"- {match.criteria}{suffix}")

    if len(matches) > len(shown):
        lines.append(
            f"- ({len(matches) - len(shown)} further applicability statements are published "
            f"for this record and are not reproduced here.)"
        )

    return "\n".join(lines)


def _references_section(record: CVERecord) -> str:
    """What NVD says exists for this record, by tag."""
    if not record.reference_tags:
        return "NVD lists no tagged references for this record."

    present = [tag for tag in NOTABLE_TAGS if tag in record.reference_tags]
    others = sorted(set(record.reference_tags) - set(NOTABLE_TAGS))

    lines = []
    if "Patch" in present:
        lines.append("A patch reference is published for this record.")
    if "Exploit" in present:
        lines.append("Public exploit code is referenced for this record.")
    if "Mitigation" in present:
        lines.append("A mitigation reference is published for this record.")
    if "Vendor Advisory" in present or "Third Party Advisory" in present:
        lines.append("A vendor or third-party advisory is referenced for this record.")

    lines.append(f"Reference tags: {', '.join(sorted(record.reference_tags))}.")
    if others:
        lines.append(f"Other tags: {', '.join(others)}.")

    return "\n".join(lines)


def as_advisory(record: CVERecord) -> Advisory:
    """Render one CVE record as an advisory the chunker can section.

    The body uses Markdown headings because
    :func:`~bulwark.rag.chunking.split_sections` splits on them, which puts the
    description, the severity metrics, the affected versions and the references
    into separate chunks. That matters for citation quality: a finding about
    exploitability should cite the severity section, not a 4,000-character
    blob that happens to contain it.
    """
    return Advisory(
        advisory_id=record.cve_id,
        source=SOURCE,
        title=f"{record.cve_id}: {record.description.strip().splitlines()[0][:160]}",
        body="\n\n".join(
            [
                "## Description",
                record.description.strip(),
                "## Severity",
                _cvss_section(record),
                "## Affected versions",
                _affected_section(record),
                "## References",
                _references_section(record),
            ]
        ),
        url=DETAIL_URL.format(cve_id=record.cve_id),
        published=record.published,
        cve_ids=(record.cve_id,),
    )


def as_advisories(records: Sequence[CVERecord]) -> list[Advisory]:
    """Render every record, ordered by identifier so seeding is deterministic."""
    return [as_advisory(record) for record in sorted(records, key=lambda r: r.cve_id)]
