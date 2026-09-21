"""The advisory about a named CVE comes ahead of one that merely names it.

A stable partition applied after the reranker. These check the partition by
itself; ``tests/integration/test_retrieval.py`` checks it against the snapshot
where the reranker put CVE-2021-45046's sections in front of CVE-2021-44228's.
"""

from __future__ import annotations

from datetime import UTC, datetime

from bulwark.rag.chunking import Chunk
from bulwark.rag.retrieve import about_named_first
from bulwark.rag.store import RetrievedChunk


def hit(
    advisory_id: str, section: str, *, about: tuple[str, ...], names: tuple[str, ...]
) -> RetrievedChunk:
    return RetrievedChunk(
        chunk=Chunk(
            chunk_id=f"{advisory_id}#{section.lower().replace(' ', '')}",
            advisory_id=advisory_id,
            source="nvd",
            source_url=f"https://nvd.nist.gov/vuln/detail/{advisory_id}",
            title=advisory_id,
            section=section,
            published=datetime(2021, 12, 14, tzinfo=UTC),
            cve_ids=names,
            subject_cve_ids=about,
            text=f"{advisory_id} {section}",
        ),
        score=1.0,
        retrieved_by="identifier",
    )


NEIGHBOUR_DESCRIPTION = hit(
    "CVE-2021-45046",
    "Description",
    about=("CVE-2021-45046",),
    names=("CVE-2021-44228", "CVE-2021-45046"),
)
NEIGHBOUR_SEVERITY = hit(
    "CVE-2021-45046", "Severity", about=("CVE-2021-45046",), names=("CVE-2021-45046",)
)
SUBJECT_SEVERITY = hit(
    "CVE-2021-44228", "Severity", about=("CVE-2021-44228",), names=("CVE-2021-44228",)
)
SUBJECT_DESCRIPTION = hit(
    "CVE-2021-44228", "Description", about=("CVE-2021-44228",), names=("CVE-2021-44228",)
)


def ids(hits: list[RetrievedChunk]) -> list[str]:
    return [item.chunk_id for item in hits]


def test_chunks_about_the_named_cve_go_first_in_the_order_they_arrived():
    """The reranker's order within each half survives; only the halves move."""
    reranked = [NEIGHBOUR_DESCRIPTION, SUBJECT_SEVERITY, NEIGHBOUR_SEVERITY, SUBJECT_DESCRIPTION]
    assert ids(about_named_first(reranked, ["CVE-2021-44228"])) == ids(
        [SUBJECT_SEVERITY, SUBJECT_DESCRIPTION, NEIGHBOUR_DESCRIPTION, NEIGHBOUR_SEVERITY]
    )


def test_naming_a_cve_in_the_text_does_not_make_a_chunk_about_it():
    """CVE-2021-45046's description names Log4Shell and is still not its advisory."""
    assert (
        ids(about_named_first([NEIGHBOUR_DESCRIPTION, SUBJECT_SEVERITY], ["CVE-2021-44228"]))[0]
        == SUBJECT_SEVERITY.chunk_id
    )


def test_a_named_advisory_identifier_counts_as_well_as_a_cve():
    vendor = hit("cisco-sa-asaftd-xss-multiple-FCB3vPZe", "Summary", about=(), names=())
    ordered = about_named_first(
        [SUBJECT_SEVERITY, vendor], ["CISCO-SA-ASAFTD-XSS-MULTIPLE-FCB3VPZE"]
    )
    assert ids(ordered)[0] == vendor.chunk_id


def test_nothing_about_the_named_identifier_leaves_the_order_alone():
    reranked = [NEIGHBOUR_DESCRIPTION, NEIGHBOUR_SEVERITY]
    assert ids(about_named_first(reranked, ["CVE-2019-0708"])) == ids(reranked)


def test_nothing_is_added_or_dropped():
    reranked = [NEIGHBOUR_DESCRIPTION, SUBJECT_SEVERITY, NEIGHBOUR_SEVERITY]
    assert sorted(ids(about_named_first(reranked, ["CVE-2021-44228"]))) == sorted(ids(reranked))
