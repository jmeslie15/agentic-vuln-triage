"""Chunking, and the three properties the retrieval layer depends on."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from bulwark.config import Settings
from bulwark.ingest.models import Advisory
from bulwark.rag.chunking import (
    Chunk,
    chunk_advisories,
    chunk_advisory,
    split_sections,
)

PUBLISHED = datetime(2026, 3, 14, 12, 0, tzinfo=UTC)


def make_advisory(body: str, **overrides: object) -> Advisory:
    payload: dict[str, object] = {
        "advisory_id": "GHSA-jfh8-c2jp-5v3q",
        "source": "ghsa",
        "title": "Remote code injection in Log4j",
        "body": body,
        "url": "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q",
        "published": PUBLISHED,
        "cve_ids": ("CVE-2021-44228",),
    }
    payload.update(overrides)
    return Advisory.model_validate(payload)


class TestSectionSplitting:
    def test_headings_become_sections(self):
        body = "## Summary\nA flaw.\n\n## Patches\nUpgrade to 2.15.0.\n\n## Workarounds\nNone."

        assert [name for name, _ in split_sections(body)] == [
            "Summary",
            "Patches",
            "Workarounds",
        ]

    def test_text_before_the_first_heading_is_kept(self):
        # Vendor feeds routinely publish a paragraph with no heading above it.
        # Discarding it would empty two of the four sources.
        sections = split_sections("An unheaded paragraph.\n\n## Patches\nUpgrade.")

        assert sections[0] == ("Advisory", "An unheaded paragraph.")

    def test_a_body_with_no_headings_is_one_section(self):
        assert split_sections("Just prose.") == [("Advisory", "Just prose.")]

    def test_an_empty_body_produces_nothing(self):
        assert split_sections("   \n\n  ") == []

    def test_a_mitigation_is_not_split_across_chunks(self):
        # The failure this prevents: half a mitigation retrieves as a whole
        # one, and a model handed half a mitigation completes it.
        advisory = make_advisory(
            "## Impact\nRemote code execution.\n\n"
            "## Mitigation\nSet log4j2.formatMsgNoLookups to true, then restart "
            "every affected JVM. Removing the JndiLookup class from the classpath "
            "is the alternative where the flag cannot be set."
        )

        chunks = chunk_advisory(advisory)
        mitigation = next(c for c in chunks if "Mitigation" in c.section)

        assert "formatMsgNoLookups" in mitigation.text
        assert "JndiLookup" in mitigation.text


class TestIdentifiersInChunkText:
    """The single most important property of the chunker."""

    def test_every_chunk_carries_its_cve_in_its_own_text(self):
        advisory = make_advisory(
            "## Summary\nJNDI features used in configuration, log messages and "
            "parameters do not protect against attacker-controlled LDAP and other "
            "JNDI related endpoints, so an attacker who can control log messages "
            "can execute arbitrary code loaded from a remote server.\n\n"
            "## Patches\nUpgrade to 2.15.0, which removes the message lookup "
            "behaviour entirely rather than merely disabling it by default in the "
            "way the earlier release attempted to do. Versions before 2.15.0 "
            "cannot be made safe by configuration alone."
        )

        chunks = chunk_advisory(advisory)

        assert len(chunks) >= 2
        for chunk in chunks:
            # Not "in the metadata" — in the string that gets embedded and
            # lexically indexed, because that is what retrieval searches.
            assert "CVE-2021-44228" in chunk.text

    def test_a_cve_named_only_in_the_body_is_picked_up(self):
        # The advisory's own identifier list does not mention it, but the prose
        # does, so a question about it must still find this chunk.
        advisory = make_advisory(
            "## References\nThis issue is distinct from CVE-2021-45046, which "
            "was published later and required a different fix entirely.",
            cve_ids=(),
        )

        chunk = chunk_advisory(advisory)[0]

        assert "CVE-2021-45046" in chunk.cve_ids
        assert "CVE-2021-45046" in chunk.text


class TestSubjectVersusMention:
    """Findable by an identifier and answerable for it are different questions."""

    def test_the_subject_is_the_advisorys_own_list_not_what_the_prose_names(self):
        advisory = make_advisory(
            "## Description\nThis issue is distinct from CVE-2021-45046, which "
            "was published later and required a different fix entirely."
        )

        chunk = chunk_advisory(advisory)[0]

        # Retrievable by both: a question about either should reach this text.
        assert set(chunk.cve_ids) == {"CVE-2021-44228", "CVE-2021-45046"}
        # Citable for one. The advisory is not about the CVE it contrasts
        # itself with, however prominently that identifier appears.
        assert chunk.subject_cve_ids == ("CVE-2021-44228",)

    def test_an_advisory_naming_no_cve_has_no_subject_to_derive(self):
        advisory = make_advisory(
            "## Description\nThis errata is distinct from CVE-2021-45046.",
            cve_ids=(),
        )

        chunk = chunk_advisory(advisory)[0]

        # A Red Hat errata names no CVE of its own, so the union is all there
        # is. No worse than before, and re-seeding cannot improve on it.
        assert chunk.subject_cve_ids == ("CVE-2021-45046",)

    def test_an_nvd_chunk_stored_without_a_subject_recovers_one_exactly(self):
        legacy = Chunk(
            chunk_id="CVE-2021-45046#7e715f4b9a756687",
            advisory_id="CVE-2021-45046",
            source="nvd",
            source_url="https://nvd.nist.gov/vuln/detail/CVE-2021-45046",
            title="CVE-2021-45046",
            section="Description",
            published=PUBLISHED,
            cve_ids=("CVE-2021-44228", "CVE-2021-45046"),
            text="The fix to address CVE-2021-44228 in Log4j 2.15.0 was incomplete.",
        )

        assert legacy.subject_cve_ids == ("CVE-2021-45046",)

    def test_a_stored_subject_is_never_overwritten_by_the_derivation(self):
        stored = Chunk(
            chunk_id="GHSA-jfh8-c2jp-5v3q#a1b2c3d4e5f6a7b8",
            advisory_id="GHSA-jfh8-c2jp-5v3q",
            source="ghsa",
            source_url="https://github.com/advisories/GHSA-jfh8-c2jp-5v3q",
            title="Remote code injection in Log4j",
            section="Description",
            published=PUBLISHED,
            cve_ids=("CVE-2021-44228", "CVE-2021-45046"),
            subject_cve_ids=("CVE-2021-44228",),
            text="Distinct from CVE-2021-45046.",
        )

        assert stored.subject_cve_ids == ("CVE-2021-44228",)
        assert Chunk.model_validate(stored.model_dump()).subject_cve_ids == ("CVE-2021-44228",)

    def test_vendor_advisory_identifiers_are_indexed_too(self):
        # Red Hat's feed names no CVE at all, so the RHSA identifier is the
        # only handle a chunk from that source has.
        advisory = make_advisory(
            "## Description\nAn update for gstreamer is now available for Red Hat "
            "Enterprise Linux, addressing a security impact rated Important.",
            advisory_id="https://access.redhat.com/errata/RHSA-2026:54752",
            title="RHSA-2026:54752: Important: gstreamer security update",
            source="redhat",
            cve_ids=(),
        )

        chunk = chunk_advisory(advisory)[0]

        assert "RHSA-2026:54752" in chunk.advisory_ids
        assert "RHSA-2026:54752" in chunk.text


class TestChunkIdentity:
    def test_identifiers_survive_an_amended_body(self):
        # A citation issued last week has to still resolve after the vendor
        # amends the advisory. Identity is derived from position, never text.
        original = make_advisory("## Summary\nA flaw.\n\n## Patches\nUpgrade to 2.15.0.")
        amended = make_advisory(
            "## Summary\nA flaw, described at greater length after review.\n\n"
            "## Patches\nUpgrade to 2.15.0."
        )

        assert [c.chunk_id for c in chunk_advisory(original)] == [
            c.chunk_id for c in chunk_advisory(amended)
        ]

    def test_sections_sharing_a_name_get_distinct_identifiers(self):
        # Not hypothetical: GHSA advisories carry their own References heading
        # and the ingest layer adds another. Keyed on name alone, one would
        # silently overwrite the other at insert time.
        advisory = make_advisory(
            "## References\nThe first reference block, which has to be comfortably "
            "longer than the minimum chunk size so that the merge rule leaves it "
            "alone and the identifier question is the only thing under test here.\n\n"
            "## References\nThe second reference block, likewise long enough to "
            "stand on its own as a distinct chunk rather than being folded into "
            "the block above it by the undersized-section merge."
        )

        chunks = chunk_advisory(advisory)

        assert len(chunks) == 2
        assert chunks[0].chunk_id != chunks[1].chunk_id

    def test_no_collisions_across_a_corpus(self):
        advisories = [
            make_advisory(
                f"## Summary\nFlaw number {index}, described at sufficient length "
                f"to stand as its own chunk.\n\n## Patches\nUpgrade.",
                advisory_id=f"GHSA-test-{index:04d}",
            )
            for index in range(50)
        ]

        chunks = chunk_advisories(advisories)
        identifiers = [chunk.chunk_id for chunk in chunks]

        assert len(identifiers) == len(set(identifiers))


class TestSizing:
    def test_an_oversized_section_is_split_with_overlap(self):
        settings = Settings(chunk_target_characters=300, chunk_overlap_characters=50)
        paragraphs = "\n\n".join(f"Paragraph {i} " + "filler " * 20 for i in range(6))
        advisory = make_advisory(f"## Description\n{paragraphs}")

        chunks = chunk_advisory(advisory, settings)

        assert len(chunks) > 1
        # Overlap means a sentence on a boundary is retrievable from either
        # side, so consecutive chunks must genuinely share text.
        assert any(
            chunks[i].text[-30:].strip() and chunks[i].text[-30:].strip() in chunks[i + 1].text
            for i in range(len(chunks) - 1)
        )

    def test_a_tiny_section_is_merged_rather_than_stored_alone(self):
        # "None." under a Workarounds heading is a real answer but a useless
        # chunk, so it rides along with its neighbour instead of retrieving on
        # its own.
        advisory = make_advisory(
            "## Workarounds\nNone.\n\n"
            "## Patches\nUpgrade to 2.15.0, which removes the lookup behaviour "
            "entirely rather than merely disabling it by default in the way the "
            "earlier release attempted to."
        )

        chunks = chunk_advisory(advisory)

        assert len(chunks) == 1
        assert "None." in chunks[0].text
        assert "Workarounds" in chunks[0].section

    def test_an_advisory_with_an_empty_body_produces_no_chunks(self):
        assert chunk_advisory(make_advisory("")) == []


class TestChunkModel:
    def test_a_chunk_cannot_be_built_without_provenance(self):
        # Provenance is not a convention here; it is the schema.
        with pytest.raises(ValueError, match="source_url"):
            Chunk(
                chunk_id="x#1",
                advisory_id="x",
                source="ghsa",
                title="t",
                section="s",
                published=PUBLISHED,
                text="some text",
            )  # type: ignore[call-arg]

    def test_a_chunk_cannot_be_built_with_empty_text(self):
        with pytest.raises(ValueError, match="text"):
            Chunk(
                chunk_id="x#1",
                advisory_id="x",
                source="ghsa",
                source_url="https://example.invalid/x",
                title="t",
                section="s",
                published=PUBLISHED,
                text="",
            )
