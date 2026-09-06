"""Turning an advisory into retrievable pieces.

Advisory-aware, not a fixed window slid across the text. Three properties
matter more than chunk size, and each of them is a failure mode this module
exists to prevent.

**Every chunk carries its identifiers in its own text.** Not only in metadata —
in the string that gets embedded and lexically indexed. An analyst asking about
``CVE-2021-44228`` is asking about an identifier, and a chunk that mentions the
identifier nowhere in its text can only be found by whatever the surrounding
prose happens to say. This is the single failure that bites hardest, because it
looks fine in testing with prose questions and collapses the moment someone
pastes in a CVE number.

**Section boundaries are respected.** A mitigation split across two chunks
retrieves as two half-answers, and a model handed half a mitigation will
cheerfully complete it. Sections are the unit; only a section too long to embed
is split, and then on paragraph boundaries with overlap.

**Chunk identity is stable across re-ingestion.** ``chunk_id`` is derived from
the advisory, the section and the position within it — never from the text. Re-
ingesting an amended advisory therefore updates rows in place instead of
orphaning the old ones and inventing new identifiers, which matters because a
finding cites a ``chunk_id`` and a citation that stops resolving is worse than
no citation.

Nothing here interprets advisory text. It is untrusted input fetched from the
internet: this module moves it around and never acts on it.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Sequence
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, model_validator

from bulwark.config import Settings, get_settings
from bulwark.ingest.models import CVE_ID_PATTERN, Advisory
from bulwark.ingest.vendor_feeds import cve_ids_in

#: Markdown ATX headings, one to six hashes. GHSA descriptions use ``###`` for
#: their Impact/Patches/Workarounds structure; the ingest layer adds ``##``
#: headings around the parts that live outside the description.
_HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$", re.MULTILINE)

#: A blank line between paragraphs, which is where an oversized section is cut.
_PARAGRAPH_BREAK = re.compile(r"\n\s*\n")

#: Vendor advisory identifiers worth indexing lexically in their own right:
#: Red Hat errata, Cisco PSIRT advisories, GitHub advisories, Microsoft
#: bulletins. Red Hat's feed names no CVE at all, so for that vendor this is
#: the *only* identifier a chunk can be found by — see ``vendor_feeds``.
_VENDOR_ADVISORY_ID = re.compile(
    r"\b(?:RH[SBE]A-\d{4}:\d+|GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}"
    r"-[23456789cfghjmpqrvwx]{4}|cisco-sa-[a-zA-Z0-9\-]+|MS\d{2}-\d{3})\b"
)

#: Truncated to keep the identifier readable in a citation while staying far
#: past any plausible collision: 16 hex characters is 64 bits.
_CHUNK_ID_LENGTH = 16

#: Used when an advisory has no headings at all, so that every chunk has a
#: section name and callers never have to handle an empty one.
_DEFAULT_SECTION = "Advisory"


def subject_cve_ids_for(advisory_id: str, cve_ids: Sequence[str]) -> tuple[str, ...]:
    """Recover which CVEs a chunk is about, for a chunk stored without a subject.

    An advisory whose own identifier is a CVE is about that CVE and nothing
    else, whatever its prose goes on to name. That is exact rather than a
    guess, and it covers every NVD record — 426 of the 432 chunks in the
    committed eval snapshot. For a GHSA or vendor advisory, whose identifier is
    an errata number, the union is all that survived being stored, so it is
    what comes back: no weaker than the check this replaced, and replaced
    outright by the advisory's own list on the next re-seed.
    """
    if CVE_ID_PATTERN.match(advisory_id):
        return (advisory_id,)
    return tuple(cve_ids)


class Chunk(BaseModel):
    """One retrievable piece of one advisory, with its provenance attached.

    Provenance is not optional and is not separable. A chunk exists in order to
    be cited, so the fields that make it citable — ``source_url`` and
    ``chunk_id`` — are as required as the text itself. There is no constructor
    anywhere in this codebase that produces chunk text without them.
    """

    model_config = ConfigDict(frozen=True)

    #: Stable across re-ingestion of the same advisory. See the module
    #: docstring: derived from identity, never from content.
    chunk_id: str
    advisory_id: str
    #: Which feed this came from: ``ghsa``, ``cisco``, ``redhat``, ``microsoft``.
    source: str
    source_url: str
    title: str
    section: str
    published: datetime
    #: Every CVE identifier this chunk can be *found* by: the advisory's own,
    #: plus any named in the text. Union on purpose — a search for CVE-X should
    #: return the advisory that discusses it, whoever published it.
    cve_ids: tuple[str, ...] = ()
    #: The CVEs this chunk is *about*, which is a different question and the
    #: one a citation turns on. NVD's CVE-2021-45046 record opens by naming
    #: CVE-2021-44228, so that chunk is findable by both and about only one.
    #: Filled from the advisory's own identifiers; derived when a chunk was
    #: stored before this field existed. See :func:`subject_cve_ids_for`.
    subject_cve_ids: tuple[str, ...] = ()
    #: Vendor advisory identifiers named in this chunk — RHSA, GHSA, cisco-sa.
    advisory_ids: tuple[str, ...] = ()
    #: The embedded and indexed string, identifier header included.
    text: str = Field(min_length=1)

    @model_validator(mode="before")
    @classmethod
    def _derive_subject_when_absent(cls, data: object) -> object:
        """Fill ``subject_cve_ids`` for a chunk that was stored without one.

        Every corpus seeded before this field existed — including the committed
        eval snapshot, which is rebuilt deliberately and rarely — carries only
        the union. Deriving on load means those chunks get a subject without a
        re-seed, rather than getting an empty one, which would discard every
        citation made against them and look exactly like a broken guard.
        """
        if not isinstance(data, dict) or data.get("subject_cve_ids"):
            return data
        return data | {
            "subject_cve_ids": subject_cve_ids_for(
                str(data.get("advisory_id", "")),
                data.get("cve_ids") or (),
            )
        }

    @property
    def citation_label(self) -> str:
        """Short human-readable label for rendering this chunk as a citation."""
        identifier = self.cve_ids[0] if self.cve_ids else self.advisory_id
        return f"{identifier} — {self.section}"


def _stable_chunk_id(advisory_id: str, section: str, repeat: int, ordinal: int) -> str:
    """Derive a chunk identifier from identity rather than content.

    Deliberately excludes the text. An advisory that is amended upstream keeps
    the same chunk identifiers, so re-seeding updates rows in place and every
    citation issued before the amendment still resolves.

    ``repeat`` disambiguates sections that share a name, which is not
    hypothetical: a GHSA advisory carries its own ``### References`` heading and
    the ingest layer adds a ``## References`` section around the structured
    reference list, so one document has two. Keying on the name alone would
    give both the same identifier and silently drop one of them at insert time.
    Counting occurrences of the name — rather than using the section's absolute
    position — keeps identifiers stable when an amendment inserts some *other*
    section earlier in the document.
    """
    # NUL as the separator, so a section literally named "1" cannot collide
    # with an ordinal of 1 in a neighbouring section.
    parts = (advisory_id, section, str(repeat), str(ordinal))
    digest = hashlib.sha256("\x00".join(parts).encode())
    return f"{advisory_id}#{digest.hexdigest()[:_CHUNK_ID_LENGTH]}"


def split_sections(body: str) -> list[tuple[str, str]]:
    """Split an advisory body into ``(section name, section text)`` pairs.

    Text appearing before the first heading is kept under a default name rather
    than discarded — vendor feeds frequently have no headings at all, and
    dropping their only paragraph would empty the corpus of two sources.
    """
    headings = list(_HEADING.finditer(body))
    if not headings:
        stripped = body.strip()
        return [(_DEFAULT_SECTION, stripped)] if stripped else []

    sections: list[tuple[str, str]] = []

    preamble = body[: headings[0].start()].strip()
    if preamble:
        sections.append((_DEFAULT_SECTION, preamble))

    for index, match in enumerate(headings):
        end = headings[index + 1].start() if index + 1 < len(headings) else len(body)
        text = body[match.end() : end].strip()
        if text:
            sections.append((match.group(2).strip(), text))

    return sections


def _split_oversized(text: str, settings: Settings) -> list[str]:
    """Cut a section too long to embed, on paragraph boundaries, with overlap.

    Paragraphs rather than a character window: a cut mid-sentence produces a
    chunk that reads as a different claim from the one the vendor made. The
    overlap means a sentence spanning a boundary is retrievable from either
    side.
    """
    if len(text) <= settings.chunk_target_characters:
        return [text]

    paragraphs = [p.strip() for p in _PARAGRAPH_BREAK.split(text) if p.strip()]
    pieces: list[str] = []
    current = ""

    for paragraph in paragraphs:
        candidate = f"{current}\n\n{paragraph}" if current else paragraph
        if current and len(candidate) > settings.chunk_target_characters:
            pieces.append(current)
            # Carry the tail of the piece just closed into the next one.
            overlap = current[-settings.chunk_overlap_characters :]
            current = f"{overlap}\n\n{paragraph}" if overlap else paragraph
        else:
            current = candidate

    if current:
        pieces.append(current)

    # A single paragraph can still exceed the target on its own; the loop above
    # cannot split one. Cut it on the character window as a last resort, which
    # is the one place this module does something naive — and it is reached
    # only by prose that offers nothing better to cut on.
    final: list[str] = []
    for piece in pieces:
        if len(piece) <= settings.chunk_target_characters:
            final.append(piece)
            continue
        step = settings.chunk_target_characters - settings.chunk_overlap_characters
        final.extend(
            piece[start : start + settings.chunk_target_characters]
            for start in range(0, len(piece), step)
        )

    return [piece for piece in final if piece.strip()]


def _merge_undersized(pieces: list[tuple[str, str]], settings: Settings) -> list[tuple[str, str]]:
    """Fold sections shorter than the minimum into the section after them.

    A 30-character section — "None." under a Workarounds heading — retrieves
    noisily and cites nothing an analyst can use. Merged forward rather than
    dropped, because "the vendor published no workaround" is itself an answer
    somebody may need.
    """
    merged: list[tuple[str, str]] = []
    carried: tuple[str, str] | None = None

    for name, text in pieces:
        if carried is not None:
            name = f"{carried[0]} / {name}"
            text = f"{carried[1]}\n\n{text}"
            carried = None
        if len(text) < settings.chunk_min_characters:
            carried = (name, text)
            continue
        merged.append((name, text))

    if carried is not None:
        # Nothing followed it. Attach to the previous chunk if there is one,
        # rather than losing the text.
        if merged:
            last_name, last_text = merged[-1]
            merged[-1] = (last_name, f"{last_text}\n\n{carried[1]}")
        else:
            merged.append(carried)

    return merged


def _identifier_header(advisory: Advisory, cve_ids: tuple[str, ...], section: str) -> str:
    """The line every chunk starts with, carrying its identifiers into its text.

    This is the requirement the whole module is built around. Retrieval on
    identifiers fails without it, and it fails silently: prose questions keep
    working, so the gap only shows up when a real analyst pastes in a real CVE
    number.
    """
    identifiers = list(cve_ids) or [advisory.advisory_id]
    return f"[{advisory.source} · {' '.join(identifiers)} · {advisory.title} · {section}]"


def chunk_advisory(advisory: Advisory, settings: Settings | None = None) -> list[Chunk]:
    """Split one advisory into chunks, each carrying its own provenance.

    Args:
        advisory: The advisory to split.
        settings: Override the process settings, for tests.

    Returns:
        Chunks in document order. An advisory whose body is empty produces an
        empty list rather than a chunk with no text.
    """
    resolved = settings or get_settings()

    sections = _merge_undersized(split_sections(advisory.body), resolved)

    chunks: list[Chunk] = []
    seen_section_names: Counter[str] = Counter()
    for section_name, section_text in sections:
        repeat = seen_section_names[section_name]
        seen_section_names[section_name] += 1
        for ordinal, piece in enumerate(_split_oversized(section_text, resolved)):
            # Identifiers are taken from this piece as well as from the
            # advisory, so a chunk naming a CVE its parent advisory does not
            # list is still findable by it. Findable, not answerable: the
            # subject stays the advisory's own list, because being named in a
            # paragraph is not the same as being its topic.
            cve_ids = tuple(sorted(set(advisory.cve_ids) | set(cve_ids_in(piece))))
            advisory_ids = tuple(
                sorted(
                    {advisory.advisory_id}
                    | set(_VENDOR_ADVISORY_ID.findall(f"{advisory.title}\n{piece}"))
                )
            )
            header = _identifier_header(advisory, cve_ids, section_name)

            chunks.append(
                Chunk(
                    chunk_id=_stable_chunk_id(advisory.advisory_id, section_name, repeat, ordinal),
                    advisory_id=advisory.advisory_id,
                    source=advisory.source,
                    source_url=advisory.url,
                    title=advisory.title,
                    section=section_name,
                    published=advisory.published,
                    cve_ids=cve_ids,
                    subject_cve_ids=tuple(advisory.cve_ids),
                    advisory_ids=advisory_ids,
                    text=f"{header}\n{piece}",
                )
            )

    return chunks


def chunk_advisories(
    advisories: list[Advisory],
    settings: Settings | None = None,
) -> list[Chunk]:
    """Chunk a whole corpus, preserving advisory order."""
    resolved = settings or get_settings()
    return [chunk for advisory in advisories for chunk in chunk_advisory(advisory, resolved)]
