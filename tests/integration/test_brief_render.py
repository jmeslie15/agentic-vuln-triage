"""The executive brief page, rendered from a fixture payload.

Hermetic and fast: no graph, no database, no model. The page is a pure
function of :class:`~bulwark.brief.payload.BriefPayload`, and that is the whole
reason the payload exists — a schema change should break CI here rather than
break the demo in front of somebody.

The tests worth reading first are
:func:`test_no_cve_identifier_appears_above_the_fold` and
:func:`test_no_traffic_light_colour_appears_anywhere`. Both are acceptance
criteria of this milestone stated as assertions, and both guard decisions that
are easy to undo by accident later: the first is why the verbatim request sits
in the colophon rather than under the headline, and the second is why the one
accent on this page is a blue.
"""

from __future__ import annotations

import colorsys
import re
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from bulwark.brief.payload import BriefPayload, Citation, Deprioritized, Recommendation
from bulwark.brief.render import render_brief_page, write_brief_page
from bulwark.config import Settings

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")
HEX_COLOUR = re.compile(r"#([0-9a-fA-F]{6})\b")

#: Below this much chroma a colour is a tint, not a signal. The page's paper
#: and hairlines are warm — around 0.04 and 0.09 — and a real severity palette
#: is nowhere near: #d0021b, #f5a623 and #7ed321 all sit above 0.80.
CHROMA_FLOOR = 0.15

#: Red, amber and green, in degrees. The bands a severity palette lives in.
TRAFFIC_LIGHT_HUES = ((0, 70), (70, 160), (340, 360))


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    """Settings writing to a throwaway output directory.

    Deliberately overriding the integration suite's Postgres-backed ``settings``
    fixture: this test renders a page and never opens a connection, and taking
    the database fixture would make a formatting test skip when Docker is down.
    """
    return Settings(brief_output_dir=tmp_path / "brief")


@pytest.fixture
def payload() -> BriefPayload:
    """A run with everything the page has to handle in it.

    Three recommendations, one of them unscheduled and one with no business
    framing; two deprioritized items; a gap; and a request that names a CVE, so
    that the above-the-fold rule is tested against the case most likely to
    break it.
    """
    return BriefPayload(
        generated_at=datetime(2026, 9, 6, 7, 30, tzinfo=UTC),
        feed_snapshot_date=date(2026, 9, 4),
        headline_loss_avoided_usd=341_800.0,
        headline_effort_hours=22.5,
        recommendations=[
            Recommendation(
                rank=1,
                headline="Card payment processing",
                cve_ids=["CVE-2025-20333"],
                affected_assets=["edge-fw-01", "edge-fw-02"],
                owner_team="network-engineering",
                consequence="Customer checkout goes offline and card payments stop clearing.",
                annual_loss_avoided_usd=214_000.0,
                effort_hours=6.0,
                maintenance_window="weekly",
                evidence_confidence="high",
                citations=[
                    Citation(chunk_id="cisco-sa-0001#2", source_url="https://example.test/a"),
                    Citation(chunk_id="cisco-sa-0001#3", source_url="https://example.test/b"),
                    Citation(chunk_id="nvd-2025-20333#1", source_url="https://example.test/c"),
                ],
            ),
            Recommendation(
                rank=2,
                headline="Card payment processing",
                cve_ids=["CVE-2025-11001"],
                affected_assets=["db-primary-01"],
                owner_team="platform",
                consequence="Customer records could be read by anyone who reaches the host.",
                annual_loss_avoided_usd=98_400.0,
                effort_hours=9.5,
                maintenance_window="monthly",
                evidence_confidence="medium",
                citations=[
                    Citation(chunk_id="rhsa-2025-4412#1", source_url="https://example.test/d")
                ],
            ),
            Recommendation(
                rank=3,
                headline="build-agent-04, build-agent-05",
                cve_ids=["CVE-2025-30012"],
                affected_assets=["build-agent-04", "build-agent-05"],
                owner_team="developer-tooling",
                consequence="",
                annual_loss_avoided_usd=29_400.0,
                effort_hours=7.0,
                maintenance_window="no recurring window — one has to be negotiated",
                evidence_confidence="low",
                citations=[],
                unscheduled=True,
            ),
        ],
        deprioritized=[
            Deprioritized(
                cve_ids=["CVE-2024-99001"],
                cvss=9.8,
                reason=(
                    "it sits on an isolated network, so reaching it needs physical access "
                    "or removable media"
                ),
                effort_hours=4.0,
                annual_loss_avoided_usd=1_200.0,
            ),
            Deprioritized(
                cve_ids=["CVE-2024-99002"],
                cvss=8.1,
                reason="it is not reachable from outside, so an attacker needs a foothold first",
                effort_hours=3.5,
                annual_loss_avoided_usd=4_800.0,
            ),
        ],
        gaps=[
            "Two hosts carry no attributed revenue figure, so nothing was costed for them.",
            # Appended by `build_payload` on a real run; carried here so the
            # fixture is shaped like something the builder would produce.
            "3 further item(s) were identified and ranked, but this run produced no cited "
            "evidence for them, so no claim is made about them beyond their scoring "
            "factors: CVE-2025-40001, CVE-2025-40002, CVE-2025-40003. They have not been "
            "shown to be low risk; this run did not evidence them, which is a fact about "
            "the run and not about the vulnerabilities.",
        ],
        run_cost_usd=0.0,
        run_duration_seconds=4901.0,
        model_id="qwen/qwen2.5-vl-7b",
        pairs_identified=1817,
        # Two vulnerabilities, split into three units of work across three
        # teams — the shape a real run produces and the fixture originally did
        # not, which is how the page came to contradict the Markdown brief.
        evidenced_count=2,
        unevidenced_count=3,
        request="What should we patch this week, especially CVE-2025-20333?",
    )


@pytest.fixture
def page(payload: BriefPayload, settings: Settings) -> str:
    return render_brief_page(payload, settings)


def _above_the_fold(page: str) -> str:
    """Everything a reader meets before the ranked cards.

    The headline, the coverage sentence and the chart. This is the region the
    copy rule governs, and partitioning on the section id rather than on a byte
    count is what keeps the rule meaningful when the page grows.
    """
    opening, marker, _ = page.partition('<section id="recommendations">')
    assert marker, "the page should have a recommendations section"
    return opening


def _flat(page: str) -> str:
    """The document with its markup whitespace collapsed.

    Sentences in the template wrap across source lines to keep it readable, so
    an assertion about a sentence has to be made against the text a reader
    sees rather than against the bytes.
    """
    return re.sub(r"\s+", " ", page)


def _chroma_and_hue(hex_colour: str) -> tuple[float, float]:
    """How saturated a colour is, and where on the wheel it sits."""
    red, green, blue = (int(hex_colour[i : i + 2], 16) / 255 for i in (0, 2, 4))
    hue, _, _ = colorsys.rgb_to_hsv(red, green, blue)
    return max(red, green, blue) - min(red, green, blue), hue * 360


# ---------------------------------------------------------------------------
# the milestone's stated test
# ---------------------------------------------------------------------------


def test_the_headline_carries_both_figures(page, payload):
    """The one sentence somebody who reads nothing else still acts on."""
    headline = page[page.index('class="headline"') : page.index("</h1>")]
    assert "$342K" in headline, headline
    assert "22 engineer-hours" in headline, headline
    assert not CVE_PATTERN.search(headline)


def test_the_headline_counts_evidenced_items_and_not_cards(page, payload):
    """The page and the Markdown brief must count the same things.

    A run whose two vulnerabilities split across three teams produces three
    cards. Headlining "these 3 items" beside the brief's "2 item(s)", over an
    identical dollar figure, is two artefacts of one run disagreeing about what
    they counted — and the reader has no way to tell which is right.
    """
    headline = _flat(page[page.index('class="headline"') : page.index("</h1>")])
    assert payload.evidenced_count < len(payload.recommendations), "fixture must exercise a split"
    assert f"these {payload.evidenced_count} items this week" in headline

    standfirst = _flat(_above_the_fold(page))
    assert f"splits into {len(payload.recommendations)} pieces across" in standfirst
    assert f"{payload.owning_teams} teams" in standfirst


def test_every_recommendation_is_carded(page, payload):
    assert page.count('class="card"') == len(payload.recommendations)
    for item in payload.recommendations:
        assert item.headline in page
        assert item.owner_team in page


def test_the_deprioritized_section_names_items_and_reasons(page, payload):
    section = page[page.index('<section id="not-doing">') : page.index('<section id="gaps">')]
    for item in payload.deprioritized:
        assert item.cve_ids[0] in section
        assert item.reason in section
    assert "CVSS 9.8" in section


# ---------------------------------------------------------------------------
# acceptance criteria
# ---------------------------------------------------------------------------


def test_no_cve_identifier_appears_above_the_fold(page):
    """The copy rule, verbatim.

    "CVE-2025-20333" is precise and meaningless to the reader this page is
    written for. The fixture asks a question that names one, which is the case
    that would break this if the verbatim request were printed under the
    headline instead of in the colophon.
    """
    found = CVE_PATTERN.search(_above_the_fold(page))
    assert found is None, f"a CVE identifier appears above the fold: {found and found.group(0)}"


def test_the_page_is_self_contained(page):
    """One file, no network, no script.

    Checked structurally rather than by fetching anything: a stylesheet link, a
    script tag or an image would each be a resource the page cannot render
    without. Citation anchors are links a reader may follow, not resources the
    page loads, and they are the one permitted outbound reference.
    """
    assert "<script" not in page.lower()
    assert "<link" not in page.lower()
    assert "<img" not in page.lower()
    assert "@import" not in page
    assert "<style>" in page and ":root" in page
    for match in re.finditer(r'\b(?:src|url)\s*=?\s*\(?["\']?(https?://[^"\')\s]+)', page):
        pytest.fail(f"the page loads an external resource: {match.group(1)}")


def test_the_chart_is_inline_svg_with_direct_labels_and_an_axis_note(page, payload):
    chart = page[page.index("<svg") : page.index("</svg>")]
    assert 'class="point"' in chart
    assert chart.count('class="point"') == len(payload.recommendations)
    for item in payload.recommendations:
        # Labelled where it sits, rather than keyed to a legend the reader has
        # to look up — the page may be read as a screenshot.
        assert item.headline.split(",")[0][:20] in chart
    assert "Further up removes more risk" in chart
    assert not CVE_PATTERN.search(chart)


def test_deprioritized_items_are_plotted_muted_on_the_same_axes(page, payload):
    chart = page[page.index("<svg") : page.index("</svg>")]
    assert chart.count('class="point-muted"') == len(payload.deprioritized)
    assert "high-severity items, assessed and not scheduled" in chart


def test_no_traffic_light_colour_appears_anywhere(page):
    """No red, amber or green severity coding, anywhere on the page.

    Severity colour-coding would contradict the argument the page is making —
    that severity is not the ranking — so it is excluded by measurement rather
    than by inspection. Warm tints pass because they carry almost no chroma;
    an actual severity palette does not come close.
    """
    for match in HEX_COLOUR.finditer(page):
        chroma, hue = _chroma_and_hue(match.group(1))
        if chroma < CHROMA_FLOOR:
            continue
        for low, high in TRAFFIC_LIGHT_HUES:
            assert not low <= hue < high, (
                f"#{match.group(1)} is a traffic-light colour (hue {hue:.0f}, chroma {chroma:.2f})"
            )


def test_the_quality_floor_is_in_the_stylesheet(page):
    """Print, reduced motion, visible focus and a phone layout.

    Unannounced in the milestone and expected anyway. Asserted on the rendered
    document rather than on the stylesheet file, because the page has to carry
    them — a stylesheet that was not inlined would satisfy the file and fail
    the reader.
    """
    assert "@media print" in page
    assert "prefers-reduced-motion" in page
    assert ":focus-visible" in page
    assert "@media (max-width" in page
    assert 'name="viewport"' in page


def test_nothing_in_the_brief_package_can_reach_a_model():
    """The acceptance criterion "no LLM call anywhere in brief/", as a test.

    Structural, because the honest version of this claim is about what the
    package is able to do rather than about what one render happened to do.
    """
    package = Path(__file__).resolve().parents[2] / "src" / "bulwark" / "brief"
    forbidden = ("langchain", "openai", "ChatBackend", "agents.backend", "llm_base_url")
    for module in sorted(package.rglob("*.py")):
        source = module.read_text(encoding="utf-8")
        for name in forbidden:
            assert name not in source, f"{module.name} reaches for a model: {name}"


# ---------------------------------------------------------------------------
# the run's own record
# ---------------------------------------------------------------------------


def test_the_colophon_states_provenance(page, payload):
    colophon = page[page.index('class="colophon"') :]
    assert payload.model_id in colophon
    assert payload.feed_snapshot_date.isoformat() in colophon
    assert "82 min" in colophon
    assert payload.request in colophon
    assert "ordering heuristic, not an actuarial estimate" in _flat(colophon)


def test_a_run_with_no_evidence_says_so_rather_than_rendering_an_empty_week(payload, settings):
    """An empty ranking must never read as a clean estate.

    The most dangerous output this system can produce is a smaller-looking
    result, and a page that rendered a headline of $0 for 0 hours would be
    exactly that.
    """
    empty = payload.model_copy(update={"recommendations": [], "deprioritized": []})
    page = render_brief_page(empty, settings)

    assert "No work is ranked in this run, so no priority is offered" in _flat(page)
    assert "nothing has been shown to be low risk" in _flat(page)
    # It must not claim to know which of the two causes applied.
    assert "citation checking" not in page
    assert "<svg" not in page
    assert str(payload.pairs_identified) in page


def test_a_missing_feed_snapshot_is_stated_not_filled_in(payload, settings):
    page = render_brief_page(payload.model_copy(update={"feed_snapshot_date": None}), settings)
    assert "not recorded" in page


def test_writing_the_page_leaves_a_current_copy_and_a_dated_one(payload, settings):
    current, archived = write_brief_page(payload, settings)

    assert current == Path(settings.brief_output_dir) / "index.html"
    assert archived == Path(settings.brief_output_dir) / "archive" / "2026-09-06.html"
    assert current.read_text(encoding="utf-8") == archived.read_text(encoding="utf-8")
    assert current.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")


def test_a_renamed_payload_field_breaks_the_render_rather_than_the_page(payload, settings):
    """Undefined names are fatal, so a schema change fails CI loudly.

    A template that printed an empty string where a dollar figure was would
    produce a page somebody still acts on, which is the worse failure by a long
    way.
    """
    from jinja2 import UndefinedError

    from bulwark.brief.render import _environment

    template = _environment().from_string("{{ payload.headline_loss_avoided_gbp }}")
    with pytest.raises(UndefinedError):
        template.render(payload=payload)


# ---------------------------------------------------------------------------
# defects the first live run found, and the fixture did not
# ---------------------------------------------------------------------------


def test_chart_labels_are_unique_even_when_two_items_share_a_name(page, payload):
    """Six points labelled "card payment processing" is not direct labelling.

    A real run produced exactly that: one service, six owning teams, and the
    analyst framing every share of it identically. The rank is what tells the
    points apart, and it is also how a reader finds the matching card.
    """
    chart = page[page.index("<svg") : page.index("</svg>")]
    labels = re.findall(r'<text class="label"[^>]*>([^<]+)</text>', chart)

    assert len(labels) == len(payload.recommendations)
    assert len(set(labels)) == len(labels), f"two chart points share a label: {labels}"
    for item in payload.recommendations:
        assert any(label.startswith(f"{item.rank}.") for label in labels)


def test_the_deprioritized_section_states_a_reason_and_not_a_dollar_figure(page):
    """A CVSS 10.0 beside "$0" reads as missing data, not as a judgement.

    The figure is right — an unreachable host with no attributed revenue —
    and it is the wrong thing to put in this section, whose job is the reason.
    The quantitative comparison is on the chart, where these items are plotted
    against the same axes as the work above them.
    """
    section = page[page.index('<section id="not-doing">') : page.index('<section id="gaps">')]
    assert "$0" not in section
    assert "Fixing it would remove" not in section
    assert "Not scheduled." in section


def test_items_that_could_not_be_evidenced_are_counted_and_named(page, payload):
    """The estate must never read as smaller on this page than in the brief.

    The count goes above the fold, where a reader who stops at the headline
    still learns the ranking is not the whole story; the identifiers go in the
    gaps, because no CVE identifier is allowed in the first screen.
    """
    above = _flat(_above_the_fold(page))
    assert f"A further {payload.unevidenced_count} items were identified and ranked" in above
    assert "not been shown to be low risk" in above

    gaps = page[page.index('<section id="gaps">') : page.index('class="colophon"')]
    assert "this run did not evidence them" in _flat(gaps)


def test_neither_half_of_the_page_claims_the_corpus_is_silent(page):
    """What the page knows is what this run produced, and nothing beyond it.

    The old copy said the unevidenced items "carry no advisory text in this
    corpus" and that "the corpus simply does not describe them". The
    researcher reads the chunks retrieval hands it, never the corpus, so
    neither sentence was the page's to write — and M6c showed both were false
    of CVE-2024-20353 and CVE-2025-20362, whose NVD records were in the
    snapshot all along while the page said the corpus did not describe them.
    """
    flat = _flat(page)
    assert "no advisory text in this corpus" not in flat
    assert "the corpus simply does not describe" not in flat


def test_the_builder_derives_the_unevidenced_gap_from_the_run():
    """`build_payload` must add the naming sentence, not just trust a fixture.

    The count and the identifiers come from the same place — the researched
    items the run could not evidence — so a page that reports one without the
    other is reporting a run that did not happen.
    """
    from bulwark.agents.supervisor import _unevidenced_statement
    from bulwark.brief.payload import _gaps, _unevidenced

    state = {
        "gaps": ["The planner could not place one item.", "The planner could not place one item."],
        "researched": [
            {"cve_id": "CVE-2025-40001", "unevidenced": True},
            {"cve_id": "CVE-2025-40002", "unevidenced": False},
            {"cve_id": "CVE-2025-40003", "unevidenced": True},
        ],
    }

    assert [item["cve_id"] for item in _unevidenced(state)] == [
        "CVE-2025-40001",
        "CVE-2025-40003",
    ]

    gaps = _gaps(state)
    # De-duplicated, and the derived sentence appended after what the run said.
    assert gaps[:1] == ["The planner could not place one item."]
    assert "CVE-2025-40001, CVE-2025-40003" in gaps[-1]
    assert "CVE-2025-40002" not in gaps[-1]
    # The supervisor's sentence, not a reworded copy of it. Two artefacts of
    # one run may not make two differently-worded claims about the same items.
    assert gaps[-1] == _unevidenced_statement(state)


# ---------------------------------------------------------------------------
# the page against the brief, on one real run
# ---------------------------------------------------------------------------
#
# Everything above renders a fixture, which is what keeps the render tests fast
# and hermetic. This one runs the graph — real Postgres, scripted model — and
# asserts the two artefacts of that single run agree. It is here because the
# fixture tests cannot see the failure that matters: a payload built by hand
# agrees with itself by construction, and the disagreements this project has
# actually shipped were all between two things that were each self-consistent.


def _assert_the_two_artefacts_agree_about_unevidenced_items(state, settings) -> str | None:
    """Render both artefacts of one run and hold them to the same claim.

    The sentence is the thing being checked, not the figures: a page that
    names three items the brief never mentions, or that says of them something
    the brief does not, reports a run that did not happen. Returns the
    statement so a caller can go on to assert what is in it.
    """
    from bulwark.agents.supervisor import _render_brief, _unevidenced_statement
    from bulwark.brief.payload import build_payload

    payload = build_payload(state, settings=settings)
    markdown = _render_brief(state, settings)
    page = _flat(render_brief_page(payload, settings))

    # Neither artefact may say what the corpus holds. The researcher reads the
    # chunks retrieval handed it; what the corpus contains is not something
    # this run measured, and in M6c the claim was false as well as unfounded.
    for artefact, name in ((markdown, "brief"), (page, "page")):
        assert "no advisory text in this corpus" not in artefact, name
        assert "the corpus simply does not describe" not in artefact, name

    statement = _unevidenced_statement(state)
    if statement is None:
        assert "produced no cited evidence" not in markdown
        assert "produced no cited evidence" not in page
        return None

    # Verbatim in both, because it is one function's output in both.
    assert statement in markdown
    assert statement in page

    above = _flat(_above_the_fold(page))
    if payload.recommendations:
        # The page's count-only summary of the same claim, in the form the
        # no-identifiers rule allows above the fold.
        assert "produced no cited evidence" in above
        assert "not been shown to be low risk" in above
    else:
        # A page with no ranking at all makes the stronger version of the
        # claim in its headline instead, and must still make it.
        assert "nothing has been shown to be low risk" in above
    return statement


def test_the_page_and_the_markdown_brief_agree_about_the_same_run(evidenced_deps):
    """One run, two artefacts, no contradiction between them.

    The headline dollars, the hours and the count of items must be the same in
    both. M6 shipped a brief whose opening said $1.6M and whose table below it
    summed to $6.3M; the first live render of this page headlined six items
    where the brief said two. Both were a second implementation of a figure
    that already existed, and neither was wrong on its own terms.
    """
    from bulwark.agents.graph import TriageGraph
    from bulwark.agents.supervisor import _money, _render_brief
    from bulwark.brief.payload import build_payload

    settings = evidenced_deps.settings
    state, metrics = TriageGraph(evidenced_deps).run("What should we patch this week?")

    markdown = _render_brief(state, settings)
    payload = build_payload(state, metrics=metrics, settings=settings)

    if not payload.recommendations:
        pytest.skip("this run produced no ranked work, so there is nothing to cross-check")

    # The dollar figure and the hours, formatted by the same functions.
    assert _money(payload.headline_loss_avoided_usd) in markdown
    assert f"Doing this week's {payload.evidenced_count} item(s)" in markdown
    assert f"{payload.headline_effort_hours:.0f} engineer-hours" in markdown

    # And the page says the same three things.
    page = _flat(render_brief_page(payload, settings))
    assert _money(payload.headline_loss_avoided_usd) in page
    assert f"{payload.evidenced_count} {'item' if payload.evidenced_count == 1 else 'items'}" in (
        page
    )

    # And the items each artefact names as deliberately left out are the same
    # items — the section that leaked hosts in M6, checked from both ends.
    for entry in payload.deprioritized[: settings.deprioritized_items_shown]:
        assert entry.cve_ids[0] in page
        assert entry.cve_ids[0] in markdown

    # And neither artefact invents a sentence about items it could not
    # evidence when there are none: every item in this run carries a citation.
    assert _assert_the_two_artefacts_agree_about_unevidenced_items(state, settings) is None


def test_both_artefacts_point_at_set_aside_evidence_rather_than_implying_absence(
    partly_neighbour_reporting_deps,
):
    """An item whose evidence was set aside is not an item nothing came back for.

    This is the second route into the sentence, opened by `70f8f8e`: the
    research node files only findings about the item's own CVE and sets the
    rest aside, so an item can come back unevidenced with real published
    evidence about the vulnerability next door sitting beside it in the gaps.
    Saying "no cited evidence came out of this run for them" and stopping
    there reads as absence for exactly the item the run has most in hand —
    and the copy before this said the corpus did not describe it, two lines
    above a gap quoting its neighbour's advisory.

    The run is the shape M6c actually read: four items citing their own
    advisories and one that came back about its neighbour, so the brief has a
    ranking in it and the page renders its above-the-fold summary.
    """
    from bulwark.agents.graph import TriageGraph

    settings = partly_neighbour_reporting_deps.settings
    state, _ = TriageGraph(partly_neighbour_reporting_deps).run("What should we patch this week?")

    evidenced = [item for item in state["researched"] if not item["unevidenced"]]
    set_aside = [item for item in state["researched"] if item.get("set_aside_cve_ids")]
    assert evidenced, "the other items should have cited their own advisories"
    assert set_aside, "one item's findings should have been set aside"

    statement = _assert_the_two_artefacts_agree_about_unevidenced_items(state, settings)
    assert statement is not None
    assert "was set aside for being about a different vulnerability" in statement
    for item in set_aside:
        assert f"{item['cve_id']} returned evidence about" in statement
        for other in item["set_aside_cve_ids"]:
            assert other in statement


def test_a_run_that_evidenced_nothing_still_names_the_items_in_both_artefacts(
    neighbour_reporting_deps,
):
    """The branch the brief used to skip entirely.

    Every item in this run comes back unevidenced, so the brief takes its
    no-priority path — which named none of them, while the page's gaps named
    all of them. Two artefacts of one run disagreeing about which
    vulnerabilities it had looked at, in the run where that is hardest to
    notice because there is no ranking to read either one against.
    """
    from bulwark.agents.graph import TriageGraph

    state, _ = TriageGraph(neighbour_reporting_deps).run("What should we patch this week?")

    assert state["researched"], "the head should have been researched"
    assert all(item["unevidenced"] for item in state["researched"])
    statement = _assert_the_two_artefacts_agree_about_unevidenced_items(
        state, neighbour_reporting_deps.settings
    )
    assert statement is not None
    for item in state["researched"]:
        assert item["cve_id"] in statement
