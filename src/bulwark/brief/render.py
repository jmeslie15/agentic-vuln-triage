"""Jinja2 to one static HTML file, with everything the page needs inside it.

**Self-contained is a requirement, not a convenience.** The page is read by
people who will save it, mail it, print it to PDF and paste it into a deck, and
every one of those breaks a stylesheet loaded over a network. So the CSS is
read off disk and inlined, the chart is SVG generated in Python, the fonts are
system stacks, and there is no script tag at all. Opened from a file:// URL
with the network off, it renders exactly as it does anywhere else.

**Autoescaping is on and the two exceptions are named in the template.** Almost
everything on this page is analyst prose, which was validated for content
before it reached the state — validated is not the same as safe to concatenate
into markup. Exactly two values carry ``| safe``: this package's own stylesheet
and the chart it generated, and :mod:`bulwark.brief.chart` escapes every string
it draws into that chart.
"""

from __future__ import annotations

from datetime import date, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from bulwark.agents.supervisor import _money
from bulwark.brief.chart import scatter
from bulwark.config import Settings, get_settings
from bulwark.observability.tracing import SpanKind, span

if TYPE_CHECKING:
    from bulwark.agents.state import TriageState
    from bulwark.brief.payload import BriefPayload
    from bulwark.observability.metrics import RunMetrics

#: Where the template and its stylesheet live, beside this module so that they
#: travel with the installed package rather than only with the checkout.
TEMPLATE_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"

TEMPLATE_NAME = "brief.html.j2"
STYLESHEET_NAME = "brief.css"

#: The browser tab and the saved filename. Deliberately not the headline: a
#: reader with six of these open needs to tell them apart by date.
TITLE = "Bulwark — what to patch this week"


def _hours(value: float) -> str:
    """Engineer-hours, with a precision the estimate can support.

    Twenty-two hours is a number somebody schedules against. Twenty-two point
    four is the same number pretending to have been measured.
    """
    return f"{value:.0f}" if value >= 10 else f"{value:.1f}"


def _plural(count: int, singular: str, plural: str = "") -> str:
    """Agree a noun with its count.

    "4 item(s)" in the largest type on the page tells a reader that a machine
    wrote it and nobody read it afterwards, which is a bad first impression for
    a document whose entire argument is that a person checked the reasoning.
    The Markdown brief keeps the parenthesised form because it is read by
    somebody debugging a run; this page is not.
    """
    if count == 1:
        return singular
    return plural or f"{singular}s"


def _duration(seconds: float) -> str:
    """A run's wall clock in units a reader thinks in."""
    if seconds < 90:
        return f"{seconds:.0f}s"
    minutes = seconds / 60
    if minutes < 90:
        return f"{minutes:.0f} min"
    return f"{minutes / 60:.1f} hr"


def _environment() -> Environment:
    """The template environment, autoescaping, with undefined names fatal.

    ``StrictUndefined`` on purpose. A payload field that gets renamed should
    fail the render loudly rather than print an empty string where a dollar
    figure was — a brief that silently loses a number is worse than one that
    does not exist, because somebody acts on it.
    """
    environment = Environment(
        loader=FileSystemLoader(TEMPLATE_DIR),
        autoescape=select_autoescape(default_for_string=True, default=True),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    # Shared with the Markdown brief rather than reimplemented, so the same
    # figure cannot be written two ways in two artefacts of one run.
    environment.filters["money"] = _money
    environment.filters["hours"] = _hours
    environment.filters["duration"] = _duration
    environment.filters["plural"] = _plural
    return environment


def render_brief_page(payload: BriefPayload, settings: Settings | None = None) -> str:
    """Render one payload to a complete HTML document.

    Args:
        payload: The run, in the page's contract.
        settings: Configuration. Only how many deprioritized items to name is
            read from it; every figure is already in the payload.

    Returns:
        The whole document, as a string. No file is written.
    """
    resolved = settings or get_settings()
    template = _environment().get_template(TEMPLATE_NAME)
    return template.render(
        payload=payload,
        title=TITLE,
        # Handed over as plain strings. The two that are markup are marked
        # safe in the template rather than here, so that the decision is
        # visible to whoever reads the thing being rendered.
        css=(STATIC_DIR / STYLESHEET_NAME).read_text(encoding="utf-8"),
        chart_svg=scatter(payload),
        deprioritized_shown=resolved.deprioritized_items_shown,
    )


def write_brief_page(
    payload: BriefPayload,
    settings: Settings | None = None,
) -> tuple[Path, Path]:
    """Render the page and write it as the current brief and a dated copy.

    Two files, same bytes. ``index.html`` is what a link points at, and
    ``archive/YYYY-MM-DD.html`` is what makes last week's recommendation
    readable beside the decision somebody made on it — a system that only ever
    shows its latest opinion cannot be held to an earlier one.

    Args:
        payload: The run, in the page's contract.
        settings: Configuration; supplies the output directory.

    Returns:
        The current page and the archived copy, in that order.
    """
    resolved = settings or get_settings()
    document = render_brief_page(payload, resolved)

    root = Path(resolved.brief_output_dir)
    archive = root / "archive"
    archive.mkdir(parents=True, exist_ok=True)

    current = root / "index.html"
    dated = archive / f"{payload.generated_at.date().isoformat()}.html"
    current.write_text(document, encoding="utf-8")
    dated.write_text(document, encoding="utf-8")
    return current, dated


def publish(
    state: TriageState,
    *,
    metrics: RunMetrics | None = None,
    settings: Settings | None = None,
    feed_snapshot_date: date | None = None,
    generated_at: datetime | None = None,
) -> tuple[Path, Path]:
    """Build the payload from a finished run and write the page.

    The one call a caller needs. Traced like every other code path in this
    system — an untraced path is a bug here too, even one that only formats.

    Args:
        state: A run that reached the brief node.
        metrics: What the run spent, for the colophon.
        settings: Configuration.
        feed_snapshot_date: How old the intelligence behind the run is.
        generated_at: Overridable for reproducible output.

    Returns:
        The current page and the archived copy.
    """
    from bulwark.brief.payload import build_payload

    with span("brief.page", kind=SpanKind.NODE) as node:
        payload = build_payload(
            state,
            metrics=metrics,
            settings=settings,
            feed_snapshot_date=feed_snapshot_date,
            generated_at=generated_at,
        )
        current, dated = write_brief_page(payload, settings)
        node.annotate(
            recommendations=len(payload.recommendations),
            deprioritized=len(payload.deprioritized),
            bytes=current.stat().st_size,
        )
        return current, dated
