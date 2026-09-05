"""The tradeoff chart, generated as inline SVG in Python.

One scatter: engineer-hours across, expected annual loss removed up. The
top-left corner is the week's obvious work — a lot of risk removed for very
little time — and the whole reason this sits immediately under the headline is
that a reader who does not work in security gets that from a position in about
two seconds and would not get it from a table at all.

**No charting library, and no JavaScript.** The page has to be one file that
renders with no network, survives being printed to PDF, and still says the same
thing when somebody screenshots it into a slide deck. Every one of those rules
out a runtime chart. It also rules out tooltips and legends, which is why the
points are labelled where they sit.

**The deprioritized items are plotted on the same axes, in a muted treatment.**
That is the argument of this project drawn rather than asserted: items scoring
high or critical on published severity sitting low on the value axis, next to
lower-severity work worth doing first. A caption saying "severity is not the
ranking" asks to be believed; two populations on one pair of axes can be
checked.

**No CVE identifier appears anywhere in here.** The chart is above the fold and
the copy rule for that region is absolute — the recommendations are labelled by
the systems they affect, and the deprioritized cluster is annotated as a group.
"""

from __future__ import annotations

import html
import math
from typing import TYPE_CHECKING

from bulwark.agents.supervisor import _money

if TYPE_CHECKING:
    from bulwark.brief.payload import BriefPayload

# --------------------------------------------------------------------------
# Geometry. Named rather than inlined, but deliberately not configuration:
# these are the proportions of one drawing, not tunables of the system's
# behaviour, and a maintenance window in `config.py` next to an SVG margin
# would make that file harder to read for no gain.
# --------------------------------------------------------------------------

#: The viewBox. Scaled to the column by CSS; these are ratios, not pixels.
WIDTH = 760.0
HEIGHT = 464.0

#: Room for the money labels on the left, four stacked rows of annotation
#: underneath, and enough on the right that a label placed beside a point does
#: not run off the edge.
MARGIN_LEFT = 96.0
MARGIN_RIGHT = 32.0
MARGIN_TOP = 28.0
MARGIN_BOTTOM = 100.0

PLOT_WIDTH = WIDTH - MARGIN_LEFT - MARGIN_RIGHT
PLOT_HEIGHT = HEIGHT - MARGIN_TOP - MARGIN_BOTTOM

#: Roughly how many intervals to divide an axis into. Approximate on purpose:
#: the step is rounded to a number a person would have chosen first, and the
#: axis then takes however many of those it needs. Fixing the count instead
#: produces axes labelled $62K, $125K, $188K — arithmetically correct, and the
#: sort of thing a reader has to stop and decode.
TARGET_INTERVALS = 4

#: Point radii. The recommended work is the subject of the drawing and the
#: deprioritized set is the context it is read against, so the difference is
#: size and weight rather than colour — severity colour-coding would fight the
#: argument that severity is not the ranking.
POINT_RADIUS = 7.0
MUTED_RADIUS = 4.0

#: A label this far right of the plot is placed to the left of its point
#: instead, so it cannot run past the edge.
LABEL_FLIP_FRACTION = 0.58

#: Horizontal gap between a point and its label, and the minimum vertical gap
#: between two captions before the higher one is nudged out of the way.
LABEL_OFFSET = 13.0
LABEL_MIN_GAP = 17.0

#: How far above its point a label's baseline sits. Above rather than centred
#: on it, because the crowded case puts several points on nearly the same row —
#: five items worth $5K to $57K beside one worth $1.8M — and a label centred on
#: its own point is then drawn straight through its neighbours.
LABEL_RISE = 6.0

#: The rows stacked below the plot: tick labels, the bracket under the
#: deprioritized span, that bracket's caption, and the axis title.
ROW_BRACKET = 6.0
ROW_TICKS = 22.0
ROW_CLUSTER_CAPTION = 42.0
ROW_AXIS_TITLE = 68.0

#: How far the bracket turns up at each end, toward the points it gathers.
BRACKET_TICK = 4.0

#: Labels are the systems affected, and some estates name those at length.
#: Truncated for the drawing only; the card below carries the full text.
LABEL_MAX_CHARS = 34

#: A caption waiting to be placed: where it wants to sit, how it is anchored,
#: what it says, and which class draws it.
Label = tuple[float, float, str, str, str]


def _items(count: int) -> str:
    """Agree the word "item" with its count.

    "1 item(s)" is the sort of thing that tells a reader a machine wrote the
    page and nobody read it afterwards.
    """
    return "item" if count == 1 else "items"


def _are(count: int) -> str:
    """Agree the verb with its count, for the accessible description."""
    return "is" if count == 1 else "are"


def _nice_step(value: float) -> float:
    """Round an interval up to a number a person would have chosen.

    Axes ending at 41.7 hours or $383,912 read as machine output. Ending at 50
    and $400K reads as a scale, and the point of the drawing is that somebody
    can glance at it.
    """
    if value <= 0:
        return 1.0
    magnitude = 10.0 ** math.floor(math.log10(value))
    for step in (1.0, 2.0, 2.5, 5.0):
        if value <= step * magnitude:
            return step * magnitude
    return 10.0 * magnitude


def _axis(maximum: float) -> tuple[float, float, int]:
    """The ceiling, the gridline step, and how many gridlines an axis needs.

    The step is chosen first and the ceiling follows from it, which is what
    keeps every label round. Deriving it the other way round — a nice ceiling
    cut into a fixed number of pieces — is how an axis ends up reading $62K.
    """
    if maximum <= 0:
        return 1.0, 1.0, 1
    step = _nice_step(maximum / TARGET_INTERVALS)
    intervals = max(1, math.ceil(maximum / step))
    return step * intervals, step, intervals


def _escape(text: str) -> str:
    """Escape text bound for an SVG text node.

    The labels are analyst prose. It was validated for content before it
    reached the state, which is not the same as being safe to concatenate into
    markup, and this is the only place in the package that builds markup by
    hand.
    """
    return html.escape(text, quote=True)


def _truncate(text: str) -> str:
    """Shorten a label to fit beside its point, on a word boundary if it can."""
    if len(text) <= LABEL_MAX_CHARS:
        return text
    clipped = text[: LABEL_MAX_CHARS - 1].rstrip()
    if " " in clipped:
        clipped = clipped[: clipped.rindex(" ")]
    return f"{clipped}…"


def _scale_x(value: float, x_max: float) -> float:
    """Engineer-hours to a horizontal position."""
    return MARGIN_LEFT + (value / x_max) * PLOT_WIDTH


def _scale_y(value: float, y_max: float) -> float:
    """Dollars to a vertical position, zero-anchored at the bottom.

    Anchored at zero rather than fitted to the data, and that is load-bearing:
    "upper-left is the obvious work" is only true if the vertical axis starts
    at nothing. An axis cropped to the range of the points would make two items
    worth $310K and $340K look like an order of magnitude apart.
    """
    return MARGIN_TOP + PLOT_HEIGHT - (value / y_max) * PLOT_HEIGHT


def _resolve_collisions(labels: list[Label]) -> list[Label]:
    """Push overlapping captions apart, working upward from the lowest.

    Two items with similar value and similar effort are a real and common
    outcome — they are what "these two are equivalent, do either" looks like —
    and two captions drawn on top of each other turn that into a smudge.

    Upward rather than downward, because the crowding is always at the bottom:
    the low-value end of the chart is where the deprioritized band sits and
    where the last recommendations land beside it. Pushing captions down drives
    them into that band and eventually into the axis, and there is nothing
    below it to move into. Above, there is empty plot.
    """
    ordered = sorted(labels, key=lambda entry: entry[1], reverse=True)
    ceiling = MARGIN_TOP + 8.0
    placed: list[Label] = []
    for x, y, anchor, body, css_class in ordered:
        wanted = min(y, MARGIN_TOP + PLOT_HEIGHT - 2.0)
        if placed and placed[-1][1] - wanted < LABEL_MIN_GAP:
            wanted = placed[-1][1] - LABEL_MIN_GAP
        placed.append((x, max(wanted, ceiling), anchor, body, css_class))
    return placed


def scatter(payload: BriefPayload) -> str:
    """Draw the tradeoff chart for one payload.

    Args:
        payload: The rendered run. Both populations are read from it; nothing
            is recomputed here.

    Returns:
        An SVG element as a string, or an empty string when there is nothing to
        plot. An empty chart is not drawn as empty axes — a drawing of nothing
        invites the reader to conclude there is nothing, and the page says so
        in words instead.
    """
    # Labelled with the rank as well as the name, and that is not decoration.
    # The first live run put six items on this chart that the analyst had
    # framed identically — one shared service owned by six teams — so six
    # points carried the label "card payment processing" and none of them
    # could be told from another. The rank is the one short thing that is
    # unique to a point, and it is also how the reader finds the card below,
    # which is numbered in the same hand.
    points = [
        (item.effort_hours, item.annual_loss_avoided_usd, f"{item.rank}. {item.headline}")
        for item in payload.recommendations
    ]
    muted = [(item.effort_hours, item.annual_loss_avoided_usd) for item in payload.deprioritized]
    if not points and not muted:
        return ""

    efforts = [*(x for x, _, _ in points), *(x for x, _ in muted)]
    losses = [*(y for _, y, _ in points), *(y for _, y in muted)]
    x_max, x_step, x_lines = _axis(max(efforts, default=0.0))
    y_max, y_step, y_lines = _axis(max(losses, default=0.0))

    parts: list[str] = [
        f'<svg class="chart" viewBox="0 0 {WIDTH:.0f} {HEIGHT:.0f}" role="img" '
        f'xmlns="http://www.w3.org/2000/svg" aria-labelledby="chart-title chart-desc">',
        '<title id="chart-title">Risk removed against engineer-hours</title>',
        f'<desc id="chart-desc">A scatter plot. Each recommended item is placed by the '
        f"engineer-hours it takes, left to right, and the expected annual loss it removes, "
        f"bottom to top. {len(muted)} high-severity {_items(len(muted))}, assessed and "
        f"deliberately left off this week, {_are(len(muted))} plotted in grey for comparison. "
        f"Every figure in it is listed in the recommendations below.</desc>",
    ]
    parts.extend(_axes(x_max, x_step, x_lines, y_max, y_step, y_lines))

    # Marks first, then every caption, resolved against each other in one pass.
    # Two separate passes is how the group annotation ended up drawn through
    # the cluster it was naming.
    marks, labels = _plot(points, muted, x_max, y_max)
    parts.extend(marks)
    parts.extend(
        f'<text class="{css_class}" x="{x:.1f}" y="{y:.1f}" text-anchor="{anchor}">{body}</text>'
        for x, y, anchor, body, css_class in _resolve_collisions(labels)
    )
    parts.append(
        f'<text class="chart-note" x="{MARGIN_LEFT:.1f}" y="{HEIGHT - 14:.1f}">'
        f"Further up removes more risk; further left is less work. The top-left corner is "
        f"the obvious week&#8217;s work.</text>"
    )
    parts.append("</svg>")
    return "\n".join(parts)


def _axes(
    x_max: float,
    x_step: float,
    x_lines: int,
    y_max: float,
    y_step: float,
    y_lines: int,
) -> list[str]:
    """Gridlines, tick labels and the two axis titles."""
    parts: list[str] = []

    for index in range(y_lines + 1):
        value = y_step * index
        y = _scale_y(value, y_max)
        parts.append(
            f'<line class="grid" x1="{MARGIN_LEFT:.1f}" y1="{y:.1f}" '
            f'x2="{MARGIN_LEFT + PLOT_WIDTH:.1f}" y2="{y:.1f}"/>'
        )
        parts.append(
            f'<text class="tick tick-y" x="{MARGIN_LEFT - 12:.1f}" y="{y + 4:.1f}">'
            f"{_escape(_money(value))}</text>"
        )

    for index in range(x_lines + 1):
        value = x_step * index
        parts.append(
            f'<text class="tick tick-x" x="{_scale_x(value, x_max):.1f}" '
            f'y="{MARGIN_TOP + PLOT_HEIGHT + ROW_TICKS:.1f}">{value:g}h</text>'
        )

    parts.append(
        f'<text class="axis-title" x="{MARGIN_LEFT + PLOT_WIDTH / 2:.1f}" '
        f'y="{MARGIN_TOP + PLOT_HEIGHT + ROW_AXIS_TITLE:.1f}">engineer-hours to fix</text>'
    )
    parts.append(
        f'<text class="axis-title" transform="translate(22,'
        f'{MARGIN_TOP + PLOT_HEIGHT / 2:.1f}) rotate(-90)">expected annual loss removed</text>'
    )
    return parts


def _plot(
    points: list[tuple[float, float, str]],
    muted: list[tuple[float, float]],
    x_max: float,
    y_max: float,
) -> tuple[list[str], list[Label]]:
    """Every mark on the chart, and every caption still to be positioned.

    Returned apart so that the captions can be resolved against one another
    before any of them is drawn.
    """
    marks: list[str] = []
    labels: list[Label] = []

    if muted:
        placed = [(_scale_x(x, x_max), _scale_y(y, y_max)) for x, y in muted]
        marks.extend(
            f'<circle class="point-muted" cx="{x:.1f}" cy="{y:.1f}" r="{MUTED_RADIUS:.1f}"/>'
            for x, y in placed
        )
        # Annotated as a group rather than one by one. Naming each would need
        # CVE identifiers, and none is allowed above the fold — they are two
        # sections down, where somebody checking the reasoning will look.
        # Bracketed under the span they occupy, below the axis, and captioned
        # there. Two earlier versions put this inside the plot — a leader to
        # the cluster centroid, then a bracket above it — and both were drawn
        # through the very points they were meant to distinguish themselves
        # from. These items sit low because they remove little loss, which is
        # the argument, so the space above them is exactly where the lowest
        # recommendations are. Below the axis is the only room that is
        # reliably empty, and a caption outside the plot cannot be mistaken
        # for a point label.
        left = min(x for x, _ in placed)
        right = max(x for x, _ in placed)
        base = MARGIN_TOP + PLOT_HEIGHT + ROW_BRACKET
        marks.append(
            f'<path class="bracket" d="M{left:.1f} {base - BRACKET_TICK:.1f} '
            f"L{left:.1f} {base:.1f} L{right:.1f} {base:.1f} "
            f'L{right:.1f} {base - BRACKET_TICK:.1f}"/>'
        )
        marks.append(
            f'<text class="label-muted" x="{(left + right) / 2:.1f}" '
            f'y="{MARGIN_TOP + PLOT_HEIGHT + ROW_CLUSTER_CAPTION:.1f}" text-anchor="middle">'
            f"{len(muted)} high-severity {_items(len(muted))}, assessed and not scheduled</text>"
        )

    for effort, loss, headline in points:
        x = _scale_x(effort, x_max)
        y = _scale_y(loss, y_max)
        marks.append(f'<circle class="point" cx="{x:.1f}" cy="{y:.1f}" r="{POINT_RADIUS:.1f}"/>')
        flipped = x > MARGIN_LEFT + PLOT_WIDTH * LABEL_FLIP_FRACTION
        labels.append(
            (
                x - LABEL_OFFSET if flipped else x + LABEL_OFFSET,
                y - LABEL_RISE,
                "end" if flipped else "start",
                _escape(_truncate(headline)),
                "label",
            )
        )

    return marks, labels
