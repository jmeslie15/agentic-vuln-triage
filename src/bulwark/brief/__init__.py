"""The executive brief page: a rendered artefact of a run, never a stage of one.

Nothing in this package calls a model, and nothing in it decides anything. The
supervisor already assembled the answer — the figures were computed by
:mod:`bulwark.scoring`, the prose was written by the analyst one item at a time
and citation-checked, and the schedule came from the planner. This package
turns that into a single self-contained HTML file somebody who does not work in
security can read unaided.

**Why a read-only page and not an interface.** A security tool that invites an
unqualified reader to make patching calls is a design flaw, not a feature gap.
The boundary this project draws is that non-technical stakeholders should be
able to read the output and act on it without a translator — not run triage
themselves. So there is no auth, no server, no input, and no way to start a run
from here.

**The failure this package is written against.** M6 shipped a guarantee that
was enforced where the system talked to the model and quietly undone where it
formatted the answer: the brief's "what we are not doing" section drew from the
complete ranking regardless of what the run was scoped to, and leaked hosts the
question never touched. A second renderer computing its own figures is exactly
how that happens again, so :mod:`bulwark.brief.payload` reuses the supervisor's
own helpers rather than re-deriving anything.
"""

from bulwark.brief.payload import (
    BriefPayload,
    Citation,
    Deprioritized,
    Recommendation,
    build_payload,
)
from bulwark.brief.render import publish, render_brief_page, write_brief_page

__all__ = [
    "BriefPayload",
    "Citation",
    "Deprioritized",
    "Recommendation",
    "build_payload",
    "publish",
    "render_brief_page",
    "write_brief_page",
]
