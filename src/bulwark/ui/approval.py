"""The approval gate, rendered in Chainlit.

This module is the *interface* to the gate and not the gate itself. Deleting it
does not make an unapproved plan draftable: the graph suspends at an interrupt
whether or not anything is listening, and a run nobody answers ends with no
ticket. What lives here is the part a person touches — the screen, the buttons,
and the loop that lets them change the plan.

**Editing is buttons, not a text box.** The milestone's wording is that editing
must be genuinely usable rather than a JSON textarea, and the reason is not
comfort. A reviewer typing a schedule can type a date that does not exist, an
effort estimate with a decimal point in the wrong place, or a team that owns
nothing — and the arithmetic that made every other number in this system
defensible would have been bypassed by the one participant nobody validates.
So the reviewer picks an item and picks an action, and every change is re-packed
by :func:`~bulwark.agents.approval.edited_plan`, which is the same function the
graph will use to commit it. The schedule shown mid-edit is therefore the
schedule they will get, not an approximation of it.

**Every prompt can time out, and a timeout is not a decision.** Nothing is
drafted when nobody answers. That is the same direction of failure the rest of
the gate takes: the cost of a missed decision is work that did not get filed,
and the cost of the other direction is work nobody agreed to.

Every string this module displays is built by :mod:`bulwark.ui.components`,
which imports no framework and is unit-tested without a browser.
"""

from __future__ import annotations

from collections.abc import Sequence

import chainlit as cl
from chainlit.types import AskActionResponse

from bulwark.agents.approval import (
    ApprovalDecision,
    ApprovalRequest,
    Decision,
    EditError,
    PlanEdit,
    Recommendation,
    preview_recommendations,
)
from bulwark.agents.state import TriageState
from bulwark.config import Settings
from bulwark.ui.components import render_gate, render_plan_preview

#: What the reviewer may do at the top level, and what each one means. Kept as
#: data so the three resolutions are visibly equal in the code as well as in
#: the interface — a rejection is not an escape hatch on an approval dialog.
_RESOLUTIONS = (
    ("approve", "Approve as it stands", "Draft tickets for exactly this plan"),
    ("edit", "Edit, then approve", "Reorder, drop, or adjust effort and windows"),
    ("reject", "Reject", "Nothing is drafted; you say why"),
)

#: What one pass of the editor can change.
_EDITS = (
    ("drop", "Drop an item", "It stays reported as work owed, with your note"),
    ("earlier", "Move an item earlier", "Swap it with the item ahead of it"),
    ("effort", "Change an effort estimate", "You know your estate; the model has a baseline"),
    ("window", "Move an item to another window", "Choose from the estate's own cadences"),
    ("done", "Done — approve this version", "Draft tickets for the plan as you have left it"),
    ("cancel", "Cancel these edits", "Go back to the original plan"),
)


async def request_decision(
    request: ApprovalRequest,
    state: TriageState,
    *,
    settings: Settings,
) -> ApprovalDecision | None:
    """Show the gate and collect one resolution.

    Args:
        request: What the interrupt handed out.
        state: The suspended run, needed to re-pack a previewed edit.
        settings: For the prompt timeout and the window presets.

    Returns:
        The decision, or ``None`` when the reviewer did not give one. ``None``
        is a real outcome and the caller must treat it as "nothing drafted",
        never as an approval.
    """
    await cl.Message(content=render_gate(request)).send()

    while True:
        choice = await _choose(
            "This plan cannot be drafted until you decide.",
            _RESOLUTIONS,
            settings=settings,
        )
        if choice is None:
            return None

        if choice == "approve":
            return ApprovalDecision(decision=Decision.APPROVED)

        if choice == "reject":
            reason = await _ask_text(
                "Why are you rejecting this plan? The reason is recorded on the run and "
                "is the only part of a rejection anybody can act on.",
                settings=settings,
            )
            if not reason:
                await cl.Message(
                    content=(
                        "A rejection needs a reason, so nothing was recorded. Decide "
                        "again when you are ready."
                    )
                ).send()
                continue
            return ApprovalDecision(decision=Decision.REJECTED, reason=reason)

        edit = await _edit(request, state, settings=settings)
        if edit is None:
            continue
        return ApprovalDecision(decision=Decision.EDITED, edit=edit, reason=edit.note)


async def _edit(
    request: ApprovalRequest,
    state: TriageState,
    *,
    settings: Settings,
) -> PlanEdit | None:
    """Run the editing loop until the reviewer is finished or gives up.

    Returns ``None`` when they cancelled, timed out, or ended up changing
    nothing — the last of those is an approval, and recording it as an edit
    would make the agreement rate this gate measures meaningless.
    """
    base_order = list(request.item_ids)
    dropped: list[str] = []
    order = list(base_order)
    effort: dict[str, float] = {}
    windows: dict[str, str] = {}
    note = ""

    def current() -> PlanEdit:
        remaining = [item_id for item_id in order if item_id not in dropped]
        base = [item_id for item_id in base_order if item_id not in dropped]
        return PlanEdit(
            dropped=tuple(dropped),
            # Only when it differs. An ordering identical to the agents' would
            # make an edit that changed nothing look like a change.
            order=tuple(remaining) if remaining != base else (),
            effort_hours=dict(effort),
            maintenance_windows=dict(windows),
            note=note,
        )

    while True:
        edit = current()
        try:
            preview = preview_recommendations(state, edit, settings=settings)
        except EditError as exc:
            await cl.Message(content=f"**That edit does not apply.**\n\n```\n{exc}\n```").send()
            return None

        await cl.Message(
            content=f"### The plan as you have it\n\n{render_plan_preview(preview)}"
        ).send()

        action = await _choose("What would you like to change?", _EDITS, settings=settings)
        if action is None or action == "cancel":
            return None

        if action == "done":
            if edit.is_empty:
                await cl.Message(
                    content=(
                        "You changed nothing, so this is an approval rather than an edit. "
                        "Choose again."
                    )
                ).send()
                return None
            note = await _ask_text(
                "One line on why you changed it. This goes on every item you removed and "
                "onto the run's record.",
                settings=settings,
            )
            return current()

        remaining = [item_id for item_id in order if item_id not in dropped]
        target = await _choose_item(remaining, preview, settings=settings)
        if target is None:
            continue

        if action == "drop":
            dropped.append(target)
        elif action == "earlier":
            index = remaining.index(target)
            if index == 0:
                await cl.Message(content="That item is already first.").send()
                continue
            position = order.index(target)
            previous = order.index(remaining[index - 1])
            order[position], order[previous] = order[previous], order[position]
        elif action == "effort":
            hours = await _ask_hours(target, settings=settings)
            if hours is not None:
                effort[target] = hours
        elif action == "window":
            expression = await _choose_window(settings=settings)
            if expression is not None:
                windows[target] = expression


# ---------------------------------------------------------------------------
# Prompts
# ---------------------------------------------------------------------------


async def _choose(
    question: str,
    options: tuple[tuple[str, str, str], ...],
    *,
    settings: Settings,
) -> str | None:
    """Ask a one-of question with buttons. ``None`` when nobody answered."""
    response = await cl.AskActionMessage(
        content=question,
        actions=[
            cl.Action(name=key, payload={"choice": key}, label=label, tooltip=tooltip)
            for key, label, tooltip in options
        ],
        timeout=settings.approval_prompt_timeout_seconds,
    ).send()
    return _chosen(response, "choice")


async def _choose_item(
    item_ids: Sequence[str],
    preview: Sequence[Recommendation],
    *,
    settings: Settings,
) -> str | None:
    """Ask which piece of work, labelled the way the reviewer sees it."""
    labels = {item.item_id: f"{item.cve_id} · {item.owner_team}" for item in preview}
    response = await cl.AskActionMessage(
        content="Which item?",
        actions=[
            cl.Action(
                name=f"item-{position}",
                payload={"item_id": item_id},
                label=labels.get(item_id, item_id),
                tooltip=item_id,
            )
            for position, item_id in enumerate(item_ids)
        ],
        timeout=settings.approval_prompt_timeout_seconds,
    ).send()
    return _chosen(response, "item_id")


async def _choose_window(*, settings: Settings) -> str | None:
    """Ask which maintenance window, from the estate's own cadences."""
    presets = settings.approval_window_presets.items()
    response = await cl.AskActionMessage(
        content="Which maintenance window should it move to?",
        actions=[
            cl.Action(
                name=f"window-{position}",
                payload={"expression": expression},
                label=label,
                tooltip=expression,
            )
            for position, (label, expression) in enumerate(presets)
        ],
        timeout=settings.approval_prompt_timeout_seconds,
    ).send()
    return _chosen(response, "expression")


async def _ask_hours(item_id: str, *, settings: Settings) -> float | None:
    """Ask for an effort estimate, refusing anything that is not one."""
    answer = await _ask_text(
        f"How many engineer-hours should {item_id} be estimated at?",
        settings=settings,
    )
    if not answer:
        return None
    try:
        hours = float(answer.strip())
    except ValueError:
        await cl.Message(content=f"`{answer}` is not a number of hours, so nothing changed.").send()
        return None
    if hours < 0:
        await cl.Message(content="Work cannot take less than no time, so nothing changed.").send()
        return None
    return hours


async def _ask_text(question: str, *, settings: Settings) -> str:
    """Ask for a sentence. Empty when nobody answered."""
    response = await cl.AskUserMessage(
        content=question,
        timeout=settings.approval_prompt_timeout_seconds,
    ).send()
    if not response:
        return ""
    return str(response.get("output", "")).strip()


def _chosen(response: AskActionResponse | None, key: str) -> str | None:
    """Pull one field out of an action response, tolerating a timeout."""
    if not response:
        return None
    payload = response.get("payload") or {}
    value = payload.get(key)
    return None if value is None else str(value)
