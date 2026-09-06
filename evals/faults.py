"""Broken components, for the cases that are about things going wrong.

Three of M4's acceptance criteria are about failure: a correlator that dies
must produce a degraded result rather than a stack trace, the critic must be
able to send a genuinely bad plan back, and the revision loop must provably
stop and escalate rather than looping forever. None of those can be
demonstrated by a system that is working.

**So the break is injected as a dependency, never as a flag.** The alternative
— a ``fault_injection`` switch somewhere in ``src/bulwark/agents`` — puts
test-only branches in the code path the product actually runs, which is exactly
the kind of thing that is fine until the day one of them is reachable in
production. :class:`~bulwark.agents.graph.TriageDependencies` already takes
every specialist as a parameter, because that is how the graph was built to be
testable, so a broken correlator is a subclass that raises and nothing in
``src/`` learns that evaluation exists.

**These are designed failures, not random ones.** Each subclass below breaks in
one specific, documented way that corresponds to a real thing that goes wrong:
a feed that will not parse, a sequencing step that silently shortens its list.
A fault that broke everything would only prove the graph can catch an
exception; these prove it produces the right *degraded answer*.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING

from bulwark.agents.correlator import CorrelationReport, Correlator, Intelligence
from bulwark.agents.graph import TriageDependencies
from bulwark.agents.planner import Planner, RemediationPlan, ScheduledWindow
from bulwark.correlate.match import CorrelatedFinding
from bulwark.inventory.components import Repository
from bulwark.inventory.schema import Asset

if TYPE_CHECKING:
    from bulwark.agents.state import ResearchedItem


class Fault(StrEnum):
    """The designed failures a case may ask for.

    A closed vocabulary, checked by the case loader. A case naming a fault that
    does not exist is an error rather than a case that quietly runs a healthy
    system and passes — which is the same reasoning that makes the loader
    strict about everything else.
    """

    #: The correlator raises. Nothing downstream has anything to work with, and
    #: the run has to say so rather than reporting an empty estate.
    CORRELATOR_FAILS = "correlator_fails"
    #: The planner silently shortens its schedule on the first pass, then
    #: behaves. Proves the critic catches dropped work and that a revision can
    #: actually fix it.
    PLANNER_DROPS_WORK = "planner_drops_work"
    #: The planner shortens its schedule on every pass. Proves the loop stops
    #: at the cap and escalates with the objections attached.
    PLANNER_NEVER_SATISFIES = "planner_never_satisfies"


class BrokenCorrelator(Correlator):
    """A correlator whose intelligence will not parse.

    Models the real failure it stands in for: a feed that changed shape, or a
    snapshot that is corrupt. The exception escapes the node exactly as a real
    one would, and everything about how the graph responds is the production
    path.
    """

    def identify(
        self,
        assets: Sequence[Asset],
        intelligence: Intelligence,
        *,
        repositories: Sequence[Repository] = (),
        inventory_root: Path | None = None,
    ) -> CorrelationReport:
        """Fail the way a malformed feed fails."""
        msg = (
            "vulnerability records could not be read: 'affected' is not a list "
            "(simulated feed corruption)"
        )
        raise ValueError(msg)


class DroppingPlanner(Planner):
    """A planner that silently loses work out of its schedule.

    The most dangerous failure this project has, made to happen on purpose: an
    item that was identified, evidenced and costed simply is not in the plan,
    and is not in the unscheduled list either. Nothing about the output says so
    — which is the point, because the critic is what is supposed to notice.

    ``always`` decides whether it recovers. Dropping once and then behaving
    proves a revision can fix a plan; dropping every time proves the loop stops
    rather than running forever.
    """

    always: bool = False

    def __init__(self, *args: object, always: bool = False, **kwargs: object) -> None:
        """Build a normal planner that drops work on its first pass, or on all."""
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.always = always
        self._passes = 0

    def plan(
        self,
        researched: Sequence[ResearchedItem],
        findings: Sequence[CorrelatedFinding],
        *,
        objections: Sequence[str] = (),
    ) -> RemediationPlan:
        """Produce a plan, then quietly remove one scheduled item from it."""
        honest = super().plan(researched, findings, objections=objections)
        self._passes += 1

        if not self.always and self._passes > 1:
            return honest
        if not honest.windows:
            return honest

        # Take one item out of the first window that has one, and add it to
        # nothing. The window keeps its remaining items so the schedule still
        # looks plausible, which is what makes this worth catching.
        windows: list[ScheduledWindow] = []
        dropped = False
        for window in honest.windows:
            if not dropped and window.items:
                dropped = True
                remaining = window.items[1:]
                if remaining:
                    windows.append(dataclasses.replace(window, items=remaining))
                continue
            windows.append(window)

        return dataclasses.replace(honest, windows=tuple(windows))


def apply_fault(deps: TriageDependencies, fault: Fault | None) -> TriageDependencies:
    """Return the dependencies with one component replaced by a broken one.

    Args:
        deps: A healthy set of dependencies.
        fault: Which designed failure to inject, or ``None``.

    Returns:
        The dependencies, unchanged when no fault was asked for.
    """
    if fault is None:
        return deps

    if fault is Fault.CORRELATOR_FAILS:
        return dataclasses.replace(deps, correlator=BrokenCorrelator(deps.backend, deps.settings))

    always = fault is Fault.PLANNER_NEVER_SATISFIES
    return dataclasses.replace(
        deps, planner=DroppingPlanner(deps.backend, deps.settings, always=always)
    )
