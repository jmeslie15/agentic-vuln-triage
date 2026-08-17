"""The evaluation harness: cases, graders, and the regression gate.

This package is the artefact that answers "does the agent still work after that
prompt change". Almost nothing else in a project like this can answer it, which
is why the harness is built at milestone three rather than at the end.

Three properties shape everything here.

**Reproducible.** A committed inventory, a pinned advisory snapshot under
``golden/`` and a fixed seed produce identical deterministic-grader results on
any machine. That is why the harness reads its corpus from the frozen snapshot
rather than from Postgres — see :mod:`evals.golden`.

**Written against the output contract, not the agent.** Cases assert on a
ranked list with citations — :class:`evals.contract.TriageOutput` — and never
on the internals of whatever produced it. Today one researcher agent and the
deterministic scorer produce that output; at M4 a multi-agent graph will. The
case files do not change.

**Honest about what it cannot yet answer.** A case that genuinely needs M4 is
marked ``pending: true``, counted separately, and never allowed to pass
silently.
"""
