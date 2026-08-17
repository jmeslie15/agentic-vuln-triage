"""Grading a :class:`~evals.contract.TriageOutput` against a case's expectations.

Two graders, and the split between them is deliberate.
:mod:`evals.graders.deterministic` carries almost everything — set membership,
ordering, substring presence, whether citations resolve — because those
questions have exact answers and a model asked to judge them would introduce
noise into a measurement for no benefit.

:mod:`evals.graders.llm_judge` is for prose quality alone, where no exact
answer exists, and it is only trustworthy to the extent it has been calibrated
against human labels. That number is published in ``docs/evaluation.md``. An
uncalibrated judge is theatre.
"""

from evals.graders.deterministic import CheckResult, GradeResult, grade_deterministic
from evals.graders.llm_judge import grade_with_judge

__all__ = [
    "CheckResult",
    "GradeResult",
    "grade_deterministic",
    "grade_with_judge",
]
