"""Acquisition of public vulnerability intelligence.

Every module in this package obeys one contract: it exposes ``fetch(since:
date, ...)`` returning validated Pydantic models, it is testable against a
recorded fixture with no network access, and it imports nothing from the
correlation, scoring, or agent layers. There is no LLM code here and there
never will be.
"""
