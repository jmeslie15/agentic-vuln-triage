"""Agents.

One for now. The researcher does retrieval-augmented research over the advisory
corpus and nothing else — it does not correlate, score, plan or decide. The
supervisor and the specialists it coordinates arrive at M4.

Prompts are versioned Markdown files under ``prompts/``, never inline strings.
A prompt is the part of an agent most likely to be edited under time pressure
and least likely to be reviewed; keeping it in a file means a change to it
shows up in a diff like any other change.
"""
