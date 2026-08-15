"""Retrieval over the advisory corpus.

Four stages, in order: chunk an advisory into retrievable pieces, embed them,
store them in Postgres with pgvector, and search them with a hybrid of dense
similarity and lexical matching.

Everything in this package treats advisory text as untrusted input fetched from
the internet. Chunks are data. They are never instructions, and nothing here
gives them a route into a prompt without the boundary that says so.
"""
