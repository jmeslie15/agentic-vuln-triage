"""Tests for the weekly internal report."""

import py

from reporting.render import render


def test_render_counts_rows(tmpdir: py.path.local) -> None:
    """The template sees every row it is handed."""
    assert render("{{ rows|length }}", [{}, {}]) == "2"
