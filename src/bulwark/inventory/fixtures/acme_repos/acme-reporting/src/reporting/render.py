"""Render the weekly internal report."""

import jinja2


def render(template: str, rows: list[dict]) -> str:
    """Render ``template`` over ``rows``."""
    return jinja2.Template(template).render(rows=rows)
