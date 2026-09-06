"""Nightly billing export."""

import requests


def post_batch(url: str, payload: dict) -> int:
    """Send one batch and return the response status."""
    response = requests.post(url, json=payload, timeout=30)
    return response.status_code
