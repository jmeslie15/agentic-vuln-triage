"""Outbound HTTP for the checkout service."""

import ssl

import certifi


def trust_store() -> ssl.SSLContext:
    """Build a TLS context over the bundled root certificates."""
    return ssl.create_default_context(cafile=certifi.where())
