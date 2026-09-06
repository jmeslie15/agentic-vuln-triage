"""Service configuration, read from a YAML file at start-up."""

from pathlib import Path

import yaml


def load_settings(path: Path) -> dict:
    """Read the service settings.

    Uses ``full_load`` rather than ``safe_load``, which is the whole point of
    this fixture: CVE-2020-14343 names that method, and a reachability analysis
    that cannot see this line has nothing to offer.
    """
    return yaml.full_load(path.read_text(encoding="utf-8"))
