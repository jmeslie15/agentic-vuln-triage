"""Reading an inventory file, and failing usefully when it is wrong.

Loading is deliberately strict and deliberately verbose. An inventory that is
half-valid produces a triage run that silently covers half the estate, and a
report that is confidently incomplete is worse than an error message.

Local files only. There is no upload path and no remote inventory source, here
or anywhere else in the codebase.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from bulwark.inventory.schema import Asset


class InventoryError(ValueError):
    """The inventory file is missing, malformed, or fails validation."""


def _format_validation_error(path: Path, index: int, hostname: str, error: ValidationError) -> str:
    """Render a pydantic error as something a human can act on."""
    lines = [f"{path}: asset #{index} ({hostname or 'unnamed'}) is invalid:"]
    for detail in error.errors():
        location = ".".join(str(part) for part in detail["loc"]) or "<asset>"
        lines.append(f"  - {location}: {detail['msg']}")
    return "\n".join(lines)


def parse_assets(payload: object, *, source: Path) -> list[Asset]:
    """Validate a decoded inventory document into :class:`Asset` objects.

    Accepts either a bare list of assets or an object with an ``assets`` key,
    since both shapes are natural to write by hand.

    Raises:
        InventoryError: with the offending index, hostname and field named.
    """
    if isinstance(payload, dict):
        payload = payload.get("assets", payload)
    if not isinstance(payload, list):
        msg = f"{source}: expected a list of assets, or an object with an 'assets' key"
        raise InventoryError(msg)

    entries: list[Any] = payload
    assets: list[Asset] = []
    for index, raw in enumerate(entries):
        if not isinstance(raw, dict):
            msg = f"{source}: asset #{index} is a {type(raw).__name__}, expected an object"
            raise InventoryError(msg)
        try:
            assets.append(Asset.model_validate(raw))
        except ValidationError as exc:
            hostname = str(raw.get("hostname", ""))
            raise InventoryError(_format_validation_error(source, index, hostname, exc)) from exc

    seen: dict[str, int] = {}
    for index, asset in enumerate(assets):
        if asset.hostname in seen:
            msg = (
                f"{source}: hostname {asset.hostname!r} appears at both asset "
                f"#{seen[asset.hostname]} and asset #{index}; hostnames identify "
                f"assets throughout the system and must be unique"
            )
            raise InventoryError(msg)
        seen[asset.hostname] = index

    return assets


def load_inventory(path: Path) -> list[Asset]:
    """Load and validate an inventory from a local JSON file.

    Args:
        path: Path to the inventory file on this machine.

    Returns:
        Validated assets, in the order the file lists them.

    Raises:
        InventoryError: if the file is missing, unreadable, not JSON, or fails
            validation.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        msg = f"no inventory file at {path}"
        raise InventoryError(msg) from exc
    except OSError as exc:
        msg = f"could not read inventory at {path}: {exc}"
        raise InventoryError(msg) from exc

    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        msg = f"{path}: not valid JSON (line {exc.lineno}, column {exc.colno}): {exc.msg}"
        raise InventoryError(msg) from exc

    return parse_assets(payload, source=path)
