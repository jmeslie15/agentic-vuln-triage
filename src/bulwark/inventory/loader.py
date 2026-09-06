"""Reading an inventory file, and failing usefully when it is wrong.

Loading is deliberately strict and deliberately verbose. An inventory that is
half-valid produces a triage run that silently covers half the estate, and a
report that is confidently incomplete is worse than an error message.

Local files only. There is no upload path and no remote inventory source, here
or anywhere else in the codebase.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from bulwark.inventory.components import Repository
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


def _read_document(path: Path) -> object:
    """Read and decode an inventory file, failing with the path named.

    Raises:
        InventoryError: if the file is missing, unreadable, or not JSON.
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

    return payload


def load_inventory(path: Path) -> list[Asset]:
    """Load and validate the hosts in an inventory file.

    Args:
        path: Path to the inventory file on this machine.

    Returns:
        Validated assets, in the order the file lists them.

    Raises:
        InventoryError: if the file is missing, unreadable, not JSON, or fails
            validation.
    """
    return parse_assets(_read_document(path), source=path)


@dataclass(frozen=True)
class Environment:
    """Everything one inventory file describes.

    Two lists rather than one nested structure, because they are two different
    things that happen to be shipped together: hosts, which the system has
    always understood, and repositories, which reference hosts by name and
    never the other way round. An inventory with no ``repositories`` key
    produces an empty tuple and behaves exactly as it did before they existed.
    """

    assets: tuple[Asset, ...] = ()
    repositories: tuple[Repository, ...] = ()

    #: Directory the file was read from. Repository ``root_path`` values are
    #: resolved against it, so an inventory carries no absolute path from the
    #: machine that wrote it and stays portable.
    root: Path | None = None


def parse_repositories(payload: object, *, source: Path, assets: list[Asset]) -> list[Repository]:
    """Validate the ``repositories`` section of an inventory document.

    Raises:
        InventoryError: with the offending index and name, on a malformed
            entry, a duplicate name, or a reference to a host the same file
            does not describe. The last is an error rather than a warning: a
            repository deployed to a host nobody has inventoried has no
            exposure, no owner and no revenue, so anything computed from it
            would be a number with no basis.
    """
    if payload is None:
        return []
    if not isinstance(payload, list):
        msg = f"{source}: 'repositories' should hold a list"
        raise InventoryError(msg)

    hostnames = {asset.hostname for asset in assets}
    repositories: list[Repository] = []
    for index, raw in enumerate(payload):
        if not isinstance(raw, dict):
            msg = f"{source}: repository #{index} is a {type(raw).__name__}, expected an object"
            raise InventoryError(msg)
        try:
            repository = Repository.model_validate(raw)
        except ValidationError as exc:
            name = str(raw.get("name", ""))
            lines = [f"{source}: repository #{index} ({name or 'unnamed'}) is invalid:"]
            for detail in exc.errors():
                location = ".".join(str(part) for part in detail["loc"]) or "<repository>"
                lines.append(f"  - {location}: {detail['msg']}")
            raise InventoryError("\n".join(lines)) from exc

        unknown = sorted(set(repository.deployed_to) - hostnames)
        if unknown:
            msg = (
                f"{source}: repository {repository.name!r} deploys to {unknown}, which this "
                f"inventory does not describe; a component on an uninventoried host has no "
                f"exposure, owner or revenue, so nothing computed from it would mean anything"
            )
            raise InventoryError(msg)
        repositories.append(repository)

    seen: dict[str, int] = {}
    for index, repository in enumerate(repositories):
        if repository.name in seen:
            msg = (
                f"{source}: repository name {repository.name!r} appears at both "
                f"#{seen[repository.name]} and #{index}; names identify repositories "
                f"throughout the system"
            )
            raise InventoryError(msg)
        seen[repository.name] = index

    return repositories


def load_environment(path: Path) -> Environment:
    """Load hosts and repositories from one local inventory file.

    The superset of :func:`load_inventory`, which stays as it is because most
    of the system only wants the hosts. A file with no ``repositories`` key is
    a valid environment with none.

    Raises:
        InventoryError: on anything :func:`load_inventory` would reject, plus a
            malformed or dangling repository entry.
    """
    payload = _read_document(path)
    assets = parse_assets(payload, source=path)
    repositories = parse_repositories(
        payload.get("repositories") if isinstance(payload, dict) else None,
        source=path,
        assets=assets,
    )
    return Environment(
        assets=tuple(assets),
        repositories=tuple(repositories),
        root=path.parent,
    )
