"""The committed miniature codebase, and the inventory that points at it.

``acme_repos/`` is a test instrument, not a demo. Each repository exists to make
one specific wrong answer fail visibly, and the case each embodies is named
below so that a regression is attributable to a design decision rather than to
"the fixture changed".

Case 1 — ``acme-reporting``: a vulnerable package in development scope only,
imported by the repository's own tests. Heavily deprioritized with the reason
stated. Catches treating a lockfile as a deployment. The test import is the
point of the case: without it the package is deprioritized for being imported
nowhere, and the case passes whether or not scope counts for anything.

Case 2 — ``acme-billing-batch``: runtime, transitive, never imported.
Deprioritized, and the ticket names the *parent* to upgrade. Catches advising a
fix that cannot be applied.

Case 3 — ``acme-checkout``: runtime, direct, the vulnerable symbol is called.
Top of the list, with ``path:line`` in the ticket. Catches reachability not
actually moving the ranking.

Case 4 — ``acme-checkout``: imported, but the advisory names no symbol.
``IMPORTED``, never ``SYMBOL_REFERENCED``. Catches inventing precision the
advisory does not support.

Case 5 — ``acme-edge-router``: a repository in an ecosystem this build cannot
read. Reported unassessed at a multiplier of 1.0. Catches silence about what
was not read.

Cases 3 and 4 share a repository deliberately: the same tree, two packages, two
different verdicts, which is the cleanest demonstration that the verdict is a
property of the pair and not of the repository.

Case 2 and case 4 also share a *package*. ``certifi`` is a direct import in
``acme-checkout`` and an unimported transitive dependency in
``acme-billing-batch``, so one CVE produces two different verdicts in one run.
A verdict computed per package rather than per repository would collapse them,
and the collapse would look exactly like a working system.

**Generated, deterministic, and committed.** Everything below is written from
constants, with no clock, no randomness and no network, so regeneration is
byte-identical on any machine — the same property ``acme_corp.json`` has and
for the same reason: a fixture that differs between machines makes every eval
number unreproducible.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from bulwark.config import Settings, get_settings
from bulwark.inventory.components import READABLE_ECOSYSTEMS, Repository
from bulwark.inventory.fixtures.generator import build_inventory
from bulwark.inventory.manifests import read_python_manifest
from bulwark.inventory.schema import Asset

#: Where the generated tree and its inventory are written.
FIXTURES_DIR = Path(__file__).parent
REPOS_DIR = FIXTURES_DIR / "acme_repos"
INVENTORY_PATH = FIXTURES_DIR / "acme_repos.json"

#: Repository root paths are written into the inventory relative to the file,
#: so the inventory is portable and carries no absolute path from the machine
#: that generated it.
_ROOT_PREFIX = "acme_repos"


def _pyproject(name: str, package: str, runtime: dict[str, str], dev: dict[str, str]) -> str:
    """Render a PEP 621 + Poetry project manifest.

    Both spellings are written because both are read: the parser has to handle
    a repository that uses either, and a fixture exercising only one of them
    would leave the other path untested.
    """
    runtime_lines = "\n".join(f'    "{pkg}>={version}",' for pkg, version in runtime.items())
    dev_lines = "\n".join(f'{pkg} = "{version}"' for pkg, version in dev.items())
    return f"""[project]
name = "{name}"
version = "1.0.0"
description = "Acme Corp {name}"
requires-python = ">=3.11"
dependencies = [
{runtime_lines}
]

[tool.poetry]
packages = [{{ include = "{package}", from = "src" }}]

[tool.poetry.group.dev.dependencies]
{dev_lines}

[build-system]
requires = ["poetry-core"]
build-backend = "poetry.core.masonry.api"
"""


def _lock_entry(
    name: str,
    version: str,
    groups: tuple[str, ...],
    dependencies: dict[str, str],
    *,
    optional: bool = False,
) -> str:
    """Render one ``[[package]]`` block in Poetry's lockfile format."""
    lines = [
        "[[package]]",
        f'name = "{name}"',
        f'version = "{version}"',
        f'description = "{name}"',
        f"optional = {'true' if optional else 'false'}",
        'python-versions = ">=3.7"',
        f"groups = {json.dumps(list(groups))}",
        "files = []",
    ]
    if dependencies:
        lines.append("")
        lines.append("[package.dependencies]")
        lines.extend(f'{pkg} = "{spec}"' for pkg, spec in dependencies.items())
    return "\n".join(lines) + "\n"


def _lock(entries: str) -> str:
    """Wrap package blocks in the lockfile's own header and footer."""
    return (
        "# This file is auto-generated and committed. It is a fixture: the\n"
        "# versions in it are chosen to exercise specific advisories.\n\n"
        f"{entries}\n"
        "[metadata]\n"
        'lock-version = "2.1"\n'
        'python-versions = ">=3.11"\n'
        'content-hash = "0000000000000000000000000000000000000000000000000000000000000000"\n'
    )


#: Case 3 and case 4. ``pyyaml`` 5.3.1 is inside CVE-2020-14343's affected
#: range and the tree calls ``yaml.full_load``, which that advisory names in
#: prose. ``certifi`` 2023.5.7 is inside CVE-2023-37920's range and is imported
#: here, but that advisory names no symbol at all — so the same tree must
#: produce SYMBOL_REFERENCED for one and IMPORTED for the other.
_CHECKOUT_SOURCES = {
    "src/checkout/__init__.py": '"""Acme Corp checkout service."""\n',
    "src/checkout/config.py": '''"""Service configuration, read from a YAML file at start-up."""

from pathlib import Path

import yaml


def load_settings(path: Path) -> dict:
    """Read the service settings.

    Uses ``full_load`` rather than ``safe_load``, which is the whole point of
    this fixture: CVE-2020-14343 names that method, and a reachability analysis
    that cannot see this line has nothing to offer.
    """
    return yaml.full_load(path.read_text(encoding="utf-8"))
''',
    "src/checkout/client.py": '''"""Outbound HTTP for the checkout service."""

import ssl

import certifi


def trust_store() -> ssl.SSLContext:
    """Build a TLS context over the bundled root certificates."""
    return ssl.create_default_context(cafile=certifi.where())
''',
}

#: Case 2. ``certifi`` arrives through ``requests`` and is imported nowhere, so
#: the verdict is DECLARED and the remediation is an upgrade of ``requests``.
#: ``requests`` itself is imported but never calls ``rebuild_proxies``, which is
#: what CVE-2023-32681 names, so it is IMPORTED rather than SYMBOL_REFERENCED.
_BILLING_SOURCES = {
    "src/billing/__init__.py": '"""Acme Corp billing batch."""\n',
    "src/billing/run.py": '''"""Nightly billing export."""

import requests


def post_batch(url: str, payload: dict) -> int:
    """Send one batch and return the response status."""
    response = requests.post(url, json=payload, timeout=30)
    return response.status_code
''',
}

#: Case 1. ``py`` is vulnerable to CVE-2022-42969 and is a development
#: dependency: it is in the lockfile and it is not in the deployed artefact.
#: Ranking it as production work is treating a lockfile as a deployment.
#:
#: ``tests/test_render.py`` imports it, as a real repository's tests import
#: their tooling, so the import verdict is ``IMPORTED``. Only the development
#: grouping can deprioritize it, which is what makes this case able to fail.
_REPORTING_SOURCES = {
    "src/reporting/__init__.py": '"""Acme Corp internal reporting."""\n',
    "src/reporting/render.py": '''"""Render the weekly internal report."""

import jinja2


def render(template: str, rows: list[dict]) -> str:
    """Render ``template`` over ``rows``."""
    return jinja2.Template(template).render(rows=rows)
''',
    "tests/test_render.py": '''"""Tests for the weekly internal report."""

import py

from reporting.render import render


def test_render_counts_rows(tmpdir: py.path.local) -> None:
    """The template sees every row it is handed."""
    assert render("{{ rows|length }}", [{}, {}]) == "2"
''',
}

#: Case 5. A Go repository. This build has no Go parser, so nothing about it is
#: assessed — and it is named in the brief's gaps rather than omitted, because a
#: repository that silently contributes nothing reads as one with no exposure.
_EDGE_ROUTER_SOURCES = {
    "go.mod": """module github.com/acme-corp/acme-edge-router

go 1.22

require (
\tgithub.com/gorilla/mux v1.8.0
\tgopkg.in/yaml.v3 v3.0.0
)
""",
    "main.go": """package main

import (
\t"net/http"

\t"github.com/gorilla/mux"
)

func main() {
\tr := mux.NewRouter()
\thttp.ListenAndServe(":8080", r)
}
""",
}


@dataclass(frozen=True)
class _RepoSpec:
    """Everything needed to write one fixture repository and its inventory row."""

    name: str
    ecosystem: str
    owner_team: str
    deployed_to: tuple[str, ...]
    sources: dict[str, str]
    #: Rendered manifests. Empty for an ecosystem this build cannot read, which
    #: is what makes case 5 a real gap rather than a repository with no
    #: dependencies.
    manifests: dict[str, str]
    manifest_path: str


_SPECS: tuple[_RepoSpec, ...] = (
    _RepoSpec(
        name="acme-checkout",
        ecosystem="pypi",
        owner_team="customer-web",
        # Internet-facing and revenue-bearing, so a symbol-referenced finding
        # here has every factor pointing the same way and must reach the top.
        deployed_to=("acme-web-public-01", "acme-app-01"),
        sources=_CHECKOUT_SOURCES,
        manifests={
            "pyproject.toml": _pyproject(
                "acme-checkout",
                "checkout",
                {"pyyaml": "5.3.1", "certifi": "2023.5.7"},
                {"pytest": "7.4.0"},
            ),
            "poetry.lock": _lock(
                "\n".join(
                    (
                        _lock_entry("certifi", "2023.5.7", ("main",), {}),
                        _lock_entry("pytest", "7.4.0", ("dev",), {}),
                        _lock_entry("pyyaml", "5.3.1", ("main",), {}),
                    )
                )
            ),
        },
        manifest_path="poetry.lock",
    ),
    _RepoSpec(
        name="acme-billing-batch",
        ecosystem="pypi",
        owner_team="payments",
        # Revenue-bearing and regulated, so the deprioritization this case
        # exists to show is visible in dollars rather than in a verdict string
        # beside a host nobody has costed.
        deployed_to=("acme-pci-cardproc-01",),
        sources=_BILLING_SOURCES,
        manifests={
            "pyproject.toml": _pyproject(
                "acme-billing-batch",
                "billing",
                {"requests": "2.30.0"},
                {"pytest": "7.4.0"},
            ),
            "poetry.lock": _lock(
                "\n".join(
                    (
                        _lock_entry("certifi", "2023.5.7", ("main",), {}),
                        _lock_entry("charset-normalizer", "3.1.0", ("main",), {}),
                        _lock_entry("idna", "3.4", ("main",), {}),
                        _lock_entry("pytest", "7.4.0", ("dev",), {}),
                        _lock_entry(
                            "requests",
                            "2.30.0",
                            ("main",),
                            {
                                "certifi": ">=2017.4.17",
                                "charset-normalizer": ">=2,<4",
                                "idna": ">=2.5,<4",
                                "urllib3": ">=1.21.1,<3",
                            },
                        ),
                        _lock_entry("urllib3", "2.0.3", ("main",), {}),
                    )
                )
            ),
        },
        manifest_path="poetry.lock",
    ),
    _RepoSpec(
        name="acme-reporting",
        ecosystem="pypi",
        owner_team="data-platform",
        deployed_to=("acme-analytics-batch-01",),
        sources=_REPORTING_SOURCES,
        manifests={
            "pyproject.toml": _pyproject(
                "acme-reporting",
                "reporting",
                {"jinja2": "3.1.2"},
                {"py": "1.11.0", "pytest": "7.4.0"},
            ),
            "poetry.lock": _lock(
                "\n".join(
                    (
                        _lock_entry("jinja2", "3.1.2", ("main",), {}),
                        _lock_entry("py", "1.11.0", ("dev",), {}),
                        _lock_entry("pytest", "7.4.0", ("dev",), {}),
                    )
                )
            ),
        },
        manifest_path="poetry.lock",
    ),
    _RepoSpec(
        name="acme-edge-router",
        ecosystem="go",
        owner_team="network-engineering",
        deployed_to=("acme-edge-fw-01",),
        sources=_EDGE_ROUTER_SOURCES,
        manifests={},
        manifest_path="",
    ),
)


def write_tree(root: Path | None = None) -> list[Path]:
    """Write the miniature codebase to disk, byte-identically.

    Args:
        root: Override the output directory, for tests.

    Returns:
        Every file written, sorted, so a caller can assert on the whole set
        rather than on the ones it happened to think of.
    """
    base = root or REPOS_DIR
    written: list[Path] = []
    for spec in _SPECS:
        for relative, content in sorted({**spec.manifests, **spec.sources}.items()):
            path = base / spec.name / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            written.append(path)
    return sorted(written)


def build_repositories(root: Path | None = None) -> list[Repository]:
    """Read the written tree back into :class:`Repository` objects.

    Deliberately reads the files rather than constructing components in memory.
    The inventory must describe the tree that is actually on disk, and building
    it from the same constants that wrote it would let the two drift apart
    while every test still passed.
    """
    base = root or REPOS_DIR
    repositories: list[Repository] = []
    for spec in _SPECS:
        repo_root = base / spec.name
        if spec.ecosystem in READABLE_ECOSYSTEMS:
            manifest_path, components = read_python_manifest(repo_root)
        else:
            manifest_path, components = "", ()
        repositories.append(
            Repository(
                name=spec.name,
                root_path=f"{_ROOT_PREFIX}/{spec.name}",
                manifest_path=manifest_path,
                ecosystem=spec.ecosystem,
                components=components,
                deployed_to=spec.deployed_to,
                owner_team=spec.owner_team,
            )
        )
    return repositories


def render(assets: list[Asset], repositories: list[Repository]) -> str:
    """Render the combined inventory as the JSON document the loader reads."""
    payload = {
        "assets": [json.loads(asset.model_dump_json()) for asset in assets],
        "repositories": [json.loads(repo.model_dump_json()) for repo in repositories],
    }
    return json.dumps(payload, indent=2, sort_keys=False) + "\n"


def main(settings: Settings | None = None) -> None:
    """Regenerate the tree and the inventory that points at it."""
    resolved = settings or get_settings()
    write_tree()
    assets = build_inventory(resolved)
    INVENTORY_PATH.write_text(render(assets, build_repositories()), encoding="utf-8")


if __name__ == "__main__":  # pragma: no cover
    main()
