"""Suite-wide packaging invariants.

Five packages release together from one tag, so their versions must agree — and each
package's ``__version__`` must match its ``pyproject.toml``. That pair drifts silently:
the wheel reports one version, ``hornwork version`` reports another, and nothing fails
until someone tries to reproduce a scan from a version string in a report.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
# directory -> importable module name
PACKAGES = {
    "hornwork-core": "hornwork_core",
    "bartizan": "bartizan",
    "keepward": "keepward",
    "muniment": "muniment",
    "hornwork": "hornwork",
}
# directory -> PyPI distribution name. The tools were renamed in 0.3.0 because their
# old names collided with existing security products (Airlock Digital, Warden AI,
# Manifest Cyber), and the suite was renamed from Bulwark to Hornwork in 0.4.0 because
# PyPI refused `bulwarkai` as too similar to `bulwark-ai`, and five other AI-security
# projects already publish under "bulwark-*". This test keeps the names from drifting back.
DISTRIBUTIONS = {
    "hornwork-core": "hornwork-core",
    "bartizan": "bartizan",
    "keepward": "keepward",
    "muniment": "muniment",
    "hornwork": "hornwork",
}
# The CLI each package installs.
COMMANDS = {
    "bartizan": "bartizan",
    "keepward": "keepward",
    "muniment": "muniment",
    "hornwork": "hornwork",
}
# Names that belong to other projects on PyPI. PyPI also rejects a new project whose
# name is merely *similar* to an existing one, so names are compared the way PyPI
# compares them (see `_pypi_similarity_key`).
FORBIDDEN = {
    "airlock", "warden", "manifest",
    "bulwark", "bulwark-ai", "bulwark-mcp", "bulwark-guard", "bulwark-sdk",
    "bulwark-scanner", "bulwark-agent-security",
}


def _pypi_similarity_key(name: str) -> str:
    """PyPI's "too similar" check: case, separators and o/0, l/i/1 lookalikes ignored."""
    key = re.sub(r"[-_.]+", "", name.lower())
    return key.replace("o", "0").replace("l", "1").replace("i", "1")


def _declared_name(pkg: str) -> str:
    data = tomllib.loads((REPO_ROOT / "packages" / pkg / "pyproject.toml").read_text("utf-8"))
    return str(data["project"]["name"])


def _declared_version(pkg: str) -> str:
    data = tomllib.loads((REPO_ROOT / "packages" / pkg / "pyproject.toml").read_text("utf-8"))
    return str(data["project"]["version"])


def _module_version(pkg: str, module: str) -> str:
    src = (REPO_ROOT / "packages" / pkg / "src" / module / "__init__.py").read_text("utf-8")
    match = re.search(r'__version__\s*=\s*"([^"]+)"', src)
    assert match, f"{module}/__init__.py declares no __version__"
    return match.group(1)


@pytest.mark.parametrize("pkg,module", PACKAGES.items(), ids=list(PACKAGES))
def test_pyproject_and_module_versions_agree(pkg: str, module: str) -> None:
    assert _declared_version(pkg) == _module_version(pkg, module), (
        f"{pkg}: pyproject.toml and {module}.__version__ disagree — "
        "the wheel and the runtime would report different versions"
    )


def test_all_packages_share_one_version() -> None:
    """Lockstep releases: one tag publishes all five, so they must agree."""
    versions = {pkg: _declared_version(pkg) for pkg in PACKAGES}
    assert len(set(versions.values())) == 1, f"version skew across the workspace: {versions}"


def test_pre_commit_shim_installs_this_version() -> None:
    """pre-commit installs the repo root, which pins the release it runs."""
    root = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    version = _declared_version("hornwork")
    assert root["version"] == version
    assert root["dependencies"] == [f"hornwork=={version}"]


def test_readme_action_example_uses_this_version() -> None:
    readme = (REPO_ROOT / "README.md").read_text("utf-8")
    pins = set(re.findall(r"mk12002/Hornwork(?:/packages/bartizan)?@v([0-9.]+[0-9])", readme))
    assert pins == {_declared_version("hornwork")}


def test_src_layout_is_used_everywhere() -> None:
    """Every package keeps its module under src/ so imports resolve to the installed
    wheel rather than the working directory — which is what catches a data file
    missing from the distribution."""
    for pkg, module in PACKAGES.items():
        assert (REPO_ROOT / "packages" / pkg / "src" / module).is_dir(), f"{pkg} is not src-layout"
        assert not (REPO_ROOT / "packages" / pkg / module).exists(), (
            f"{pkg}: a flat {module}/ still exists alongside src/ — imports are ambiguous"
        )


def test_distribution_names_are_the_vetted_ones() -> None:
    """Never publish under a name that belongs to another project on PyPI."""
    for pkg, expected in DISTRIBUTIONS.items():
        actual = _declared_name(pkg)
        assert actual == expected, f"{pkg}: distribution name is {actual!r}, expected {expected!r}"
        taken = {_pypi_similarity_key(n): n for n in FORBIDDEN}
        clash = taken.get(_pypi_similarity_key(actual))
        assert clash is None, f"{pkg}: PyPI treats {actual!r} as the existing project {clash!r}"


def test_no_package_ships_a_colliding_import_name() -> None:
    """Two PyPI projects shipping the same top-level module overwrite each other."""
    for pkg, module in PACKAGES.items():
        assert module not in {n.replace("-", "_") for n in FORBIDDEN}, (
            f"{pkg}: import name {module!r} collides on PyPI"
        )


def test_cli_commands_are_short() -> None:
    """Each tool and the suite install their own short command."""
    for pkg, command in COMMANDS.items():
        data = tomllib.loads((REPO_ROOT / "packages" / pkg / "pyproject.toml").read_text("utf-8"))
        scripts = data["project"].get("scripts", {})
        assert command in scripts, f"{pkg}: expected a `{command}` script, got {list(scripts)}"
        assert len(command) <= 8, f"{pkg}: `{command}` is too long to type every time"


def test_every_package_declares_its_wheel_contents() -> None:
    """hatch must be told to package src/<module>, or the wheel ships empty."""
    for pkg, module in PACKAGES.items():
        text = (REPO_ROOT / "packages" / pkg / "pyproject.toml").read_text("utf-8")
        assert f'packages = ["src/{module}"]' in text, f"{pkg}: wheel packages path not set to src/"


AUTHOR = "Mohit Kumar"


@pytest.mark.parametrize("pkg", PACKAGES)
def test_every_package_credits_its_author_and_ships_the_license(pkg: str) -> None:
    """PyPI shows this metadata permanently for each version, and Apache-2.0 requires the
    LICENSE and NOTICE to travel with every distribution."""
    root = REPO_ROOT / "packages" / pkg
    data = tomllib.loads((root / "pyproject.toml").read_text("utf-8"))
    assert [a["name"] for a in data["project"]["authors"]] == [AUTHOR]
    for name in ("LICENSE", "NOTICE"):
        shipped = (root / name).read_text("utf-8")
        assert shipped == (REPO_ROOT / name).read_text("utf-8"), f"{pkg}/{name} is out of date"
        assert f"Copyright 2026 {AUTHOR}" in shipped
