"""Shared pytest fixtures and paths."""

from __future__ import annotations

import importlib.util
from collections.abc import Iterator
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "fixtures"
MODEL_FIXTURES = FIXTURES / "model"
_FIXTURE_TYPES = {".bin", ".safetensors", ".json", ".txt", ".md"}


def _load_model_builder():
    spec = importlib.util.spec_from_file_location(
        "bartizan_fixture_builder", MODEL_FIXTURES / "build_fixtures.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def model_fixtures(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Build the model fixtures into a temp dir (never over the committed ones).

    Pickle bytes depend on the Python version and on the system (``nt`` or ``posix``),
    so building in place left changed files in the checkout after every test run.
    """
    root = tmp_path_factory.mktemp("model")
    _load_model_builder().build_all(root)
    return root


@pytest.fixture(scope="session", autouse=True)
def _committed_model_fixtures_stay_unchanged() -> Iterator[None]:
    """Fail the run if any test writes to the committed fixtures."""

    def snapshot() -> dict[Path, bytes]:
        return {p: p.read_bytes() for p in MODEL_FIXTURES.rglob("*") if p.suffix in _FIXTURE_TYPES}

    before = snapshot()
    yield
    assert snapshot() == before, "a test changed the committed model fixtures"


CONTEXT_FIXTURES = FIXTURES / "context"


def _load_context_builder():
    spec = importlib.util.spec_from_file_location(
        "bartizan_context_fixture_builder", CONTEXT_FIXTURES / "build_fixtures.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def context_fixtures(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """Build the agent-context fixtures into a temp dir (never into the repo).

    They are built rather than committed because a poisoned AGENTS.md / SKILL.md in
    the checkout would be read by coding agents working on this repository.
    """
    return _load_context_builder().build_all(tmp_path_factory.mktemp("context"))


@pytest.fixture(autouse=True)
def _no_forced_color(monkeypatch: pytest.MonkeyPatch) -> None:
    """CLI assertions match plain text; a CI that sets FORCE_COLOR must not break them."""
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    monkeypatch.setenv("NO_COLOR", "1")
