"""Cases reported while writing the learning guide for 0.4.0."""

from __future__ import annotations

from pathlib import Path

import pytest
from hornwork_core.findings import ScanResult
from hornwork_core.severity import Severity

from keepward.rules import RuleEngine, load_rules
from keepward.scanner import KeepwardScanner


def audit(tmp_path: Path, tools: str) -> ScanResult:
    path = tmp_path / "agent.yaml"
    path.write_text(f"name: a\nsystem_prompt: Help.\ntools:\n{tools}", encoding="utf-8")
    return KeepwardScanner(RuleEngine(load_rules())).scan(str(path))


def test_tools_that_were_not_understood_are_named(tmp_path):
    result = audit(tmp_path, "  - {name: ledger}\n  - {name: run_shell}\n")
    assert result.coverage == "partial"
    assert "'ledger'" in result.coverage_note() and "run_shell" not in result.coverage_note()
    assert result.exit_code(Severity.CRITICAL, require_complete=True) == 1


@pytest.mark.parametrize(
    "tool",
    [
        "{name: ledger, description: Query the accounts database}",
        "{name: ledger, capabilities: [db_read]}",
        "{name: calculator, capabilities: []}",
    ],
)
def test_a_description_or_a_declaration_settles_it(tmp_path, tool):
    assert audit(tmp_path, f"  - {tool}\n").coverage == "complete"


def test_an_agent_without_tools_is_complete(tmp_path):
    path = tmp_path / "agent.yaml"
    path.write_text("name: a\nsystem_prompt: Help.\ntools: []\n", encoding="utf-8")
    assert KeepwardScanner(RuleEngine(load_rules())).scan(str(path)).coverage == "complete"
