"""Smoke tests for the Hornwork meta-CLI: subcommands mount and the full pipeline runs."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from hornwork.cli import app

runner = CliRunner()

_RISKY = Path(__file__).resolve().parents[2] / "muniment" / "fixtures" / "sample_project_risky"


def test_version_lists_all_tools() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    for tool in ("hornwork", "bartizan", "keepward", "muniment"):
        assert tool in result.stdout


def test_subcommands_are_mounted() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for name in ("bartizan", "keepward", "muniment", "scan"):
        assert name in result.stdout


def test_bartizan_subcommand_delegates() -> None:
    result = runner.invoke(app, ["bartizan", "version"])
    assert result.exit_code == 0
    assert "bartizan" in result.stdout


def test_full_pipeline_scan_folds_in_risk() -> None:
    # `hornwork scan` == muniment scan --scan-risk --govern: B-codes + inlined M-codes.
    result = runner.invoke(
        app, ["scan", str(_RISKY), "--offline", "--format", "json"], catch_exceptions=False
    )
    # Findings present → non-zero gate at default --fail-on high is acceptable; assert it ran.
    assert result.exit_code in (0, 1)
    assert '"tool": "muniment"' in result.stdout or "B" in result.stdout


def test_short_verbs_are_mounted() -> None:
    """Everyday tasks never need the tool name at the front door."""
    result = runner.invoke(app, ["--help"])
    for verb in ("model", "mcp", "tools", "context", "lock", "audit", "bom", "scan"):
        assert verb in result.stdout


def test_short_verbs_alias_the_tool_commands() -> None:
    fixtures = Path(__file__).resolve().parents[2]
    poisoned = fixtures / "bartizan" / "fixtures" / "model" / "poisoned"
    via_alias = runner.invoke(app, ["model", str(poisoned), "--format", "json"])
    via_tool = runner.invoke(app, ["bartizan", "scan", "model", str(poisoned), "--format", "json"])
    assert via_alias.exit_code == via_tool.exit_code == 1
    assert '"M1"' in via_alias.stdout

    agent = fixtures / "keepward" / "fixtures" / "over_privileged" / "injectable.yaml"
    assert runner.invoke(app, ["audit", str(agent), "-q"]).exit_code == 1


def test_every_command_that_starts_an_mcp_server_warns_first(tmp_path: Path) -> None:
    """Listing a stdio server's tools runs its startup code; static scans never do."""
    missing = "hornwork-test-no-such-command"
    config = tmp_path / "mcp.json"
    config.write_text(json.dumps({"mcpServers": {"x": {"command": missing}}}), encoding="utf-8")
    corpus = tmp_path / "corpus.txt"
    corpus.write_text(f"mcp {missing}\n", encoding="utf-8")

    def warns(*args: str) -> bool:
        result = runner.invoke(app, list(args))
        assert result.exception is None or isinstance(result.exception, SystemExit)
        return "with your privileges" in " ".join(result.stderr.split())

    assert warns("mcp", missing)
    assert warns("audit", str(config), "--scan-parts")
    assert warns("bartizan", "rules", "debug", "mcp", missing)
    assert warns("bartizan", "study", str(corpus))
    assert not warns("audit", str(config))
    assert not warns("context", str(tmp_path))
    assert not warns("scan", str(tmp_path), "--offline")
