"""A mistyped path must not pass a build."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from hornwork.cli import app


@pytest.mark.parametrize(
    "command",
    [
        ["scan"],
        ["model"],
        ["bom"],
        ["context"],
        ["tools"],
        ["audit"],
        ["lock"],
        ["bartizan", "scan", "model"],
        ["keepward", "audit"],
        ["muniment", "scan"],
        ["model", "--format", "json"],
        ["bom", "--format", "cyclonedx"],
        ["muniment", "components"],
        ["muniment", "diff", "."],
        ["keepward", "import"],
        ["mcp"],
    ],
)
def test_a_missing_path_exits_2(command, tmp_path):
    result = CliRunner().invoke(app, [*command, str(tmp_path / "typo")])
    assert result.exit_code == 2


@pytest.mark.parametrize("fmt", ["cyclonedx", "vex"])
def test_cyclonedx_version_can_be_chosen(tmp_path, fmt):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")

    def version(*extra: str) -> str:
        args = ["bom", str(tmp_path), "--format", fmt, "--fail-on", "critical", *extra]
        return json.loads(CliRunner().invoke(app, args).stdout)["specVersion"]

    assert version() == "1.6"
    assert version("--cyclonedx", "1.7") == "1.7"
    assert CliRunner().invoke(app, ["bom", str(tmp_path), "--cyclonedx", "1.5"]).exit_code == 2
