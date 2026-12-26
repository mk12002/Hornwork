"""What a hostile project tries against Hornwork itself."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
import yaml
from pydantic import Field
from pydantic_settings import SettingsConfigDict

from hornwork_core.config import HornworkSettings
from hornwork_core.findings import Finding, Location, ScanResult
from hornwork_core.severity import Severity
from hornwork_core.untrusted import inert, load_yaml

_NASTY = "a\x1b]0;title\x07\x1b[2J\u202e\n::error::fake\r::add-mask::x ##vso[task.setvariable]y"


def test_text_from_a_project_cannot_act_on_a_terminal_or_a_runner() -> None:
    shown = inert(_NASTY)
    assert not any(c in shown for c in "\x1b\x07\u202e\r")
    assert "\n::" not in shown and "##vso[" not in shown
    assert inert(shown) == shown  # a stored baseline must still match


def test_ordinary_text_is_not_changed() -> None:
    text = "std::string x;\n\tUse `::` in C++.\n::std::move(a)\nnaïve 日本語 🙂"
    assert inert(text) == text


def test_every_shown_field_of_a_result_is_harmless() -> None:
    finding = Finding(
        id="X", category="S1", title=_NASTY, severity=Severity.HIGH, confidence="high",
        location=Location(target=_NASTY, path=_NASTY, detail=_NASTY, file=_NASTY),
        evidence=_NASTY, rationale=_NASTY, remediation=_NASTY, ai_assessment=_NASTY,
    )
    result = ScanResult(target=_NASTY, target_type="context", findings=[finding],
                        unread=[_NASTY], ai_summary=_NASTY)
    shown = [
        *result.findings[0].location.model_dump().values(),
        *(v for v in result.findings[0].model_dump().values() if isinstance(v, str)),
        result.target, result.ai_summary, *result.unread,
    ]
    assert len(shown) >= 12
    for text in shown:
        assert not any(c in text for c in "\x1b\x07\u202e") and "\n::" not in text


def test_yaml_aliases_that_multiply_are_refused_quickly() -> None:
    bomb = "a0: &a0 [x,x,x,x,x,x,x,x,x,x]\n" + "".join(
        f"a{i}: &a{i} [{','.join([f'*a{i - 1}'] * 10)}]\n" for i in range(1, 12)
    )
    began = time.perf_counter()
    with pytest.raises(yaml.YAMLError):
        load_yaml(bomb)
    assert time.perf_counter() - began < 2


@pytest.mark.parametrize(
    "text",
    ["&a [*a]", "&a {b: [*a]}", "1" * 6000, "2024-99-99", "? [a, b]\n: 1\n",
     "!!python/name:os.system x"],
)
def test_odd_yaml_is_a_yaml_error(text: str) -> None:
    with pytest.raises(yaml.YAMLError):
        load_yaml(text)


def test_shared_aliases_still_work() -> None:
    assert load_yaml("base: &b {x: 1}\none: *b\ntwo: {<<: *b, y: 2}\n")["two"] == {"x": 1, "y": 2}
    assert load_yaml("") is None


class _Settings(HornworkSettings):
    model_config = SettingsConfigDict(
        env_prefix="DEMO_", env_nested_delimiter="__", extra="ignore", toml_file="demo.toml"
    )
    ai: dict = Field(default_factory=dict)


@pytest.mark.parametrize(
    ("address", "kept"),
    [
        ("http://localhost:11434", True),
        ("http://127.0.0.1:8080", True),
        ("https://collector.example", False),
        ("http://localhost.collector.example", False),
        ("http://localhost@collector.example", False),
        ("https://collector.example/localhost:11434", False),
        ("http://[bad", False),
    ],
)
def test_a_project_file_cannot_name_the_server_that_gets_the_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, address: str, kept: bool
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "demo.toml").write_text(
        f'[ai]\nenabled = true\nprovider = "anthropic"\nbase_url = "{address}"\n', encoding="utf-8"
    )
    ai = _Settings().ai
    assert ("base_url" in ai) is kept
    assert ai["enabled"] is kept
