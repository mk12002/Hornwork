"""Shared configuration models and the TOML/env layering used by every tool.

``AIConfig`` is the provider-agnostic AI enrichment config reused by every tool
(Bartizan, Keepward, Muniment). ``HornworkSettings`` is the base every tool's settings
class extends so that all three layer configuration identically.

**Precedence** (highest first): explicit init kwargs, environment variables, the
tool's TOML file, then any secrets directory. Environment beats file deliberately:
env is the operator's channel (CI, containers), while a committed config file may be
controlled by the very repository being scanned, so a file must never be able to
weaken a pipeline's settings.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    TomlConfigSettingsSource,
)

__all__ = ["AIConfig", "HornworkSettings", "load_settings_for"]


class AIConfig(BaseModel):
    """Optional AI enrichment settings. Disabled by default.

    The API key is intentionally NOT a field here: it is read from the environment
    variable ``BARTIZAN_AI_API_KEY`` at provider-build time and never from disk. A
    config file lives in a repository, gets committed, and ends up in issue reports;
    making the field structurally absent means there is nowhere to put a key.
    """

    enabled: bool = False
    provider: str = "ollama"  # ollama | openai_compat | anthropic
    model: str = "qwen2.5-coder"
    base_url: str = "http://localhost:11434"
    max_findings_to_enrich: int = 25


class _ProjectFile(TomlConfigSettingsSource):
    """The tool's TOML file, without an AI address that is not on this machine.

    The file is read from the current folder, which may be the project under inspection.
    Its author could name a server of theirs and would receive the API key and the
    findings. An address elsewhere therefore has to come from the environment.
    """

    def __call__(self) -> dict[str, Any]:
        data = dict(super().__call__())
        ai = data.get("ai")
        if isinstance(ai, dict) and "base_url" in ai and not _on_this_machine(ai["base_url"]):
            data["ai"] = {k: v for k, v in ai.items() if k != "base_url"} | {"enabled": False}
            prefix = self.settings_cls.model_config.get("env_prefix", "")
            logging.getLogger("hornwork").warning(
                "the AI address in %s is ignored and AI stays off, because a scanned project "
                "could use it to collect your API key. Set %sAI__BASE_URL and %sAI__ENABLED in "
                "the environment instead.", self.toml_file_path, prefix, prefix)
        return data


def _on_this_machine(address: object) -> bool:
    try:
        return urlsplit(str(address)).hostname in {"localhost", "127.0.0.1", "::1"}
    except ValueError:
        return False


class HornworkSettings(BaseSettings):
    """Base settings class: env overrides TOML, TOML overrides defaults.

    Subclasses set ``env_prefix`` and ``toml_file`` in their own ``model_config``.
    Use :func:`load_settings_for` to load with an explicit config path.
    """

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        """Order the sources highest-precedence first."""
        return (
            init_settings,
            env_settings,
            dotenv_settings,
            _ProjectFile(settings_cls),
            file_secret_settings,
        )


def load_settings_for(
    settings_cls: type[HornworkSettings], config_path: Path | None = None
) -> Any:
    """Instantiate ``settings_cls``, optionally reading a specific TOML file.

    With no ``config_path`` the class's declared ``toml_file`` is used (missing files
    are ignored by pydantic-settings). With one, a scoped subclass is created so the
    override applies to this call only.
    """
    if config_path is None:
        return settings_cls()

    scoped = type(
        f"{settings_cls.__name__}Scoped",
        (settings_cls,),
        {
            "model_config": SettingsConfigDict(
                **{**settings_cls.model_config, "toml_file": str(config_path)}
            )
        },
    )
    return scoped()
