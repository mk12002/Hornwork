"""Where AI agent clients keep their configuration, and how to read it.

Every agent client — Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini
CLI, Codex, Zed, Cline, Continue — stores three kinds of security-relevant state:

- **MCP server configs** — which servers the client launches, with what command,
  arguments, environment, and credentials;
- **agent settings** — hooks that run shell commands, permission/auto-approve modes,
  API base-URL overrides;
- **context** — instruction files (``CLAUDE.md``, ``AGENTS.md``, ``.cursorrules``…)
  and installable **skills** (``SKILL.md`` bundles) that the model reads as trusted.

This module knows *where* those live (per OS, user- and project-scope) and parses
every MCP-config dialect into one :class:`MCPServerEntry` shape. It is pure: it
reads files, never launches a server, and imports nothing from the suite, so all
three tools can share it.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tomllib
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

ArtifactKind = Literal["mcp_config", "agent_settings", "context", "skills_dir"]
Scope = Literal["user", "project"]

# Context files are capped well below anything a real instruction file reaches; a
# multi-megabyte "CLAUDE.md" is itself suspicious and not worth parsing in full.
MAX_CONFIG_BYTES = 4 * 1024 * 1024


@dataclass(frozen=True)
class ClientArtifact:
    """One security-relevant file or directory belonging to an agent client."""

    client: str
    kind: ArtifactKind
    path: Path
    scope: Scope


@dataclass
class MCPServerEntry:
    """One MCP server declared in a client config, in a dialect-neutral shape."""

    name: str
    source: Path
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    transport: str | None = None  # stdio | sse | http | streamable-http
    disabled: bool = False

    def command_line(self) -> str:
        """The launch command as one display string (or the URL for a remote server)."""
        if self.command:
            return " ".join([self.command, *self.args]).strip()
        return self.url or ""


# --------------------------------------------------------------------------- #
# Tolerant JSON (VS Code / Zed settings are JSONC: comments + trailing commas)
# --------------------------------------------------------------------------- #

_TRAILING_COMMA = re.compile(r",(\s*[}\]])")


def _strip_jsonc(text: str) -> str:
    """Remove ``//`` and ``/* */`` comments outside strings, then trailing commas."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            nl = text.find("\n", i)
            i = n if nl == -1 else nl
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
        else:
            out.append(ch)
            i += 1
    return _TRAILING_COMMA.sub(r"\1", "".join(out))


def load_config(path: Path) -> Any:
    """Parse a JSON / JSONC / TOML / YAML config, bounded. Returns ``None`` on failure."""
    try:
        with path.open("rb") as fh:
            raw = fh.read(MAX_CONFIG_BYTES)
    except OSError:
        return None
    text = raw.decode("utf-8", errors="replace").lstrip("﻿")
    suffix = path.suffix.lower()
    if suffix == ".toml":
        try:
            return tomllib.loads(text)
        except (ValueError, RecursionError):
            return None
    if suffix in {".yaml", ".yml"}:
        import yaml

        from hornwork_core.untrusted import load_yaml

        try:
            return load_yaml(text)
        except (yaml.YAMLError, RecursionError):
            return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        try:
            return json.loads(_strip_jsonc(text))
        except (ValueError, RecursionError):
            return None


def is_unreadable_config(path: Path) -> bool:
    """True if a config has content but does not parse, so nothing in it was checked."""
    try:
        with path.open("rb") as fh:
            empty = not fh.read(MAX_CONFIG_BYTES).strip(b"\xef\xbb\xbf \t\r\n")
    except OSError:
        return True
    return not empty and load_config(path) is None


# --------------------------------------------------------------------------- #
# MCP config dialects → MCPServerEntry
# --------------------------------------------------------------------------- #


def _str_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value if isinstance(v, str | int | float)]
    if isinstance(value, str):
        return [value]
    return []


def _str_map(value: Any) -> dict[str, str]:
    if not isinstance(value, Mapping):
        return {}
    return {str(k): str(v) for k, v in value.items() if isinstance(v, str | int | float | bool)}


def _entry(name: str, cfg: Any, source: Path) -> MCPServerEntry | None:
    if not isinstance(cfg, Mapping):
        return None
    # Zed nests the launch spec under "command": {"path", "args", "env"}.
    command: Any = cfg.get("command")
    args = _str_list(cfg.get("args"))
    env = _str_map(cfg.get("env"))
    if isinstance(command, Mapping):
        args = _str_list(command.get("args")) or args
        env = _str_map(command.get("env")) or env
        command = command.get("path") or command.get("command")
    url = cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl")
    if not command and not url:
        return None
    transport = cfg.get("type") or cfg.get("transport")
    disabled = bool(cfg.get("disabled", False)) or cfg.get("enabled") is False
    return MCPServerEntry(
        name=str(name),
        source=source,
        command=str(command) if command else None,
        args=args,
        env=env,
        url=str(url) if url else None,
        headers=_str_map(cfg.get("headers")),
        transport=str(transport) if transport else ("stdio" if command else None),
        disabled=disabled,
    )


def _server_maps(data: Any) -> Iterator[Mapping[str, Any]]:
    """Yield every ``{name: server_cfg}`` mapping in any known config dialect."""
    if not isinstance(data, Mapping):
        return
    for key in ("mcpServers", "servers", "context_servers", "mcp_servers"):
        block = data.get(key)
        if isinstance(block, Mapping):
            yield block
    mcp = data.get("mcp")  # VS Code user settings: {"mcp": {"servers": {...}}}
    if isinstance(mcp, Mapping) and isinstance(mcp.get("servers"), Mapping):
        yield mcp["servers"]
    projects = data.get("projects")  # ~/.claude.json: per-project server blocks
    if isinstance(projects, Mapping):
        for proj in projects.values():
            if isinstance(proj, Mapping) and isinstance(proj.get("mcpServers"), Mapping):
                yield proj["mcpServers"]


def parse_mcp_servers(data: Any, source: Path) -> list[MCPServerEntry]:
    """Extract every MCP server declared in an already-parsed config document.

    Understands ``mcpServers`` (Claude, Cursor, Windsurf, Gemini, Cline), ``servers``
    (VS Code ``mcp.json``), ``mcp.servers`` (VS Code settings), ``context_servers``
    (Zed), ``mcp_servers`` (Codex TOML), and ``projects.*.mcpServers`` (Claude Code).
    """
    out: list[MCPServerEntry] = []
    for block in _server_maps(data):
        for name, cfg in block.items():
            entry = _entry(str(name), cfg, source)
            if entry is not None:
                out.append(entry)
    return out


def read_mcp_servers(path: Path) -> list[MCPServerEntry]:
    """Load ``path`` and return the MCP servers it declares (empty if none/unparseable)."""
    return parse_mcp_servers(load_config(path), path)


def looks_like_mcp_config(data: Any) -> bool:
    """Whether a parsed document declares at least one MCP server."""
    return any(True for _ in _server_maps(data))


# --------------------------------------------------------------------------- #
# Project-scope classification (used when walking a repository)
# --------------------------------------------------------------------------- #

# Instruction files the model reads as trusted context.
CONTEXT_FILENAMES = frozenset(
    {
        "claude.md",
        "claude.local.md",
        "agents.md",
        "agent.md",
        "gemini.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        "copilot-instructions.md",
        "skill.md",
    }
)
# Directories whose markdown files are context (rules, commands, sub-agents).
_CONTEXT_DIRS = (
    (".cursor", "rules"),
    (".windsurf", "rules"),
    (".clinerules",),
    (".claude", "commands"),
    (".claude", "agents"),
    (".github", "instructions"),
    (".github", "prompts"),
    (".gemini", "commands"),
)
_MCP_CONFIG_NAMES = frozenset(
    {".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json",
     "cline_mcp_settings.json", "mcp_settings.json"}
)
_SETTINGS_PARENTS = frozenset({".claude", ".gemini", ".vscode", ".codex", ".zed"})


def classify_project_file(rel: Path) -> ArtifactKind | None:
    """Classify a repository-relative path as an agent artifact, or ``None``.

    Skills are identified by their ``SKILL.md``; the files bundled beside it are
    attributed by the scanner, which knows the skill's root.
    """
    name = rel.name.lower()
    parts = tuple(p.lower() for p in rel.parts)
    if name in CONTEXT_FILENAMES:
        return "context"
    if name.endswith((".md", ".mdc", ".txt")) or "." not in name:
        for prefix in _CONTEXT_DIRS:
            if len(parts) > len(prefix) and _contains_seq(parts[:-1], prefix):
                return "context"
    if name in _MCP_CONFIG_NAMES:
        return "mcp_config"
    parent = parts[-2] if len(parts) >= 2 else ""
    if parent in _SETTINGS_PARENTS and name in {
        "settings.json", "settings.local.json", "config.toml"
    }:
        return "agent_settings"
    return None


def _contains_seq(parts: tuple[str, ...], seq: tuple[str, ...]) -> bool:
    k = len(seq)
    return any(parts[i : i + k] == seq for i in range(len(parts) - k + 1))


# --------------------------------------------------------------------------- #
# User-scope locations (the machine audit)
# --------------------------------------------------------------------------- #


def _app_support(home: Path, env: Mapping[str, str], platform: str) -> Path:
    """The per-user application-data directory (where Electron apps keep config)."""
    if platform.startswith("win"):
        return Path(env.get("APPDATA") or home / "AppData" / "Roaming")
    if platform == "darwin":
        return home / "Library" / "Application Support"
    return Path(env.get("XDG_CONFIG_HOME") or home / ".config")


def user_artifacts(
    home: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> list[ClientArtifact]:
    """Every known user-scope agent artifact location that exists on this machine.

    ``home``/``env``/``platform`` are injectable so the table is testable on any OS.
    """
    home = home or Path.home()
    env = os.environ if env is None else env
    platform = platform or sys.platform
    app = _app_support(home, env, platform)
    xdg = Path(env.get("XDG_CONFIG_HOME") or home / ".config")
    codex_home = Path(env.get("CODEX_HOME") or home / ".codex")
    vscode_variants = {
        "Code": "vscode",
        "Code - Insiders": "vscode-insiders",
        "VSCodium": "vscodium",
        "Cursor": "cursor",
        "Windsurf": "windsurf",
    }

    candidates: list[ClientArtifact] = [
        # Claude Code
        ClientArtifact("claude-code", "mcp_config", home / ".claude.json", "user"),
        ClientArtifact("claude-code", "agent_settings", home / ".claude" / "settings.json", "user"),
        ClientArtifact(
            "claude-code", "agent_settings", home / ".claude" / "settings.local.json", "user"
        ),
        ClientArtifact("claude-code", "context", home / ".claude" / "CLAUDE.md", "user"),
        ClientArtifact("claude-code", "skills_dir", home / ".claude" / "skills", "user"),
        ClientArtifact("claude-code", "skills_dir", home / ".claude" / "commands", "user"),
        ClientArtifact("claude-code", "skills_dir", home / ".claude" / "agents", "user"),
        ClientArtifact("claude-code", "skills_dir", home / ".claude" / "plugins", "user"),
        # Claude Desktop
        ClientArtifact(
            "claude-desktop", "mcp_config", app / "Claude" / "claude_desktop_config.json", "user"
        ),
        # Cursor
        ClientArtifact("cursor", "mcp_config", home / ".cursor" / "mcp.json", "user"),
        ClientArtifact("cursor", "skills_dir", home / ".cursor" / "rules", "user"),
        # Windsurf
        ClientArtifact(
            "windsurf", "mcp_config", home / ".codeium" / "windsurf" / "mcp_config.json", "user"
        ),
        # Gemini CLI
        ClientArtifact("gemini-cli", "mcp_config", home / ".gemini" / "settings.json", "user"),
        ClientArtifact("gemini-cli", "context", home / ".gemini" / "GEMINI.md", "user"),
        # OpenAI Codex CLI
        ClientArtifact("codex", "mcp_config", codex_home / "config.toml", "user"),
        ClientArtifact("codex", "context", codex_home / "AGENTS.md", "user"),
        # Zed
        ClientArtifact("zed", "mcp_config", xdg / "zed" / "settings.json", "user"),
        # Continue
        ClientArtifact("continue", "mcp_config", home / ".continue" / "config.json", "user"),
        ClientArtifact("continue", "mcp_config", home / ".continue" / "config.yaml", "user"),
        ClientArtifact("continue", "skills_dir", home / ".continue" / "mcpServers", "user"),
        # Generic cross-client skills location
        ClientArtifact("agents", "skills_dir", home / ".agents" / "skills", "user"),
    ]
    for variant, client in vscode_variants.items():
        user_dir = app / variant / "User"
        candidates.append(ClientArtifact(client, "mcp_config", user_dir / "mcp.json", "user"))
        candidates.append(
            ClientArtifact(client, "agent_settings", user_dir / "settings.json", "user")
        )
        cline = (
            user_dir / "globalStorage" / "saoudrizwan.claude-dev" / "settings"
            / "cline_mcp_settings.json"
        )
        candidates.append(ClientArtifact("cline", "mcp_config", cline, "user"))

    seen: set[Path] = set()
    found: list[ClientArtifact] = []
    for art in candidates:
        if art.path in seen:
            continue
        seen.add(art.path)
        try:
            exists = art.path.is_dir() if art.kind == "skills_dir" else art.path.is_file()
        except OSError:
            exists = False
        if exists:
            found.append(art)
    return found
