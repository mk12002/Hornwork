"""Import an MCP client config from any agent client into an AgentSpec.

Understands every dialect :mod:`hornwork_core.clients` does — ``mcpServers``
(Claude Desktop/Code, Cursor, Windsurf, Gemini CLI, Cline), ``servers`` (VS Code
``mcp.json``), ``context_servers`` (Zed), ``mcp_servers`` (Codex TOML), and
``projects.*.mcpServers`` (``~/.claude.json``).

Servers are recorded as references, which trips A9 (unscanned parts) and feeds
``--scan-parts``. For well-known servers the :mod:`keepward.catalog` adds an
*inferred* aggregate tool with the capabilities that server is known to grant, so
toxic combinations (A2) and missing gates (A3) surface from the config alone —
without starting or connecting to anything. When a server's Python, JavaScript or
TypeScript code is on this machine, its real tools replace that guess:
:mod:`keepward.servercode` reads the code.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from hornwork_core.clients import looks_like_mcp_config, parse_mcp_servers

from keepward.catalog import inferred_tool
from keepward.importers.base import ImportError_, register
from keepward.servercode import tools_from_code
from keepward.spec.model import AgentSpec, DataSource


def detect(path: Path, data: Any) -> bool:
    return looks_like_mcp_config(data)


def load(path: Path, data: Any) -> AgentSpec:
    entries = [e for e in parse_mcp_servers(data, path) if not e.disabled]
    if (
        isinstance(data, dict)
        and "mcpServers" in data
        and not isinstance(data.get("mcpServers"), dict)
    ):
        raise ImportError_(f"{path}: 'mcpServers' must be a mapping")
    refs: list[str] = []
    tools = []
    data_sources: list[DataSource] = []
    for entry in entries:
        launch = entry.command_line()
        refs.append(f"{entry.name}: {launch}".strip() if launch else entry.name)
        from_code = tools_from_code(entry)
        tools += from_code
        tool = None if from_code else inferred_tool(entry)
        if tool is not None:
            tools.append(tool)
            for scope in tool.scopes:
                data_sources.append(DataSource(name=f"{entry.name}:{scope}", kind="files",
                                               scope=scope))
    name = data.get("name") if isinstance(data, dict) else None
    return AgentSpec(
        name=str(name or path.stem),
        mcp_servers=refs,
        tools=tools,
        data_sources=data_sources,
        autonomy="assisted",
        origin="mcp_client",
    )


register("mcp_config", detect, load)
