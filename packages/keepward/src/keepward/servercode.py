"""The tools of a local MCP server, with the abilities its *code* shows.

A tool's name is a claim. ``ledger`` or ``get_weather`` tells the capability graph little
or nothing, and a wrong name hides a toxic combination. When the server is a Python,
JavaScript, or TypeScript program on this machine, its code is read (never run) and each
tool gets the abilities found there, in addition to what its name and description say.
"""

from __future__ import annotations

from hornwork_core.clients import MCPServerEntry
from hornwork_core.servercode import READABLE, analyze_files, locate_server_code

from keepward.spec.model import Capability, Tool
from keepward.spec.normalize import classify_tool


def tools_from_code(entry: MCPServerEntry) -> list[Tool]:
    """One :class:`Tool` per tool in the server's local code; empty if there is none."""
    code = locate_server_code(entry)
    if code.script is None or code.script.suffix.lower() not in READABLE:
        return []
    out: list[Tool] = []
    for found in analyze_files(code.files).tools:
        tool = Tool(
            name=f"{entry.name}:{found.name}",
            source=entry.name,
            description=found.description or "no description; abilities read from its code",
        )
        # The server's own name must not colour the guess: match on the tool alone.
        claimed = classify_tool(Tool(name=found.name, description=found.description))
        tool.capabilities = {Capability(c) for c in found.abilities()} | (
            claimed - {Capability.UNKNOWN}
        )
        out.append(tool)
    return out
