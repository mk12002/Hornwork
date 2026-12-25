"""Read the code behind a locally launched MCP server, without running it.

A tool can have a harmless name, description, and output while its code does something
else. Metadata scanning cannot see that. This package finds the files a client config
launches (:mod:`.locate`) and follows data through their Python code (:mod:`.behavior`).

Everything is parsed with :mod:`ast`. Nothing is imported, executed, or fetched.
"""

from __future__ import annotations

from hornwork_core.servercode.behavior import (
    CodeReport,
    Effect,
    ToolCode,
    analyze_files,
    looks_like_server,
)
from hornwork_core.servercode.locate import ServerCode, locate_server_code

__all__ = [
    "CodeReport",
    "Effect",
    "ServerCode",
    "ToolCode",
    "analyze_files",
    "locate_server_code",
    "looks_like_server",
]
