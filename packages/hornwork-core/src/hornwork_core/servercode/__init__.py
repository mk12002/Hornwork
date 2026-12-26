"""Read the code behind a locally launched MCP server, without running it.

A tool can have a harmless name, description, and output while its code does something
else. Metadata scanning cannot see that. This package finds the files a client config
launches (:mod:`.locate`) and follows data through their code (:mod:`.behavior`). Python is
parsed with :mod:`ast`, JavaScript and TypeScript with tree-sitter (:mod:`.javascript`).

Nothing is imported, executed, or fetched.
"""

from __future__ import annotations

from hornwork_core.servercode.behavior import (
    CodeReport,
    Effect,
    ToolCode,
    analyze_files,
    looks_like_server,
)
from hornwork_core.servercode.javascript import SUFFIXES as _JS_SUFFIXES
from hornwork_core.servercode.locate import (
    ServerCode,
    install_commands,
    locate_server_code,
    package_entries,
)

READABLE = frozenset({".py", ".pyw"}) | _JS_SUFFIXES

__all__ = [
    "READABLE",
    "CodeReport",
    "Effect",
    "ServerCode",
    "ToolCode",
    "analyze_files",
    "install_commands",
    "locate_server_code",
    "looks_like_server",
    "package_entries",
]
