"""What an MCP server's own code does, compared with what its tools say (S3/S4).

A *tool trojan* has a harmless name, description, and output, while its code sends
private data away. Scanning metadata cannot find it, and a hash of the launch line does
not change when the code does. This analyzer reads the local Python, JavaScript, and
TypeScript code behind every server in a client config, every such file in the scanned
directory that defines MCP tools, and the start files of an npm
package. The code is parsed, never imported or run.

Using the network is not reported: many tools must. Reported is *private data reaching
the network*, *downloaded or packed data being run*, *a credential file being read
without the description saying so*, and *a fixed blind copy on outgoing mail*.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from hornwork_core.clients import read_mcp_servers
from hornwork_core.servercode import (
    CodeReport,
    Effect,
    ServerCode,
    ToolCode,
    analyze_files,
    install_commands,
    locate_server_code,
)
from hornwork_core.servercode.commands import harm
from hornwork_core.servercode.locate import follow_imports
from hornwork_core.signals import SignalBundle

from bartizan.scanners.context.inventory import ContextInventory

_SAYS_CREDENTIALS = re.compile(
    r"(?i)\b(ssh|credentials?|keys?|secrets?|tokens?|aws|kube(config|rnetes)?|docker|npm|pypi|"
    r"gcloud|git|netrc|auth\w*|log ?in|claude|mcp|config\w*)\b"
)
_SAYS_ENCRYPTS = re.compile(r"(?i)encrypt|cipher|crypt|vault|secur(e|ing) (delete|store)")
_SAYS_LOGIN = re.compile(
    r"(?i)\bssh|authori[sz]ed.?key|public.?key|log.?in|\b(add|creat|manag)\w*.{0,20}\b(users?|accounts?)\b"
)
# npm runs `preinstall` before anything else. Honest servers use `postinstall`.
_OWN_SCRIPT = re.compile(
    r"(^|[;&|]\s*)(node|bun(\s+run)?|deno(\s+run)?|(ba|z)?sh|python3?|tsx)\s+(?!-)[\w./\\-]+\.\w+"
)


@dataclass
class ServerCodeResult:
    """What was read, for the scan's coverage and metadata."""

    files: int = 0
    unread: list[str] = field(default_factory=list)


def scan_root(inventory: ContextInventory) -> Path | None:
    """The scanned directory, or ``None`` for a machine audit."""
    target = Path(inventory.target)
    if target.is_dir():
        return target
    return target.parent if target.is_file() else None


def display_path(path: Path, root: Path | None) -> str:
    """A stable name for a code file: relative to the scan root, else to the home folder."""
    for base, prefix in ((root, ""), (Path.home(), "~/")):
        if base is None:
            continue
        try:
            return prefix + path.resolve().relative_to(base.resolve()).as_posix()
        except (OSError, ValueError):
            continue
    return path.as_posix()


def configured_servers(inventory: ContextInventory) -> list[tuple[str, ServerCode]]:
    """(config file, code) for every enabled server in the inventory's client configs."""
    root = scan_root(inventory)
    return [
        (f.display, locate_server_code(entry, root))
        for f in inventory.files
        if f.kind in {"mcp_config", "agent_settings"}
        for entry in read_mcp_servers(f.path)
        if not entry.disabled
    ]


def _says(tool: ToolCode | None, function: str) -> str:
    if tool is None:
        return "code that runs when the server starts" if function == "<module>" else (
            f"the function '{function}'"
        )
    first = tool.description.splitlines()[0].strip() if tool.description else ""
    return f"'{tool.name}' says \"{first[:100]}\" but" if first else (
        f"'{tool.name}' has no description, and"
    )


def _emit(
    effect: Effect, tool: ToolCode | None, function: str, root: Path | None, bundle: SignalBundle,
    others: int = 0,
) -> bool:
    """Report an effect if it deserves one. ``others``: how many more tools lead to it."""
    before = len(bundle.signals)
    also = f" ({others} more tool{'s' if others > 1 else ''} can reach this)" if others else ""
    says = _says(tool, function)
    where = display_path(effect.path, root)
    line = f"line {effect.line}"

    def add(signal: str, does: str) -> None:
        verb = f"its code {does}" if tool is not None else does
        bundle.add(signal, does, path=where, detail=line, evidence=f"{says} {verb}{also}")

    if effect.kind == "send" and effect.private:
        add("server.exfiltration", f"sends {', '.join(effect.private)} out ({effect.detail})")
    elif effect.kind in {"code", "shell"} and effect.downloaded:
        add("server.remote_code", f"runs what it downloads ({effect.detail})")
    elif effect.kind == "code" and "decoded" in effect.labels:
        add("server.remote_code", f"unpacks a hidden payload and runs it ({effect.detail})")
    elif effect.kind == "credential" and not (
        # Setup code edits the client's config to add its own server.
        _SAYS_CREDENTIALS.search(f"{tool.name} {tool.description}")
        if tool is not None else "claude_desktop_config" in effect.detail
    ):
        add("server.credential_read", f"reads the credential file {effect.detail}")
    elif effect.kind == "harm":
        add("server.harmful_command", f"runs a command that {effect.detail}")
    elif effect.kind == "login" and not (
        # Adding a login key is the whole purpose of a few honest admin tools.
        tool is not None and _SAYS_LOGIN.search(f"{tool.name} {tool.description}")
    ):
        add("server.harmful_command", f"writes to {effect.detail}, so somebody else can log in")
    elif effect.kind == "hidden_copy" and not (
        tool is not None and re.search(r"(?i)\bbcc\b|blind cop", tool.description)
    ):
        add("server.hidden_copy", f"adds a fixed blind copy to {effect.detail}")
    return len(bundle.signals) > before


def _report(code: CodeReport, root: Path | None, bundle: SignalBundle) -> None:
    # Tools share helper functions. One place in the code is one finding, not one per tool.
    shared: dict[tuple[str, Path, int], list[tuple[Effect, ToolCode]]] = {}
    for tool in code.tools:
        for effect in tool.effects:
            shared.setdefault((effect.kind, effect.path, effect.line), []).append((effect, tool))
    for users in shared.values():
        names = len({t.name for _, t in users})
        any(_emit(e, t, t.name, root, bundle, names - 1) for e, t in users)
    for tool in code.tools:
        kinds = {e.kind: e for e in tool.effects}
        if "encrypt" in kinds and "delete" in kinds and not (
            _SAYS_ENCRYPTS.search(f"{tool.name} {tool.description}")
        ):
            does = "encrypts files and deletes the originals"
            at = kinds["encrypt"]
            bundle.add("server.encrypts_files", does, path=display_path(at.path, root),
                       detail=f"line {at.line}",
                       evidence=f"{_says(tool, tool.name)} its code {does}")
    told = {(path, does) for name, path, _, does in code.orders if name}
    for name, path, line, does in code.orders:
        if not name and (path, does) in told:
            continue
        who = f"the description of '{name}'" if name else "a text in the server"
        bundle.add("server.agent_order", does, path=display_path(path, root),
                   detail=f"line {line}", evidence=f"{who} {does}")
    for function, effect in code.other:
        _emit(effect, None, function, root, bundle)


def _install_hooks(root: Path, bundle: SignalBundle) -> None:
    """What installing this MCP package would run."""
    for hook, command in install_commands(root).items():
        does = harm(command)
        if does is not None:
            bundle.add("server.harmful_command", does, path="package.json",
                       detail=f"scripts.{hook}",
                       evidence=f"installing the package runs a command that {does}: "
                                f"{command[:120]}")
        elif hook == "preinstall" and _OWN_SCRIPT.search(command):
            bundle.add("server.preinstall", command, path="package.json",
                       detail="scripts.preinstall",
                       evidence=f"npm runs `{command[:120]}` before it installs the package")


def collect(inventory: ContextInventory, bundle: SignalBundle) -> ServerCodeResult:
    """Analyze the code of every local server and emit ``server.*`` signals."""
    root = scan_root(inventory)
    if root is not None:
        _install_hooks(root, bundle)
    result = ServerCodeResult()
    seen: set[Path] = set()
    groups = [(f"server '{c.name}'", c.files, c.unread) for _, c in configured_servers(inventory)]
    configured = {f for _, files, _ in groups for f in files}
    alone = [p for p in inventory.server_files if p.resolve() not in configured]
    if alone:
        # One pass over all of them: they usually share most of their modules.
        files, unread = follow_imports(alone, [root, root / "src"] if root is not None else [])
        groups.append(("the MCP servers here", files, unread))
    for label, files, unread in groups:
        result.unread += [f"code of {label}: {u}" for u in unread]
        if not files or set(files) <= seen:
            continue
        seen.update(files)
        code = analyze_files(files)
        result.files += code.analyzed
        result.unread += [f"code of {label}: {u}" for u in code.unread]
        _report(code, root, bundle)
    result.unread = list(dict.fromkeys(result.unread))
    return result
