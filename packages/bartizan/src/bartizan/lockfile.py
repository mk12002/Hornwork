"""``hornwork.lock`` — pin the agent supply chain you reviewed, and detect drift.

Bartizan's live MCP scanner can already notice a server whose tool definitions
changed since the last scan (P7, a per-machine baseline under ``~/.bartizan``). A
lockfile moves that guarantee into **version control**: commit ``hornwork.lock``
alongside the project and CI fails the moment any locked artifact changes.

What is locked (one entry each, keyed by a stable, repository-relative id):

- every skill file and context file — by content hash (CRLF normalized, so a
  Windows checkout with ``autocrlf`` does not report drift);
- every agent settings file — by content hash;
- every MCP server declared in a client config — by a hash of its *launch
  identity* (command, args, URL, transport, and the **names** of env vars and
  headers — never their values, so no secret ever enters the lockfile);
- every local code file such a server runs — by content hash, so replacing the code
  behind an unchanged launch line is drift too.

A server started from a package without an exact version cannot be pinned this way: the
code can change with no change here. Such servers are named as unread.

``verify`` reports ``lock.changed`` / ``lock.added`` / ``lock.removed`` signals,
which the P7 lock rules turn into findings like any other scan.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from hornwork_core.clients import MCPServerEntry, read_mcp_servers
from hornwork_core.findings import ScanResult, dedupe
from hornwork_core.limits import read_bounded
from hornwork_core.signals import SignalBundle

from bartizan import __version__
from bartizan.rules import RuleEngine
from bartizan.scanners.context.inventory import ContextInventory
from bartizan.scanners.context.mcpconfig import floating_package
from bartizan.scanners.context.servercode import configured_servers, scan_root

LOCK_VERSION = 1
DEFAULT_LOCKFILE = "hornwork.lock"
# Name written by 0.3.0, when the suite was still called Bulwark. Still read, never written.
LEGACY_LOCKFILES = ("bulwark.lock",)
_MAX_HASH_BYTES = 64 * 1024 * 1024
_CODE_KIND = "mcp_server_code"


class LockfileError(Exception):
    """Raised when a lockfile cannot be read or has an unsupported format."""


@dataclass(frozen=True)
class LockEntry:
    kind: str
    sha256: str


def _file_digest(path: Path) -> str:
    raw = read_bounded(path, _MAX_HASH_BYTES)
    if b"\x00" not in raw[:8192]:
        raw = raw.replace(b"\r\n", b"\n")  # text: line-ending independent
    return hashlib.sha256(raw).hexdigest()


def _server_digest(entry: MCPServerEntry) -> str:
    identity = {
        "command": entry.command,
        "args": entry.args,
        "url": entry.url,
        "transport": entry.transport,
        "env_keys": sorted(entry.env),
        "header_keys": sorted(entry.headers),
        "disabled": entry.disabled,
    }
    return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()


def compute_entries(inventory: ContextInventory) -> dict[str, LockEntry]:
    """Hash every artifact in an inventory into lock entries."""
    entries: dict[str, LockEntry] = {}
    for f in inventory.files:
        try:
            entries[f.display] = LockEntry(kind=f.kind, sha256=_file_digest(f.path))
        except OSError:
            continue
        if f.kind in {"mcp_config", "agent_settings"}:
            for server in read_mcp_servers(f.path):
                key = f"{f.display}#mcpServers/{server.name}"
                entries[key] = LockEntry(kind="mcp_server", sha256=_server_digest(server))
    root = scan_root(inventory)
    for config, code in configured_servers(inventory):
        for path in code.files:
            key = _code_key(path, root, config, code.name, code.script)
            if key not in entries:
                try:
                    entries[key] = LockEntry(kind=_CODE_KIND, sha256=_file_digest(path))
                except OSError:
                    continue
    return dict(sorted(entries.items()))


def _code_key(path: Path, root: Path | None, config: str, server: str, script: Path | None) -> str:
    """The lock key of a code file. A file outside the project is named by its server.

    An absolute path would differ on every machine, and put a user name in the repository.
    """
    if root is not None:
        try:
            return path.resolve().relative_to(root.resolve()).as_posix()
        except (OSError, ValueError):
            pass
    name = path.name
    if script is not None:
        with contextlib.suppress(OSError, ValueError):
            name = path.resolve().relative_to(script.resolve().parent).as_posix()
    return f"{config}#mcpServers/{server}/{name}"


def unpinned(inventory: ContextInventory) -> list[str]:
    """What the lockfile cannot hold still: floating packages and code that was not found."""
    out: list[str] = []
    for f in inventory.files:
        if f.kind in {"mcp_config", "agent_settings"}:
            for server in read_mcp_servers(f.path):
                package = None if server.disabled else floating_package(server)
                if package:
                    out.append(f"code of server '{server.name}': {package} has no exact version")
    for _, code in configured_servers(inventory):
        out += [f"code of server '{code.name}': {u}" for u in code.unread]
    return list(dict.fromkeys(out))


def render(entries: dict[str, LockEntry]) -> str:
    """Serialize entries to the on-disk lockfile format (stable, diff-friendly)."""
    doc = {
        "version": LOCK_VERSION,
        "generator": f"bartizan {__version__}",
        "covers": [_CODE_KIND],
        "artifacts": {k: {"kind": e.kind, "sha256": e.sha256} for k, e in entries.items()},
    }
    return json.dumps(doc, indent=2, sort_keys=False) + "\n"


def load(path: Path) -> dict[str, LockEntry]:
    """Read a lockfile written by :func:`render`."""
    try:
        doc: Any = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, RecursionError) as exc:
        raise LockfileError(f"cannot read lockfile {path}: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("version") != LOCK_VERSION:
        raise LockfileError(f"{path}: unsupported lockfile version {doc.get('version')!r}")
    artifacts = doc.get("artifacts")
    if not isinstance(artifacts, dict):
        raise LockfileError(f"{path}: missing 'artifacts' mapping")
    out: dict[str, LockEntry] = {}
    for key, value in artifacts.items():
        if isinstance(value, dict) and isinstance(value.get("sha256"), str):
            out[str(key)] = LockEntry(kind=str(value.get("kind", "?")), sha256=value["sha256"])
    return out


def covers_server_code(path: Path) -> bool:
    """Whether a lockfile was written by a version that locks server code (0.5.0 or later)."""
    try:
        doc: Any = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, RecursionError):
        return False
    covers = doc.get("covers") if isinstance(doc, dict) else None
    return isinstance(covers, list) and _CODE_KIND in covers


def diff_signals(locked: dict[str, LockEntry], current: dict[str, LockEntry]) -> SignalBundle:
    """Compare a lockfile with the current state as ``lock.*`` signals."""
    bundle = SignalBundle(target="context")
    for key in sorted(set(locked) | set(current)):
        old, new = locked.get(key), current.get(key)
        path = key.split("#", 1)[0]
        detail = key.split("#", 1)[1] if "#" in key else None
        if old and new and old.sha256 != new.sha256:
            bundle.add("lock.changed", key, path=path, detail=detail,
                       evidence=f"{new.kind} '{key}' changed since it was locked")
        elif new and not old:
            bundle.add("lock.added", key, path=path, detail=detail,
                       evidence=f"{new.kind} '{key}' is not in the lockfile")
        elif old and not new:
            bundle.add("lock.removed", key, path=path, detail=detail,
                       evidence=f"locked {old.kind} '{key}' no longer exists")
    return bundle


def verify(
    engine: RuleEngine, lockfile: Path, inventory: ContextInventory, *, label: str
) -> ScanResult:
    """Verify the current inventory against ``lockfile``; findings are P7 drift."""
    locked = load(lockfile)
    current = compute_entries(inventory)
    unread = unpinned(inventory)
    if not covers_server_code(lockfile):
        # Written by 0.4.0 or earlier. New entries there are an upgrade, not a change.
        before = len(current)
        current = {k: e for k, e in current.items() if e.kind != _CODE_KIND or k in locked}
        if len(current) != before:
            unread.append("server code is not in this lockfile yet; write it again to add it")
    findings = engine.evaluate(diff_signals(locked, current))
    return ScanResult(
        target=label,
        target_type="context",
        tool="bartizan",
        findings=dedupe(findings),
        coverage="partial" if unread else "complete",
        unread=unread,
        meta={"locked": len(locked), "current": len(current), "lockfile": str(lockfile)},
    )


def default_lockfile(target: Path) -> Path:
    """The lockfile for ``target``: ``hornwork.lock``, else a 0.3.0 ``bulwark.lock`` if present."""
    path = target / DEFAULT_LOCKFILE
    if not path.exists():
        for legacy in LEGACY_LOCKFILES:
            if (target / legacy).is_file():
                return target / legacy
    return path
