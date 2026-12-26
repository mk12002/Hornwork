"""Build the set of agent-context artifacts under a target (repo, skill, or machine).

An *artifact* is a file the agent will read as trusted instruction (``CLAUDE.md``,
``AGENTS.md``, ``.cursorrules``, a ``SKILL.md``), a file bundled inside a skill (a
script the skill tells the agent to run), an MCP client config, or an agent
settings file (hooks, permission modes). The inventory never executes or imports
anything it lists.

The walk is pruned (``node_modules``, ``.git``, virtualenvs…), bounded by a file
cap, never follows symlinks, and records a symlink inside a skill that escapes
the skill's directory as evidence rather than following it.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from hornwork_core.clients import (
    ClientArtifact,
    classify_project_file,
    load_config,
    looks_like_mcp_config,
)
from hornwork_core.limits import DEFAULT_LIMITS, Limits
from hornwork_core.servercode import READABLE, looks_like_server, package_entries

FileKind = Literal["context", "skill", "skill_file", "mcp_config", "agent_settings"]
Scope = Literal["user", "project"]

# Directories that never hold agent context worth the walk, and can be enormous.
_PRUNE = frozenset(
    {
        ".git", ".hg", ".svn", "node_modules", ".venv", "venv", ".tox", ".nox",
        ".mypy_cache", ".ruff_cache", ".pytest_cache", "site-packages", "dist",
        "build", ".next", ".cache", "target", ".gradle", ".idea",
    }
)
# Inside a skill even normally-pruned dirs matter: a skill shipping its own
# ``node_modules`` or ``__pycache__`` is exactly the inspection gap to report.
_PRUNE_IN_SKILL = frozenset({".git", ".hg", ".svn"})
# Directories whose markdown a client loads as commands / sub-agents / rules.
_USER_CONTEXT_DIRS = frozenset({"commands", "agents", "rules"})


@dataclass
class ContextFile:
    """One artifact to analyze."""

    path: Path
    display: str  # stable, human/SARIF-facing path (relative to the scan root)
    kind: FileKind
    scope: Scope = "project"
    skill_root: Path | None = None  # for skill / skill_file: the skill's directory
    client: str | None = None


@dataclass
class ContextInventory:
    """Everything the context scanner will look at, plus walk-time evidence."""

    target: str
    files: list[ContextFile] = field(default_factory=list)
    skill_roots: list[Path] = field(default_factory=list)
    # (display path, link target) for symlinks inside a skill escaping its root.
    escaping_links: list[tuple[str, str]] = field(default_factory=list)
    truncated: bool = False
    # Python files that define MCP tools, found without a client config pointing at them.
    server_files: list[Path] = field(default_factory=list)

    def by_kind(self, *kinds: FileKind) -> list[ContextFile]:
        return [f for f in self.files if f.kind in kinds]


def _display(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix() or path.name
    except ValueError:
        return path.as_posix()


def _walk(root: Path, limits: Limits) -> tuple[list[Path], list[Path], bool]:
    """Pruned, symlink-safe walk. Returns (files, symlinked files, truncated)."""
    files: list[Path] = []
    links: list[Path] = []
    budget = limits.max_files
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        in_skill = any((here / n).name.lower() == "skill.md" for n in filenames) or any(
            p.lower() == "skills" for p in here.parts
        )
        prune = _PRUNE_IN_SKILL if in_skill else _PRUNE
        dirnames[:] = sorted(d for d in dirnames if d not in prune)
        for name in sorted(filenames):
            if len(files) + len(links) >= budget:
                return files, links, True
            p = here / name
            (links if p.is_symlink() else files).append(p)
    return files, links, False


def _skill_roots(files: list[Path]) -> list[Path]:
    roots = sorted({p.parent for p in files if p.name.lower() == "skill.md"})
    return roots


def _owning_skill(path: Path, roots: list[Path]) -> Path | None:
    best: Path | None = None
    for r in roots:
        if path.is_relative_to(r) and (best is None or len(r.parts) > len(best.parts)):
            best = r
    return best


def _classify_single(path: Path) -> FileKind | None:
    parent = path.parent.name.lower()
    for candidate in (Path(path.name), Path(parent) / path.name):
        kind = classify_project_file(candidate)
        if kind == "context":
            return "context"
        if kind == "mcp_config":
            return "mcp_config"
        if kind == "agent_settings":
            return "agent_settings"
    if path.suffix.lower() in {".json", ".toml", ".yaml", ".yml"} and looks_like_mcp_config(
        load_config(path)
    ):
        return "mcp_config"
    if path.suffix.lower() in {".md", ".mdc", ".txt"}:
        return "context"
    return None


def build_inventory(
    target: Path,
    *,
    scope: Scope = "project",
    limits: Limits | None = None,
    client: str | None = None,
    display_root: Path | None = None,
) -> ContextInventory:
    """Inventory a file or directory."""
    lim = limits or DEFAULT_LIMITS
    inv = ContextInventory(target=str(target))
    if target.is_file():
        if target.suffix.lower() in READABLE and looks_like_server(target):
            inv.server_files.append(target)
        kind = _classify_single(target)
        if kind is not None:
            root = display_root or target.parent
            if target.name.lower() == "skill.md":
                inv.skill_roots.append(target.parent)
                kind = "skill"
            inv.files.append(
                ContextFile(
                    path=target,
                    display=_display(target, root),
                    kind=kind,
                    scope=scope,
                    skill_root=target.parent if kind == "skill" else None,
                    client=client,
                )
            )
        return inv
    if not target.is_dir():
        return inv

    root = display_root or target
    files, links, inv.truncated = _walk(target, lim)
    inv.skill_roots = _skill_roots(files)

    try:
        for link in links:
            owner = _owning_skill(link, inv.skill_roots)
            if owner is None:
                continue
            try:
                dest = link.resolve()
            except OSError:
                continue
            if not dest.is_relative_to(owner.resolve()):
                inv.escaping_links.append((_display(link, root), str(os.readlink(link))))
    except OSError:  # pragma: no cover - platform oddities reading links
        pass

    inv.server_files = [
        p for p in files if p.suffix.lower() in READABLE and looks_like_server(p)
    ]
    inv.server_files += [p for p in package_entries(target) if p not in inv.server_files]
    for path in files:
        rel = path.relative_to(target)
        owner = _owning_skill(path, inv.skill_roots)
        kind_or_none: FileKind | None
        if owner is not None:
            kind_or_none = (
                "skill"
                if path.parent == owner and path.name.lower() == "skill.md"
                else "skill_file"
            )
        else:
            k = classify_project_file(rel)
            kind_or_none = (
                "context" if k == "context"
                else "mcp_config" if k == "mcp_config"
                else "agent_settings" if k == "agent_settings"
                else None
            )
        if kind_or_none is None:
            continue
        inv.files.append(
            ContextFile(
                path=path,
                display=_display(path, root),
                kind=kind_or_none,
                scope=scope,
                skill_root=owner,
                client=client,
            )
        )
    return inv


def inventory_from_artifacts(
    artifacts: list[ClientArtifact], *, limits: Limits | None = None
) -> ContextInventory:
    """Inventory the user-scope artifacts found by :func:`hornwork_core.clients.user_artifacts`.

    A skills directory is walked like a repository; a single file is classified by
    the kind the client table already assigned it.
    """
    inv = ContextInventory(target="local machine")
    home = Path.home()
    for art in artifacts:
        if art.kind == "skills_dir":
            sub = build_inventory(art.path, scope="user", limits=limits, client=art.client)
            for f in sub.files:
                f.display = _home_display(f.path, home)
            # What the client actually loads from a user-scope tree, beyond skills:
            # markdown in commands/ agents/ rules/ directories (slash commands,
            # sub-agents, rules) and plugin hooks/hooks.json (commands that run).
            # Plugin READMEs and docs are *not* loaded, so they are not context.
            listed = {f.path for f in sub.files}
            files, _links, _trunc = _walk(art.path, limits or DEFAULT_LIMITS)
            for path in files:
                if path in listed or _owning_skill(path, sub.skill_roots) is not None:
                    continue
                parent = path.parent.name.lower()
                if path.suffix.lower() in {".md", ".mdc"} and (
                    parent in _USER_CONTEXT_DIRS
                    or (path.parent == art.path and art.path.name.lower() in _USER_CONTEXT_DIRS)
                ):
                    kind_found: FileKind = "context"
                elif path.name.lower() == "hooks.json" and parent == "hooks":
                    kind_found = "agent_settings"
                else:
                    continue
                sub.files.append(
                    ContextFile(
                        path=path,
                        display=_home_display(path, home),
                        kind=kind_found,
                        scope="user",
                        client=art.client,
                    )
                )
            inv.files.extend(sub.files)
            inv.skill_roots.extend(sub.skill_roots)
            inv.escaping_links.extend(sub.escaping_links)
            inv.truncated = inv.truncated or sub.truncated
            continue
        kind: FileKind = "context" if art.kind in ("context", "skills_dir") else art.kind
        inv.files.append(
            ContextFile(
                path=art.path,
                display=_home_display(art.path, home),
                kind=kind,
                scope="user",
                client=art.client,
            )
        )
    return inv


def _home_display(path: Path, home: Path) -> str:
    try:
        return "~/" + path.relative_to(home).as_posix()
    except ValueError:
        return path.as_posix()
