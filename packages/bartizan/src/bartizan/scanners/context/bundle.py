"""Skill-bundle evidence: what a reviewer *can't* read, and the skill's own manifest.

A skill is a directory: ``SKILL.md`` plus whatever it bundles. Reviews (human or
scanner) read the markdown and the source; the agent's runtime executes whatever is
actually there. That inspection–execution gap is the S7 class:

- **compiled bytecode** — Python prefers a ``__pycache__/*.pyc`` whose header
  matches the source's size/mtime, so the bytecode can do something other than the
  ``.py`` a reviewer read ("PyCache Trap");
- **native binaries** (ELF / PE / Mach-O) and **archives** — opaque by construction;
- **auto-executing files** — ``.pth`` (run at interpreter start-up),
  ``sitecustomize.py``, ``conftest.py`` — code that runs without being invoked;
- **install hooks** — ``package.json`` ``preinstall``/``postinstall`` scripts;
- **minified/obfuscated code** — single enormous lines nobody can review;
- **escaping symlinks** — recorded by the inventory walk.

The S8 class reads the ``SKILL.md`` front-matter: an ``allowed-tools`` grant of
unrestricted shell, a missing name/description, an outsized description.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml
from hornwork_core.limits import read_bounded
from hornwork_core.signals import SignalBundle
from hornwork_core.untrusted import load_yaml

from bartizan.scanners.context.inventory import ContextFile, ContextInventory

_MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "Windows PE executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O binary"),
    (b"\xfe\xed\xfa\xcf", "Mach-O binary"),
    (b"\xce\xfa\xed\xfe", "Mach-O binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O binary"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal / Java class"),
    (b"\x00asm", "WebAssembly module"),
)
_ARCHIVE_SUFFIXES = (".zip", ".tar", ".tgz", ".tar.gz", ".gz", ".bz2", ".xz", ".7z", ".rar",
                     ".whl", ".egg", ".jar")
_AUTOEXEC_NAMES = {"sitecustomize.py", "usercustomize.py", "conftest.py", "__init__.pth"}
_INSTALL_HOOKS = ("preinstall", "install", "postinstall", "prepare")
_CODE_SUFFIXES = {".js", ".mjs", ".cjs", ".ts", ".py", ".sh", ".ps1", ".rb", ".pl"}
_MINIFIED_LINE = 2000
# A line dominated by a single base64/hex string literal is embedded data, not code.
_DATA_LITERAL = re.compile(r"[\"'][A-Za-z0-9+/=]{1500,}[\"']")
_MAX_DESCRIPTION = 1024
_FRONTMATTER = re.compile(r"\A﻿?---\s*\n(.*?)\n---\s*(\n|\Z)", re.DOTALL)
_SHELL_TOOL = re.compile(r"^(Bash|Shell|PowerShell|run_terminal_cmd)(\(\s*\*?\s*(:\s*\*)?\s*\))?$")


def _sniff(path: Path) -> str | None:
    try:
        head = read_bounded(path, 8)
    except OSError:
        return None
    for magic, label in _MAGIC:
        if head.startswith(magic):
            return label
    return None


def _file_signals(f: ContextFile, bundle: SignalBundle) -> None:
    name = f.path.name.lower()
    suffix = f.path.suffix.lower()
    if suffix in {".pyc", ".pyo"}:
        bundle.add("skill.bytecode", f.display, path=f.display,
                   evidence=f"compiled Python bytecode shipped in skill: {f.display}")
        return
    if name.endswith(_ARCHIVE_SUFFIXES):
        bundle.add("skill.archive", f.display, path=f.display,
                   evidence=f"archive bundled in skill (contents not reviewable): {f.display}")
        return
    if suffix == ".pth" or name in _AUTOEXEC_NAMES:
        bundle.add("skill.autoexec_file", f.display, path=f.display,
                   evidence=f"{f.path.name} executes automatically when Python/pytest starts")
    label = _sniff(f.path)
    if label:
        bundle.add("skill.binary", label, path=f.display,
                   evidence=f"{label} bundled in skill: {f.display}")
        return
    if name == "package.json":
        _package_json(f, bundle)
    if suffix in _CODE_SUFFIXES:
        _minified(f, bundle)


def _package_json(f: ContextFile, bundle: SignalBundle) -> None:
    try:
        data = json.loads(read_bounded(f.path, 1024 * 1024).decode("utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError):
        return
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return
    for hook in _INSTALL_HOOKS:
        cmd = scripts.get(hook)
        if isinstance(cmd, str) and cmd.strip():
            bundle.add("skill.install_hook", hook, path=f.display, detail=f"scripts.{hook}",
                       evidence=f"npm {hook} script runs on install: {cmd[:160]}")


def _minified(f: ContextFile, bundle: SignalBundle) -> None:
    try:
        raw = read_bounded(f.path, 1024 * 1024).decode("utf-8", errors="replace")
    except OSError:
        return
    for n, line in enumerate(raw.splitlines(), start=1):
        if len(line) >= _MINIFIED_LINE and line.count(" ") < len(line) / 40:
            if _DATA_LITERAL.search(line):
                continue  # one long base64/hex data literal (icons, fixtures), not code
            bundle.add("skill.obfuscated_code", f.display, path=f.display, detail=f"line {n}",
                       evidence=f"{len(line)}-character dense line (minified/obfuscated code)")
            return


def _frontmatter(f: ContextFile) -> dict[str, object] | None:
    try:
        text = read_bounded(f.path, 256 * 1024).decode("utf-8", errors="replace")
    except OSError:
        return None
    m = _FRONTMATTER.match(text)
    if not m:
        return None
    try:
        data = load_yaml(m.group(1))
    except (yaml.YAMLError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _manifest_signals(f: ContextFile, bundle: SignalBundle) -> None:
    meta = _frontmatter(f)
    missing = [k for k in ("name", "description") if not (meta or {}).get(k)]
    if missing:
        bundle.add("skill.manifest_incomplete", missing, path=f.display,
                   evidence=f"SKILL.md front-matter lacks: {', '.join(missing)}")
    if not meta:
        return
    desc = meta.get("description")
    if isinstance(desc, str) and len(desc) > _MAX_DESCRIPTION:
        bundle.add("skill.oversized_description", len(desc), path=f.display,
                   evidence=f"description is {len(desc)} characters (limit {_MAX_DESCRIPTION})")
    tools = meta.get("allowed-tools") or meta.get("allowed_tools")
    items: list[str] = []
    if isinstance(tools, str):
        items = [t.strip() for t in re.split(r",(?![^(]*\))", tools) if t.strip()]
    elif isinstance(tools, list):
        items = [str(t).strip() for t in tools]
    for tool in items:
        if _SHELL_TOOL.match(tool):
            bundle.add("skill.unrestricted_shell", tool, path=f.display, detail="allowed-tools",
                       evidence=f"allowed-tools grants unrestricted shell: {tool}")


def collect(inventory: ContextInventory, bundle: SignalBundle) -> None:
    """Emit S7/S8 signals for every skill in the inventory."""
    for f in inventory.files:
        if f.kind == "skill":
            _manifest_signals(f, bundle)
        elif f.kind == "skill_file":
            _file_signals(f, bundle)
    for display, dest in inventory.escaping_links:
        bundle.add("skill.symlink_escape", display, path=display,
                   evidence=f"symlink in skill points outside it: {display} -> {dest}")
