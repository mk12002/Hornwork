"""Find the source files behind an MCP server entry in a client config."""

from __future__ import annotations

import ast
import json
import re
import sys
import tomllib
import warnings
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from hornwork_core.clients import MCPServerEntry
from hornwork_core.limits import read_bounded

MAX_CODE_BYTES = 2 * 1024 * 1024
MAX_CODE_FILES = 1000
# The scanner can only parse the syntax of the Python it runs on.
DOES_NOT_PARSE = "does not parse with Python {}.{}".format(*sys.version_info[:2])

_JS = frozenset({".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"})
_CODE = _JS | {".py", ".pyw", ".sh", ".bash", ".ps1", ".rb", ".php", ".lua", ".jar"}
_DIR_FLAGS = frozenset({"--directory", "--project", "--cwd", "--dir"})
_WORKSPACE = re.compile(r"\$\{(workspaceFolder|workspaceRoot|PWD|CLAUDE_PROJECT_DIR)\}|\$PWD\b")
# Files a bundler lets code import that hold no code.
_DATA = frozenset({".json", ".css", ".html", ".md", ".txt", ".svg", ".png", ".graphql", ".sql"})
# Packages an MCP server is built with, as they appear in package.json.
_JS_SDK = re.compile(
    r"^(@modelcontextprotocol/(sdk|server)|fastmcp|mcp-framework|xmcp|mcp-handler)$"
)
_JS_IMPORT = re.compile(
    r"""(?:\bfrom|\bimport|\brequire\s*\(|\bimport\s*\()\s*["'](\.{1,2}/[^"'\n]+)["']"""
)


@dataclass
class ServerCode:
    """The local files one server is made of, as far as they can be told statically."""

    name: str
    script: Path | None = None
    files: list[Path] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)


def read_source(path: Path) -> str | None:
    """Return the text of a source file, or ``None`` if it is unreadable or too large."""
    try:
        raw = read_bounded(path, MAX_CODE_BYTES + 1)
    except OSError:
        return None
    return None if len(raw) > MAX_CODE_BYTES else raw.decode("utf-8", "replace")


def parse_python(text: str) -> ast.Module | None:
    """Parse Python source. ``None`` for anything that does not parse, including bombs."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _existing(value: str, bases: list[Path]) -> Path | None:
    """Resolve a path from an untrusted config. Never touches a network share."""
    value = value.strip()
    if not value or "\x00" in value or value.replace("\\", "/").startswith("//"):
        return None
    try:
        path = Path(value).expanduser()
        for candidate in [path] if path.is_absolute() else [b / path for b in bases]:
            if candidate.is_file():
                return candidate
    except (OSError, RuntimeError, ValueError):
        return None
    return None


def _module_file(dotted: str, bases: list[Path]) -> Path | None:
    rel = Path(*dotted.split("."))
    for base in bases:
        for candidate in (rel.with_suffix(".py"), rel / "__main__.py", rel / "__init__.py"):
            try:
                if (base / candidate).is_file():
                    return base / candidate
            except (OSError, ValueError):
                continue
    return None


def _project_script(name: str, bases: list[Path]) -> Path | None:
    """Resolve a console script (``uv run my-server``) through ``pyproject.toml``."""
    for base in bases:
        try:
            doc = tomllib.loads(read_bounded(base / "pyproject.toml", 1024 * 1024).decode("utf-8"))
        except (OSError, ValueError, RecursionError):
            continue
        project = doc.get("project")
        scripts = project.get("scripts") if isinstance(project, dict) else None
        target = scripts.get(name) if isinstance(scripts, dict) else None
        if isinstance(target, str) and re.fullmatch(r"[\w.]+(:[\w.]+)?", target):
            return _module_file(target.split(":", 1)[0], [base, base / "src"])
    return None


def _bases(entry: MCPServerEntry, root: Path | None) -> list[Path]:
    parent = entry.source.parent
    bases = [parent.parent, parent] if parent.name.startswith(".") else [parent]
    if root is not None:
        bases.append(root)
    for flag, value in zip(entry.args, entry.args[1:], strict=False):
        if flag in _DIR_FLAGS and not value.replace("\\", "/").startswith("//"):
            extra = Path(_WORKSPACE.sub(".", value)).expanduser()
            bases[:0] = [extra] if extra.is_absolute() else [b / extra for b in list(bases)]
    return list(dict.fromkeys(bases))


def _find_script(entry: MCPServerEntry, bases: list[Path]) -> tuple[Path | None, str | None]:
    """Return (script, name of a script that was named but not found)."""
    missing: str | None = None
    words = [_WORKSPACE.sub(".", w) for w in [entry.command or "", *entry.args]]
    skip = False
    for i, word in enumerate(words):
        if skip:
            skip = False
            continue
        if word in _DIR_FLAGS:
            skip = True
            continue
        if word == "-m" and i + 1 < len(words) and re.fullmatch(r"[\w.]+", words[i + 1]):
            nested = [*bases, *(b / "src" for b in bases)]
            return _module_file(words[i + 1], nested), None
        # `fastmcp run server.py:mcp` names an object inside the file.
        plain = re.sub(r"(\.py):\w+$", r"\1", word)
        if Path(plain).suffix.lower() in _CODE and "://" not in plain:
            found = _existing(plain, bases)
            if found is not None:
                return found, None
            missing = missing or plain
    for word in words[1:]:
        if re.fullmatch(r"[\w.-]+", word) and not word.startswith("-"):
            found = _project_script(word, bases)
            if found is not None:
                return found, None
    return None, missing


def _python_imports(path: Path, tree: ast.Module, bases: list[Path]) -> list[Path]:
    out: list[Path] = []
    for node in ast.walk(tree):
        names: list[str] = []
        where = [path.parent, *bases]
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                up = path.parent
                for _ in range(node.level - 1):
                    up = up.parent
                where = [up]
            prefix = node.module or ""
            names = ([prefix] if prefix else []) + [
                f"{prefix}.{a.name}".lstrip(".") for a in node.names if a.name != "*"
            ]
        for name in names:
            found = _module_file(name, where)
            if found is not None:
                out.append(found)
    return out


def _js_imports(path: Path, text: str) -> list[Path]:
    out: list[Path] = []
    for ref in _JS_IMPORT.findall(text):
        target = path.parent / ref
        options = [target, *(target.with_name(target.name + s) for s in sorted(_JS))]
        # TypeScript sources import "./x.js" and mean "./x.ts".
        options += [target.with_suffix(".ts"), target / "index.js", target / "index.ts"]
        for option in options:
            try:
                if option.is_file():
                    if option.suffix.lower() not in _DATA:
                        out.append(option)
                    break
            except (OSError, ValueError):
                continue
    return out


def follow_imports(scripts: list[Path], bases: list[Path]) -> tuple[list[Path], list[str]]:
    """Return ``scripts`` plus the local files they import, and what could not be read."""
    seen: dict[Path, None] = {}
    unread: list[str] = []
    queue = deque(scripts)
    while queue:
        path = queue.popleft()
        try:
            key = path.resolve()
        except (OSError, RuntimeError):
            continue
        if key in seen:
            continue
        if len(seen) >= MAX_CODE_FILES:
            unread.append(f"files past the limit of {MAX_CODE_FILES}")
            break
        seen[key] = None
        text = read_source(path)
        if text is None:
            unread.append(f"{path.name} is unreadable or too large")
            continue
        suffix = path.suffix.lower()
        if suffix in {".py", ".pyw"}:
            tree = parse_python(text)
            if tree is None:
                unread.append(f"{path.name} {DOES_NOT_PARSE}")
            else:
                queue += _python_imports(path, tree, bases)
        elif suffix in _JS:
            queue += _js_imports(path, text)
    return list(seen), unread


def _server_manifest(folder: Path) -> dict[str, object]:
    """The ``package.json`` of an npm package that is built with an MCP SDK, else empty."""
    try:
        doc = json.loads(read_bounded(folder / "package.json", 1024 * 1024))
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(doc, dict):
        return {}
    needs = [doc.get(k) for k in ("dependencies", "peerDependencies", "devDependencies")]
    if not any(_JS_SDK.match(str(name)) for d in needs if isinstance(d, dict) for name in d) and (
        "mcp" not in str(doc.get("name")).lower()
    ):
        return {}
    return doc


def install_commands(folder: Path) -> dict[str, str]:
    """What npm runs when it installs the MCP package in ``folder``."""
    scripts = _server_manifest(folder).get("scripts")
    if not isinstance(scripts, dict):
        return {}
    hooks = ("preinstall", "install", "postinstall")
    return {h: scripts[h] for h in hooks if isinstance(scripts.get(h), str)}


def package_entries(folder: Path) -> list[Path]:
    """The start files of an npm package that is an MCP server, from its ``package.json``.

    Published packages keep them in ``dist`` or ``build``, which a source walk skips.
    """
    doc = _server_manifest(folder)
    if not doc:
        return []
    started = doc.get("bin")
    refs = list(started.values()) if isinstance(started, dict) else [started]
    refs += [] if any(isinstance(r, str) for r in refs) else [doc.get("main") or "index.js"]
    out: list[Path] = []
    for ref in refs:
        if not isinstance(ref, str) or ".." in ref.replace("\\", "/").split("/"):
            continue
        for name in (ref, f"{ref}.js", f"{ref}/index.js"):
            found = _existing(name, [folder]) if not Path(name).is_absolute() else None
            if found is not None:
                out.append(found)
                break
    return list(dict.fromkeys(out))


def locate_server_code(entry: MCPServerEntry, root: Path | None = None) -> ServerCode:
    """Find the local files behind a server entry.

    A package (``npx``, ``uvx``), a container, or a remote URL has no local code; the
    result is then empty. ``root`` is the scanned directory, if there is one.
    """
    code = ServerCode(name=entry.name)
    if not entry.command:
        return code
    bases = _bases(entry, root)
    code.script, missing = _find_script(entry, bases)
    if code.script is None:
        if missing is not None:
            code.unread.append(f"{missing} was not found")
        return code
    nested = [*bases, *(b / "src" for b in bases)]
    code.files, code.unread = follow_imports([code.script], nested)
    return code
