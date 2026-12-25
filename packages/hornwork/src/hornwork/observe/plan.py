"""Turn a client-config entry into something that can run in the sandbox.

Installing is the one step that needs the real network, so it must not run code from the
package: Python packages are installed from wheels only, npm packages without their
install scripts. Requirements that would need more than that are left out and named.
"""

from __future__ import annotations

import io
import json
import os
import re
import tarfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from hornwork_core.clients import MCPServerEntry
from hornwork_core.limits import read_bounded
from hornwork_core.servercode import locate_server_code

PYTHON_IMAGE = "python:3.12-slim"
NODE_IMAGE = "node:22-slim"

_PY_REQUIREMENT = re.compile(
    # Versions are separated by a comma, never by nothing: otherwise a long line that does not
    # match takes exponential time, and the line comes from the project under inspection.
    r"^[A-Za-z0-9][\w.-]*(\[[\w, .-]+\])?\s*"
    r"(?:(?:===?|~=|!=|<=?|>=?)\s*[\w.*+!-]+\s*(?:,\s*(?:===?|~=|!=|<=?|>=?)\s*[\w.*+!-]+\s*)*)?$"
)
_NPM_PACKAGE = re.compile(r"^(@[A-Za-z0-9][\w.-]*/)?[A-Za-z0-9][\w.-]*(@[\w.^~<>=*-]+)?$")
_NPM_INSTALL = ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund",
                "--loglevel=error", "--prefix"]
_COMMON = ("mcp", "fastmcp", "requests", "httpx", "aiohttp", "pydantic")
_RUN_NPM = (
    "const r='/deps/node_modules/'+process.argv[1]+'/',p=require(r+'package.json');"
    "const b=typeof p.bin==='string'?p.bin:"
    "((p.bin||{})[p.name.split('/').pop()]||Object.values(p.bin||{})[0]||p.main);"
    "process.argv.splice(1,1,r+b);import('file://'+r+b)"
)


class PlanError(Exception):
    """The server cannot be run in the sandbox; the message says why."""


@dataclass
class Plan:
    """What to install and what to run."""

    name: str
    image: str
    argv: list[str]
    install: list[str] = field(default_factory=list)  # empty: nothing to install
    project: Path | None = None  # its code is copied to /app; the folder is never mounted
    env: dict[str, str] = field(default_factory=dict)
    env_names: list[str] = field(default_factory=list)  # names the config sets, never values
    left_out: list[str] = field(default_factory=list)


def _requirements(project: Path, code: str) -> tuple[list[str], list[str]]:
    """(installable requirements, left out) for a local Python server."""
    lines: list[str] = []
    try:
        text = read_bounded(project / "requirements.txt", 1024 * 1024).decode("utf-8", "replace")
        lines = [re.split(r"\s#|;", x)[0].strip() for x in text.splitlines()]
        lines = [x for x in lines if x and not x.startswith("#")]
    except OSError:
        try:
            raw = read_bounded(project / "pyproject.toml", 1024 * 1024).decode("utf-8", "replace")
            table = tomllib.loads(raw).get("project")
            found = table.get("dependencies") if isinstance(table, dict) else None
            lines = [str(x).split(";")[0].strip() for x in found or []]
        except (OSError, ValueError, RecursionError):
            pass  # no readable list of requirements; the imports are used below
    good = [x for x in lines if _PY_REQUIREMENT.match(x)]
    if not lines:
        # No list at all: only names known to be the right package for their import.
        good = [n for n in _COMMON if re.search(rf"(?m)^\s*(from|import)\s+{n}\b", code)]
        if "mcp.server.fastmcp" in code:  # the module was renamed in version 2
            good = ["mcp<2" if n == "mcp" else n for n in good]
    return good, [x for x in lines if x not in good]


def _node_requirements(project: Path) -> tuple[list[str], list[str]]:
    """(installable packages, left out) from ``package.json``."""
    try:
        table = json.loads(read_bounded(project / "package.json", 1024 * 1024))
        found = table.get("dependencies") if isinstance(table, dict) else None
    except (OSError, ValueError, RecursionError):
        return [], []
    lines = [f"{k}@{v}" for k, v in found.items()] if isinstance(found, dict) else []
    good = [x for x in lines if _NPM_PACKAGE.match(x)]
    return good, [x for x in lines if x not in good]


_SECRET_FLAG = re.compile(r"(?i)(token|secret|passw|pwd|key|auth|credential|dsn|connection)")
_SKIP_DIRS = frozenset({"node_modules/.cache", ".venv", "venv", "__pycache__", "site-packages"})
_SECRET_FILE = re.compile(
    r"(?i)(secret|credential|password|token|\.pem$|\.key$|\.pfx$|\.p12$|\.jks$|\.kdbx$|"
    r"id_(rsa|dsa|ecdsa|ed25519)|\.sqlite3?$|\.db$|\.log$)"
)
_CODE_FILE = re.compile(r"(?i)\.(pyw?|[cm]?jsx?|[cm]?tsx?|json|toml|ya?ml|txt|md|html|css|sql|j2)$")
_MAX_COPY = 200 * 1024 * 1024


def without_secrets(arguments: list[str]) -> list[str]:
    """Launch arguments with every value that may be a real secret replaced."""
    out: list[str] = []
    for i, value in enumerate(arguments):
        flag, eq, _ = value.partition("=")
        if eq and _SECRET_FLAG.search(flag):
            out.append(f"{flag}=observe-placeholder")
        elif (
            (i and arguments[i - 1].startswith("-") and _SECRET_FLAG.search(arguments[i - 1]))
            or re.search(r"://[^/@\s]+@", value)
            or re.fullmatch(r"[\w+/=-]{24,}", value)
        ):
            out.append("observe-placeholder")
        else:
            out.append(value)
    return out


def copy_code(project: Path) -> tuple[bytes, int]:
    """The project's code as a tar archive, and how many files were left out.

    Hidden files, links, and files that may hold secrets stay on the host. What the server
    never sees, it cannot leak.
    """
    buffer = io.BytesIO()
    total = skipped = 0
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for here, folders, names in os.walk(project, followlinks=False):
            folders[:] = [d for d in folders if not d.startswith(".") and d not in _SKIP_DIRS
                          and not (Path(here) / d).is_symlink()]
            for name in names:
                path = Path(here) / name
                code = re.search(r"(?i)\.(pyw?|[cm]?[jt]sx?)$", name)
                if (
                    name.startswith(".") or path.is_symlink() or not _CODE_FILE.search(name)
                    or (_SECRET_FILE.search(name) and not code)
                ):
                    skipped += 1
                    continue
                try:
                    data = read_bounded(path, _MAX_COPY)
                except OSError:
                    skipped += 1
                    continue
                total += len(data)
                if total > _MAX_COPY:
                    raise PlanError("the project is too large to copy (over 200 MB of code)")
                info = tarfile.TarInfo(path.relative_to(project).as_posix())
                info.size, info.mode = len(data), 0o644
                tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue(), skipped


def _pip(packages: list[str]) -> list[str]:
    return ["pip", "install", "-q", "--no-cache-dir", "--disable-pip-version-check",
            "--only-binary", ":all:", "--target", "/deps", *packages]


def _package(entry: MCPServerEntry) -> tuple[str, str, list[str]] | None:
    """(runner, package, arguments) for ``npx`` and ``uvx`` style launches."""
    command = Path((entry.command or "").replace("\\", "/")).name.lower()
    command = command.removesuffix(".exe").removesuffix(".cmd")
    args = list(entry.args)
    if command in {"uv", "pipx", "pnpm", "yarn"} and args:
        command, args = f"{command} {args[0]}", args[1:]
    if command == "uv tool" and args[:1] == ["run"]:
        args = args[1:]
    kinds = {"npx": "npm", "bunx": "npm", "pnpx": "npm", "pnpm dlx": "npm", "yarn dlx": "npm",
             "uvx": "pip", "uv tool": "pip", "pipx run": "pip"}
    kind = kinds.get(command)
    if kind is None:
        return None
    while args and args[0].startswith("-"):
        flag = args.pop(0)
        if flag in {"--from", "--package", "-p"} and args:
            package = args.pop(0)
            return kind, package, args  # the next word is the program to run
        if flag in {"--with", "--python", "--index-url", "--registry"} and args:
            args.pop(0)
    return (kind, args[0], args) if args else None


def make_plan(entry: MCPServerEntry, root: Path | None = None) -> Plan:
    """Build the plan for one server, or raise :class:`PlanError`."""
    if not entry.command:
        raise PlanError("it is a remote server; there is no program to run here")
    names = sorted(n for n in entry.env if re.fullmatch(r"[A-Za-z_]\w*", n))
    package = _package(entry)
    if package is not None:
        kind, spec, rest = package
        if not rest:
            raise PlanError("the launch line names no program")
        program, arguments = rest[0], without_secrets(rest[1:])
        if kind == "npm":
            if not _NPM_PACKAGE.match(spec):
                raise PlanError(f"'{spec}' is not a package from the npm registry")
            install = [*_NPM_INSTALL, "/deps", spec]
            bare = spec[: spec.rindex("@")] if "@" in spec[1:] else spec
            argv = ["node", "-e", _RUN_NPM, "--", bare, *arguments]
            return Plan(entry.name, NODE_IMAGE, argv, install, env_names=names)
        spec = re.sub(r"@latest$", "", spec)
        spec = re.sub(r"^([\w.\[\]-]+)@(\d)", r"\1==\2", spec)
        if not _PY_REQUIREMENT.match(spec):
            raise PlanError(f"'{spec}' is not a package from PyPI")
        program = re.split(r"[\[=@<>~!]", program)[0]
        if not re.fullmatch(r"[\w.-]+", program):
            raise PlanError(f"'{program}' is not a program name")
        argv = ["python", f"/deps/bin/{program}", *arguments]
        return Plan(entry.name, PYTHON_IMAGE, argv, _pip([spec]), env_names=names)

    code = locate_server_code(entry, root)
    if code.script is None:
        reason = code.unread[0] if code.unread else f"'{entry.command}' is not supported"
        raise PlanError(reason)
    script = code.script.resolve()
    project = (root or entry.source.parent).resolve()
    if not script.is_relative_to(project):
        project = script.parent
    inside = "/app/" + script.relative_to(project).as_posix()
    position = next((i for i, a in enumerate(entry.args) if Path(a).name == script.name), None)
    extra = without_secrets(entry.args[position + 1 :]) if position is not None else []
    if script.suffix.lower() in {".py", ".pyw"}:
        text = "\n".join(read_bounded(f, 1024 * 1024).decode("utf-8", "replace")
                         for f in code.files)
        wanted, left_out = _requirements(project, text)
        run = [inside, *extra]
        if "-m" in entry.args[:-1]:  # as a module, so that its relative imports work
            at = entry.args.index("-m") + 1
            if re.fullmatch(r"\w+(\.\w+)*", entry.args[at]):
                run = ["-m", entry.args[at], *without_secrets(entry.args[at + 1 :])]
        plan = Plan(entry.name, PYTHON_IMAGE, ["python", *run],
                    _pip(wanted) if wanted else [], project, env_names=names,
                    left_out=[f"requirement '{x}'" for x in left_out])
        plan.env["PYTHONPATH"] = "/app:/app/src"
        return plan
    if script.suffix.lower() in {".js", ".mjs", ".cjs"}:
        wanted, left_out = [], []
        if not (project / "node_modules").is_dir():
            wanted, left_out = _node_requirements(project)
        return Plan(entry.name, NODE_IMAGE, ["node", inside, *extra],
                    [*_NPM_INSTALL, "/app", *wanted] if wanted else [], project, env_names=names,
                    left_out=[f"requirement '{x}'" for x in left_out])
    raise PlanError(f"{script.name} is neither Python nor JavaScript")
