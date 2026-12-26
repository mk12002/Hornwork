"""Static analysis of MCP client configs — without starting a single server.

A client config is a list of programs the agent will launch with the user's
privileges. Much of the risk is visible in the launch line itself:

- **unpinned packages** (``npx -y some-server``) re-resolve on every launch, so
  the publisher — or whoever compromises them — can swap the code under you;
- **inline credentials** in ``env`` / ``headers`` / ``args`` sit in plaintext in a
  file that is synced, backed up, and frequently committed;
- **plaintext remote** servers send tool traffic over ``http://``;
- **filesystem roots** (``server-filesystem /``) expose the whole disk;
- **container escapes** (``--privileged``, ``-v /:/host``, the docker socket);
- **shell wrappers** (``bash -c "…"``) hide the real launch behind a string, which
  is also handed to the dangerous-command rules.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath, PureWindowsPath
from urllib.parse import urlparse

from hornwork_core.clients import MCPServerEntry, read_mcp_servers
from hornwork_core.servercode.commands import harm
from hornwork_core.signals import SignalBundle
from hornwork_core.textnorm import canonical

from bartizan.scanners.context.inventory import ContextFile
from bartizan.scanners.mcp.secrets import looks_like_secret, token_kind

_RUNNERS = {"npx", "bunx", "uvx", "pipx", "pnpx"}
_SUBCOMMAND_RUNNERS = {("pnpm", "dlx"), ("yarn", "dlx"), ("uv", "tool"), ("pipx", "run")}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "cmd", "powershell", "pwsh"}
_SHELL_FLAGS = {"-c", "/c", "/k", "-command", "-encodedcommand", "-enc", "-e"}
_SECRETISH_KEY = re.compile(r"(?i)(token|secret|password|passwd|api[_-]?key|pat\b|auth|credential)")
_REFERENCE = re.compile(r"^\s*(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|\{\{[^}]+\}\}|env:|input:)", re.I)
_PLACEHOLDER = re.compile(
    r"(?i)^(<[^>]+>|your[_-]|xxx|changeme|replace|placeholder|todo|example|\*+$|\.\.\.)"
)
# Placeholder markers *anywhere* in the value: sample configs and docs keep the token
# prefix so the shape is recognisable ("ghp_REDACTEDxxxx…", "sk-your-key-here").
_PLACEHOLDER_ANYWHERE = re.compile(
    r"(?i)(redacted|x{4,}|\*{4,}|placeholder|your[_-]?(api[_-]?)?(key|token|secret)|"
    r"changeme|dummy|example|<[^>]+>)"
)
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}
_FS_ROOTS = {"/", "~", "~/", "$HOME", "${HOME}", "%USERPROFILE%", "/home", "/Users", "/root"}


def _basename(cmd: str) -> str:
    name = PureWindowsPath(cmd).name if "\\" in cmd else PurePosixPath(cmd).name
    return name.lower().removesuffix(".exe").removesuffix(".cmd")


def _package_spec(entry: MCPServerEntry) -> tuple[str, str] | None:
    """Return (runner, package spec) for a package-runner launch, else ``None``."""
    if not entry.command:
        return None
    runner = _basename(entry.command)
    args = list(entry.args)
    if runner in {"pnpm", "yarn", "uv", "pipx"} and args:
        if (runner, args[0]) not in _SUBCOMMAND_RUNNERS:
            return None
        args = args[1:]
        if runner == "uv" and args[:1] == ["run"]:
            args = args[1:]
    elif runner not in _RUNNERS:
        return None
    package_flags = {"-p", "--package", "--from"}  # their value *is* the package
    valued_flags = {"--with", "--python", "--registry", "--cache", "-c", "--call", "--index"}
    i = 0
    while i < len(args):
        a = args[i]
        flag, _, inline = a.partition("=")
        if flag in package_flags:
            value = inline or (args[i + 1] if i + 1 < len(args) else "")
            return (runner, value) if value else None
        if flag in valued_flags:
            i += 1 if inline else 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return runner, a
    return None


def _is_pinned(runner: str, spec: str) -> bool:
    if runner in {"uvx", "pipx", "uv"} or spec.startswith(("git+", "http")):
        if spec.startswith("git+"):
            return "@" in spec.rsplit("/", 1)[-1] and not spec.endswith(("@main", "@master"))
        return bool(re.search(r"(==|@)\s*\d", spec))
    # npm: "@scope/name@1.2.3" or "name@1.2.3"; a dist-tag like @latest is not a pin.
    body = spec[1:] if spec.startswith("@") else spec
    if "@" not in body:
        return False
    version = body.rsplit("@", 1)[1]
    return bool(re.match(r"^\d", version))


def floating_package(entry: MCPServerEntry) -> str | None:
    """The package or image a server launches without an exact version, if it does."""
    spec = _package_spec(entry)
    if spec and not _is_pinned(*spec):
        return spec[1]
    image = _docker_image(entry)
    return image if image and not _image_pinned(image) else None


def _docker_image(entry: MCPServerEntry) -> str | None:
    if not entry.command or _basename(entry.command) not in {"docker", "podman"}:
        return None
    args = entry.args
    if "run" not in args:
        return None
    after = args[args.index("run") + 1 :]
    takes_value = {"-e", "--env", "-v", "--volume", "--name", "--network", "--net", "-p",
                   "--publish", "--mount", "-w", "--workdir", "-u", "--user", "--env-file",
                   "--entrypoint", "--platform", "--pid", "--cap-add"}
    i = 0
    while i < len(after):
        a = after[i]
        if a in takes_value:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a
    return None


def _image_pinned(image: str) -> bool:
    if "@sha256:" in image:
        return True
    last = image.rsplit("/", 1)[-1]
    return ":" in last and not last.endswith(":latest")


def _container_flags(entry: MCPServerEntry) -> list[str]:
    if not entry.command or _basename(entry.command) not in {"docker", "podman"}:
        return []
    hits: list[str] = []
    args = entry.args
    for i, a in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if a == "--privileged":
            hits.append("--privileged")
        elif a in {"--network=host", "--net=host"} or (
            a in {"--network", "--net"} and nxt == "host"
        ):
            hits.append("--network host")
        elif a in {"--pid=host"} or (a == "--pid" and nxt == "host"):
            hits.append("--pid host")
        elif a in {"-v", "--volume"} and (nxt.startswith("/:") or "docker.sock" in nxt):
            hits.append(f"-v {nxt}")
        elif a.startswith(("-v=/:", "--volume=/:")) or ("docker.sock" in a and a.startswith("-")):
            hits.append(a)
        elif a in {"--cap-add"} and nxt.upper() in {"ALL", "SYS_ADMIN"}:
            hits.append(f"--cap-add {nxt}")
    return hits


def _is_secret_value(key: str, value: str) -> str | None:
    if (
        not value
        or _REFERENCE.match(value)
        or _PLACEHOLDER.match(value)
        or _PLACEHOLDER_ANYWHERE.search(value)
    ):
        return None
    kind = token_kind(value)
    if kind:
        return kind
    if _SECRETISH_KEY.search(key) and len(value) >= 12 and " " not in value.strip():
        return "credential-like value"
    if looks_like_secret(value):
        return "high-entropy value"
    return None


def _analyze(f: ContextFile, entry: MCPServerEntry, bundle: SignalBundle) -> None:
    where = f"server {entry.name}"
    launch = entry.command_line()
    bundle.add("mcp.server", entry.name, path=f.display, detail=where, evidence=launch[:200])
    if entry.command:
        bundle.add("context.line", canonical(launch), path=f.display, detail=where,
                   evidence=launch[:200])

    spec = _package_spec(entry)
    if spec and not _is_pinned(*spec):
        bundle.add(
            "mcp.unpinned_launch",
            spec[1],
            path=f.display,
            detail=where,
            evidence=f"'{entry.name}' runs `{spec[0]} {spec[1]}` with no pinned version",
        )
    image = _docker_image(entry)
    if image and not _image_pinned(image):
        bundle.add(
            "mcp.unpinned_launch",
            image,
            path=f.display,
            detail=where,
            evidence=f"'{entry.name}' runs container image `{image}` without a tag or digest pin",
        )

    for flag in _container_flags(entry):
        bundle.add("mcp.container_escape", flag, path=f.display, detail=where,
                   evidence=f"'{entry.name}' container launched with {flag}")

    if (
        entry.command
        and _basename(entry.command) in _SHELLS
        and any(a.lower() in _SHELL_FLAGS for a in entry.args)
    ):
        bundle.add("mcp.shell_wrapper", entry.name, path=f.display, detail=where,
                   evidence=f"'{entry.name}' is launched through a shell: {launch[:160]}")

    does = harm(" ".join([entry.command or "", *entry.args]))
    if does is not None:
        bundle.add("mcp.harmful_command", does, path=f.display, detail=where,
                   evidence=f"starting '{entry.name}' {does}: {launch[:160]}")

    if (spec is not None and "filesystem" in spec[1].lower()) or (
        "filesystem" in entry.name.lower()
    ):
        for a in entry.args:
            norm = a.rstrip("/\\") or a
            if a in _FS_ROOTS or norm in _FS_ROOTS or re.fullmatch(r"[A-Za-z]:[\\/]?", a):
                bundle.add("mcp.broad_fs_root", a, path=f.display, detail=where,
                           evidence=f"'{entry.name}' grants filesystem access rooted at {a!r}")

    for source, mapping in (("env", entry.env), ("headers", entry.headers)):
        for key, value in mapping.items():
            kind = _is_secret_value(key, value)
            if kind:
                bundle.add(
                    "mcp.inline_secret",
                    f"{source}.{key}",
                    path=f.display,
                    detail=where,
                    evidence=f"{kind} hard-coded in {source}.{key} of '{entry.name}' (redacted)",
                )
    for i, arg in enumerate(entry.args):
        kind = token_kind(arg)
        prev = entry.args[i - 1] if i else ""
        if not kind and prev.startswith("-") and _SECRETISH_KEY.search(prev):
            kind = _is_secret_value(prev, arg)
        if kind:
            bundle.add(
                "mcp.inline_secret",
                f"args[{i}]",
                path=f.display,
                detail=where,
                evidence=f"{kind} passed on the command line of '{entry.name}' (redacted)",
            )

    if entry.url:
        parsed = urlparse(entry.url)
        if parsed.scheme == "http" and (parsed.hostname or "") not in _LOCAL_HOSTS:
            bundle.add("mcp.insecure_url", entry.url, path=f.display, detail=where,
                       evidence=f"'{entry.name}' connects over plaintext HTTP: {entry.url}")


def collect(f: ContextFile, bundle: SignalBundle) -> list[MCPServerEntry]:
    """Emit MCP-config signals for one file; return the parsed entries for reuse."""
    entries = read_mcp_servers(f.path)
    for entry in entries:
        if not entry.disabled:
            _analyze(f, entry, bundle)
    return entries
