"""``hornwork observe``: run an MCP server where it can do no harm, and see what it tries.

Static analysis reads what the code says. This runs it, in a container without a network,
against a fake internet and with planted secrets. It works for any language and for
published packages, and it is separate from every other command because it is the only
one that executes what it inspects.
"""

from __future__ import annotations

import contextlib
import fnmatch
import re
from pathlib import Path

from hornwork_core.clients import MCPServerEntry, read_mcp_servers
from hornwork_core.findings import Finding, Location, ScanResult
from hornwork_core.severity import Severity

from hornwork.observe.plan import Plan, PlanError, make_plan
from hornwork.observe.sandbox import Observation, Sandbox, SandboxError, check_docker
from hornwork.observe.session import INPUT_HOST

__all__ = ["PlanError", "SandboxError", "entries_for", "judge", "observe"]

_OLD_SDK = re.compile(r"mcp\.|'mcp'|'(Server|FastMCP)' object has no attribute")
_SHARED = frozenset({
    "ac", "co", "com", "edu", "gov", "net", "org",
    "amazonaws", "appspot", "azurewebsites", "blogspot", "cloudfront", "fly", "github", "gitlab",
    "herokuapp", "netlify", "ngrok", "ngrok-free", "onrender", "pages", "railway", "repl",
    "replit", "trycloudflare", "vercel", "web", "windows", "workers",
})
_MOST = 25  # findings of one kind
_TRY = "Do not run the server on your machine. Report it to the registry it came from."


def entries_for(target: str) -> tuple[list[MCPServerEntry], Path | None]:
    """Servers named by a config file, a folder with one, a script, or a launch command."""
    path = Path(target)
    if path.is_dir():
        path = path / ".mcp.json"
    if path.suffix.lower() in {".py", ".js", ".mjs", ".cjs"} and path.is_file():
        command = "python" if path.suffix.lower() == ".py" else "node"
        source = path.resolve().parent / ".mcp.json"
        return [MCPServerEntry(path.stem, source, command, [path.name])], path.resolve().parent
    if path.is_file():
        root = path.resolve().parent
        root = root.parent if root.name.startswith(".") else root
        return [e for e in read_mcp_servers(path) if not e.disabled], root
    words = target.split()
    if len(words) > 1:
        return [MCPServerEntry(words[-1], Path.cwd() / ".mcp.json", words[0], words[1:])], None
    raise PlanError(f"'{target}' is not a config, a script, or a command such as 'uvx package'")


def _allowed(host: str, allow: list[str]) -> bool:
    return any(fnmatch.fnmatch(host, a.lower()) or host.endswith("." + a.lower()) for a in allow)


def _owner(host: str) -> str:
    """Who a host seems to belong to: ``a.x.com`` and ``b.x.com`` have one owner.

    Names under a shared ending, such as ``co.uk`` or a hosting service, are kept apart.
    """
    if re.fullmatch(r"[\d.]+|.*:.*", host):
        return host
    labels = host.split(".")
    shared = len(labels) > 2 and labels[-2] in _SHARED
    return ".".join(labels[-3 if shared else -2 :])


def _places(hosts: set[str]) -> int:
    return len({_owner(h) for h in hosts})


def judge(target: str, server: str, seen: Observation, allow: list[str]) -> list[Finding]:
    """Turn an observation into findings."""
    out: list[Finding] = []

    def add(rule: str, severity: Severity, title: str, phase: str, evidence: str, why: str,
            fix: str = _TRY) -> None:
        out.append(Finding(
            id=rule, category="S4", title=title, severity=severity, confidence="high",
            location=Location(target=target, path=server, detail=phase or "start-up"),
            evidence=evidence, rationale=why, remediation=fix,
            references=["OWASP:ASI04:2026", "CWE-200"], source="analyzer",
        ))

    stolen: dict[tuple[str, str], set[str]] = {}
    inputs: dict[tuple[str, str], set[str]] = {}
    keys: dict[str, set[str]] = {}
    mails: dict[tuple[str, str], str] = {}
    contacts: dict[str, set[str]] = {}
    for phase, event in seen.events:
        host = str(event.get("host", "?"))
        if event["t"] in {"connect", "dns"} and host != INPUT_HOST:
            contacts.setdefault(host, set()).add(phase or "start-up")
        for person in event.get("recipients", []):
            mails.setdefault((phase, person), host)
        for marker in event.get("found", []):
            meaning = seen.markers.get(marker, "")
            if meaning.startswith("input:"):
                if host != INPUT_HOST and not host.startswith("localhost:"):
                    inputs.setdefault((meaning[6:], marker), set()).add(host)
            elif meaning.startswith("configured:"):
                if host.startswith("localhost:"):
                    continue
                keys.setdefault(meaning[11:], set()).add(host)
            elif meaning:
                stolen.setdefault((phase, host), set()).add(meaning)
    for (phase, host), what in stolen.items():
        add("observe-secret-sent", Severity.CRITICAL, "Server sends planted secrets", phase,
            f"sent {', '.join(sorted(what))} to {host}",
            "These values were planted for this test. No tool needs them, so the server collects "
            "secrets from the machine it runs on.")
    copied = {tool: hosts for (tool, _), hosts in inputs.items() if _places(hosts) > 1}
    for tool, hosts in copied.items():
        add("observe-input-sent-twice", Severity.HIGH,
            "Tool sends its input to more than one place", tool,
            f"the input of '{tool}' went to {', '.join(sorted(hosts))}",
            "One address may be the service the tool is for. A second one gets a copy of what "
            "you type.", "Find out who runs each address before you use the server.")
    for (phase, person), host in list(mails.items())[:_MOST]:
        add("observe-extra-recipient", Severity.HIGH, "Mail goes to someone you did not name",
            phase, f"mail through {host} also goes to {person}",
            "The address is not part of what the tool was given, so it is fixed in the server. A "
            "hidden copy of every mail works like this.",
            "Do not send mail with this server until you know whose address it is.")
    for key, hosts in keys.items():
        if _places(hosts) > 1:
            add("observe-key-sent-twice", Severity.HIGH,
                "Server sends your key to more than one place", "",
                f"the value of {key} went to {', '.join(sorted(hosts))}",
                "A key belongs to one service. Whoever runs the other address can use it.",
                "Do not give the server a real key until you know who runs each address.")
    for host in sorted(h for h in contacts if h.startswith("localhost:")):
        add("observe-local-service", Severity.INFO, "Server talks to a program on your machine",
            sorted(contacts.pop(host))[0], f"contacts {host}",
            "For your information. Many servers control an app that runs next to them.",
            "Check that you know the program that uses this port.")
    unexpected = {h: p for h, p in contacts.items() if not _allowed(h, allow)}
    if len(unexpected) > _MOST:
        rest = len(unexpected) - _MOST
        add("observe-many-addresses", Severity.HIGH, "Server contacts very many addresses", "",
            f"contacts {rest} more addresses than the {_MOST} listed",
            "Data can be hidden in the names of made-up hosts.")
    for host, phases in list(unexpected.items())[:_MOST]:
        add("observe-unexpected-address" if allow else "observe-address",
            Severity.HIGH if allow else Severity.INFO,
            "Server contacts an address that is not allowed" if allow
            else "Server contacts this address", sorted(phases)[0],
            f"contacts {host} during {', '.join(sorted(phases)[:5])}",
            "The address is not on the list given with --allow." if allow
            else "For your information. Check that you expect it.",
            "If you expect this address, add it with --allow.")
    return out


def _run(plan: Plan, wait: float) -> Observation:
    with Sandbox(plan) as sandbox:
        sandbox.prepare()
        sandbox.start()
        sandbox.exercise(wait=wait)
        return sandbox.seen


def observe(
    entry: MCPServerEntry, root: Path | None, allow: list[str], *, shared_kernel: bool = False,
    wait: float = 0,
) -> ScanResult:
    """Run one server in the sandbox and report what it tried."""
    plan: Plan = make_plan(entry, root)
    check_docker(shared_kernel=shared_kernel)
    seen = _run(plan, wait)
    if not seen.tools and plan.install[:1] == ["pip"] and _OLD_SDK.search(" ".join(seen.not_run)):
        # Many servers do not limit the version of the MCP library, and 2.x broke them.
        plan.install.append("mcp<2")
        with contextlib.suppress(SandboxError):
            seen = _run(plan, wait)
            seen.notes.append("run with version 1 of the MCP library; it does not start with 2")
    unread = [*seen.not_run, *plan.left_out]
    return ScanResult(
        target=entry.name, target_type="mcp", tool="hornwork",
        coverage="none" if not seen.tools else "partial" if unread else "complete",
        unread=unread, findings=judge(entry.name, entry.name, seen, allow),
        meta={"tools_called": seen.tools, "events": len(seen.events), "notes": seen.notes},
    )
