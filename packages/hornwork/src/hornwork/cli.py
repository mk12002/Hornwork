"""Hornwork meta-CLI — one front door over the three tools.

    hornwork bartizan  ...    # scan the parts (models / MCP / tool-specs / agent context)
    hornwork keepward   ...    # scan the assembly (agent least-privilege)
    hornwork muniment ...    # inventory the whole system (AI-BOM + governance)

    hornwork scan            # audit every AI agent client on THIS MACHINE: configs,
                            #   skills, hooks, context (Bartizan) + toxic flows (Keepward)
    hornwork scan <project>  # the whole suite on a project: inventory + Bartizan/Keepward
                            #   risk folded in + NIST AI RMF / EU AI Act governance
    hornwork version

Each subcommand is the tool's own Typer app, so every flag works identically to the
standalone CLIs. ``hornwork scan <project>`` is sugar for
``muniment scan --scan-risk --govern``.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import typer
from hornwork_core.logging import configure as configure_logging
from hornwork_core.report.console import err_console
from hornwork_core.severity import Severity

from hornwork import __version__

app = typer.Typer(
    name="hornwork",
    help="The security stack for agentic AI: Bartizan scans the parts, Keepward the assembly, "
    "Muniment records it all.",
    no_args_is_help=True,
    add_completion=False,
)

# Mount each tool's app verbatim — flags, help, and behavior are unchanged.
from bartizan.cli import app as bartizan_app  # noqa: E402
from keepward.cli import app as keepward_app  # noqa: E402
from muniment.cli import app as muniment_app  # noqa: E402

app.add_typer(
    bartizan_app, name="bartizan", help="Scan the parts: models, MCP servers, skills, context."
)
app.add_typer(keepward_app, name="keepward", help="Audit the assembly: agent least-privilege.")
app.add_typer(muniment_app, name="muniment", help="Record the system: AI-BOM + governance.")

# Short top-level verbs for the everyday tasks, so the front door never needs the
# tool name: `hornwork model X` == `bartizan scan model X`, `hornwork audit a.yaml` ==
# `keepward audit a.yaml`. Each is the tool's own command function, so flags and
# behaviour are identical — these are aliases, not reimplementations.
from bartizan.cli import lock as _lock  # noqa: E402
from bartizan.cli import scan_context as _scan_context  # noqa: E402
from bartizan.cli import scan_mcp as _scan_mcp  # noqa: E402
from bartizan.cli import scan_model as _scan_model  # noqa: E402
from bartizan.cli import scan_toolspec as _scan_toolspec  # noqa: E402
from keepward.cli import audit as _audit  # noqa: E402
from muniment.cli import scan as _bom  # noqa: E402

_SHORTCUTS = (
    ("model", _scan_model, "Scan a model artifact (== bartizan scan model)."),
    ("mcp", _scan_mcp, "Scan an MCP server (== bartizan scan mcp)."),
    ("tools", _scan_toolspec, "Scan a tool-definition file (== bartizan scan toolspec)."),
    (
        "context",
        _scan_context,
        "Scan skills, CLAUDE.md, hooks, MCP configs (== bartizan scan context).",
    ),
    ("lock", _lock, "Pin the agent supply chain in hornwork.lock (== bartizan lock)."),
    ("audit", _audit, "Audit an agent for excessive agency (== keepward audit)."),
    ("bom", _bom, "Generate an AI-BOM (== muniment scan)."),
)
for _name, _fn, _help in _SHORTCUTS:
    app.command(_name, help=_help)(_fn)

_err = err_console()


def _print_version(wanted: bool) -> None:
    if wanted:
        version()
        raise typer.Exit()


@app.callback()
def _root(
    _version: bool = typer.Option(
        False, "--version", callback=_print_version, is_eager=True, help="Print the version."
    ),
    verbose: int = typer.Option(
        0,
        "--verbose",
        "-v",
        count=True,
        help="Diagnostics to stderr: -v for progress, -vv for detail. Never touches stdout.",
    ),
) -> None:
    """Configure logging before any subcommand runs."""
    configure_logging(verbose)



@app.command("scan")
def scan(
    project: Optional[str] = typer.Argument(  # noqa: UP045
        None,
        help="AI project/repo to inventory + assess. Omit to audit this machine's agent clients.",
    ),
    fmt: str = typer.Option(
        "terminal", "--format", "-f", help="terminal|cyclonedx|spdx|json|html|sarif|md"
    ),
    fail_on: str = typer.Option("high", "--fail-on", help="Exit non-zero at/above this severity."),
    offline: bool = typer.Option(False, "--offline", help="Skip network (OSV) lookups."),
    ai: bool = typer.Option(False, "--ai", help="Enable optional AI enrichment (off by default)."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Compact one-line-per-finding output."),
    require_complete: bool = typer.Option(
        False, "--require-complete", help="Also exit non-zero if anything could not be read."
    ),
) -> None:
    """Run the whole suite on a project — or, with no project, audit this machine."""
    from hornwork_core.report import render_report
    from hornwork_core.severity import parse_severity

    try:
        threshold = parse_severity(fail_on)
    except ValueError as exc:
        _err.print(f"[bold red]{exc}[/bold red]")
        raise typer.Exit(code=2) from exc

    if project is None:
        _scan_machine(fmt, threshold, quiet=quiet, require_complete=require_complete)
        return

    from muniment.bom.model import AIBOM
    from muniment.cli import _load_engine
    from muniment.scanner import MunimentScanner

    if not Path(project).is_dir():
        _err.print(f"[bold red]not a directory: {project}[/bold red]")
        raise typer.Exit(code=2)
    scanner = MunimentScanner(_load_engine(), offline=offline, scan_risk=True, govern=True)
    result = scanner.scan(project)

    if ai:
        from hornwork_core.ai.enrich import run_enrichment
        from muniment.config import load_settings

        outcome = run_enrichment(result, load_settings().ai, ai_flag=True)
        for note in outcome.notes:
            _err.print(f"[dim]ai: {note}[/dim]")
        result = outcome.result

    if fmt == "md":
        from muniment.govern import render_governance_md

        bom = AIBOM.model_validate(result.meta["aibom"])
        typer.echo(render_governance_md(result.findings, bom, result.coverage_note()))
    elif fmt in {"cyclonedx", "spdx"}:
        from muniment.cli import _emit

        _emit(result, fmt)
    else:
        try:
            output = render_report(result, fmt, quiet=quiet)
        except ValueError as exc:
            _err.print(f"[bold red]{exc}[/bold red]")
            raise typer.Exit(code=2) from exc
        if output:
            typer.echo(output)
    raise typer.Exit(code=result.exit_code(threshold, require_complete=require_complete))


def _scan_machine(fmt: str, threshold: Severity, *, quiet: bool, require_complete: bool) -> None:
    from hornwork_core.report import render_report

    from hornwork.local import audit_machine

    if fmt not in {"terminal", "json", "html", "sarif"}:
        _err.print("[bold red]machine audit supports --format terminal|json|html|sarif[/bold red]")
        raise typer.Exit(code=2)
    result = audit_machine()
    files = result.meta.get("files") or {}
    if not files:
        _err.print("[yellow]no AI agent client configuration found on this machine.[/yellow]")
    else:
        _err.print(
            f"[dim]audited {sum(files.values())} file(s) from: "
            f"{', '.join(result.meta.get('clients') or []) or '—'} "
            f"({result.meta.get('skills', 0)} skill(s), "
            f"{len(result.meta.get('mcp_servers') or [])} MCP server(s)) "
            "— nothing was executed[/dim]"
        )
    output = render_report(result, fmt, quiet=quiet)
    if output:
        typer.echo(output)
    raise typer.Exit(code=result.exit_code(threshold, require_complete=require_complete))


_HOOK_KINDS = ("model", "toolspec", "context", "agent")


@app.command("hook")
def hook(
    kind: str = typer.Argument(..., help="model | toolspec | context | agent"),
    files: Optional[list[str]] = typer.Argument(  # noqa: UP045
        None, help="Files to scan (pre-commit passes the changed files)."
    ),
    fail_on: str = typer.Option("high", "--fail-on", help="Exit non-zero at/above this severity."),
) -> None:
    """Pre-commit entry point: scan every given file, aggregate one exit code.

    The single-target ``bartizan scan`` / ``keepward audit`` commands reject a second
    path, which is exactly what pre-commit passes when a commit touches two files.
    ``context`` ignores the file list and scans the repository, since a skill or
    setting is only meaningful with its siblings.
    """
    from hornwork_core.report import render_report
    from hornwork_core.severity import parse_severity

    if kind not in _HOOK_KINDS:
        expected = "|".join(_HOOK_KINDS)
        _err.print(f"[bold red]unknown hook kind {kind!r}; expected {expected}[/bold red]")
        raise typer.Exit(code=2)
    try:
        threshold = parse_severity(fail_on)
    except ValueError as exc:
        _err.print(f"[bold red]{exc}[/bold red]")
        raise typer.Exit(code=2) from exc

    targets = ["."] if kind == "context" else list(files or [])
    worst_exit = 0
    for target in targets:
        try:
            result = _hook_scan(kind, target)
        except Exception as exc:  # one unreadable file must not hide the others' results
            _err.print(f"[bold red]{target}: could not be scanned: {exc}[/bold red]")
            worst_exit = max(worst_exit, 2)
            continue
        output = render_report(result, "terminal", quiet=True)
        if output and result.findings:
            typer.echo(output)
        if result.unread:
            _err.print(f"{target}: {result.coverage_note()}", style="yellow", markup=False)
        worst_exit = max(worst_exit, result.exit_code(threshold))
    raise typer.Exit(code=worst_exit)


def _hook_scan(kind: str, target: str):  # type: ignore[no-untyped-def]
    from bartizan.rules import RuleEngine, load_rules

    if kind == "model":
        from bartizan.scanners.model import ModelScanner

        return ModelScanner(RuleEngine(load_rules())).scan(target)
    if kind == "context":
        from bartizan.scanners.context import ContextScanner

        return ContextScanner(RuleEngine(load_rules())).scan(target)
    if kind == "toolspec":
        from bartizan.scanners.mcp import MCPScanner
        from bartizan.scanners.toolspec import load_toolspec

        inventory = load_toolspec(Path(target))
        return MCPScanner(RuleEngine(load_rules()), connector=lambda _t: inventory).scan(target)
    from keepward.rules import RuleEngine as WEngine
    from keepward.rules import load_rules as w_load_rules
    from keepward.scanner import KeepwardScanner

    return KeepwardScanner(WEngine(w_load_rules())).scan(target)


@app.command("observe")
def observe(
    target: str = typer.Argument(
        ..., help="An MCP config, a folder with .mcp.json, a server script, or 'uvx package'."
    ),
    server: Optional[str] = typer.Option(  # noqa: UP045
        None, "--server", "-s", help="Only this server from the config."
    ),
    allow: Optional[list[str]] = typer.Option(  # noqa: UP045
        None, "--allow", help="An address the server may contact. Repeat for several."
    ),
    fmt: str = typer.Option("terminal", "--format", "-f", help="terminal|json|html|sarif"),
    fail_on: str = typer.Option("high", "--fail-on", help="Exit non-zero at/above this severity."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Compact one-line-per-finding output."),
    require_complete: bool = typer.Option(
        False, "--require-complete", help="Also exit non-zero if anything could not be run."
    ),
    env: Optional[list[str]] = typer.Option(  # noqa: UP045
        None, "--env", help="Name of a variable the server needs, such as an API key. It gets a "
        "made-up value."
    ),
    wait: int = typer.Option(
        0, "--wait", min=0, max=600, help="Keep watching for this many seconds after the last tool."
    ),
    shared_kernel: bool = typer.Option(
        False, "--shared-kernel",
        help="Allow containers that only a kernel separates from your files. Less safe.",
    ),
) -> None:
    """Experimental: RUN an MCP server in a container without network, and report what it tries.

    Needs Docker. Every tool is called once with made-up input, against a fake internet
    and with planted secrets. No folder, variable or secret of this machine is passed in. If
    the sandbox cannot be proven sealed, the server is not started.
    """
    from hornwork_core.report import render_report
    from hornwork_core.severity import parse_severity

    from hornwork.observe import PlanError, SandboxError, entries_for
    from hornwork.observe import observe as run

    try:
        threshold = parse_severity(fail_on)
        entries, root = entries_for(target)
        entries = [e for e in entries if server in (None, e.name)]
        if not entries:
            raise PlanError("no matching MCP server found")
        for name in env or []:
            if not name.isidentifier():
                raise PlanError("--env takes a name only; real values never enter the sandbox")
            for entry in entries:
                entry.env[name] = ""
    except (ValueError, PlanError) as exc:
        _err.print(str(exc), style="bold red", markup=False)
        raise typer.Exit(code=2) from exc
    worst = 0
    for entry in entries:
        _err.print(f"running '{entry.name}' in a container without network", style="yellow",
                   markup=False)
        try:
            result = run(entry, root, [a for a in allow or [] if a],
                         shared_kernel=shared_kernel, wait=wait)
        except (PlanError, SandboxError) as exc:
            _err.print(f"{entry.name}: {exc}", style="bold red", markup=False)
            worst = 2
            continue
        output = render_report(result, fmt, quiet=quiet)
        if output:
            typer.echo(output)
        if result.coverage == "none":
            worst = 2  # nothing ran, so nothing is known
        worst = max(worst, result.exit_code(threshold, require_complete=require_complete))
    raise typer.Exit(code=worst)


@app.command("version")
def version() -> None:
    """Print versions of Hornwork and each tool."""
    import bartizan
    import keepward
    import muniment

    typer.echo(
        f"hornwork {__version__} "
        f"(bartizan {bartizan.__version__}, keepward {keepward.__version__}, "
        f"muniment {muniment.__version__})"
    )


def main() -> None:
    app()


if __name__ == "__main__":
    sys.exit(app())  # pragma: no cover
