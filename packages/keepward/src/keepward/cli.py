"""Keepward CLI — ``keepward audit|import``, ``keepward rules``, ``keepward version``."""

from __future__ import annotations

import sys
from pathlib import Path

import typer
from hornwork_core.findings import ScanResult
from hornwork_core.logging import configure as configure_logging
from hornwork_core.report.console import err_console
from hornwork_core.severity import parse_severity
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from keepward import __version__
from keepward.rules import (
    KNOWN_SIGNALS,
    RuleEngine,
    RuleLoadError,
    load_rules,
    unknown_signals,
    unused_signals,
)

app = typer.Typer(
    name="keepward",
    help="Least-privilege auditor for AI agents (part of the Hornwork suite).",
    no_args_is_help=True,
    add_completion=False,
)
rules_app = typer.Typer(help="Inspect and validate rule packs.", no_args_is_help=True)
app.add_typer(rules_app, name="rules")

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



def _load_engine() -> RuleEngine:
    try:
        return RuleEngine(load_rules())
    except RuleLoadError as exc:
        _err.print(f"[bold red]Rule load error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc


def _emit(result: ScanResult, fmt: str, *, quiet: bool = False) -> None:
    from hornwork_core.report import render_report

    try:
        output = render_report(result, fmt, quiet=quiet)
    except ValueError as exc:
        _err.print(f"[bold red]{exc}[/bold red]")
        raise typer.Exit(code=2) from exc
    if output:
        typer.echo(output)


def _enrich(result: ScanResult, ai_flag: bool) -> ScanResult:
    if not ai_flag:
        return result
    from hornwork_core.ai.enrich import run_enrichment

    from keepward.config import load_settings

    outcome = run_enrichment(result, load_settings().ai, ai_flag=True)
    for note in outcome.notes:
        _err.print(f"[dim]ai: {note}[/dim]")
    return outcome.result


@app.command("audit")
def audit(
    target: Path = typer.Argument(
        ..., help="Agent config: manifest YAML/JSON or MCP client config."
    ),
    fmt: str = typer.Option("terminal", "--format", "-f", help="terminal|json|html|sarif"),
    fail_on: str = typer.Option("high", "--fail-on", help="Exit non-zero at/above this severity."),
    recommend_flag: bool = typer.Option(
        False, "--recommend", help="Print a least-privilege spec + diff."
    ),
    scan_parts: bool = typer.Option(
        False,
        "--scan-parts",
        help="Start the MCP servers this assembly wires in and scan them with Bartizan.",
    ),
    profile: str = typer.Option(
        "balanced", "--profile", help="Audit posture: strict|balanced|permissive."
    ),
    ai: bool = typer.Option(False, "--ai", help="Enable optional AI enrichment (off by default)."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Compact one-line-per-finding output."),
    require_complete: bool = typer.Option(
        False, "--require-complete", help="Also exit non-zero if anything could not be read."
    ),
) -> None:
    """Audit an assembled agent for excessive agency (A1–A10)."""
    from keepward.policy import apply_profile, get_profile
    from keepward.scanner import KeepwardScanner

    if not target.exists():
        _err.print(f"[bold red]no such file: {target}[/bold red]")
        raise typer.Exit(code=2)
    try:
        prof = get_profile(profile)
    except ValueError as exc:
        _err.print(f"[bold red]{exc}[/bold red]")
        raise typer.Exit(code=2) from exc

    if scan_parts:
        _err.print(
            "[yellow]note:[/yellow] --scan-parts starts every stdio MCP server in this config — "
            "their startup code runs with your privileges. No tool is ever invoked. "
            "Use a container for servers you do not trust."
        )

    scanner = KeepwardScanner(_load_engine(), scan_parts=scan_parts)
    result = scanner.scan(str(target))
    result = _enrich(result, ai)
    result = apply_profile(result, prof)
    _emit(result, fmt, quiet=quiet)

    if recommend_flag:
        _print_recommendation(result)

    _finish(result, fail_on, require_complete)


def _print_recommendation(result: ScanResult) -> None:
    from keepward.recommend import recommend
    from keepward.spec.model import AgentSpec

    spec_data = result.meta.get("agent_spec")
    if not spec_data:
        return
    spec = AgentSpec.model_validate(spec_data)
    rec = recommend(spec)
    Console().print(
        Panel(rec.diff_text(), title="Least-privilege recommendation", border_style="cyan")
    )


def _finish(result: ScanResult, fail_on: str, require_complete: bool = False) -> None:
    try:
        threshold = parse_severity(fail_on)
    except ValueError as exc:
        _err.print(f"[bold red]{exc}[/bold red]")
        raise typer.Exit(code=2) from exc
    raise typer.Exit(code=result.exit_code(threshold, require_complete=require_complete))


@app.command("import")
def import_cmd(
    target: Path = typer.Argument(..., help="Agent config to normalize and print."),
) -> None:
    """Show the normalized AgentSpec for a config (debug importers)."""
    from keepward.importers import ImportError_, import_agent

    try:
        spec, importer = import_agent(target)
    except ImportError_ as exc:
        _err.print(f"[bold red]{exc}[/bold red]")
        raise typer.Exit(code=2) from exc
    console = Console()
    console.print(f"[dim]importer:[/dim] {importer}")
    console.print(spec.summary())
    console.print_json(spec.model_dump_json())


@rules_app.command("list")
def rules_list() -> None:
    """List loaded rule packs."""
    engine = _load_engine()
    console = Console()
    table = Table(title="Keepward rule packs")
    table.add_column("Rule id", no_wrap=True)
    table.add_column("Cat", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Title")
    for lr in engine.rules:
        table.add_row(lr.rule.id, lr.rule.category, lr.rule.severity.value, lr.rule.title)
    console.print(table)
    console.print(f"[dim]{len(engine.rules)} rule(s) loaded.[/dim]")


@rules_app.command("lint")
def rules_lint() -> None:
    """Validate every rule pack; exit non-zero on the first error."""
    console = Console()
    try:
        rules = load_rules()
    except RuleLoadError as exc:
        _err.print(f"[bold red]Invalid rule pack:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    broken = unknown_signals(rules, set(KNOWN_SIGNALS))
    if broken:
        _err.print("[bold red]Rules match on signals no analyzer emits:[/bold red]")
        for rule_id, signal in broken:
            _err.print(f"  {rule_id}: signal {signal!r} is never produced")
        raise typer.Exit(code=1)

    console.print(f"[green]OK[/green] — {len(rules)} rule(s) validated.")
    dead = unused_signals(rules, set(KNOWN_SIGNALS))
    if dead:
        console.print(
            f"[dim]note: {len(dead)} declared signal(s) unused by any rule: "
            f"{', '.join(dead)}[/dim]"
        )


@app.command("version")
def version() -> None:
    """Print the Keepward version."""
    import platform

    try:
        n = len(load_rules())
    except RuleLoadError:
        n = 0
    typer.echo(f"keepward {__version__} (python {platform.python_version()}, {n} rules loaded)")


def main() -> None:
    app()


if __name__ == "__main__":
    sys.exit(app())  # pragma: no cover
