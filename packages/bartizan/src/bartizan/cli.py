"""Bartizan CLI — ``bartizan scan model|mcp|toolspec|context|local``, ``lock``, ``rules``.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Optional

import typer
from hornwork_core.findings import ScanResult
from hornwork_core.logging import configure as configure_logging
from hornwork_core.report.console import err_console
from hornwork_core.severity import parse_severity
from hornwork_core.signals import SignalBundle
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from bartizan import __version__
from bartizan.rules import (
    KNOWN_SIGNALS,
    RuleEngine,
    RuleLoadError,
    load_rules,
    unknown_signals,
    unused_signals,
)

app = typer.Typer(
    name="bartizan",
    help="Static security scanner for the AI agent supply chain.",
    no_args_is_help=True,
    add_completion=False,
)
scan_app = typer.Typer(
    help="Scan a model, MCP server, tool-spec, or agent context (skills, CLAUDE.md, settings).",
    no_args_is_help=True,
)
rules_app = typer.Typer(help="Inspect and validate rule packs.", no_args_is_help=True)
app.add_typer(scan_app, name="scan")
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


def _finish(result: ScanResult, fail_on: str, require_complete: bool = False) -> None:
    try:
        threshold = parse_severity(fail_on)
    except ValueError as exc:
        _err.print(f"[bold red]{exc}[/bold red]")
        raise typer.Exit(code=2) from exc
    raise typer.Exit(code=result.exit_code(threshold, require_complete=require_complete))


def _enrich(
    result: ScanResult,
    *,
    ai_flag: bool,
    semantic_targets: list[dict[str, str]] | None = None,
    model_card: str | None = None,
) -> ScanResult:
    """Apply optional AI enrichment when requested; degrade gracefully otherwise."""
    if not ai_flag:
        return result
    from hornwork_core.ai.enrich import run_enrichment

    from bartizan.config import load_settings

    settings = load_settings()
    outcome = run_enrichment(
        result,
        settings.ai,
        ai_flag=True,
        semantic_targets=semantic_targets,
        model_card=model_card,
    )
    for note in outcome.notes:
        _err.print(f"[dim]ai: {note}[/dim]")
    return outcome.result


def _read_model_card(target: str) -> str | None:
    """Read a local model card (README/model_card) to feed the AI trust read."""
    base = Path(target)
    if not base.is_dir():
        return None
    for name in ("README.md", "model_card.md", "MODEL_CARD.md", "modelcard.md"):
        card = base / name
        if card.is_file():
            try:
                return card.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return None
    return None


def _postprocess(result: ScanResult, baseline: Path | None) -> ScanResult:
    """Apply configured waivers, then an optional baseline diff."""
    from hornwork_core.postprocess import apply_baseline, apply_waivers

    from bartizan.config import load_settings

    settings = load_settings()
    result = apply_waivers(result, settings.suppress_rules, settings.suppress_paths)
    if baseline is not None:
        if not baseline.exists():
            _err.print(f"[bold red]baseline file not found: {baseline}[/bold red]")
            raise typer.Exit(code=2)
        result = apply_baseline(result, baseline)
    if result.suppressed:
        _err.print(f"[dim]{result.suppressed} finding(s) suppressed (waivers/baseline).[/dim]")
    return result


def _mcp_semantic_targets(scanner: object) -> list[dict[str, str]] | None:
    """Build AI semantic targets (raw tool descriptions) from an MCP scan."""
    import json as _json

    inventory = getattr(scanner, "last_inventory", None)
    if inventory is None:
        return None
    return [
        {
            "name": tool.name,
            "description": tool.description,
            "schema": _json.dumps(tool.input_schema)[:500],
        }
        for tool in inventory.tools
    ]


@scan_app.command("model")
def scan_model(
    target: str = typer.Argument(..., help="Local path or 'hf:org/name'."),
    fmt: str = typer.Option("terminal", "--format", "-f", help="terminal|json|html|sarif"),
    fail_on: str = typer.Option("high", "--fail-on", help="Exit non-zero at/above this severity."),
    ai: bool = typer.Option(False, "--ai", help="Enable optional AI enrichment (off by default)."),
    baseline: Optional[Path] = typer.Option(  # noqa: UP045
        None, "--baseline", help="Report only findings absent from this prior JSON result."
    ),
    strict: bool = typer.Option(
        False,
        "--strict",
        help="Allowlist mode: flag pickle imports outside the ML module allowlist.",
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Compact one-line-per-finding output."),
    require_complete: bool = typer.Option(
        False, "--require-complete", help="Also exit non-zero if anything could not be read."
    ),
) -> None:
    """Scan an ML model artifact for supply-chain risks (M1–M7)."""
    from bartizan.config import load_settings
    from bartizan.scanners.model import RESOLVE_ERROR_ID, ModelScanner

    engine = _load_engine()
    strict_mode = strict or load_settings().strict_allowlist
    scanner = ModelScanner(engine, strict=strict_mode)
    result = scanner.scan(target)
    if any(f.id == RESOLVE_ERROR_ID for f in result.findings):
        # A mistyped path or a failed download must not pass a build.
        _emit(result, fmt, quiet=quiet)
        raise typer.Exit(code=2)
    result = _enrich(result, ai_flag=ai, model_card=_read_model_card(target))
    result = _postprocess(result, baseline)
    _emit(result, fmt, quiet=quiet)
    _finish(result, fail_on, require_complete)


def _warn_if_stdio(target: str) -> None:
    """Warn before starting a stdio server.

    Enumerating one requires starting it: the protocol has no other way to list tools.
    Bartizan never *invokes* a tool, but the server's own module-level code runs with the
    user's privileges. Every command that can do this says so at the moment it happens,
    rather than leaving it in documentation.
    """
    from bartizan.scanners.mcp.client import classify_target

    if classify_target(target)[0] == "stdio":
        _err.print(
            "[yellow]note:[/yellow] scanning a stdio server starts it — the server's own "
            "startup code runs with your privileges. Bartizan never invokes its tools. "
            "Use a container, or scan the static tool-spec instead "
            "([bold]bartizan scan toolspec[/bold]) where possible."
        )


@scan_app.command("mcp")
def scan_mcp(
    target: str = typer.Argument(..., help="Server command (stdio) or URL (sse/http)."),
    fmt: str = typer.Option("terminal", "--format", "-f", help="terminal|json|html|sarif"),
    fail_on: str = typer.Option("high", "--fail-on", help="Exit non-zero at/above this severity."),
    ai: bool = typer.Option(False, "--ai", help="Enable optional AI enrichment (off by default)."),
    baseline: Optional[Path] = typer.Option(  # noqa: UP045
        None, "--baseline", help="Report only findings absent from this prior JSON result."
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Compact one-line-per-finding output."),
    require_complete: bool = typer.Option(
        False, "--require-complete", help="Also exit non-zero if anything could not be read."
    ),
) -> None:
    """Scan an MCP server for tool-poisoning and permission risks (P1–P9)."""
    from bartizan.scanners.mcp import CONNECT_ERROR_ID, MCPScanner

    _warn_if_stdio(target)
    engine = _load_engine()
    scanner = MCPScanner(engine)
    result = scanner.scan(target)
    if any(f.id == CONNECT_ERROR_ID for f in result.findings):
        _emit(result, fmt, quiet=quiet)
        raise typer.Exit(code=2)
    result = _enrich(result, ai_flag=ai, semantic_targets=_mcp_semantic_targets(scanner))
    result = _postprocess(result, baseline)
    _emit(result, fmt, quiet=quiet)
    _finish(result, fail_on, require_complete)


@scan_app.command("toolspec")
def scan_toolspec(
    target: Path = typer.Argument(..., help="Path to a tool-definition file (JSON/YAML)."),
    fmt: str = typer.Option("terminal", "--format", "-f", help="terminal|json|html|sarif"),
    fail_on: str = typer.Option("high", "--fail-on", help="Exit non-zero at/above this severity."),
    ai: bool = typer.Option(False, "--ai", help="Enable optional AI enrichment (off by default)."),
    baseline: Optional[Path] = typer.Option(  # noqa: UP045
        None, "--baseline", help="Report only findings absent from this prior JSON result."
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Compact one-line-per-finding output."),
    require_complete: bool = typer.Option(
        False, "--require-complete", help="Also exit non-zero if anything could not be read."
    ),
) -> None:
    """Scan an OpenAI/Anthropic/LangChain tool-definition file (P1–P9)."""
    from bartizan.scanners.mcp import MCPScanner
    from bartizan.scanners.toolspec import ToolSpecError, load_toolspec

    try:
        inventory = load_toolspec(target)
    except ToolSpecError as exc:
        _err.print(f"[bold red]{exc}[/bold red]")
        raise typer.Exit(code=2) from exc

    engine = _load_engine()
    scanner = MCPScanner(engine, connector=lambda _t: inventory)
    result = scanner.scan(str(target))
    semantic = _mcp_semantic_targets(scanner)
    result = _enrich(result, ai_flag=ai, semantic_targets=semantic)
    result = _postprocess(result, baseline)
    _emit(result, fmt, quiet=quiet)
    _finish(result, fail_on, require_complete)


def _context_semantic_targets(scanner: object) -> list[dict[str, str]] | None:
    """AI semantic targets for a context scan: each context/skill file's opening text."""
    inventory = getattr(scanner, "last_inventory", None)
    if inventory is None:
        return None
    out: list[dict[str, str]] = []
    for f in inventory.by_kind("context", "skill")[:25]:
        try:
            text = f.path.read_text(encoding="utf-8", errors="replace")[:1500]
        except OSError:
            continue
        out.append({"name": f.display, "description": text, "schema": ""})
    return out or None


@scan_app.command("context")
def scan_context(
    target: Path = typer.Argument(
        Path("."), help="A repository, skill directory, or single file (default: '.')."
    ),
    fmt: str = typer.Option("terminal", "--format", "-f", help="terminal|json|html|sarif"),
    fail_on: str = typer.Option("high", "--fail-on", help="Exit non-zero at/above this severity."),
    ai: bool = typer.Option(False, "--ai", help="Enable optional AI enrichment (off by default)."),
    baseline: Optional[Path] = typer.Option(  # noqa: UP045
        None, "--baseline", help="Report only findings absent from this prior JSON result."
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Compact one-line-per-finding output."),
    require_complete: bool = typer.Option(
        False, "--require-complete", help="Also exit non-zero if anything could not be read."
    ),
) -> None:
    """Scan agent skills, context files, agent settings, and MCP configs (S1–S8)."""
    from bartizan.scanners.context import ContextScanner

    if not target.exists():
        _err.print(f"[bold red]no such file or directory: {target}[/bold red]")
        raise typer.Exit(code=2)
    scanner = ContextScanner(_load_engine())
    result = scanner.scan(str(target))
    result = _enrich(result, ai_flag=ai, semantic_targets=_context_semantic_targets(scanner))
    result = _postprocess(result, baseline)
    _emit(result, fmt, quiet=quiet)
    _finish(result, fail_on, require_complete)


def local_scan_result(project: Path | None = None) -> ScanResult:
    """Audit every agent client configured on this machine (and optionally a project).

    Exposed for the ``hornwork`` meta-CLI. Purely static: no MCP server is started.
    """
    from hornwork_core.clients import user_artifacts

    from bartizan.scanners.context import (
        ContextScanner,
        build_inventory,
        inventory_from_artifacts,
    )

    inventory = inventory_from_artifacts(user_artifacts())
    label = "local machine"
    if project is not None:
        sub = build_inventory(project)
        inventory.files.extend(sub.files)
        inventory.skill_roots.extend(sub.skill_roots)
        inventory.escaping_links.extend(sub.escaping_links)
        label = f"local machine + {project}"
    return ContextScanner(_load_engine()).scan_inventory(inventory, label=label)


@scan_app.command("local")
def scan_local(
    project: Optional[Path] = typer.Option(  # noqa: UP045
        None, "--project", "-p", help="Also scan this project directory."
    ),
    fmt: str = typer.Option("terminal", "--format", "-f", help="terminal|json|html|sarif"),
    fail_on: str = typer.Option("high", "--fail-on", help="Exit non-zero at/above this severity."),
    baseline: Optional[Path] = typer.Option(  # noqa: UP045
        None, "--baseline", help="Report only findings absent from this prior JSON result."
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Compact one-line-per-finding output."),
    require_complete: bool = typer.Option(
        False, "--require-complete", help="Also exit non-zero if anything could not be read."
    ),
) -> None:
    """Audit every AI agent client on this machine: Claude Code/Desktop, Cursor, VS Code,
    Windsurf, Gemini CLI, Codex, Zed, Cline, Continue — configs, skills, hooks, context.

    Static only: no MCP server is started.
    """
    result = local_scan_result(project)
    if not result.meta.get("files"):
        _err.print("[yellow]no agent client configuration found on this machine.[/yellow]")
    else:
        clients = ", ".join(result.meta.get("clients") or []) or "—"
        _err.print(f"[dim]clients found: {clients}[/dim]")
    result = _postprocess(result, baseline)
    _emit(result, fmt, quiet=quiet)
    _finish(result, fail_on, require_complete)


@app.command("lock")
def lock(
    target: Path = typer.Argument(Path("."), help="Repository or directory to lock."),
    lockfile: Optional[Path] = typer.Option(  # noqa: UP045
        None, "--lockfile", "-l", help="Lockfile path (default: <target>/hornwork.lock)."
    ),
    verify_mode: bool = typer.Option(
        False, "--verify", help="Compare against the lockfile instead of writing it."
    ),
    fmt: str = typer.Option("terminal", "--format", "-f", help="terminal|json|html|sarif"),
    fail_on: str = typer.Option(
        "medium", "--fail-on", help="With --verify: exit non-zero at/above this severity."
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Compact one-line-per-finding output."),
    require_complete: bool = typer.Option(
        False, "--require-complete", help="Also exit non-zero if anything could not be read."
    ),
) -> None:
    """Pin skills, context files, agent settings, and MCP servers with their local code.

    Commit the lockfile; run ``bartizan lock --verify`` in CI to fail on any silent
    change (rug-pull) to the agent supply chain you reviewed.
    """
    from bartizan import lockfile as lf
    from bartizan.scanners.context import build_inventory

    if not target.is_dir():
        _err.print(f"[bold red]not a directory: {target}[/bold red]")
        raise typer.Exit(code=2)
    path = lockfile or lf.default_lockfile(target)
    inventory = build_inventory(target)
    if not verify_mode:
        if path.is_symlink():
            _err.print(f"{path} is a symbolic link; remove it or pass --lockfile", style="bold red",
                       markup=False)
            raise typer.Exit(code=2)
        entries = lf.compute_entries(inventory)
        path.write_text(lf.render(entries), encoding="utf-8", newline="\n")
        _err.print(f"[green]locked {len(entries)} artifact(s) → {path}[/green]")
        for item in lf.unpinned(inventory):
            _err.print(f"[yellow]not locked: {escape(item)}[/yellow]")
        return
    if not path.is_file():
        _err.print(f"[bold red]lockfile not found: {path} (run `bartizan lock` first)[/bold red]")
        raise typer.Exit(code=2)
    try:
        result = lf.verify(_load_engine(), path, inventory, label=str(target))
    except lf.LockfileError as exc:
        _err.print(f"[bold red]{exc}[/bold red]")
        raise typer.Exit(code=2) from exc
    _emit(result, fmt, quiet=quiet)
    _finish(result, fail_on, require_complete)


@rules_app.command("list")
def rules_list() -> None:
    """List loaded rule packs and their rules."""
    engine = _load_engine()
    console = Console()
    table = Table(title="Bartizan rule packs", show_lines=False)
    table.add_column("Rule id", no_wrap=True)
    table.add_column("Target", no_wrap=True)
    table.add_column("Cat", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Title")
    for lr in engine.rules:
        table.add_row(
            lr.rule.id,
            lr.target,
            lr.rule.category,
            lr.rule.severity.value,
            lr.rule.title,
        )
    console.print(table)
    console.print(f"[dim]{len(engine.rules)} rule(s) loaded.[/dim]")


@rules_app.command("lint")
def rules_lint(
    rules_dir: Optional[Path] = typer.Option(  # noqa: UP045
        None, "--dir", help="Rule directory to validate (defaults to packaged rules)."
    ),
) -> None:
    """Validate every rule pack: schema, categories, and signal names.

    A mistyped signal name is the one rule error that otherwise fails *silently* —
    no rule matches, nothing errors, and the detection is simply absent. Every rule's
    ``match.signal`` is checked against the signals Bartizan's analyzers actually emit.
    """
    console = Console()
    try:
        rules = load_rules(rules_dir)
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
        console.print(f"[dim]note: {len(dead)} declared signal(s) unused by any rule: "
                      f"{', '.join(dead)}[/dim]")


@rules_app.command("debug")
def rules_debug(
    kind: str = typer.Argument(..., help="What to scan: model | mcp | toolspec | context."),
    target: str = typer.Argument(..., help="The scan target."),
    signal: Optional[str] = typer.Option(  # noqa: UP045
        None, "--signal", help="Only show signals whose name contains this substring."
    ),
) -> None:
    """Dump the signal bundle a scan produces, without applying any rules.

    The first question when a rule stops firing is whether the *evidence* exists.
    This prints every signal an analyzer emitted, so you can see immediately whether
    the analyzer produced nothing or whether the rule's ``match.signal`` name simply
    does not match what was emitted.
    """
    console = Console()
    engine = _load_engine()
    bundle = _bundle_for(kind, target, engine)

    table = Table(show_lines=False, expand=True)
    table.add_column("Signal", no_wrap=True)
    table.add_column("Value", overflow="fold")
    table.add_column("Path", overflow="fold")
    table.add_column("Detail", overflow="fold")

    shown = 0
    for s in bundle.signals:
        if signal and signal not in s.name:
            continue
        shown += 1
        table.add_row(s.name, str(s.value)[:120], s.path or "-", s.detail or "-")

    console.print(f"[bold]{bundle.target}[/bold] scan of [bold]{target}[/bold]")
    console.print(table)
    names = sorted(bundle.names())
    console.print(f"[dim]{shown} signal(s) shown; {len(bundle.signals)} total; "
                  f"{len(names)} distinct name(s).[/dim]")
    unmatched = [n for n in names if n not in KNOWN_SIGNALS]
    if unmatched:
        console.print(
            f"[yellow]warning:[/yellow] emitted but not declared in KNOWN_SIGNALS: "
            f"{', '.join(unmatched)}"
        )


def _bundle_for(kind: str, target: str, engine: RuleEngine) -> SignalBundle:
    """Build the signal bundle for a target without evaluating rules."""
    kind = kind.lower()
    if kind == "model":
        from bartizan.scanners.model import ModelScanner

        return ModelScanner(engine).collect_signals(target)
    if kind == "mcp":
        from bartizan.scanners.mcp import MCPScanner

        _warn_if_stdio(target)
        return MCPScanner(engine).collect_signals(target)
    if kind == "toolspec":
        from bartizan.scanners.mcp import MCPScanner
        from bartizan.scanners.toolspec.loader import load_toolspec

        scanner = MCPScanner(engine, connector=lambda t: load_toolspec(Path(t)))
        return scanner.collect_signals(target)
    if kind == "context":
        from bartizan.scanners.context import ContextScanner

        return ContextScanner(engine).collect_signals(target)
    _err.print(
        f"[bold red]unknown kind {kind!r}; expected model|mcp|toolspec|context[/bold red]"
    )
    raise typer.Exit(code=2)


@rules_app.command("show")
def rules_show(rule_id: str = typer.Argument(..., help="The rule id to display.")) -> None:
    """Show the full definition of one rule."""
    engine = _load_engine()
    console = Console()
    match = next((lr for lr in engine.rules if lr.rule.id == rule_id), None)
    if match is None:
        _err.print(f"[bold red]No rule with id {rule_id!r}.[/bold red]")
        raise typer.Exit(code=1)
    r = match.rule
    matcher = (
        f"pattern={r.match.pattern!r}" if r.match.pattern else f"predicate={r.match.predicate}"
    )
    body = (
        f"[bold]{r.id}[/bold]  ([{r.severity.value}] {r.category}, {r.confidence} confidence)\n"
        f"{r.title}\n\n"
        f"[dim]target:[/dim] {match.target}\n"
        f"[dim]signal:[/dim] {r.match.signal}  [dim]match:[/dim] {matcher}\n"
        f"[dim]rationale:[/dim] {r.rationale}\n"
        f"[dim]remediation:[/dim] {r.remediation}\n"
        f"[dim]references:[/dim] {', '.join(r.references) or '-'}\n"
        f"[dim]source:[/dim] {match.source}"
    )
    console.print(Panel(body, border_style="cyan"))


@rules_app.command("stats")
def rules_stats() -> None:
    """Summarize loaded rules by target, category, and severity."""
    from collections import Counter

    engine = _load_engine()
    console = Console()
    by_target: Counter[str] = Counter(lr.target for lr in engine.rules)
    by_sev: Counter[str] = Counter(lr.rule.severity.value for lr in engine.rules)
    by_cat: Counter[str] = Counter(lr.rule.category for lr in engine.rules)
    console.print(f"[bold]{len(engine.rules)} rules[/bold] loaded")
    console.print("  by target:   " + ", ".join(f"{k}={v}" for k, v in sorted(by_target.items())))
    console.print("  by severity: " + ", ".join(f"{k}={v}" for k, v in sorted(by_sev.items())))
    console.print("  by category: " + ", ".join(f"{k}={v}" for k, v in sorted(by_cat.items())))


@rules_app.command("update")
def rules_update(
    source: str = typer.Option(..., "--from", help="Directory, .zip path, or https URL of packs."),
) -> None:
    """Install validated community rule packs into the user rules directory."""
    from hornwork_core.rule_feed import update_rules

    from bartizan.rules import user_rules_dir

    console = Console()
    known = {lr.rule.id for lr in _load_engine().rules}
    try:
        result = update_rules(source, dest=user_rules_dir(), known_ids=known)
    except RuleLoadError as exc:
        _err.print(f"[bold red]{exc}[/bold red]")
        raise typer.Exit(code=1) from exc
    for name in result.installed:
        console.print(f"[green]installed[/green] {name}")
    for skip in result.skipped:
        console.print(f"[yellow]skipped[/yellow] {skip}")
    console.print(f"[dim]{len(result.installed)} pack(s) installed to {result.dest}[/dim]")


def _study_scanner(engine: RuleEngine) -> Callable[[str, str], ScanResult]:
    from bartizan.scanners.mcp import MCPScanner
    from bartizan.scanners.model import ModelScanner
    from bartizan.scanners.toolspec import load_toolspec

    def scan(kind: str, target: str) -> ScanResult:
        if kind == "model":
            return ModelScanner(engine).scan(target)
        if kind == "mcp":
            _warn_if_stdio(target)
            return MCPScanner(engine).scan(target)
        if kind == "toolspec":
            inv = load_toolspec(Path(target))
            return MCPScanner(engine, connector=lambda _t: inv).scan(target)
        raise ValueError(f"unknown corpus kind {kind!r} (expected model|mcp|toolspec)")

    return scan


@app.command("study")
def study(
    corpus: Path = typer.Argument(..., help="Corpus file: one 'kind target' per line."),
    fmt: str = typer.Option("markdown", "--format", "-f", help="markdown|json"),
    out: Optional[Path] = typer.Option(None, "--out", help="Write the report here."),  # noqa: UP045
) -> None:
    """Scan a corpus of targets and produce aggregate, reproducible statistics."""
    from hornwork_core.study import CorpusItem, render_markdown, run_study

    if not corpus.exists():
        _err.print(f"[bold red]corpus file not found: {corpus}[/bold red]")
        raise typer.Exit(code=2)

    items: list[CorpusItem] = []
    for line in corpus.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        kind, _, target = line.partition(" ")
        target = target.strip()
        if not target:
            continue
        # Local model paths are resolved relative to the corpus file, so a manifest
        # keeps working after the repository moves (absolute paths silently broke).
        if kind.strip() == "model" and not target.startswith("hf:"):
            local = Path(target)
            if not local.is_absolute():
                local = corpus.parent / local
            if not local.exists():
                _err.print(f"[yellow]warning: corpus entry not found: {target}[/yellow]")
            target = str(local)
        items.append(CorpusItem(kind=kind.strip(), target=target))

    engine = _load_engine()
    report = run_study(items, _study_scanner(engine), rule_count=len(engine.rules))

    if fmt == "json":
        import dataclasses

        text = json.dumps(dataclasses.asdict(report), indent=2, ensure_ascii=True)
    else:
        text = render_markdown(report)

    if out is not None:
        out.write_text(text, encoding="utf-8")
        _err.print(f"[green]wrote study report to {out}[/green]")
    else:
        typer.echo(text)


@app.command("version")
def version() -> None:
    """Print the Bartizan version and environment."""
    import platform

    try:
        n = len(load_rules())
    except RuleLoadError:
        n = 0
    typer.echo(f"bartizan {__version__} (python {platform.python_version()}, {n} rules loaded)")


def main() -> None:
    """Entry point for ``python -m bartizan`` and direct invocation."""
    app()


if __name__ == "__main__":
    sys.exit(app())  # pragma: no cover
