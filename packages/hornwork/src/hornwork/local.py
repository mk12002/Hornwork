"""The machine audit behind ``hornwork scan`` with no project argument.

Finds every AI agent client configured on this machine and runs both tools that
apply, statically:

- **Bartizan** (context scanner) over each client's MCP configs, agent settings
  (hooks, permission modes), context files, skills, commands, and plugins;
- **Keepward** over each MCP config as an *assembly*: with the server catalog it
  infers what each well-known server can do and finds toxic combinations
  (e.g. an inbox server + a fetch server = an attacker-triggerable exfil flow).

No MCP server is started and nothing is executed.
"""

from __future__ import annotations

from pathlib import Path

from hornwork_core.findings import Finding, ScanResult, dedupe
from hornwork_core.logging import get_logger

_log = get_logger(__name__)


def _home_display(path: Path) -> str:
    try:
        return "~/" + path.relative_to(Path.home()).as_posix()
    except ValueError:
        return path.as_posix()


def _keepward_on_configs(paths: list[Path]) -> list[Finding]:
    from keepward.importers import ImportError_, import_agent
    from keepward.rules import RuleEngine, load_rules
    from keepward.scanner import KeepwardScanner

    scanner = KeepwardScanner(RuleEngine(load_rules()))
    out: list[Finding] = []
    for path in paths:
        try:
            spec, _importer = import_agent(path)
        except ImportError_:
            continue
        if not spec.mcp_servers:
            continue
        result = scanner.audit_spec(spec)
        display = _home_display(path)
        for f in result.findings:
            if f.source == "analyzer":
                continue
            # Keep Keepward's tool/flow in `detail`; the file is the location.
            detail = f.location.path if f.location.path != spec.name else f.location.detail
            out.append(
                f.model_copy(
                    update={
                        "location": f.location.model_copy(
                            update={"path": display, "detail": detail}
                        )
                    }
                )
            )
    return out


def audit_machine(project: Path | None = None) -> ScanResult:
    """Run the Bartizan + Keepward machine audit and merge into one result."""
    from bartizan.cli import local_scan_result
    from hornwork_core.clients import user_artifacts

    bartizan_result = local_scan_result(project)
    configs = [a.path for a in user_artifacts() if a.kind == "mcp_config"]
    if project is not None:
        configs += [
            p for p in sorted(project.rglob("*.json")) + sorted(project.rglob("*.toml"))
            if p.name.lower() in {".mcp.json", "mcp.json", "config.toml"}
            and ".git" not in p.parts and "node_modules" not in p.parts
        ]
    try:
        keepward_findings = _keepward_on_configs(configs)
    except Exception:  # Keepward must never sink the Bartizan half of the audit
        _log.warning("keepward audit of MCP configs failed; continuing", exc_info=True)
        keepward_findings = []
    meta = dict(bartizan_result.meta)
    meta["mcp_configs_audited"] = [_home_display(p) for p in configs]
    return ScanResult(
        target=bartizan_result.target,
        target_type="local",
        tool="hornwork",
        coverage=bartizan_result.coverage,
        unread=bartizan_result.unread,
        findings=dedupe([*bartizan_result.findings, *keepward_findings]),
        meta=meta,
    )
