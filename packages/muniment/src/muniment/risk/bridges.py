"""Compose Bartizan (parts) and Keepward (assembly) as risk backends.

Under ``--scan-risk`` Muniment calls the sibling tools as libraries, rewrites each
imported finding to point at the owning BOM component, and adds a B5 roll-up per
component that carries HIGH+ imported risk. Degrades gracefully if a tool is not
installed or a scan errors.
"""

from __future__ import annotations

from pathlib import Path

from hornwork_core.findings import Finding, Location
from hornwork_core.logging import get_logger
from hornwork_core.severity import Severity

from muniment.bom.model import AIBOM, Component, ComponentType

_log = get_logger(__name__)


def _b5(component: Component, worst: Severity, source_tool: str, n: int) -> Finding:
    return Finding(
        id=f"B5-{component.key}",
        category="B5",
        title=f"High-risk component flagged by {source_tool}",
        severity=worst,
        confidence="high",
        location=Location(target="system", path=component.key),
        evidence=f"{n} {source_tool} finding(s) on '{component.name}' (worst: {worst.value})",
        rationale="A discovered component carries risk from a dedicated Hornwork scanner.",
        remediation=f"Review the inline {source_tool} findings on this component.",
        references=["OWASP:LLM03:2025", "OWASP:LLM06:2025"],
        source="analyzer",
    )


def _rehome(
    findings: list[Finding], component_key: str, file: str | None = None
) -> list[Finding]:
    """Point each imported finding at the owning component (so it attaches).

    ``file`` is where it was found; by default the path the sibling tool reported.
    """
    out: list[Finding] = []
    for f in findings:
        out.append(
            f.model_copy(
                update={
                    "location": f.location.model_copy(
                        update={"path": component_key, "file": file or f.location.path}
                    )
                }
            )
        )
    return out


def _bartizan_on_models(bom: AIBOM, root: Path, offline: bool) -> list[Finding]:
    try:
        from bartizan.rules import RuleEngine, load_rules
        from bartizan.scanners.model import ModelScanner
    except ImportError:
        _log.warning(
            "bartizan is not installed; skipping model risk "
            "(pip install 'muniment[risk]')"
        )
        return []
    scanner = ModelScanner(RuleEngine(load_rules()))
    findings: list[Finding] = []
    for c in bom.by_type(ComponentType.MODEL):
        target: str | None = None
        if c.metadata.get("local_weight_file") and c.location:
            target = str(root / c.location)
        elif c.metadata.get("hf_repo") and not offline:
            target = f"hf:{c.metadata['hf_repo']}"
        if not target:
            continue
        try:
            result = scanner.scan(target)
        except Exception:
            continue
        real = [f for f in result.findings if f.source != "analyzer"]
        if real:
            findings += _rehome(real, c.key, c.location)
            worst = max((f.severity for f in real), default=Severity.INFO)
            if worst >= Severity.HIGH:
                findings.append(_b5(c, worst, "Bartizan", len(real)))
    return findings


def _keepward_on_assemblies(bom: AIBOM, root: Path) -> list[Finding]:
    try:
        from keepward.importers import ImportError_, import_agent
        from keepward.rules import RuleEngine as WEngine
        from keepward.rules import load_rules as w_load_rules
        from keepward.scanner import KeepwardScanner
    except ImportError:
        _log.warning(
            "keepward is not installed; skipping assembly risk "
            "(pip install 'muniment[risk]')"
        )
        return []
    # An assembly is any MCP client config *or* any discovered agent config
    # (agent manifest / OpenAI Assistants / CrewAI). Both carry a location that an
    # importer can parse; missing AGENT components here would silently skip Keepward
    # analysis for every non-MCP framework.
    candidates = [
        c
        for c in bom.components
        if c.type in (ComponentType.MCP_SERVER, ComponentType.AGENT) and c.location
    ]
    locations = sorted({c.location for c in candidates if c.location})
    if not locations:
        return []
    scanner = KeepwardScanner(WEngine(w_load_rules()))
    findings: list[Finding] = []
    for loc in locations:
        try:
            _spec, _imp = import_agent(root / loc)
        except ImportError_:
            continue
        result = scanner.scan(str(root / loc))
        real = [f for f in result.findings if f.source != "analyzer"]
        if real:
            key = f"assembly:{loc}"
            findings += _rehome(real, key, loc)
            worst = max((f.severity for f in real), default=Severity.INFO)
            if worst >= Severity.HIGH:
                # Synthesize a component so the assembly risk has a home in the BOM.
                bom.add(
                    Component(
                        key=key,
                        type=ComponentType.AGENT,
                        name=loc,
                        location=loc,
                        metadata={"assembly": True},
                    )
                )
                findings.append(
                    _b5(bom.get(key), worst, "Keepward", len(real))  # type: ignore[arg-type]
                )
    return findings


def _context_owner(bom: AIBOM, finding: Finding) -> str:
    """The BOM component a context finding belongs to (synthesizing one if needed)."""
    path = finding.location.path or ""
    detail = finding.location.detail or ""
    skills = sorted(
        (c for c in bom.by_type(ComponentType.SKILL) if c.location),
        key=lambda c: -len(c.location or ""),
    )
    for c in skills:
        skill_dir = (c.location or "").rsplit("SKILL.md", 1)[0]
        if path == c.location or (skill_dir and path.startswith(skill_dir)):
            return c.key
    if detail.startswith("server "):
        key = f"mcp-server:{detail.removeprefix('server ')}"
        if bom.get(key) is not None:
            return key
    for c in bom.by_type(ComponentType.PROMPT):
        if c.location == path:
            return c.key
    key = f"agent-config:{path or 'project'}"
    if bom.get(key) is None:
        bom.add(
            Component(
                key=key,
                type=ComponentType.AGENT,
                name=path or "agent configuration",
                location=path or None,
                metadata={"agent_settings": True},
            )
        )
    return key


def _bartizan_on_context(bom: AIBOM, root: Path) -> list[Finding]:
    """Run Bartizan's context scanner (S1–S8) and attach findings to components."""
    try:
        from bartizan.rules import RuleEngine, load_rules
        from bartizan.scanners.context import ContextScanner
    except ImportError:
        _log.warning(
            "bartizan is not installed; skipping skill/context risk "
            "(pip install 'muniment[risk]')"
        )
        return []
    try:
        result = ContextScanner(RuleEngine(load_rules())).scan(str(root))
    except Exception:  # a scanner failure must never sink the BOM
        _log.warning("bartizan context scan failed; skipping", exc_info=True)
        return []
    by_owner: dict[str, list[Finding]] = {}
    for f in result.findings:
        if f.source == "analyzer":
            continue
        by_owner.setdefault(_context_owner(bom, f), []).append(f)
    findings: list[Finding] = []
    for key, owned in sorted(by_owner.items()):
        findings += _rehome(owned, key)
        worst = max((f.severity for f in owned), default=Severity.INFO)
        component = bom.get(key)
        if worst >= Severity.HIGH and component is not None:
            findings.append(_b5(component, worst, "Bartizan", len(owned)))
    return findings


def bridge_risk(bom: AIBOM, root: Path, offline: bool = True) -> list[Finding]:
    """Run the Bartizan + Keepward bridges and return their findings (M/P/S/A + B5).

    The context bridge runs last: it may synthesize ``agent-config`` components for
    settings files, which must not be re-imported as Keepward assemblies.
    """
    return (
        _bartizan_on_models(bom, root, offline)
        + _keepward_on_assemblies(bom, root)
        + _bartizan_on_context(bom, root)
    )
