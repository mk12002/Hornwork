"""MunimentScanner — build an AIBOM, resolve it, attach risk, and govern it."""

from __future__ import annotations

import json
from pathlib import Path

from hornwork_core.clients import classify_project_file, is_unreadable_config
from hornwork_core.findings import Finding, Location, ScanResult, coverage_of, dedupe
from hornwork_core.rules import RuleEngine
from hornwork_core.scanner import Scanner
from hornwork_core.signals import SignalBundle

from muniment.analyze import collect as collect_signals
from muniment.bom.cyclonedx import to_cyclonedx
from muniment.bom.model import AIBOM
from muniment.discover import DiscoveryContext, discover_from_ctx
from muniment.govern.certin import ELEMENTS
from muniment.resolve import licenses, modelcard, provenance, vulns
from muniment.resolve.online import Online
from muniment.resolve.vulns import Advisory


class MunimentScanner(Scanner):
    """AI-BOM generator + governance scanner for an AI project directory."""

    tool = "muniment"
    target_type = "system"

    def __init__(
        self,
        engine: RuleEngine,
        *,
        offline: bool = True,
        scan_risk: bool = False,
        govern: bool = False,
    ):
        super().__init__(engine)
        self.offline = offline
        self.scan_risk = scan_risk
        self.govern = govern

    def collect_signals(self, target: str) -> SignalBundle:
        ctx = DiscoveryContext.build(Path(target))
        bom = discover_from_ctx(ctx)
        licenses.resolve(bom, ctx)
        return collect_signals(bom, provenance.find_secrets(ctx))

    def scan(self, target: str) -> ScanResult:
        root = Path(target)
        ctx = DiscoveryContext.build(root)
        bom = discover_from_ctx(ctx)
        licenses.resolve(bom, ctx)
        online = None if self.offline else Online()
        modelcard.resolve(bom, ctx, frozenset(ELEMENTS), online)
        secrets = provenance.find_secrets(ctx)

        findings: list[Finding] = self.engine.evaluate(collect_signals(bom, secrets))
        findings += _vuln_findings(vulns.resolve(bom, self.offline, online))

        if self.scan_risk:
            from muniment.risk import bridge_risk

            findings += bridge_risk(bom, root, offline=self.offline)

        _attach(findings, bom)

        problems = online.problems if online else []
        lookup = "offline" if online is None else "failed" if problems else "complete"
        meta: dict = {"vulnerability_lookup": lookup}
        meta |= {"aibom": bom.model_dump(mode="json"), "cyclonedx": to_cyclonedx(bom)}
        if self.govern:
            from muniment.govern import assess, assess_eu_ai_act, b9_findings, risk_register

            assessment = assess(findings)
            b9 = b9_findings(assessment)
            findings += b9
            meta["governance"] = {
                "nist_ai_rmf": assess(findings),
                "eu_ai_act": assess_eu_ai_act(findings),
            }
            meta["risk_register"] = risk_register(findings, bom)

        unread = _unread(ctx)
        read = len(bom.components) + len(secrets) + len(unread)
        coverage = coverage_of(read, unread)
        if problems and coverage == "complete":  # the project was read, a lookup failed
            coverage = "partial"
        unread += problems
        return ScanResult(
            target=str(root),
            target_type="system",
            tool="muniment",
            coverage=coverage,
            unread=unread,
            findings=dedupe(findings),
            meta=meta,
        )


def _vuln_findings(vuln_map: dict[str, list[Advisory]]) -> list[Finding]:
    out: list[Finding] = []
    for key, advisories in vuln_map.items():
        for adv in advisories:
            out.append(
                Finding(
                    id=f"B4-{adv.id}-{key}",
                    category="B4",
                    title=f"Known-vulnerable dependency ({adv.id}"
                    + (", exploited in the wild)" if adv.exploited else ")"),
                    severity=adv.severity,
                    confidence="high",
                    location=Location(target="system", path=key),
                    evidence=adv.text,
                    rationale="A dependency version has a published security advisory.",
                    remediation="Upgrade to a patched version.",
                    references=["OSV", *([adv.cve] if adv.cve else []), adv.id],
                    source="analyzer",
                )
            )
    return out


def _unread(ctx: DiscoveryContext) -> list[str]:
    """Files whose kind Muniment reads, that hold something and do not parse."""
    out: list[str] = []
    for path in ctx.files:
        rel = ctx.rel(path)
        config = classify_project_file(Path(rel)) in {"mcp_config", "agent_settings"}
        if config or path.name in {"package.json", "pyproject.toml"}:
            broken = is_unreadable_config(path)
        elif path.suffix.lower() == ".ipynb":
            broken = not _is_json(ctx.read_text(path))
        else:
            continue
        if broken:
            out.append(f"{rel} does not parse")
    return out


def _is_json(text: str) -> bool:
    if not text.strip():
        return True
    try:
        json.loads(text)
    except (ValueError, RecursionError):
        return False
    return True


def _attach(findings: list[Finding], bom: AIBOM) -> None:
    keys = {c.key: c for c in bom.components}
    for f in findings:
        component = keys.get(f.location.path or "")
        if f.location.file is None:
            file = component.location if component else None
            if component is None and f.category == "B7":  # a secret is located by its file
                file = f.location.path
            f.location = f.location.model_copy(update={"file": file})
        if component is not None and f.id not in component.findings:
            component.findings.append(f.id)


