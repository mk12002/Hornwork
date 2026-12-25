"""KeepwardScanner — import an agent config, analyze it, and score the assembly."""

from __future__ import annotations

from pathlib import Path

from hornwork_core.findings import Finding, Location, ScanResult, dedupe
from hornwork_core.rules import RuleEngine
from hornwork_core.scanner import Scanner
from hornwork_core.severity import Severity
from hornwork_core.signals import SignalBundle

from keepward.analysis import agency_score, collect_signals
from keepward.importers import ImportError_, import_agent
from keepward.spec.model import AgentSpec
from keepward.spec.normalize import normalize, unrecognized_tools


class KeepwardScanner(Scanner):
    """Least-privilege auditor for AI agent assemblies."""

    tool = "keepward"
    target_type = "agent"

    def __init__(self, engine: RuleEngine, scan_parts: bool = False):
        super().__init__(engine)
        self.scan_parts = scan_parts

    def collect_signals(self, target: str) -> SignalBundle:
        spec, _importer = import_agent(Path(target))
        return collect_signals(spec)

    def audit_spec(self, spec: AgentSpec, target: str = "<spec>") -> ScanResult:
        """Analyze an already-parsed AgentSpec. Exposed for tests/recommendation."""
        normalize(spec)
        bundle = collect_signals(spec)
        findings = self.engine.evaluate(bundle)
        if self.scan_parts:
            from keepward.bridge import scan_wired_parts

            findings += scan_wired_parts(spec)
        # A tool that was not understood adds nothing to the score, so say so.
        unread = [
            f"what the tool '{name}' does (give it a description, or list its capabilities)"
            for name in unrecognized_tools(spec)
        ]
        return ScanResult(
            target=target,
            target_type="agent",
            tool="keepward",
            coverage="partial" if unread else "complete",
            unread=unread,
            findings=dedupe(findings),
            score=agency_score(spec),
            meta={"agent_spec": spec.model_dump(mode="json")},
        )

    def scan(self, target: str) -> ScanResult:
        try:
            spec, importer = import_agent(Path(target))
        except ImportError_ as exc:
            return ScanResult(
                target=target,
                target_type="agent",
                tool="keepward",
                coverage="none",
                unread=[str(exc)],
                findings=[
                    Finding(
                        id="KEEPWARD-import-error",
                        category="A9",
                        title="Could not import the agent configuration",
                        severity=Severity.INFO,
                        confidence="high",
                        location=Location(target=target),
                        evidence=str(exc),
                        rationale="Keepward could not parse the config into an AgentSpec.",
                        remediation="Check the file, or describe the agent as a manifest YAML.",
                        source="analyzer",
                    )
                ],
            )
        result = self.audit_spec(spec, target)
        result.meta["importer"] = importer
        return result
