"""Agent context scanner (S1–S8, plus P4/P6/P7/P8 on MCP client configs).

Scans what an AI agent reads as *trusted instruction* and what its client
*executes* — the 2026 agent supply chain beyond models and MCP tool metadata:

- context files: ``CLAUDE.md``, ``AGENTS.md``, ``GEMINI.md``, ``.cursorrules``,
  ``.windsurfrules``, ``copilot-instructions.md``, rule/command/agent directories;
- **skills**: ``SKILL.md`` bundles and every file they ship;
- agent settings: Claude Code hooks and permission modes, VS Code / Gemini / Codex
  auto-approve, API endpoint overrides;
- MCP client configs in every client dialect, analyzed statically — no server is
  started;
- the local Python, JavaScript and TypeScript code behind those servers,
  compared with what its tools say.

Unlike live MCP inspection it is fully static: nothing it inspects is executed, imported,
or launched.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from hornwork_core.clients import is_unreadable_config
from hornwork_core.findings import Finding, Location, ScanResult, coverage_of, dedupe
from hornwork_core.scanner import Scanner
from hornwork_core.severity import Severity
from hornwork_core.signals import SignalBundle

from bartizan.rules import RuleEngine
from bartizan.scanners.context import bundle as bundle_analyzer
from bartizan.scanners.context import mcpconfig, servercode, settings, text
from bartizan.scanners.context.inventory import (
    ContextFile,
    ContextInventory,
    build_inventory,
    inventory_from_artifacts,
)

__all__ = [
    "ContextFile",
    "ContextInventory",
    "ContextScanner",
    "build_inventory",
    "inventory_from_artifacts",
]


class ContextScanner(Scanner):
    """Static scanner for agent skills, context files, settings, and MCP configs."""

    tool = "bartizan"
    target_type = "context"

    def __init__(self, engine: RuleEngine):
        super().__init__(engine)
        self.last_inventory: ContextInventory | None = None
        self._server_code = servercode.ServerCodeResult()

    def build_signals(self, inventory: ContextInventory) -> SignalBundle:
        """Run every analyzer over an inventory. Exposed for testing and ``rules debug``."""
        bundle = SignalBundle(target="context")
        for f in inventory.files:
            if text.is_text_candidate(f) and f.kind not in {"mcp_config", "agent_settings"}:
                text.collect(f, bundle)
            if f.kind == "mcp_config":
                mcpconfig.collect(f, bundle)
                # A combined config (Gemini/VS Code settings) can also hold settings.
                settings.collect(f, bundle)
            elif f.kind == "agent_settings":
                settings.collect(f, bundle)
                mcpconfig.collect(f, bundle)
        bundle_analyzer.collect(inventory, bundle)
        self._server_code = servercode.collect(inventory, bundle)
        return bundle

    def collect_signals(self, target: str) -> SignalBundle:
        return self.build_signals(build_inventory(Path(target)))

    def scan(self, target: str) -> ScanResult:
        return self.scan_inventory(build_inventory(Path(target)), label=target)

    def scan_inventory(self, inventory: ContextInventory, *, label: str) -> ScanResult:
        """Scan a pre-built inventory (used by the machine audit)."""
        self.last_inventory = inventory
        bundle = self.build_signals(inventory)
        findings = self.engine.evaluate(bundle)
        if inventory.truncated:
            findings.append(
                Finding(
                    id="BARTIZAN-context-truncated",
                    category="S7",
                    title="Context scan stopped at the file limit",
                    severity=Severity.INFO,
                    confidence="high",
                    location=Location(target=label),
                    evidence="the walk hit BARTIZAN_LIMIT_MAX_FILES; some files were not scanned",
                    rationale="Results are incomplete for this target.",
                    remediation="Scan a narrower directory or raise BARTIZAN_LIMIT_MAX_FILES.",
                    references=[],
                    source="analyzer",
                )
            )
        kinds = Counter(f.kind for f in inventory.files)
        unread = [
            f"{f.display} does not parse"
            for f in inventory.files
            if f.kind in {"mcp_config", "agent_settings"} and is_unreadable_config(f.path)
        ]
        if inventory.truncated:
            unread.append("files past the file limit")
        code = self._server_code
        unread += code.unread
        servers = sorted({str(s.value) for s in bundle.by_name("mcp.server")})
        return ScanResult(
            target=label,
            target_type="context",
            tool="bartizan",
            findings=dedupe(findings),
            coverage=coverage_of(len(inventory.files) + code.files + len(code.unread), unread),
            unread=unread,
            meta={
                "files": dict(sorted(kinds.items())),
                "skills": len(inventory.skill_roots),
                "mcp_servers": servers,
                "server_code_files": code.files,
                "clients": sorted({f.client for f in inventory.files if f.client}),
            },
        )
