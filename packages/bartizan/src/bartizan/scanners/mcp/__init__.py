"""MCP server scanner (P1–P9).

Connects to a server (or accepts a pre-built inventory), runs each analyzer to
gather signals, and lets the injected rule engine map them to findings. Bartizan
only reads tool metadata — it never invokes a server tool during a scan.
"""

from __future__ import annotations

from collections.abc import Callable

from hornwork_core.findings import Finding, Location, ScanResult, dedupe
from hornwork_core.scanner import Scanner
from hornwork_core.severity import Severity
from hornwork_core.signals import SignalBundle

from bartizan.rules import RuleEngine
from bartizan.scanners.mcp import descriptions, integrity, permissions, secrets
from bartizan.scanners.mcp.client import MCPInventory, enumerate_target

__all__ = ["CONNECT_ERROR_ID", "MCPScanner"]

CONNECT_ERROR_ID = "BARTIZAN-mcp-connect-error"

Connector = Callable[[str], MCPInventory]


class MCPScanner(Scanner):
    """Static scanner for MCP servers."""

    tool = "bartizan"
    target_type = "mcp"

    def __init__(self, engine: RuleEngine, connector: Connector | None = None):
        super().__init__(engine)
        self._connect: Connector = connector or enumerate_target
        # The most recent inventory, exposed so the CLI can build AI semantic
        # targets (raw tool descriptions) without re-connecting.
        self.last_inventory: MCPInventory | None = None

    def build_signals(self, inventory: MCPInventory) -> SignalBundle:
        """Run every analyzer over an inventory (no I/O). Exposed for testing."""
        bundle = SignalBundle(target="mcp")
        descriptions.collect(inventory, bundle)
        permissions.collect(inventory, bundle)
        secrets.collect(inventory, bundle)
        integrity.collect(inventory, bundle)
        return bundle

    def collect_signals(self, target: str) -> SignalBundle:
        return self.build_signals(self._connect(target))

    def scan(self, target: str) -> ScanResult:
        inventory = self._connect(target)
        self.last_inventory = inventory
        bundle = self.build_signals(inventory)
        findings = self.engine.evaluate(bundle)
        if inventory.connect_error:
            findings.append(
                Finding(
                    id=CONNECT_ERROR_ID,
                    category="P8",
                    title="Could not connect to or enumerate the MCP server",
                    severity=Severity.INFO,
                    confidence="high",
                    location=Location(target=target),
                    evidence=inventory.connect_error,
                    rationale="Bartizan could not complete the connection to scan tools.",
                    remediation="Check the command/URL and that the server starts cleanly.",
                    references=[],
                    source="analyzer",
                )
            )
        unread = [inventory.connect_error] if inventory.connect_error else []
        if not unread and not (inventory.tools or inventory.resources or inventory.prompts):
            unread = ["it offers no tools, resources or prompts"]
        return ScanResult(
            target=target,
            target_type="mcp",
            tool="bartizan",
            findings=dedupe(findings),
            coverage="none" if unread else "complete",
            unread=unread,
        )
