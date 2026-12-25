"""Model artifact scanner (M1–M7).

Resolves a target to an inventory, runs each analyzer to gather signals, and lets
the injected rule engine map those signals to findings. Inspection only: this
scanner never deserializes or imports the artifact.
"""

from __future__ import annotations

from hornwork_core.findings import Finding, Location, ScanResult
from hornwork_core.rules import RuleEngine
from hornwork_core.scanner import Scanner
from hornwork_core.severity import Severity
from hornwork_core.signals import SignalBundle

from bartizan.scanners.model import (
    archive,
    confusion,
    formats,
    pickle_scan,
    provenance,
    remote_code,
    serialized,
)
from bartizan.scanners.model.loader import ResolveError, resolve

__all__ = ["RESOLVE_ERROR_ID", "ModelScanner"]

RESOLVE_ERROR_ID = "BARTIZAN-resolve-error"


class ModelScanner(Scanner):
    """Static scanner for ML model artifacts."""

    tool = "bartizan"
    target_type = "model"

    def __init__(self, engine: RuleEngine, *, strict: bool = False) -> None:
        super().__init__(engine)
        # strict = Fickling-style allowlist mode: flag pickle imports whose module
        # is outside the ML allowlist (opt-in; off by default to avoid noise).
        self.strict = strict
        self._files = 0
        self._unread: list[str] = []

    def collect_signals(self, target: str) -> SignalBundle:
        bundle = SignalBundle(target="model")
        inventory = resolve(target)
        self._files = len(inventory.files)
        pickle_scan.collect(inventory.files, bundle, strict=self.strict)
        confusion.collect(inventory.files, bundle, strict=self.strict)
        serialized.collect(inventory.files, bundle, strict=self.strict)
        formats.collect(inventory, bundle)
        remote_code.collect(inventory, bundle)
        archive.collect(inventory.files, bundle)
        provenance.collect(inventory, bundle)
        self._unread = [f"{s.path}: {s.value}" for s in bundle.by_name("pickle.incomplete")]
        return bundle

    def scan(self, target: str) -> ScanResult:
        try:
            result = super().scan(target)
            if self._files == 0:
                # "No model card" about an empty folder would hide the real answer.
                result.findings, result.stats = [], {}
                result.stats = result.compute_stats()
                result.coverage = "none"
                result.unread = ["the folder holds no files"]
            elif self._unread:
                result.coverage, result.unread = "partial", self._unread
            return result
        except ResolveError as exc:
            return ScanResult(
                target=target,
                target_type="model",
                tool="bartizan",
                coverage="none",
                unread=[str(exc)],
                findings=[
                    Finding(
                        id=RESOLVE_ERROR_ID,
                        category="M7",
                        title="Could not resolve model target",
                        severity=Severity.INFO,
                        confidence="high",
                        location=Location(target=target),
                        evidence=str(exc),
                        rationale="Bartizan could not access the target to scan it.",
                        remediation="Check the path or hf: reference and try again.",
                        references=[],
                        source="analyzer",
                    )
                ],
            )
