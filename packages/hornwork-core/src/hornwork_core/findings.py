"""Core pydantic data model: Location, Finding, and ScanResult.

These are the stable, machine-readable shapes every Hornwork tool produces and every
reporter consumes. Severity lives in :mod:`hornwork_core.severity`.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, Field

from hornwork_core import __version__
from hornwork_core.severity import Severity, worst_of
from hornwork_core.untrusted import inert

Confidence = Literal["low", "medium", "high"]
Source = Literal["rule", "analyzer", "ai"]
Coverage = Literal["complete", "partial", "none"]
# Free-form so each tool names its own domain: "model"/"mcp" (Bartizan), "agent"
# (Keepward), "system" (Muniment).
TargetType = str
# Text that may quote the scanned project. Every reporter prints these fields, so they are
# made harmless here once and not in each of them.
Shown = Annotated[str, AfterValidator(inert)]


class Location(BaseModel):
    """Where a finding was observed."""

    target: Shown
    path: Shown | None = None  # file / tool name / json pointer
    detail: Shown | None = None  # opcode index, line, member name...
    # The file this was found in, when ``path`` names something else (a BOM component).
    # Not part of :func:`finding_key`: it adds no identity, only a place to look.
    file: Shown | None = None


class Finding(BaseModel):
    """A single explainable security finding."""

    id: str  # stable, e.g. "M1-pickle-reduce-os-system"
    category: str  # taxonomy code: "M1".."M7" / "P1".."P9"
    title: Shown
    severity: Severity
    confidence: Confidence
    location: Location
    evidence: Shown  # the concrete thing found (truncated, safe)
    rationale: Shown  # why it matters
    remediation: Shown  # how to fix
    references: list[str] = Field(default_factory=list)
    source: Source = "rule"
    # Optional second opinion from the AI enrichment layer (source="rule" findings
    # keep their deterministic verdict; this is a clearly-separated annotation).
    ai_assessment: Shown | None = None


class ScanResult(BaseModel):
    """The full result of one scan: findings plus metadata."""

    target: Shown
    target_type: TargetType
    tool: str = "hornwork"  # which Hornwork tool produced this (bartizan|keepward|muniment)
    findings: list[Finding] = Field(default_factory=list)
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    tool_version: str = __version__
    stats: dict[str, int] = Field(default_factory=dict)
    # Optional human-readable executive summary produced by the AI layer (opt-in).
    ai_summary: Shown | None = None
    # Count of findings hidden by waivers or a baseline diff (for transparency).
    suppressed: int = 0
    # Optional 0–100 headline score (e.g. Keepward's agency score); shown in headers.
    score: int | None = None
    # How much of the target was read. No findings means nothing unless this is "complete".
    coverage: Coverage = "complete"
    # What was found and could not be read, for people.
    unread: list[Shown] = Field(default_factory=list)
    # Tool-specific structured metadata (e.g. the normalized AgentSpec).
    meta: dict = Field(default_factory=dict)

    def model_post_init(self, __context: object) -> None:
        """Populate severity counts if not explicitly provided."""
        if not self.stats:
            self.stats = self.compute_stats()

    def compute_stats(self) -> dict[str, int]:
        """Count findings by severity value, including zero buckets."""
        counts: Counter[str] = Counter(f.severity.value for f in self.findings)
        return {sev.value: counts.get(sev.value, 0) for sev in Severity}

    def worst(self) -> Severity:
        """Return the highest severity across findings, or INFO if none."""
        return worst_of([f.severity for f in self.findings])

    def coverage_note(self) -> str:
        """One sentence on what this result does not cover; empty when complete."""
        if self.coverage == "complete":
            return ""
        shown = "; ".join(self.unread[:5])
        if len(self.unread) > 5:
            shown += f"; and {len(self.unread) - 5} more"
        if self.coverage == "none":
            return f"Nothing was analyzed: {shown or 'there was nothing here to scan'}."
        return f"Partial result. Not read: {shown}."

    def exit_code(self, threshold: Severity, *, require_complete: bool = False) -> int:
        """Return 1 if any finding is at or above ``threshold``, else 0.

        With ``require_complete``, a result that does not cover everything also fails.
        """
        if require_complete and self.coverage != "complete":
            return 1
        return 1 if any(f.severity >= threshold for f in self.findings) else 0

    def sorted_findings(self) -> list[Finding]:
        """Findings ordered worst-severity first, then by category then id."""
        return sorted(
            self.findings,
            key=lambda f: (-f.severity.rank, f.category, f.id),
        )


# --------------------------------------------------------------------------- #
# Finding identity
# --------------------------------------------------------------------------- #

FindingKey = tuple[str, str | None, str | None, str]


def finding_key(f: Finding) -> FindingKey:
    """The canonical identity of a finding: rule id + location + evidence.

    **This is the single definition of "the same finding"** and three subsystems
    depend on it meaning one thing:

    - :func:`dedupe` — collapsing duplicate findings within one scan;
    - :mod:`hornwork_core.postprocess` — matching a stored baseline, so a
      regression-only scan reports only what is new;
    - :mod:`hornwork_core.report.sarif` — ``partialFingerprints``, which is how code
      scanning recognises an alert across runs and keeps it dismissed.

    Changing this tuple therefore invalidates every existing baseline file *and*
    resurrects every dismissed code-scanning alert — two silent consequences. Keep
    it here, and keep it stable.

    Severity and rationale are deliberately excluded: both are derived from the rule,
    so including them would add nothing and couple identity to wording.
    """
    return (f.id, f.location.path, f.location.detail, f.evidence)


def coverage_of(found: int, unread: list[str]) -> Coverage:
    """Coverage of a scan that found ``found`` things to read and lists what it could not."""
    if found == 0 or (len(unread) >= found):
        return "none"
    return "partial" if unread else "complete"


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Drop findings with an identical :func:`finding_key`, preserving order.

    Needed because analyzers can legitimately double-report: the format-confusion
    analyzer re-runs the pickle disassembler on a file whose extension lies, so a
    payload is discovered twice by design.
    """
    seen: set[FindingKey] = set()
    unique: list[Finding] = []
    for f in findings:
        key = finding_key(f)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique
