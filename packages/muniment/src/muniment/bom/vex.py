"""VEX (Vulnerability Exploitability eXchange) output, CycloneDX flavor.

A VEX document answers, per vulnerability, *is this product actually affected?* Muniment
seeds it from the known-vulnerable-dependency findings (B4) it detected — each becomes a
``vulnerabilities[]`` entry marked **exploitable** (the vulnerable version is present),
with the affected component reference, the advisory id/source, a severity rating, and an
``analysis`` block. A reviewer can then flip any entry to ``not_affected`` with a
justification — the whole point of VEX — without re-running a scan.
"""

from __future__ import annotations

import json

from hornwork_core.findings import Finding, ScanResult
from hornwork_core.severity import Severity

from muniment.bom.cyclonedx import SPEC_VERSIONS, tool_metadata

# CycloneDX vulnerability rating severity strings.
_CDX_SEVERITY: dict[Severity, str] = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "high",
    Severity.MEDIUM: "medium",
    Severity.LOW: "low",
    Severity.INFO: "info",
}


def _advisory_id(finding: Finding) -> str:
    """The advisory identifier (GHSA/CVE) — from references, falling back to the id."""
    for ref in finding.references:
        if ref.startswith("GHSA-"):
            return ref
    return next((r for r in finding.references if r != "OSV"), finding.id)


def _vulnerability(finding: Finding) -> dict:
    ref = finding.location.path or finding.location.target or "unknown-component"
    return {
        "bom-ref": finding.id,
        "id": _advisory_id(finding),
        "source": {"name": "OSV", "url": "https://osv.dev"},
        "ratings": [
            {
                "severity": _CDX_SEVERITY.get(finding.severity, "unknown"),
                "method": "other",
            }
        ],
        "description": finding.evidence or finding.title,
        "recommendation": finding.remediation,
        "affects": [{"ref": ref}],
        "analysis": {
            "state": "exploitable",
            "detail": (
                "Detected by Muniment: the vulnerable version is present in the project. "
                "Set to not_affected with a justification if analysis shows otherwise."
            ),
        },
    }


def to_vex(result: ScanResult, spec: str = SPEC_VERSIONS[0]) -> dict:
    """Build a CycloneDX VEX document from a Muniment scan result (B4 findings)."""
    vulns = [_vulnerability(f) for f in result.findings if f.category == "B4"]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": spec,
        "version": 1,
        "metadata": {
            "tools": tool_metadata(),
            "component": {"type": "application", "name": result.target, "bom-ref": result.target},
        },
        "vulnerabilities": vulns,
    }


def render_vex(result: ScanResult, spec: str = SPEC_VERSIONS[0]) -> str:
    """Serialize the VEX document to JSON text (ASCII-safe)."""
    return json.dumps(to_vex(result, spec), indent=2, ensure_ascii=True)
