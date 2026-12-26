"""Dependency vulnerability lookup via OSV, with an offline seed for CI/tests.

With ``--online``, asks the free OSV service, and then CISA's KEV catalog and FIRST's EPSS
whether a flaw is being exploited (:mod:`muniment.resolve.online`). Offline, uses a
small bundled advisory seed so a pinned-vulnerable fixture is deterministic. Only
*pinned* dependency versions are checked (an unpinned dep is a separate B1 gap).
"""

from __future__ import annotations

from dataclasses import dataclass

from hornwork_core.severity import Severity

from muniment.bom.model import AIBOM, Component
from muniment.resolve.online import Online


@dataclass(frozen=True)
class Advisory:
    id: str
    severity: Severity
    summary: str
    cve: str | None = None
    exploited: str | None = None  # day CISA listed it as exploited in the wild
    epss: float | None = None  # chance of exploitation in the next 30 days, 0 to 1

    @property
    def text(self) -> str:
        """The summary, and what is known about real attacks."""
        parts = [self.summary.rstrip(".")]
        if self.cve and self.cve not in self.summary:
            parts.append(self.cve)
        if self.exploited:
            parts.append(f"CISA lists it as exploited in the wild since {self.exploited}")
        if self.epss is not None:
            shown = f"{self.epss:.0%}" if self.epss >= 0.01 else "under 1%"
            parts.append(f"EPSS: {shown} chance of exploitation in 30 days")
        return ". ".join(parts) + "."


# Bundled offline seed (accurate, well-known advisories). Used when --offline or no
# network. Keyed by (ecosystem, package, version).
_SEED: dict[tuple[str, str, str], list[Advisory]] = {
    ("PyPI", "pyyaml", "5.3.1"): [
        Advisory(
            "GHSA-6757-jp84-gxfx",
            Severity.HIGH,
            "PyYAML full_load / FullLoader arbitrary code execution (CVE-2020-14343).",
        )
    ],
    ("PyPI", "requests", "2.19.1"): [
        Advisory(
            "GHSA-x84v-xcm2-53pg",
            Severity.MEDIUM,
            "Requests leaks Authorization header on cross-origin redirect (CVE-2018-18074).",
        )
    ],
    ("PyPI", "flask", "0.12.2"): [
        Advisory(
            "GHSA-562c-5r94-xh97",
            Severity.HIGH,
            "Flask denial of service via crafted JSON (CVE-2018-1000656).",
        )
    ],
}

_ECOSYSTEM = {"pypi": "PyPI", "npm": "npm"}


def _ecosystem(component: Component) -> str | None:
    return _ECOSYSTEM.get((component.provenance.source or "").lower())


def _seed_lookup(component: Component) -> list[Advisory]:
    eco = _ecosystem(component)
    ver = component.provenance.version
    if not eco or not ver:
        return []
    return _SEED.get((eco, component.name.lower(), ver), [])


_WORDS = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


def _severity(record: dict) -> Severity:
    """The reviewed rating of the advisory. Without one, medium."""
    specific = record.get("database_specific")
    word = specific.get("severity") if isinstance(specific, dict) else None
    return _WORDS.get(str(word).upper(), Severity.MEDIUM)


def _one_per_flaw(records: list[dict]) -> list[dict]:
    """The same flaw has a GHSA and a PYSEC record. Keep the reviewed one."""
    kept: list[dict] = []
    seen: set[str] = set()
    for record in sorted(records, key=lambda r: not str(r.get("id", "")).startswith("GHSA")):
        names = {str(record.get("id")), *map(str, record.get("aliases") or [])}
        if not names & seen:
            kept.append(record)
        seen |= names
    return kept


def _cve(record: dict) -> str | None:
    names = [str(record.get("id", "")), *map(str, record.get("aliases") or [])]
    return next((n for n in names if n.startswith("CVE-")), None)


def _osv_query(
    deps: list[tuple[Component, str, str]], online: Online
) -> dict[str, list[Advisory]]:
    """Ask OSV, then CISA and FIRST about the CVEs it knows."""
    answers = online.advisories([(eco, c.name, ver) for c, eco, ver in deps])
    records = {
        c.key: _one_per_flaw(r) for (c, _e, _v), r in zip(deps, answers, strict=True) if r
    }
    cves = {cve for rows in records.values() for r in rows if (cve := _cve(r))}
    exploited = online.exploited() if cves else {}
    epss = online.epss(cves) if cves else {}
    out: dict[str, list[Advisory]] = {}
    for key, rows in records.items():
        for record in rows:
            cve = _cve(record)
            severity = _severity(record)
            since = exploited.get(cve or "")
            if since and severity.rank < Severity.HIGH.rank:
                severity = Severity.HIGH  # attackers use it, whatever the rating says
            out.setdefault(key, []).append(
                Advisory(
                    id=str(record.get("id") or "OSV"),
                    severity=severity,
                    summary=str(record.get("summary") or "known vulnerability"),
                    cve=cve,
                    exploited=since,
                    epss=epss.get(cve or ""),
                )
            )
    return out


def resolve(
    bom: AIBOM, offline: bool = True, online: Online | None = None
) -> dict[str, list[Advisory]]:
    """Return {component.key: [Advisory]} for vulnerable, pinned dependencies."""
    deps: list[tuple[Component, str, str]] = []
    for c in bom.components:
        eco = _ecosystem(c)
        if eco and c.provenance.pinned and c.provenance.version:
            deps.append((c, eco, c.provenance.version))
    if not deps:
        return {}

    if offline:
        return {c.key: advs for (c, _e, _v) in deps if (advs := _seed_lookup(c))}
    found = _osv_query(deps, online or Online())
    # Union with the seed so known fixtures are stable even online.
    for c, _e, _v in deps:
        seed = _seed_lookup(c)
        if seed and c.key not in found:
            found[c.key] = seed
    return found
