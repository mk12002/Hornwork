"""The CERT-In profile: which of the 19 minimum elements of an AI-BOM are known.

CERT-In, the Indian Computer Emergency Response Team, lists them in its *Technical Guidelines
on SBOM, QBOM & CBOM, AIBOM and HBOM*, version 2.0 (9 July 2025), Table 10. The report shows
coverage and how to close the gaps. It does not certify compliance.
"""

from __future__ import annotations

from dataclasses import dataclass

from hornwork_core.findings import ScanResult

from muniment.bom.model import AIBOM, Component, ComponentType

GUIDELINE = (
    "CERT-In, Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM, version 2.0 "
    "(9 July 2025), Table 10"
)
_CARD = "The model card or its publisher."
_OWNER = "Only you know. Write it in `muniment.toml`."
#: key in muniment.toml -> (name in the guideline, where to get it)
ELEMENTS: dict[str, tuple[str, str]] = {
    "model_name": ("Model Name", _CARD),
    "model_version": ("Model Version", "Pin a revision where the code loads the model."),
    "model_type": ("Model Type", _CARD),
    "model_developer": ("Model Developer", _CARD),
    "model_licensing_information": ("Model Licensing Information", _CARD),
    "software_dependencies": ("Software Dependencies", "A requirements or lock file."),
    "ml_models_and_algorithms": ("ML Models and Algorithms", "`config.json` or the model card."),
    "model_performance_metrics": ("Model Performance Metrics", "The model card or your own tests."),
    "data_source": ("Data Source", _CARD),
    "data_sets": ("Data Sets", _CARD),
    "hardware": ("Hardware", _OWNER),
    "security_requirements": ("Security Requirements", _OWNER),
    "input": ("Input", _CARD),
    "output": ("Output", _CARD),
    "intended_usage": ("Intended Usage", _OWNER),
    "out_of_scope_usage": ("Out of Scope Usage", _OWNER),
    "environmental_impact": ("Environmental Impact", _CARD),
    "vulnerabilities": ("Vulnerabilities", "Run the scan with `--online`."),
    "attestations": (
        "Attestations", "Sign the model, for example with OpenSSF Model Signing."
    ),
}


@dataclass(frozen=True)
class Row:
    """One element of one model. ``value`` is ``None`` if nothing states it."""

    element: str
    value: str | None
    source: str = ""
    note: str = ""


def _dependencies(bom: AIBOM) -> str | None:
    parts = [
        f"{c.name} {c.provenance.version or '(no version)'}"
        for kind in (ComponentType.FRAMEWORK, ComponentType.LIBRARY)
        for c in bom.by_type(kind)
    ]
    more = f" and {len(parts) - 8} more" if len(parts) > 8 else ""
    return ", ".join(parts[:8]) + more if parts else None


def _vulnerabilities(result: ScanResult, component: Component) -> tuple[str | None, str]:
    """What the scan found. Silence counts as an answer only after a full online lookup."""
    worst = sorted((f for f in result.findings if f.category == "B4" and f.references),
                   key=lambda f: ("exploited" not in f.title, -f.severity.rank, f.id))
    advisories = list(dict.fromkeys(f.references[-1] for f in worst))
    own = {f.title for f in result.findings
           if f.id in component.findings and f.category not in {"B1", "B2", "B3", "B4"}}
    parts = []
    if advisories:
        shown = ", ".join(advisories[:6]) + ("…" if len(advisories) > 6 else "")
        parts.append(f"{len(advisories)} in the dependencies ({shown}), worst first")
    if own:
        parts.append("in the model: " + "; ".join(sorted(own)[:4]))
    lookup = result.meta.get("vulnerability_lookup")
    if not parts and lookup == "complete":
        return "none known in the pinned dependencies", "OSV"
    return "; ".join(parts) or None, "this scan"


def rows(component: Component, bom: AIBOM, result: ScanResult) -> list[Row]:
    """The 19 elements of one model."""
    facts = component.metadata.get("facts") or {}
    where = component.location or ""
    known: dict[str, tuple[str | None, str]] = {
        "model_name": (component.name, where),
        "vulnerabilities": _vulnerabilities(result, component),
    }
    p = component.provenance
    if p.version or p.hash:
        known["model_version"] = (p.version or f"sha256:{p.hash}", where)
    if p.author:
        known["model_developer"] = (p.author, where)
    licence = facts.get("model_licensing_information")
    if component.license.id and not (licence and licence["value"] == component.license.id):
        known["model_licensing_information"] = (component.license.id, "license file")
    if needs := _dependencies(bom):
        known["software_dependencies"] = (needs, "dependency files")
    out = []
    for element in ELEMENTS:
        fact = facts.get(element)
        # What the owner wrote wins. What the project itself shows wins over a card.
        if fact and (fact["source"] == "muniment.toml" or not known.get(element, (None,))[0]):
            if element == "model_version" and fact["value"].startswith("not pinned"):
                out.append(Row(element, None, note=fact["value"]))
            else:
                out.append(Row(element, fact["value"], fact["source"]))
        else:
            value, source = known.get(element, (None, ""))
            out.append(Row(element, value, source if value else ""))
    return out


def assess(result: ScanResult) -> list[dict]:
    """For every model: its name, place, and 19 elements. Also the JSON form of the report."""
    bom = AIBOM.model_validate(result.meta["aibom"])
    return [
        {
            "model": c.name,
            "location": c.location,
            "elements": [
                {"key": r.element, "element": ELEMENTS[r.element][0], "value": r.value,
                 "source": r.source or None, "note": r.note or None}
                for r in rows(c, bom, result)
            ],
        }
        for c in bom.by_type(ComponentType.MODEL)
    ]


def _cell(text: object) -> str:
    """Untrusted text for one table cell."""
    line = "".join(c for c in " ".join(str(text).split()) if c.isprintable())
    for character in "\\|`[]<>*_":
        line = line.replace(character, "\\" + character)
    return line


def render_markdown(result: ScanResult) -> str:
    """Coverage of all models first, then the 19 elements of each."""
    models = assess(result)
    lines = [
        "# AI-BOM against the CERT-In minimum elements",
        "",
        (f"Guideline: {GUIDELINE}. It asks for CycloneDX or SPDX; write those with "
         "`--format cyclonedx` or `--format spdx`."),
        "",
        ("This report shows which elements could be read from the project. It is not a certificate "
         "of compliance."),
        "",
    ]
    if note := result.coverage_note():
        lines += [f"**{_cell(note)}**", ""]
    if not models:
        return "\n".join([*lines, "No model was found in the project, so there is nothing to "
                          "compare.", ""])
    lines += ["| Model | Found in | Filled | Missing |", "| --- | --- | ---: | ---: |"]
    for model in models:
        filled = sum(e["value"] is not None for e in model["elements"])
        lines.append(
            f"| {_cell(model['model'])} | {_cell(model['location'] or '-')} | {filled} of "
            f"{len(ELEMENTS)} | {len(ELEMENTS) - filled} |"
        )
    for model in models:
        lines += ["", f"## {_cell(model['model'])}", "",
                  "| Element | Value | From |", "| --- | --- | --- |"]
        missing = []
        for e in model["elements"]:
            value = "**missing**" if e["value"] is None else _cell(e["value"])
            lines.append(f"| {e['element']} | {value} | {_cell(e['source'] or '-')} |")
            if e["value"] is None:
                missing.append(f"- **{e['element']}**: {ELEMENTS[e['key']][1]}"
                               + (f" It is {_cell(e['note'])}." if e["note"] else ""))
        if missing:
            lines += ["", "Where to get what is missing:", "", *missing]
    return "\n".join(lines) + "\n"
