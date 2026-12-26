"""Map an AIBOM to CycloneDX 1.6 or 1.7 JSON with ML/AI component types.

Rides the standard so existing SBOM tooling can consume the output. Findings are
attached as component properties (namespaced ``hornwork:*``).
"""

from __future__ import annotations

import hashlib
import json

from hornwork_core import __version__ as _core_version

from muniment.bom.model import AIBOM, Component, ComponentType

# Many consumers do not read 1.7 yet, so 1.6 is the default. What is written here is
# valid, and means the same, in both.
SPEC_VERSIONS = ("1.6", "1.7")

# AIBOM component type → CycloneDX component type.
_CDX_TYPE: dict[ComponentType, str] = {
    ComponentType.MODEL: "machine-learning-model",
    ComponentType.DATASET: "data",
    ComponentType.LIBRARY: "library",
    ComponentType.FRAMEWORK: "framework",
    ComponentType.MCP_SERVER: "application",
    ComponentType.TOOL: "application",
    ComponentType.PROMPT: "data",
    ComponentType.AGENT: "application",
    ComponentType.SKILL: "application",
}

_PURL_ECOSYSTEM = {"pypi": "pypi", "npm": "npm"}
# Hugging Face repos have a registered purl type, so models and datasets can be
# identified across tools and matched by advisory feeds the same way packages are.
_HF_PREFIXES = {"hf:": "huggingface", "hf-dataset:": "huggingface"}


def _serial(bom: AIBOM) -> str:
    basis = f"{bom.project}:{bom.generated_at.isoformat()}".encode()
    digest = hashlib.sha256(basis).hexdigest()
    return f"urn:uuid:{digest[:8]}-{digest[8:12]}-{digest[12:16]}-{digest[16:20]}-{digest[20:32]}"


def _purl(component: Component) -> str | None:
    """A package URL for the component, when its ecosystem is identifiable.

    purl is what makes a component comparable *across* tools — two scanners emitting
    ``pkg:pypi/requests@2.31.0`` are talking about the same thing with no negotiation,
    and advisory databases key on it. Models get ``pkg:huggingface/org/name@revision``
    so a BOM consumer can identify them too, not only libraries.
    """
    src = component.provenance.source or ""
    ver = component.provenance.version
    for prefix, eco in _PURL_ECOSYSTEM.items():
        if src == prefix:
            return f"pkg:{eco}/{component.name}" + (f"@{ver}" if ver else "")
    for prefix, eco in _HF_PREFIXES.items():
        if src.startswith(prefix):
            repo = src[len(prefix) :].strip("/")
            if not repo:
                return None
            # The revision, when pinned, is the immutable identifier worth carrying.
            rev = ver or component.provenance.hash
            return f"pkg:{eco}/{repo}" + (f"@{rev}" if rev else "")
    return None


def _licenses(component: Component) -> list[dict]:
    """CycloneDX allows only official SPDX ids in ``license.id``; others go in ``name``."""
    from muniment.resolve.licenses import spdx_id

    lic = component.license
    canonical = spdx_id(lic.id)
    if canonical:
        return [{"license": {"id": canonical}}]
    if lic.id or lic.name:
        return [{"license": {"name": lic.id or lic.name}}]
    return []


def _properties(component: Component) -> list[dict]:
    props: list[dict] = [{"name": "hornwork:type", "value": component.type.value}]
    if component.location:
        props.append({"name": "hornwork:location", "value": component.location})
    if component.provenance.source:
        props.append({"name": "hornwork:source", "value": component.provenance.source})
    props.append({"name": "hornwork:pinned", "value": str(component.provenance.pinned).lower()})
    props.append({"name": "hornwork:license-risk", "value": component.license.risk})
    # Agent components carry assembly detail (aligned with the emerging CycloneDX Agent BOM):
    # autonomy, model, and the tools wired in — so a BOM reflects assemblies, not just parts.
    if component.type is ComponentType.AGENT:
        meta = component.metadata
        if meta.get("framework"):
            props.append({"name": "hornwork:agent:framework", "value": str(meta["framework"])})
        if meta.get("autonomy"):
            props.append({"name": "hornwork:agent:autonomy", "value": str(meta["autonomy"])})
        if meta.get("model"):
            props.append({"name": "hornwork:agent:model", "value": str(meta["model"])})
        props.append({"name": "hornwork:agent:tool-count", "value": str(meta.get("tool_count", 0))})
        for tool_name in meta.get("tools", []) or []:
            props.append({"name": "hornwork:agent:tool", "value": str(tool_name)})
    for fid in component.findings:
        props.append({"name": "hornwork:finding", "value": fid})
    return props


def _model_card(component: Component) -> dict:
    """The facts about a model, in the fields CycloneDX has for them."""
    facts = {k: f["value"] for k, f in (component.metadata.get("facts") or {}).items()}
    parameters: dict = {}
    if task := facts.pop("model_type", None):
        parameters["task"] = task
    if algorithm := facts.pop("ml_models_and_algorithms", None):
        parameters["modelArchitecture"] = algorithm
    if data := facts.pop("data_sets", None):
        parameters["datasets"] = [{"type": "dataset", "name": n} for n in data.split(", ")]
    for name in ("input", "output"):
        if form := facts.pop(name, None):
            parameters[f"{name}s"] = [{"format": form}]
    card: dict = {"modelParameters": parameters} if parameters else {}
    if use := facts.pop("intended_usage", None):
        card["considerations"] = {"useCases": [use]}
    # No field of the standard fits the rest.
    if facts:
        card["properties"] = [
            {"name": f"hornwork:model:{k.replace('_', '-')}", "value": v}
            for k, v in sorted(facts.items())
        ]
    return card


def _cdx_component(component: Component) -> dict:
    entry: dict = {
        "type": _CDX_TYPE.get(component.type, "application"),
        "bom-ref": component.key,
        "name": component.name,
        "properties": _properties(component),
    }
    if component.provenance.version:
        entry["version"] = component.provenance.version
    if component.provenance.author:
        entry["authors"] = [{"name": component.provenance.author}]
    if component.provenance.hash:
        entry["hashes"] = [{"alg": "SHA-256", "content": component.provenance.hash}]
    if component.type is ComponentType.MODEL and (card := _model_card(component)):
        entry["modelCard"] = card
    purl = _purl(component)
    if purl:
        entry["purl"] = purl
    licenses = _licenses(component)
    if licenses:
        entry["licenses"] = licenses
    return entry


def tool_metadata() -> dict:
    """Which program wrote the document."""
    return {
        "components": [
            {
                "type": "application",
                "publisher": "Hornwork",
                "name": "Muniment",
                "version": _core_version,
            }
        ]
    }


def to_cyclonedx(bom: AIBOM, spec: str = SPEC_VERSIONS[0]) -> dict:
    """Build the CycloneDX document as a dict."""
    deps: dict[str, set[str]] = {}
    for rel in bom.relationships:
        deps.setdefault(rel.src, set()).add(rel.dst)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": spec,
        "serialNumber": _serial(bom),
        "version": 1,
        "metadata": {
            "timestamp": bom.generated_at.isoformat(),
            "tools": tool_metadata(),
            "component": {"type": "application", "name": bom.project, "bom-ref": bom.project},
        },
        "components": [_cdx_component(c) for c in bom.components],
        "dependencies": [
            {"ref": src, "dependsOn": sorted(dsts)} for src, dsts in sorted(deps.items())
        ],
    }


def render_cyclonedx(bom: AIBOM) -> str:
    """Serialize the AIBOM to CycloneDX JSON text (ASCII-safe)."""
    return json.dumps(to_cyclonedx(bom), indent=2, ensure_ascii=True)
