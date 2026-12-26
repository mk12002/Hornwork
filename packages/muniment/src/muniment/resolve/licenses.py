"""License detection + risk classification.

Offline and heuristic: detects SPDX-ish license identifiers in LICENSE files and in
``license`` fields of configs, maps each to a risk class, and attaches the nearest
license (by directory) to each component.
"""

from __future__ import annotations

import json
import re

import yaml
from hornwork_core.untrusted import load_yaml

from muniment.bom.model import AIBOM, LicenseRisk
from muniment.discover.base import DiscoveryContext

# SPDX id (lowercased fragment) → risk class.
_OK = {
    "mit",
    "apache-2.0",
    "apache",
    "bsd-3-clause",
    "bsd-2-clause",
    "bsd",
    "isc",
    "unlicense",
    "cc0-1.0",
    "mpl-2.0",
}
# AGPL is checked before the general copyleft set: its obligations trigger on
# *network* interaction, so for a hosted product it is frequently the highest-
# consequence licence in the tree — folding it in with GPL loses that distinction.
_NETWORK_COPYLEFT = {"agpl", "agpl-3.0", "agpl-3.0-only", "agpl-3.0-or-later"}
_COPYLEFT = {"gpl", "gpl-2.0", "gpl-3.0", "lgpl"}
_RESTRICTED = {
    "cc-by-nc-4.0",
    "cc-by-nc",
    "cc-by-nc-sa",
    "proprietary",
    "non-commercial",
    "noncommercial",
    "llama2",
    "llama3",
    "openrail",
    "creativeml-openrail-m",
    "research-only",
}

_LICENSE_FIELD = re.compile(r'(?i)"?license"?\s*[:=]\s*"?([A-Za-z0-9.\-_ ]+)')


def classify(identifier: str) -> tuple[str, LicenseRisk]:
    """Map a licence identifier to a risk class, most-restrictive-first.

    Order is the policy: an ambiguous identifier gets the safer classification.
    AGPL is matched before general copyleft so a network-copyleft obligation is not
    silently reported as ordinary copyleft.
    """
    key = identifier.strip().lower()
    for token in _RESTRICTED:
        if token in key:
            return identifier.strip(), "restricted"
    for token in _NETWORK_COPYLEFT:
        if key == token or key.startswith(token):
            # Network copyleft is the strongest reciprocal obligation a hosted
            # product can inherit; surface it as restricted, not merely copyleft.
            return identifier.strip(), "restricted"
    for token in _COPYLEFT:
        if key == token or key.startswith(token):
            return identifier.strip(), "copyleft"
    for token in _OK:
        if key == token or key.startswith(token):
            return identifier.strip(), "ok"
    return identifier.strip(), "unknown"


def _detect_in_text(text: str) -> str | None:
    m = _LICENSE_FIELD.search(text)
    if m:
        return m.group(1)
    head = text[:400].lower()
    for token in list(_RESTRICTED) + list(_COPYLEFT) + list(_OK):
        if token in head:
            return token
    return None


def _dir_licenses(ctx: DiscoveryContext) -> dict[str, str]:
    """Map a directory (relative) → detected license identifier."""
    found: dict[str, str] = {}
    for path in ctx.files:
        name = path.name.lower()
        rel = ctx.rel(path)
        directory = rel.rsplit("/", 1)[0] if "/" in rel else ""
        if name.startswith("license") or name in ("copying",):
            ident = _detect_in_text(ctx.read_text(path))
            if ident:
                found.setdefault(directory, ident)
        elif name in ("config.json", "model_index.json") or name.endswith((".yaml", ".yml")):
            text = ctx.read_text(path)
            try:
                data = load_yaml(text) if not name.endswith(".json") else json.loads(text)
            except (yaml.YAMLError, ValueError, RecursionError):
                data = None
            if isinstance(data, dict) and isinstance(data.get("license"), str):
                found.setdefault(directory, data["license"])
    return found


def resolve(bom: AIBOM, ctx: DiscoveryContext) -> None:
    """Attach a license + risk to each component from the nearest declaration."""
    dir_licenses = _dir_licenses(ctx)
    project_license = dir_licenses.get("")

    for component in bom.components:
        # Dependency licenses need registry (PyPI) metadata, which is online-only;
        # leave them unknown rather than inheriting the project's license.
        if component.type.value in ("library", "framework"):
            continue
        # A model or dataset that the code downloads, or calls over an API, does not have the
        # license of the project that uses it.
        source = component.provenance.source or ""
        if source.startswith(("hf:", "hf-dataset:")) or component.metadata.get("hosted"):
            continue

        ident: str | None = None
        loc = component.location or ""
        directory = loc.rsplit("/", 1)[0] if "/" in loc else ""
        parts = directory.split("/") if directory else []
        for i in range(len(parts), -1, -1):
            candidate = "/".join(parts[:i])
            if candidate in dir_licenses:
                ident = dir_licenses[candidate]
                break
        ident = ident or project_license
        if ident:
            name, risk = classify(ident)
            component.license.id = name
            component.license.risk = risk


# Canonical SPDX identifiers for the licences actually seen in AI projects. CycloneDX
# only accepts official SPDX ids in ``license.id`` and SPDX requires valid licence
# expressions, so a detected identifier must be canonicalised before it is emitted
# ("apache" → "Apache-2.0"); anything unrecognised is emitted as a free-text name
# (CycloneDX) or a ``LicenseRef-`` (SPDX). Found by validating a real project's BOM
# against the official schemas (docs/PROOF.md, P14).
_SPDX_CANONICAL = {
    s.lower(): s
    for s in (
        "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Unlicense", "CC0-1.0",
        "MPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later",
        "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later",
        "AGPL-3.0-only", "AGPL-3.0-or-later", "CC-BY-4.0", "CC-BY-SA-4.0", "CC-BY-NC-4.0",
        "CC-BY-NC-SA-4.0", "CC-BY-NC-ND-4.0", "OpenRAIL", "CreativeML-OpenRAIL-M", "Zlib",
        "BSL-1.0", "EPL-2.0", "PSF-2.0", "Python-2.0", "WTFPL", "0BSD", "Artistic-2.0",
        "CDDL-1.0", "OFL-1.1", "Llama2", "Llama3", "Llama-3.1", "Llama-3.2", "Gemma",
    )
}
_SPDX_ALIASES = {
    "apache": "Apache-2.0", "apache2": "Apache-2.0", "apache 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0", "apache license 2.0": "Apache-2.0", "mit license": "MIT",
    "gpl-2.0": "GPL-2.0-only", "gpl-3.0": "GPL-3.0-only", "lgpl-2.1": "LGPL-2.1-only",
    "lgpl-3.0": "LGPL-3.0-only", "agpl-3.0": "AGPL-3.0-only", "bsd-3": "BSD-3-Clause",
    "bsd-2": "BSD-2-Clause", "cc0": "CC0-1.0", "mpl": "MPL-2.0", "llama2": "Llama2",
}


def spdx_id(identifier: str | None) -> str | None:
    """The canonical SPDX identifier for ``identifier``, or ``None`` if it is not one."""
    if not identifier:
        return None
    key = identifier.strip().lower()
    return _SPDX_CANONICAL.get(key) or _SPDX_ALIASES.get(key)


def spdx_license_ref(identifier: str) -> str:
    """A valid SPDX ``LicenseRef-`` for a licence with no SPDX identifier."""
    slug = re.sub(r"[^A-Za-z0-9.\-]+", "-", identifier.strip()).strip("-")
    return "LicenseRef-" + (slug or "unknown")
