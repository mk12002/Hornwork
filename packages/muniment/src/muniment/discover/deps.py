"""Dependency discovery: requirements.txt, pyproject.toml, package.json."""

from __future__ import annotations

import re
import tomllib

from muniment.bom.model import Component, ComponentType, Provenance
from muniment.discover.base import DiscoveryContext, register

# Libraries that make a dependency an AI/ML framework component (vs a plain library).
_AI_FRAMEWORKS = {
    "torch",
    "tensorflow",
    "transformers",
    "diffusers",
    "sentence-transformers",
    "langchain",
    "langgraph",
    "llama-index",
    "llama_index",
    "openai",
    "anthropic",
    "cohere",
    "mcp",
    "crewai",
    "autogen",
    "vllm",
    "onnxruntime",
    "safetensors",
    "huggingface-hub",
    "huggingface_hub",
    "ollama",
    "keras",
    "scikit-learn",
    "sklearn",
}

_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(==|>=|<=|~=|>|<)?\s*([A-Za-z0-9_.\-]+)?")


def _component(name: str, version: str | None, pinned: bool, location: str) -> Component:
    canon = name.lower().replace("_", "-")
    ctype = ComponentType.FRAMEWORK if canon in _AI_FRAMEWORKS else ComponentType.LIBRARY
    return Component(
        key=f"pypi:{canon}@{version or '*'}",
        type=ctype,
        name=canon,
        location=location,
        provenance=Provenance(source="pypi", version=version, pinned=pinned),
        metadata={"ecosystem": "PyPI"},
    )


def _parse_requirements(text: str, location: str) -> list[Component]:
    out: list[Component] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        m = _REQ_LINE.match(line)
        if not m:
            continue
        name, op, ver = m.group(1), m.group(2), m.group(3)
        pinned = op == "==" and bool(ver)
        out.append(_component(name, ver if op else None, pinned, location))
    return out


def _strings(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _parse_pyproject(text: str, location: str) -> list[Component]:
    try:
        data = tomllib.loads(text)
    except (ValueError, RecursionError):
        return []
    deps: list[str] = []
    project = data.get("project", {})
    if isinstance(project, dict):
        deps += _strings(project.get("dependencies"))
        extras = project.get("optional-dependencies")
        for extra in (extras if isinstance(extras, dict) else {}).values():
            deps += _strings(extra)
    poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data.get("tool"), dict) else {}
    if isinstance(poetry, dict):
        listed = poetry.get("dependencies")
        for name, spec in (listed if isinstance(listed, dict) else {}).items():
            if name.lower() == "python":
                continue
            ver = spec if isinstance(spec, str) else None
            deps.append(f"{name} {ver}" if ver else name)
    out: list[Component] = []
    for dep in deps:
        m = _REQ_LINE.match(str(dep))
        if m:
            name, op, ver = m.group(1), m.group(2), m.group(3)
            out.append(_component(name, ver if op else None, op == "==" and bool(ver), location))
    return out


def _parse_package_json(text: str, location: str) -> list[Component]:
    import json

    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return []
    out: list[Component] = []
    for section in ("dependencies", "devDependencies"):
        entries = data.get(section) if isinstance(data, dict) else None
        for name, ver in (entries if isinstance(entries, dict) else {}).items():
            clean = str(ver).lstrip("^~>=< ")
            pinned = bool(re.fullmatch(r"\d+\.\d+\.\d+", clean))
            out.append(
                Component(
                    key=f"npm:{name}@{clean or '*'}",
                    type=ComponentType.LIBRARY,
                    name=name,
                    location=location,
                    provenance=Provenance(source="npm", version=clean or None, pinned=pinned),
                    metadata={"ecosystem": "npm"},
                )
            )
    return out


def discover(ctx: DiscoveryContext) -> list[Component]:
    out: list[Component] = []
    for path in ctx.by_name("requirements.txt", "requirements-dev.txt"):
        out += _parse_requirements(ctx.read_text(path), ctx.rel(path))
    for path in ctx.by_name("pyproject.toml"):
        out += _parse_pyproject(ctx.read_text(path), ctx.rel(path))
    for path in ctx.by_name("package.json"):
        out += _parse_package_json(ctx.read_text(path), ctx.rel(path))
    return out


register("deps", discover)
