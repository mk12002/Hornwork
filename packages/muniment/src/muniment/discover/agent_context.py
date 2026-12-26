"""Agent skills and context files → BOM components.

Skills (``SKILL.md`` bundles) are third-party code-plus-instructions an agent loads
on demand; context files (``CLAUDE.md``, ``AGENTS.md``, ``.cursorrules``…) are
standing instructions it reads every session. Both belong in an AI-BOM: they shape
what the system does as much as a model or an MCP server.

- a skill becomes a ``skill`` component (name/description from its front-matter,
  the number of files it bundles, and any ``allowed-tools`` grant);
- a context file becomes a ``prompt`` component with ``kind="agent-context"``.

Under ``--scan-risk`` Bartizan's context scanner (S1–S8) attaches to these.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml
from hornwork_core.clients import classify_project_file
from hornwork_core.untrusted import load_yaml

from muniment.bom.model import Component, ComponentType, Provenance
from muniment.discover.base import DiscoveryContext, register

_FRONTMATTER = re.compile(r"\A﻿?---\s*\n(.*?)\n---\s*(\n|\Z)", re.DOTALL)


def _frontmatter(text: str) -> dict[str, object]:
    m = _FRONTMATTER.match(text)
    if not m:
        return {}
    try:
        data = load_yaml(m.group(1))
    except (yaml.YAMLError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def skill_roots(ctx: DiscoveryContext) -> list[Path]:
    """Directories containing a SKILL.md, shallowest first."""
    return sorted({p.parent for p in ctx.by_name("SKILL.md")}, key=lambda p: len(p.parts))


def discover(ctx: DiscoveryContext) -> list[Component]:
    out: list[Component] = []
    roots = skill_roots(ctx)
    for root in roots:
        rel_dir = ctx.rel(root) or "."
        meta = _frontmatter(ctx.read_text(root / "SKILL.md"))
        bundled = [p for p in ctx.files if p.is_relative_to(root)]
        tools = meta.get("allowed-tools") or meta.get("allowed_tools")
        out.append(
            Component(
                key=f"skill:{rel_dir}",
                type=ComponentType.SKILL,
                name=str(meta.get("name") or root.name),
                location=f"{rel_dir}/SKILL.md" if rel_dir != "." else "SKILL.md",
                provenance=Provenance(source="local"),
                metadata={
                    "description": str(meta.get("description") or "")[:300] or None,
                    "files": len(bundled),
                    "allowed_tools": tools if isinstance(tools, str | list) else None,
                },
            )
        )

    for path in ctx.files:
        if path.name.lower() == "skill.md":
            continue
        if any(path.is_relative_to(r) for r in roots):
            continue  # a file inside a skill belongs to the skill component
        rel = ctx.rel(path)
        if classify_project_file(Path(rel)) != "context":
            continue
        out.append(
            Component(
                key=f"prompt:{rel}:context",
                type=ComponentType.PROMPT,
                name=path.name,
                location=rel,
                provenance=Provenance(source="local"),
                metadata={"kind": "agent-context", "chars": len(ctx.read_text(path))},
            )
        )
    return out


register("agent_context", discover)
