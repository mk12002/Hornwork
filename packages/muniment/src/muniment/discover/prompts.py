"""Prompt discovery: prompt files/templates and system prompts in configs."""

from __future__ import annotations

import json

import yaml
from hornwork_core.untrusted import load_yaml

from muniment.bom.model import Component, ComponentType, Provenance
from muniment.discover.base import DiscoveryContext, register

_PROMPT_SUFFIXES = {".prompt", ".j2", ".jinja", ".jinja2"}


def _prompt_component(name: str, location: str, text: str, kind: str) -> Component:
    return Component(
        key=f"prompt:{location}:{name}",
        type=ComponentType.PROMPT,
        name=name,
        location=location,
        provenance=Provenance(source="local"),
        metadata={"kind": kind, "chars": len(text)},
    )


def discover(ctx: DiscoveryContext) -> list[Component]:
    out: list[Component] = []

    # Dedicated prompt template files, and anything under a prompts/ directory.
    for path in ctx.files:
        rel = ctx.rel(path)
        is_prompt_dir = "/prompts/" in f"/{rel}" or rel.startswith("prompts/")
        if path.suffix.lower() in _PROMPT_SUFFIXES or (
            is_prompt_dir and path.suffix.lower() in {".txt", ".md", ".json", ".yaml", ".yml"}
        ):
            out.append(_prompt_component(path.name, rel, ctx.read_text(path), "file"))

    # system_prompt fields inside YAML/JSON configs.
    for path in ctx.by_suffix(".yaml", ".yml", ".json"):
        text = ctx.read_text(path)
        try:
            data = load_yaml(text) if path.suffix != ".json" else json.loads(text)
        except (yaml.YAMLError, ValueError, RecursionError):
            continue
        prompt = _find_system_prompt(data)
        if isinstance(prompt, str) and prompt.strip():
            out.append(_prompt_component("system_prompt", ctx.rel(path), prompt, "system_prompt"))
    return out


def _find_system_prompt(root: object) -> str | None:
    """First system prompt in document order.

    Iterative, with visited containers skipped: the input is untrusted, and recursion
    would let one deeply nested (or self-referencing YAML) file abort the whole scan.
    """
    stack: list[object] = [root]
    seen: set[int] = set()
    while stack:
        obj = stack.pop()
        if not isinstance(obj, (dict, list)) or id(obj) in seen:
            continue
        seen.add(id(obj))
        if isinstance(obj, list):
            stack.extend(reversed(obj))
            continue
        for key in ("system_prompt", "system", "systemPrompt", "instructions"):
            value = obj.get(key)
            if isinstance(value, str):
                if value:
                    return value
                break
        else:
            stack.extend(reversed(list(obj.values())))
    return None


register("prompts", discover)
