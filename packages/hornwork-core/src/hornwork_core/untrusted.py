"""Reading and showing text that whoever wrote the scanned project controls.

- :func:`load_yaml` parses YAML without the two traps of ``yaml.safe_load``: a few lines
  of aliases that stand for billions of values, and errors other than ``YAMLError``.
- :func:`inert` makes text safe to show. On a terminal an escape sequence can rewrite
  the report, in a CI log a line can be a command to the runner, and a direction
  override can make text read differently from what it is.
"""

from __future__ import annotations

import re
from typing import Any

import yaml

__all__ = ["inert", "load_yaml"]

# Far more than any config holds, and small enough to walk or print.
_MAX_VALUES = 500_000

# Tab and line breaks stay. The rest are C0, DEL, C1, and the Unicode direction controls.
_ACTS = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")
# "::error::text" at the start of a line (GitHub), "##vso[...]" anywhere (Azure Pipelines).
_RUNNER_COMMAND = re.compile(
    r"(?mi)^(\s*):(?=:(?:error|warning|notice|debug|(?:end)?group|add-mask|add-path|set-env|set-output"
    r"|save-state|stop-commands|echo|(?:add|remove)-matcher)\b)"
)
_AZURE_COMMAND = re.compile(r"##(?=(?:vso)?\[)", re.IGNORECASE)


def inert(text: str) -> str:
    """``text`` with everything that acts on a terminal or a CI runner spelled out."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _ACTS.sub(lambda m: f"\\u{ord(m.group()):04x}", text)
    return _AZURE_COMMAND.sub("# #", _RUNNER_COMMAND.sub(r"\1: ", text))


def _values(root: yaml.Node) -> int:
    """How many values ``root`` stands for once every alias is written out."""
    sizes: dict[int, int] = {}
    stack: list[tuple[yaml.Node, bool]] = [(root, False)]
    open_nodes: set[int] = set()
    while stack:
        node, done = stack.pop()
        key = id(node)
        if key in sizes:
            continue
        if isinstance(node, yaml.MappingNode):
            children = [child for pair in node.value for child in pair]
        elif isinstance(node, yaml.SequenceNode):
            children = node.value
        else:
            children = []
        if done:
            open_nodes.discard(key)
            sizes[key] = 1 + sum(sizes.get(id(c), 1) for c in children)
            continue
        if key in open_nodes:
            continue
        open_nodes.add(key)
        stack.append((node, True))
        for child in children:
            if id(child) in open_nodes:
                raise yaml.YAMLError("an alias that contains itself")
            stack.append((child, False))
    return sizes[id(root)]


def load_yaml(text: str) -> Any:
    """``yaml.safe_load`` for untrusted text. Raises only ``YAMLError`` or ``RecursionError``."""
    loader = yaml.SafeLoader(text)
    try:
        node = loader.get_single_node()
        if node is None:
            return None
        if _values(node) > _MAX_VALUES:
            raise yaml.YAMLError("aliases that stand for more values than any real file holds")
        return loader.construct_document(node)
    except (ValueError, TypeError, OverflowError, AttributeError) as exc:  # odd values
        raise yaml.YAMLError(f"a value that cannot be read: {type(exc).__name__}") from exc
    finally:
        loader.dispose()
