"""Remote/custom code execution via config (M5).

Parses JSON configs for ``trust_remote_code`` and ``auto_map``, and enumerates
custom ``modeling_*.py`` / ``configuration_*.py`` files. Configs are parsed as
data (``json.loads``); no repo Python is ever imported.
"""

from __future__ import annotations

import json
import re
from typing import Any

from hornwork_core.signals import SignalBundle

from bartizan.scanners.model.loader import ArtifactFile, ModelInventory

_CUSTOM_PY_RE = re.compile(
    r"(?i)^(modeling_|configuration_|tokenization_|image_processing_).+\.py$"
)


def _load_json(file: ArtifactFile) -> dict[str, Any] | None:
    try:
        data = json.loads(file.path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _find_key(root: Any, key: str) -> Any:
    """Search a nested dict/list for the first value of ``key``, in document order.

    Iterative, with visited containers skipped: the input is untrusted, and recursion
    would let one deeply nested config abort the whole scan.
    """
    stack: list[Any] = [root]
    seen: set[int] = set()
    while stack:
        obj = stack.pop()
        if not isinstance(obj, (dict, list)) or id(obj) in seen:
            continue
        seen.add(id(obj))
        if isinstance(obj, list):
            stack.extend(reversed(obj))
        elif key not in obj:
            stack.extend(reversed(list(obj.values())))
        elif obj[key] is not None:
            return obj[key]
    return None


def collect(inventory: ModelInventory, bundle: SignalBundle) -> None:
    """Emit M5 signals from configs and custom Python files."""
    for cfg in inventory.configs():
        data = _load_json(cfg)
        if data is None:
            continue
        trust = _find_key(data, "trust_remote_code")
        if trust is not None:
            bundle.add(
                "config.trust_remote_code",
                bool(trust),
                path=cfg.relpath,
                evidence=f"trust_remote_code = {trust}",
            )
        auto_map = _find_key(data, "auto_map")
        if auto_map:
            bundle.add(
                "config.auto_map",
                auto_map,
                path=cfg.relpath,
                evidence=f"auto_map = {json.dumps(auto_map)[:200]}",
            )

    for code in inventory.code_files():
        name = code.relpath.rsplit("/", 1)[-1]
        if _CUSTOM_PY_RE.match(name):
            bundle.add(
                "repo.custom_py",
                code.relpath,
                path=code.relpath,
                evidence=f"custom code file: {code.relpath}",
            )
