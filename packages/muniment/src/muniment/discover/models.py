"""Model discovery: local weight files and model refs in code/config."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from muniment.bom.model import Component, ComponentType, Provenance
from muniment.discover.base import DiscoveryContext, register

_WEIGHT_SUFFIXES = {
    ".safetensors",
    ".bin",
    ".gguf",
    ".ggml",
    ".pt",
    ".pth",
    ".ckpt",
    ".onnx",
    ".h5",
}
_SAFE_SUFFIXES = {".safetensors", ".gguf", ".ggml"}

# from_pretrained("org/name") / AutoModel.from_pretrained('org/name') / hf hub ids
_HF_REF = re.compile(
    r"""(?:from_pretrained|hf_hub_download|snapshot_download)\s*\(\s*["']([\w\-./]+/[\w\-.]+"""
    # The first models on the Hub have no owner in their name. Any other bare name is taken
    # for a local folder.
    r"""|(?:bert|distilbert|roberta|distilroberta|albert|camembert|xlm|xlnet|t5|gpt2|distilgpt2)"""
    r"""(?:-[\w\-.]+)?)["']""",
)
# ... revision="abc123" in the same call
_REVISION = re.compile(r"""[^()]*?\brevision\s*=\s*["']([\w.\-]+)["']""")
# model="gpt-4o", "model": "claude-..." : a model behind a vendor's API
_VENDORS = {
    "gpt-": "OpenAI", "o1": "OpenAI", "o3": "OpenAI", "o4": "OpenAI",
    "text-embedding-": "OpenAI", "claude-": "Anthropic", "gemini-": "Google",
    "mistral-": "Mistral AI", "command-": "Cohere", "deepseek-": "DeepSeek",
}  # fmt: skip
_HOSTED = re.compile(
    r"""\bmodel(?:_name|_id|Name|Id)?["']?\s*[=:]\s*["'](?:models/)?"""
    r"""((?:gpt-|o[134](?:-|(?=["']))|text-embedding-|claude-|gemini-|mistral-|command-|deepseek-)"""
    r"""[\w.\-]*)["']"""
)
_DATED = re.compile(r"\d{4}-?\d{2}-?\d{2}$")
_MAX_HASH_BYTES = 64 * 1024 * 1024  # only hash smallish weight files


def _hash(path: Path) -> str | None:
    try:
        if path.stat().st_size > _MAX_HASH_BYTES:
            return None
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _is_test(path: str) -> bool:
    *folders, name = path.lower().split("/")
    return bool({"test", "tests", "__tests__"} & set(folders)) or bool(
        re.match(r"test_|conftest|.*(_test\.py|\.(test|spec)\.[jt]s)$", name)
    )


def discover(ctx: DiscoveryContext) -> list[Component]:
    out: list[Component] = []

    # Local weight files → model components (with a hash for provenance).
    for path in ctx.by_suffix(*_WEIGHT_SUFFIXES):
        rel = ctx.rel(path)
        digest = _hash(path)
        out.append(
            Component(
                key=f"model:{rel}",
                type=ComponentType.MODEL,
                name=path.name,
                location=rel,
                provenance=Provenance(source="local", hash=digest, pinned=digest is not None),
                metadata={
                    "format": path.suffix.lower().lstrip("."),
                    "memory_safe": path.suffix.lower() in _SAFE_SUFFIXES,
                    "local_weight_file": True,
                },
            )
        )

    # Model ids referenced in code/config (from_pretrained etc.).
    seen: set[str] = set()
    for path in ctx.code_files() + ctx.by_suffix(".json", ".yaml", ".yml", ".toml"):
        text = ctx.read_text(path)
        for match in _HF_REF.finditer(text):
            ref = match[1]
            if ref in seen:
                continue
            seen.add(ref)
            revision = _REVISION.match(text, match.end(), match.end() + 400)
            version = revision[1] if revision else None
            out.append(
                Component(
                    key=f"model:hf:{ref}",
                    type=ComponentType.MODEL,
                    name=ref,
                    location=ctx.rel(path),
                    provenance=Provenance(
                        source=f"hf:{ref}",
                        author=ref.split("/")[0] if "/" in ref else None,
                        version=version,
                        # A branch or tag can move. Only a full commit cannot.
                        pinned=bool(version and re.fullmatch(r"[0-9a-f]{40}", version)),
                    ),
                    metadata={"hf_repo": ref},
                )
            )
        # A model that only a test names is not part of the system.
        for match in () if _is_test(ctx.rel(path)) else _HOSTED.finditer(text):
            name = match[1]
            if name in seen:
                continue
            seen.add(name)
            vendor = next(v for prefix, v in _VENDORS.items() if name.startswith(prefix))
            out.append(
                Component(
                    key=f"model:api:{name}",
                    type=ComponentType.MODEL,
                    name=name,
                    location=ctx.rel(path),
                    provenance=Provenance(
                        source="hosted API",
                        author=vendor,
                        # gpt-4o moves to a newer model without notice, gpt-4o-2024-08-06 does not
                        pinned=bool(_DATED.search(name)),
                        version=name if _DATED.search(name) else None,
                    ),
                    metadata={"hosted": True},
                )
            )
    return out


register("models", discover)
