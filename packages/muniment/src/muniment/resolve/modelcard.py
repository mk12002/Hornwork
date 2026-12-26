"""What is known about each model: from its card, its configuration, and its owner.

A fact is a value with the place it was read from. Nothing is inferred that the source does
not say, with two exceptions that follow from the task a model declares: what goes in and
what comes out (``text-classification``: text in, label out).

Sources, the first one that knows an element wins:

1. ``muniment.toml`` in the project (``[[model]]``): what only the owner can know;
2. files next to local weights: model card (``README.md``), ``config.json``, a signature;
3. with ``--online``: the card and configuration on the Hugging Face Hub.

A model card is written by whoever published the model. Its text is quoted, shortened, and
never trusted.
"""

from __future__ import annotations

import json
import re
import tomllib
from fnmatch import fnmatch
from pathlib import PurePosixPath

import yaml
from hornwork_core.untrusted import load_yaml

from muniment.bom.model import AIBOM, Component, ComponentType
from muniment.discover.base import DiscoveryContext
from muniment.resolve.licenses import classify
from muniment.resolve.online import Online

FACTS = "facts"  # key in Component.metadata
_MAX_TEXT = 300

#: task -> (input, output)
_TASKS = {
    "text-generation": ("text", "text"),
    "text2text-generation": ("text", "text"),
    "summarization": ("text", "text"),
    "translation": ("text", "text"),
    "question-answering": ("text", "text"),
    "fill-mask": ("text", "text"),
    "text-classification": ("text", "label with a score"),
    "token-classification": ("text", "label for each token"),
    "zero-shot-classification": ("text", "label with a score"),
    "sentence-similarity": ("text", "number (similarity)"),
    "feature-extraction": ("text", "vector (embedding)"),
    "text-ranking": ("text", "number (relevance)"),
    "image-classification": ("image", "label with a score"),
    "object-detection": ("image", "boxes with labels"),
    "image-segmentation": ("image", "mask"),
    "image-to-text": ("image", "text"),
    "image-text-to-text": ("image and text", "text"),
    "visual-question-answering": ("image and text", "text"),
    "text-to-image": ("text", "image"),
    "image-to-image": ("image", "image"),
    "text-to-video": ("text", "video"),
    "automatic-speech-recognition": ("audio", "text"),
    "text-to-speech": ("text", "audio"),
    "audio-classification": ("audio", "label with a score"),
}
#: end of a transformers class name -> task
_ARCHITECTURES = {
    "ForCausalLM": "text-generation",
    "LMHeadModel": "text-generation",
    "ForSequenceClassification": "text-classification",
    "ForTokenClassification": "token-classification",
    "ForQuestionAnswering": "question-answering",
    "ForMaskedLM": "fill-mask",
    "ForImageClassification": "image-classification",
    "ForObjectDetection": "object-detection",
    "ForCTC": "automatic-speech-recognition",
}
#: element -> words in the heading of the section that holds it. Order matters: "Misuse and
#: out-of-scope use" also contains the word "use".
_SECTIONS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("out_of_scope_usage", re.compile(r"out.of.scope|\bmisuse|not (?:be )?used")),
    ("intended_usage", re.compile(r"intended us|direct use|^uses?$|use cases?|intended for")),
    ("environmental_impact", re.compile(r"environmental impact|carbon|emissions")),
    ("hardware", re.compile(r"hardware|compute infrastructure|system requirements")),
    ("data_source", re.compile(r"training data|pre-?training data|training dataset")),
    ("model_performance_metrics", re.compile(r"evaluation results|^results$|performance")),
    ("security_requirements", re.compile(r"^security")),
)
_DEVELOPER = re.compile(
    r"(?im)^[\s>*\-]*(?:developed by|model developers?|developers?|created by)\W{1,6}([^\n]+)"
)
_SIGNATURES = (".sig", ".sigstore", ".sigstore.json", ".asc", ".minisig")

Fact = dict[str, str]  # {"value": ..., "source": ...}


def clean(text: object) -> str:
    """One line of plain text: no markup, no control characters, not too long."""
    out = re.sub(r"!\[[^\]]*\]\([^)]*\)|<[^>]*>|```.*?(?:```|$)", " ", str(text), flags=re.S)
    out = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", out)
    out = re.sub(r"(?m)^\s*>+", " ", out)
    return _short(" ".join(re.sub(r"[*_`#|]+", " ", out).split()))


def _short(text: str) -> str:
    out = " ".join(text.split())
    out = "".join(c for c in out if c.isprintable())
    return out if len(out) <= _MAX_TEXT else out[: _MAX_TEXT - 1].rstrip() + "…"


def _listed(value: object) -> list[str]:
    items = value if isinstance(value, list) else [value]
    return [t for i in items if isinstance(i, str | int | float) and (t := _short(str(i)))]


def _split(card: str) -> tuple[dict, str]:
    """The YAML header of a model card, and the text below it."""
    match = re.match(r"\ufeff?---\r?\n(.*?)\r?\n---\s*(?:\r?\n|$)", card[:200_000], re.S)
    if not match:
        return {}, card
    try:
        data = load_yaml(match[1])
    except (yaml.YAMLError, RecursionError, ValueError):
        data = None
    return (data if isinstance(data, dict) else {}), card[match.end() :]


def _sections(text: str) -> dict[str, str]:
    """Element -> first paragraph of the section whose heading names it."""
    found: dict[str, str] = {}
    pieces = re.split(r"(?m)^#{1,6}[ \t]+(.+)$", re.sub(r"(?s)```.*?(?:```|\Z)", "", text))
    for heading, body in zip(pieces[1::2], pieces[2::2], strict=True):
        title = clean(heading).lower().strip(" :.")
        name = next((n for n, words in _SECTIONS if words.search(title)), None)
        value = clean(body[:4000])
        if name and name not in found and len(value) > 2 and "more information needed" not in (
            value.lower()
        ):
            found[name] = value
    return found


def _metrics(header: dict) -> list[str]:
    """``accuracy 0.91 on glue`` for each result in the card's ``model-index``."""
    out: list[str] = []
    index = header.get("model-index")
    for model in index if isinstance(index, list) else []:
        results = model.get("results") if isinstance(model, dict) else None
        for result in results if isinstance(results, list) else []:
            if not isinstance(result, dict):
                continue
            data = result.get("dataset")
            where = clean(data.get("name", "")) if isinstance(data, dict) else ""
            metrics = result.get("metrics")
            for metric in metrics if isinstance(metrics, list) else []:
                if isinstance(metric, dict) and isinstance(metric.get("value"), int | float | str):
                    value = metric["value"]
                    shown = f"{value:.4g}" if isinstance(value, float) else clean(value)
                    name = clean(metric.get("name") or metric.get("type") or "metric")
                    out.append(f"{name} {shown}" + (f" on {where}" if where else ""))
    return out


def card_facts(card: str) -> dict[str, str]:
    """What a model card says, by element."""
    header, text = _split(card)
    facts = _sections(text)
    if developer := _DEVELOPER.search(text):
        facts["model_developer"] = clean(developer[1])
    if names := _listed(header.get("author") or header.get("model_creator") or []):
        facts["model_developer"] = names[0]
    if licence := _listed(header.get("license_name") or header.get("license") or []):
        facts["model_licensing_information"] = ", ".join(licence)
    if task := _listed(header.get("pipeline_tag") or []):
        facts["model_type"] = task[0]
    if data := _listed(header.get("datasets") or []):
        facts["data_sets"] = ", ".join(data[:12]) + (f" and {len(data) - 12} more"
                                                     if len(data) > 12 else "")
    if library := _listed(header.get("library_name") or []):
        facts["software_dependencies"] = library[0]
    if base := _listed(header.get("base_model") or []):
        facts["ml_models_and_algorithms"] = f"derived from {', '.join(base[:4])}"
    if metrics := _metrics(header):
        facts["model_performance_metrics"] = clean("; ".join(metrics[:8]))
    carbon = header.get("co2_eq_emissions")
    if isinstance(carbon, dict):
        if isinstance(carbon.get("emissions"), int | float):
            facts["environmental_impact"] = f"{carbon['emissions']} g CO2 equivalent (training)"
        if used := _listed(carbon.get("hardware_used") or []):
            facts["hardware"] = f"trained on {used[0]}"
    elif isinstance(carbon, int | float):
        facts["environmental_impact"] = f"{carbon} g CO2 equivalent (training)"
    return {k: v for k, v in facts.items() if v}


def config_facts(config: object) -> dict[str, str]:
    """What a transformers ``config.json`` says, by element."""
    if not isinstance(config, dict):
        return {}
    facts: dict[str, str] = {}
    classes, family = _listed(config.get("architectures") or []), _listed(
        config.get("model_type") or []
    )
    if classes or family:
        facts["ml_models_and_algorithms"] = ", ".join([*classes[:3], *family])
    for name in classes[:1]:
        task = next((t for end, t in _ARCHITECTURES.items() if name.endswith(end)), None)
        if task:
            facts["model_type"] = task
    if version := _listed(config.get("transformers_version") or []):
        facts["software_dependencies"] = f"transformers {version[0]}"
    return facts


def _merge(into: dict[str, Fact], facts: dict[str, str], source: str) -> None:
    for name, value in facts.items():
        known = into.get(name)
        if known is None:
            into[name] = {"value": value, "source": source}
        elif name == "ml_models_and_algorithms" and value not in known["value"]:
            into[name] = {"value": f"{known['value']}; {value}",
                          "source": f"{known['source']}, {source}"}


def _owner_facts(ctx: DiscoveryContext, elements: frozenset[str]) -> list[tuple[str, dict]]:
    """``[[model]]`` entries of ``muniment.toml``: (name pattern, element -> text)."""
    path = ctx.root / "muniment.toml"
    if not path.is_file():
        return []
    try:
        entries = tomllib.loads(ctx.read_text(path)).get("model", [])
    except (ValueError, RecursionError):
        return []
    out = []
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, dict) and isinstance(entry.get("name"), str):
            facts = {k: ", ".join(_listed(v)) for k, v in entry.items() if k in elements}
            out.append((entry["name"], {k: v for k, v in facts.items() if v}))
    return out


def _local(ctx: DiscoveryContext, component: Component, facts: dict[str, Fact]) -> None:
    """Facts from the folder that holds the weights. The project's own README is not a card."""
    location = PurePosixPath(component.location or "")
    folder = ctx.root / location.parent
    readme = next((p for n in ("README.md", "MODEL_CARD.md", "model_card.md", "modelcard.md")
                   if (p := folder / n) in ctx.files), None)
    if readme is not None:
        card = ctx.read_text(readme)
        named = "readme" not in readme.name.lower()
        if named or location.parent != PurePosixPath(".") or _is_card(card):
            _merge(facts, card_facts(card), ctx.rel(readme))
    config = folder / "config.json"
    if config in ctx.files:
        try:
            data = json.loads(ctx.read_text(config))
        except (ValueError, RecursionError):
            data = None
        _merge(facts, config_facts(data), ctx.rel(config))
    names = {location.name + end for end in _SIGNATURES} | {"model.sig"}
    for path in ctx.files:
        if path.parent == folder and path.name in names:
            _merge(facts, {"attestations": f"signature file {path.name}, not verified"},
                   ctx.rel(path))


def _is_card(text: str) -> bool:
    header, _ = _split(text)
    return bool({"pipeline_tag", "library_name", "base_model", "model-index"} & set(header))


def _hub(online: Online, component: Component, facts: dict[str, Fact]) -> None:
    repo = str(component.metadata.get("hf_repo") or "")
    if not repo:
        return
    record, card = online.model(repo, component.provenance.version)
    if not record:
        return
    source = f"huggingface.co/{repo}"
    _merge(facts, card_facts(card), source)
    known = config_facts(record.get("config"))
    if task := _listed(record.get("pipeline_tag") or []):
        known["model_type"] = task[0]
    if author := _listed(record.get("author") or []):
        known["model_developer"] = author[0]
    if library := _listed(record.get("library_name") or []):
        known["software_dependencies"] = library[0]
    _merge(facts, known, source)
    commit = clean(record.get("sha", ""))[:12]
    if commit and not component.provenance.version:
        _merge(facts, {"model_version": f"not pinned; the newest is {commit}"}, source)


def resolve(
    bom: AIBOM, ctx: DiscoveryContext, elements: frozenset[str], online: Online | None = None
) -> None:
    """Attach the known facts to every model, as ``metadata["facts"]``."""
    owner = _owner_facts(ctx, elements)
    for component in bom.by_type(ComponentType.MODEL):
        facts: dict[str, Fact] = {}
        for pattern, known in owner:
            if fnmatch(component.name, pattern) or fnmatch(component.location or "", pattern):
                _merge(facts, known, "muniment.toml")
        if component.metadata.get("local_weight_file"):
            _local(ctx, component, facts)
        elif online is not None:
            _hub(online, component, facts)
        task = facts.get("model_type")
        if task and task["value"] in _TASKS:
            given, returned = _TASKS[task["value"]]
            _merge(facts, {"input": given, "output": returned}, "from the model type")
        if facts:
            component.metadata[FACTS] = facts
        licence = facts.get("model_licensing_information")
        if licence and component.license.id is None:
            component.license.id, component.license.risk = classify(licence["value"])
