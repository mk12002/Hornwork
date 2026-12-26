"""The CERT-In profile, the facts about models behind it, and the online lookups."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from muniment.bom.cyclonedx import to_cyclonedx
from muniment.bom.model import AIBOM, ComponentType
from muniment.cli import app
from muniment.govern.certin import ELEMENTS, assess, render_markdown
from muniment.resolve import vulns
from muniment.resolve.modelcard import card_facts, clean, config_facts
from muniment.resolve.online import Online
from muniment.rules import RuleEngine, load_rules
from muniment.scanner import MunimentScanner

CARD = """---
license: apache-2.0
pipeline_tag: text-classification
datasets: [org/reviews_v2, glue]
base_model: org/base
library_name: transformers
co2_eq_emissions: {emissions: 12.5, hardware_used: 1 x A100}
model-index:
- name: m
  results:
  - task: {type: text-classification}
    dataset: {name: glue, type: glue}
    metrics: [{type: accuracy, value: 0.910550}]
---
# Reviews

- **Developed by:** Example Labs

## Uses
> Sorting [customer](http://x) reviews.
### Misuse and Out-of-scope Use
Not for hiring decisions.
## Training Data
Public reviews from 2020.
## Security
[More Information Needed]
"""
CONFIG = {"architectures": ["BertForSequenceClassification"], "model_type": "bert"}


@pytest.fixture
def project(tmp_path: Path) -> Path:
    folder = tmp_path / "model"
    folder.mkdir()
    (folder / "README.md").write_text(CARD, encoding="utf-8")
    (folder / "config.json").write_text(json.dumps(CONFIG), encoding="utf-8")
    (folder / "model.safetensors").write_bytes(b"\x02\0\0\0\0\0\0\0{}")
    (folder / "model.safetensors.sig").write_text("x")
    (tmp_path / "requirements.txt").write_text("transformers==4.57.0\n")
    return tmp_path


def scan(root: Path, **how):
    return MunimentScanner(RuleEngine(load_rules()), **how).scan(str(root))


def values(result, model: int = 0) -> dict[str, str | None]:
    return {e["key"]: e["value"] for e in assess(result)[model]["elements"]}


def test_the_guideline_has_nineteen_elements() -> None:
    assert len(ELEMENTS) == 19


def test_card_config_and_signature_next_to_the_weights(project: Path) -> None:
    known = values(scan(project))
    assert known["model_type"] == "text-classification"
    assert (known["input"], known["output"]) == ("text", "label with a score")
    assert known["model_developer"] == "Example Labs"
    assert known["model_licensing_information"] == "apache-2.0"
    assert known["data_sets"] == "org/reviews_v2, glue"
    assert known["data_source"] == "Public reviews from 2020."
    assert known["model_performance_metrics"] == "accuracy 0.9105 on glue"
    assert known["intended_usage"] == "Sorting customer reviews."
    assert known["out_of_scope_usage"] == "Not for hiring decisions."
    assert known["environmental_impact"] == "12.5 g CO2 equivalent (training)"
    assert "derived from org/base" in known["ml_models_and_algorithms"]
    assert "BertForSequenceClassification" in known["ml_models_and_algorithms"]
    assert "not verified" in known["attestations"]
    assert known["software_dependencies"] == "transformers 4.57.0"
    # An unfilled template and an offline lookup are not answers.
    assert known["security_requirements"] is None
    assert known["vulnerabilities"] is None


def test_the_owner_has_the_last_word(project: Path) -> None:
    (project / "muniment.toml").write_text(
        '[[model]]\nname = "model/*"\nhardware = "2 CPU cores"\nmodel_type = "ranking"\n'
        'security_requirements = ["TLS", "SSO"]\nnonsense = "x"\n[[model]]\nhardware = "no name"\n'
    )
    known = values(scan(project))
    assert (known["hardware"], known["model_type"]) == ("2 CPU cores", "ranking")
    assert known["security_requirements"] == "TLS, SSO"
    assert "nonsense" not in known
    (project / "muniment.toml").write_text("[[model")
    assert values(scan(project))["model_type"] == "text-classification"


def test_the_readme_of_the_project_is_not_a_model_card(tmp_path: Path) -> None:
    (tmp_path / "m.gguf").write_bytes(b"GGUF")
    (tmp_path / "README.md").write_text("# App\n## Uses\nA web shop.\n")
    assert values(scan(tmp_path))["intended_usage"] is None
    (tmp_path / "README.md").write_text(CARD)
    assert values(scan(tmp_path))["intended_usage"] == "Sorting customer reviews."


def test_a_downloaded_model_does_not_get_the_license_of_the_project(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("MIT License")
    sha = "a" * 40
    (tmp_path / "a.py").write_text(
        "AutoModel.from_pretrained('org/one', trust_remote_code=False,\n"
        f"    revision='{sha}')\nAutoModel.from_pretrained('bert-base-uncased')\n"
        "AutoModel.from_pretrained('output')\n"
        "call(model='gpt-4o')\ncall({'model': 'claude-3-haiku-20240307'})\n"
    )
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_a.py").write_text("call(model='gpt-3.5-turbo')\n")
    bom = AIBOM.model_validate(scan(tmp_path).meta["aibom"])
    models = {c.name: c for c in bom.by_type(ComponentType.MODEL)}
    assert set(models) == {"org/one", "bert-base-uncased", "gpt-4o", "claude-3-haiku-20240307"}
    assert all(c.license.id is None for c in models.values())
    pinned = models["org/one"].provenance
    assert (pinned.version, pinned.pinned) == (sha, True)
    assert not models["gpt-4o"].provenance.pinned
    assert models["claude-3-haiku-20240307"].provenance.pinned
    assert models["gpt-4o"].provenance.author == "OpenAI"


def test_hostile_cards() -> None:
    assert card_facts("---\n: [\n---\n# x") == {}
    assert card_facts("---\n- a\n---\n") == {}
    odd = "---\nmodel-index: [1, {results: [2, {metrics: [3], dataset: 4}]}]\n---\n"
    assert card_facts(odd) == {}
    assert config_facts([1]) == {} and config_facts({"architectures": 3})
    assert "\x1b" not in clean("a\x1b[31m") and len(clean("a " * 5000)) == 300
    card_facts("# uses\n" + "[" * 100_000)
    card_facts("developed by" + "*" * 100_000)


def test_report_and_json(project: Path) -> None:
    (project / "model" / "README.md").write_text("## Uses\na | b <script>x</script>\n")
    result = scan(project)
    text = render_markdown(result)
    assert "not a certificate of compliance" in text and "<script>" not in text
    assert "- **Hardware**: Only you know." in text
    run = CliRunner().invoke(app, ["scan", str(project), "--profile", "cert-in", "-f", "json"])
    assert len(json.loads(run.stdout)["models"][0]["elements"]) == 19
    assert CliRunner().invoke(app, ["scan", str(project), "--profile", "x"]).exit_code == 2


def test_no_model(tmp_path: Path) -> None:
    assert "No model was found" in render_markdown(scan(tmp_path))


def test_cyclonedx_model_card(project: Path) -> None:
    bom = AIBOM.model_validate(scan(project).meta["aibom"])
    entry = next(c for c in to_cyclonedx(bom)["components"] if "modelCard" in c)
    card = entry["modelCard"]
    assert card["modelParameters"]["task"] == "text-classification"
    assert [d["name"] for d in card["modelParameters"]["datasets"]] == ["org/reviews_v2", "glue"]
    assert card["considerations"] == {"useCases": ["Sorting customer reviews."]}
    assert "hornwork:model:hardware" in {p["name"] for p in card["properties"]}


class Fake(Online):
    """The four services, answering from memory."""

    def __init__(self, records=None, down: bool = False) -> None:
        super().__init__()
        self.records, self.down = records or {}, down
        self.asked: list[str] = []

    def _json(self, url: str, **how) -> dict:
        self.asked.append(url)
        if self.down:
            self._problem("no network")
            return {}
        if url.endswith("/querybatch"):
            size = len(how["body"]["queries"])
            return {"results": [{"vulns": [{"id": i} for i in self.records]}, *[{}] * (size - 1)]}
        if "/vulns/" in url:
            return self.records[url.rsplit("/", 1)[1]]
        if url.startswith("https://www.cisa.gov/"):
            return {"vulnerabilities": [{"cveID": "CVE-2020-0001", "dateAdded": "2026-01-02"}]}
        if url.startswith("https://api.first.org/"):
            return {"data": [{"cve": "CVE-2020-0001", "epss": "0.5"}, {"cve": "x"}]}
        return {"sha": "b" * 40, "pipeline_tag": "text-generation", "author": "org"}

    def _fetch(self, url: str, **how):
        return type("Response", (), {"text": CARD})()


RECORDS = {
    "PYSEC-1": {"id": "PYSEC-1", "aliases": ["CVE-2020-0001", "GHSA-aaaa"]},
    "GHSA-aaaa": {"id": "GHSA-aaaa", "aliases": ["CVE-2020-0001"], "summary": "Bad.",
                  "database_specific": {"severity": "LOW"}},
    "GHSA-bbbb": {"id": "GHSA-bbbb", "database_specific": {"severity": "CRITICAL"}},
}


def _dependency(tmp_path: Path) -> AIBOM:
    (tmp_path / "requirements.txt").write_text("thing==1.0\n")
    return AIBOM.model_validate(scan(tmp_path).meta["aibom"])


def test_severity_kev_and_epss(tmp_path: Path) -> None:
    ((first, second),) = vulns.resolve(_dependency(tmp_path), False, Fake(RECORDS)).values()
    assert (first.id, first.severity.value, first.exploited) == ("GHSA-aaaa", "high", "2026-01-02")
    assert "exploited in the wild since 2026-01-02" in first.text and "EPSS: 50%" in first.text
    assert (second.id, second.severity.value, second.cve) == ("GHSA-bbbb", "critical", None)


def test_no_answer_is_not_no_problem(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "requirements.txt").write_text("thing==1.0\n")
    (tmp_path / "m.gguf").write_bytes(b"GGUF")
    monkeypatch.setattr("muniment.scanner.Online", lambda: Fake(down=True))
    result = scan(tmp_path, offline=False)
    assert "no network" in result.coverage_note()
    assert values(result)["vulnerabilities"] is None
    monkeypatch.setattr("muniment.scanner.Online", Fake)
    assert values(scan(tmp_path, offline=False))["vulnerabilities"].startswith("none known")


def test_facts_from_the_hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "a.py").write_text("AutoModel.from_pretrained('org/one')\n")
    fake = Fake()
    monkeypatch.setattr("muniment.scanner.Online", lambda: fake)
    result = scan(tmp_path, offline=False)
    known = values(result)
    assert known["intended_usage"] == "Sorting customer reviews."
    assert known["model_licensing_information"] == "apache-2.0"
    assert known["model_version"] is None  # the code does not pin one
    assert "the newest is bbbbbbbbbbbb" in render_markdown(result)


def test_offline_asks_nobody(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse() -> Online:
        raise AssertionError("offline must not create a client")

    monkeypatch.setattr("muniment.scanner.Online", refuse)
    scan(project)


@pytest.mark.parametrize("name", ["../../etc", "a/b/c", "http://x/y", "a b/c", "-a/b", ""])
def test_strange_model_names_are_not_requested(name: str) -> None:
    fake = Fake()
    assert fake.model(name, None) == ({}, "")
    assert fake.asked == []


def test_a_failed_lookup_is_partial(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "requirements.txt").write_text("thing==1.0\n")
    monkeypatch.setattr("muniment.scanner.Online", lambda: Fake(down=True))
    assert scan(tmp_path, offline=False).coverage == "partial"
