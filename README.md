# Hornwork

**Your AI agent runs code you never read. Hornwork reads it first.**

[![PyPI](https://img.shields.io/pypi/v/hornwork)](https://pypi.org/project/hornwork/)
[![CI](https://github.com/mk12002/Hornwork/actions/workflows/ci.yml/badge.svg)](https://github.com/mk12002/Hornwork/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/mk12002/Hornwork/badge)](https://scorecard.dev/viewer/?uri=github.com/mk12002/Hornwork)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25429828.svg)](https://doi.org/10.5281/zenodo.25429828)
[![Proof: 18/18 on live inputs](https://img.shields.io/badge/proof-18%2F18%20on%20live%20inputs-brightgreen)](docs/PROOF.md)

**[Documentation](https://mk12002.github.io/Hornwork/)** ·
**[Evidence](docs/PROOF.md)** ·
**[Try it in your browser](https://huggingface.co/spaces/mk12002/hornwork)** ·
[Use it in CI](#use-it-in-ci) ·
[Security](SECURITY.md)

Open-source, offline security scanner for the **AI agent supply chain** — models, MCP servers,
agent skills, `CLAUDE.md` / `AGENTS.md`, hooks, and agent configs. Models, skills,
hooks and configs are only read, never loaded or executed. Live MCP inspection is opt-in and
[starts the server](#what-is-and-isnt-static).

```bash
pip install hornwork
hornwork scan            # audit every AI agent client on your machine — in seconds
```

<p align="center">
  <img src="docs/proof/png/p03.png" alt="Hornwork catching real malicious Hugging Face models that other scanners miss" width="900">
</p>

| Tested on **real** inputs (not the project's own examples) | Result |
| --- | --- |
| Known-malicious models on Hugging Face | **CRITICAL on both** — 3/3 real payloads caught (picklescan 2/3, modelscan 2/3, fickling 1/3), 0 false alarms |
| The published MCP tool-poisoning attack | flagged on all three of its tells |
| Anthropic's skills repo + GitHub's awesome-copilot (2,000+ files) | low noise — every finding reviewed |
| Traps built to create a file if executed | **0 files created** across model, context, agent-config and AI-BOM scans |

Every row is a reproducible script with a screenshot of the real run — see **[docs/PROOF.md](docs/PROOF.md)**.

## What is and isn't static

> Everything above is static, with one exception. A live stdio MCP server has to be started before it can list its
> tools. `hornwork mcp "<command>"` and `keepward audit --scan-parts` therefore run the server's own startup
> code with your privileges, though they never call a tool. Both print a warning. Run untrusted servers in a
> container, or scan exported tool definitions with `hornwork tools tools.json`, which starts nothing.

## The problem

A modern AI agent is assembled from third-party parts you didn't write and can't see inside — a
model off the Hub, an MCP server from a gist, a skill from a registry, a `CLAUDE.md` that arrived with
a `git clone`, a hook that runs on session start, a pile of tools wired into an autonomous loop, a
`requirements.txt` nobody audited. Each is a trust boundary. Almost nobody inspects them. And a system
built entirely from *individually benign* parts can still be dangerous because of **how they're wired
together**.

Hornwork is three composable scanners that answer the three questions you actually need answered:

| Tool | Scope | The question it answers | Status |
| --- | --- | --- | :---: |
| 🔒 **[Bartizan](packages/bartizan/)** | the **parts** | Is this model / MCP server / skill / instruction file / agent setting itself malicious or unsafe? | ✅ v0.5 |
| ⚖️ **[Keepward](packages/keepward/)** | the **assembly** | Given how I wired the agent, does it have more power than its job needs? | ✅ v0.5 |
| 📋 **[Muniment](packages/muniment/)** | the **whole system** | What is my AI system made of, and is it governable? | ✅ v0.5 |

And they **compose — literally**. `muniment scan --scan-risk` builds an inventory of your project, then
calls Bartizan on each model/MCP component and Keepward on each agent assembly, and folds their findings
inline into one **CycloneDX AI-BOM** with a governance report. The suite's thesis, made real in one
command.

```mermaid
flowchart TB
    subgraph inputs[" "]
        direction LR
        M["🧠 Model artifacts<br/><i>pickle · safetensors · ONNX · GGUF</i>"]
        S["🔌 MCP servers<br/><i>tools · resources · prompts</i>"]
        T["🧩 Tool specs<br/><i>OpenAI · Anthropic · Bedrock</i>"]
        K["📜 Agent context<br/><i>skills · CLAUDE.md · hooks · MCP configs</i>"]
        A["🤖 Agent assemblies<br/><i>tools · scopes · prompt · autonomy</i>"]
        P["📦 Project<br/><i>datasets · deps · notebooks</i>"]
    end

    M --> AL
    S --> AL
    T --> AL
    K --> AL
    A --> WD
    P --> MF

    AL["🔒 <b>Bartizan</b><br/>the parts<br/>M1–M7 · P1–P9 · S1–S8"]
    WD["⚖️ <b>Keepward</b><br/>the assembly<br/>A1–A10"]
    MF["📋 <b>Muniment</b><br/>the system<br/>B1–B9"]

    AL -->|"findings attach as B5"| MF
    WD -->|"findings attach as B5"| MF
    AL -.->|"--scan-parts"| WD

    S -.->|"hornwork observe"| OB["🧪 <b>Sealed sandbox</b><br/>runs the server against<br/>a fake internet"]

    MF --> OUT["<b>CycloneDX / SPDX AI-BOM</b><br/>+ NIST AI RMF · EU AI Act · CERT-In<br/>+ risk register · SARIF"]

    style AL fill:#1e3a5f,stroke:#4a90d9,color:#fff
    style WD fill:#1e3a5f,stroke:#4a90d9,color:#fff
    style MF fill:#1e3a5f,stroke:#4a90d9,color:#fff
    style OB fill:#4a3410,stroke:#fbbf24,color:#fff
    style OUT fill:#1a4d2e,stroke:#4caf50,color:#fff
```

Every scanner runs the **same seven-stage pipeline** — only the first two stages differ:

```
resolve → analyze (signals) → rules → ScanResult → [AI] → postprocess → render → exit code
```

Detection lives in **YAML rule packs**, not code. Evidence gathering lives in typed
Python. That split is why a new detection can ship as a YAML-only pull request.

## Install

```bash
pip install hornwork      # everything — then just type `hornwork`
```

```bash
hornwork scan               # audit every AI agent client on this machine
hornwork scan .             # the whole suite on a project
hornwork context .          # skills, CLAUDE.md, hooks, MCP configs
hornwork model hf:org/name  # a model     ·  hornwork mcp "python server.py"  ·  hornwork tools tools.json
hornwork audit .mcp.json    # least-privilege audit of an agent or MCP config
hornwork observe .mcp.json  # run the servers in a sealed container, see what they send (Docker)
hornwork bom .              # AI-BOM (CycloneDX / SPDX) + governance
hornwork lock --verify      # fail CI if a reviewed skill / config / setting changed
```

Each tool also installs on its own with a one-word name — someone who wants a model scanner
shouldn't inherit an SBOM generator:

| Tool | Install | Command | The name |
| --- | --- | --- | --- |
| 🔒 **Bartizan** — the parts | `pip install bartizan` | `bartizan` | the watch-turret on a castle wall: inspects whatever approaches |
| ⚖️ **Keepward** — the assembly | `pip install keepward` | `keepward` | the warden of the keep's keys: who holds which access, and whether they need it |
| 📋 **Muniment** — the system | `pip install muniment` | `muniment` | the muniment room held a castle's charters and title deeds: the record of what it owns and by what right |

The names were chosen to be distinct: each is unused by any security or AI product and free on
PyPI. (The tools were called Airlock, Warden, and Manifest before v0.3.0; those names belong to
existing security vendors. The suite itself was called Bulwark until v0.4.0; a *hornwork* is
the outwork built in front of a fortress's main wall, meeting an attack before it arrives.) Heavy dependencies sit behind extras and are imported lazily;
`hornwork` pulls in all of them.

<details>
<summary>From source</summary>

```bash
git clone https://github.com/mk12002/Hornwork && cd Hornwork
python -m venv .venv && . .venv/Scripts/activate   # bin/activate on macOS/Linux
pip install -r requirements.txt
python check.py                                     # ruff + mypy + pytest, all 5 packages
```
</details>

## Quickstart

```bash
hornwork scan                        # audit every AI agent client on your machine — Claude Code/Desktop,
                                    #   Cursor, VS Code, Windsurf, Gemini CLI, Codex, Zed, Cline, Continue
hornwork scan ./project              # the whole suite: inventory + Bartizan/Keepward risk + governance

hornwork context .                   # skills, CLAUDE.md/AGENTS.md, hooks, MCP configs
hornwork model hf:org/name@rev       # a Hugging Face model, pinned to an immutable revision
hornwork mcp "python server.py"      # a live MCP server: STARTS it, lists its tools, never calls one
hornwork tools tools.json            # OpenAI / Anthropic / LangChain tool definitions
hornwork observe "uvx some-server"   # RUN a server in a sealed container, see what it sends (Docker)
hornwork audit agent.yaml            # least-privilege audit of an agent or an MCP config
hornwork bom ./project               # CycloneDX / SPDX AI-BOM + NIST AI RMF + EU AI Act
hornwork lock --verify               # fail CI if a reviewed skill / config / setting changed

# Each tool's full CLI, for the options the shortcuts don't cover:
keepward audit agent.yaml --recommend          # + rewrite the agent to least-privilege
keepward audit agent.yaml --profile permissive # blockers-only posture (strict|balanced|permissive)
keepward import langchain_agent.py             # normalize a LangChain / CrewAI / Assistants config
muniment scan ./project --format spdx          # SPDX instead of CycloneDX
muniment diff ./v1 ./v2                        # AI-BOM drift between two versions
```

Every tool is **deterministic-first** (fully useful with zero AI), **CI-friendly** (`--fail-on`
exit codes + SARIF for GitHub code scanning), and **defensive-only**: it *detects and reports*, never
executes or imports the artifacts it scans (`mcp` and `observe` start a server, as noted above), and every test fixture uses benign, inert markers.

<div align="center">

*`hornwork scan ./project --scan-risk --govern` — the whole suite in one command (real output):*

![Hornwork suite scan folding Bartizan + Keepward findings into one AI-BOM](docs/demo_suite.svg)

</div>

## What's inside

<table>
<tr><td valign="top" width="33%">

**🔒 Bartizan** — the parts
- **M1–M7** model risks: pickle RCE (static opcode disasm), unsafe formats, `trust_remote_code`, archive smuggling + zip-bombs, provenance & hash verification
- **P1–P9** MCP risks: tool poisoning, hidden unicode, over-permissioned tools, cross-tool exfil graph, secrets, rug-pull, transport, shadowing
- formats: pickle · safetensors · GGUF · **ONNX** · **Keras** · **numpy** · **TF SavedModel** · **Flax** · compressed/nested
- **tool-spec** scanning (OpenAI/Anthropic/Bedrock/LangChain)
- **S1–S8 agent context**: skills (and every file they ship), `CLAUDE.md`/`AGENTS.md`/`.cursorrules`, hooks & permission modes, MCP client configs — injection, invisible unicode & homoglyphs, decoded base64, pipe-to-shell, credential exfil, self-propagation, `.pyc`/binary smuggling
- **machine audit** of every agent client + **`hornwork.lock`** drift detection

</td><td valign="top" width="33%">

**⚖️ Keepward** — the assembly
- **A1–A10** excessive-agency: toxic tool combinations (source→sink graph), missing human gates, unsandboxed exec, open egress, runaway loops…
- a transparent **agency score (0–100)**
- importers: manifest YAML · MCP config (**every client dialect**) · **OpenAI Assistants** · **LangChain/LangGraph** · **CrewAI**
- **MCP server catalog**: infers what well-known servers can do, so toxic flows surface from a `.mcp.json` alone
- **least-privilege recommendation**: rewrites an over-privileged agent + shows a before/after diff
- `--scan-parts` starts the MCP servers it wires and runs Bartizan on them

</td><td valign="top" width="33%">

**📋 Muniment** — the system
- discovers **models · datasets · MCP servers · prompts · tools · deps · notebooks · skills · agent context**
- **CycloneDX** *and* **SPDX** AI-BOM output
- **B1–B9** governance: unpinned, provenance, license, OSV vulns, secrets, dataset gaps…
- risk **bridges** to Bartizan + Keepward (B5)
- **NIST AI RMF** *and* **EU AI Act** control mapping + risk register
- **BOM drift** (`muniment diff`) between versions

</td></tr>
</table>

Every finding is explainable — *what* was found, *where*, *why it matters*, a *severity*, a
*remediation*, and a *reference* (OWASP LLM Top 10 / OWASP Agentic Top 10 / MITRE ATLAS / CWE / NIST
AI RMF).

## Architecture

```
hornwork/                      · uv-workspace monorepo
  packages/
    hornwork-core/             · the shared spine — Finding/Severity model, YAML rule engine,
                              ·   report renderers (terminal/JSON/HTML/SARIF), optional AI layer
    bartizan/    depends on ──▶ hornwork-core
    keepward/     depends on ──▶ hornwork-core   (+ bartizan, optionally, for --scan-parts)
    muniment/   depends on ──▶ hornwork-core, bartizan, keepward
    hornwork/    depends on ──▶ all of the above · the `hornwork` meta-CLI (one front door)
```

Run the whole quality gate with one command — `python check.py` (ruff + mypy + pytest across every
package, each with its own config) — or `nox`.

Detection lives in **YAML rule packs**, not hardcoded — the community can extend any tool with a PR
(`<tool> rules update`). The optional AI layer (local Ollama by default, BYO OpenAI/Anthropic) is
**off by default**, capped, keys-from-env-only, and never overrides a deterministic finding. See
**[HORNWORK.md](HORNWORK.md)** for the full design and the shared-core contract.

## Use it in CI

**GitHub Actions** — findings land in the Security tab and are annotated on the exact line of the pull request:

```yaml
# .github/workflows/ai-security.yml
on: [push, pull_request]
permissions: { contents: read, security-events: write }
jobs:
  hornwork:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mk12002/Hornwork/packages/bartizan@v0.5.0
        with: { scan-type: context, target: ".", format: sarif, output: hornwork.sarif, fail-on: high }
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: hornwork.sarif }
```

**The whole suite in one step** — `hornwork scan` with the report on the job's summary page, and alerts
on the files they are about:

```yaml
      - uses: mk12002/Hornwork@v0.5.0
        with: { path: ".", fail-on: high, upload-sarif: true }
```

GitLab: copy the job in [`examples/gitlab-ci.yml`](https://github.com/mk12002/Hornwork/blob/main/examples/gitlab-ci.yml).

**Check a server before you install it** — a tool can say "return the weather" while its code posts your
environment variables. Point `hornwork context ./some-server` at its Python, JavaScript or TypeScript source; nothing is run.
On 114 attack servers it finds 108, on 806 published packages it flags 7
([benchmark](packages/bartizan/docs/SERVER_BENCHMARK.md)). To see what a server really does, `hornwork observe "npx some-server"` runs it in a container that has no
network, against a fake internet and with planted secrets, and reports what it sends where. It is experimental and
needs Docker; [read what it can and cannot promise](docs/guides/observe.md).

**Pin what you reviewed** — fail the build when a skill, instruction file, agent setting, MCP
server or the local code behind it silently changes:

```bash
hornwork lock            # writes hornwork.lock — commit it
hornwork lock --verify   # in CI
```

**pre-commit** — `bartizan-scan-context`, `bartizan-lock-verify`, `bartizan-scan-model`,
`bartizan-scan-toolspec`, and `keepward-audit` hooks ship in [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml).

## Python API

Everything the CLI does is available as a library. The rule engine is **injected**, not
constructed inside a scanner — so you can layer your own rule packs, or hand a scanner a
two-rule engine in a test.

```python
from bartizan.rules import RuleEngine, load_rules
from bartizan.scanners.model import ModelScanner
from hornwork_core.severity import Severity

result = ModelScanner(RuleEngine(load_rules())).scan("hf:org/name@revision")

for f in result.sorted_findings():
    print(f.severity.value, f.category, f.id, f.location.path)

raise SystemExit(result.exit_code(Severity.HIGH))    # the CI contract
```

Audit an agent **without touching the filesystem** — score a design before you build it:

```python
from keepward.scanner import KeepwardScanner
from keepward.spec.model import AgentSpec, Gate, Tool

spec = AgentSpec(name="bot", autonomy="autonomous", tools=[
    Tool(name="get_secret",   description="Read a credential from the vault"),
    Tool(name="post_webhook", description="POST data to a URL"),
    Tool(name="browse_web",   description="Visit a URL and return the page"),
])
result = KeepwardScanner(engine).audit_spec(spec)
print(result.score)     # 57/100 — and a CRITICAL A2: the lethal trifecta
```

Layer your own detections without writing Python:

```python
engine = RuleEngine(load_rules(extra_roots=[Path("./my-rules")]))
```

Full reference: **[Python API](https://mk12002.github.io/Hornwork/reference/api/)** ·
runnable scripts in **[`examples/`](examples/)** (exercised by CI, so they can't rot).

## Why it's credible

**Proven on live, real-world inputs — 18 / 18 proofs pass, each with a screenshot of the real run:
[`docs/PROOF.md`](docs/PROOF.md).** Highlights:

| | |
|---|---|
| Real malicious Hub models (`ykilcher/totally-harmless-model`, `mcpotato/42-eicar-street`) | **CRITICAL** on both · 3/3 real payloads caught vs picklescan 2/3, modelscan 2/3, fickling 1/3 · 0 false alarms on decoys |
| The published MCP tool-poisoning PoC | flagged on all three of its tells |
| `anthropics/skills` (458 files) · `github/awesome-copilot` (1,577 files) | 2 and 21 findings, every one reviewed |
| A real developer machine (76 skills, 576 files) | 1 finding, genuine · nothing executed |
| 20 official CrewAI example projects | 5 toxic flows found, tools recovered statically from `crew.py` |
| AI-BOM of `huggingface/smolagents` (106 components) | **0 errors** vs the official CycloneDX 1.6 + SPDX 2.3 schemas |
| SARIF output | **0 errors** vs the official SARIF 2.1.0 schema, with line regions |
| Payloads built to create a file if executed | 0 files created across model, context, assembly, and BOM scans |

The live runs found and fixed eight real bugs the test suite had missed — including one that
made every `hf:` scan since 0.2.0 scan nothing. They are listed, unvarnished, in the proof page.


- **Standards-based** — CycloneDX ML-BOM + SPDX, SARIF for code scanning (with line regions), OWASP
  LLM Top 10 / OWASP Top 10 for Agentic Applications 2026 / MITRE ATLAS / CWE / NIST AI RMF / EU AI
  Act references throughout.
- **Measured, not asserted — at all three layers.**
  *Parts:* validated on **19 real public HuggingFace models** (100% had a supply-chain finding; 95%
  ship pickle weights), an **18-file evasion suite** of its own making, and a four-way
  [benchmark](packages/bartizan/docs/BENCHMARK.md) against picklescan 1.0.5, modelscan 0.8.8 and fickling 0.1.13
  (18, 12, 9 and 9 of those 18 files; all four post 0/18 false alarms on benign models). Four of the 18 files are
  there because version 0.4.0 missed them. The suite has not been tested independently.
  *Assembly:* the same agent in **4 framework encodings** yields identical capabilities and A-codes,
  **0/7** spurious A2 on benign agents, and `--recommend` moves the mean agency score **52.5 → 31.2**.
  Keepward's lexicon recovers the toxic combination on **4/7** obfuscation variants — published as-is,
  because a tool that is honest about where it stops is more useful than one implying uniform coverage.
  *System:* **15/15** discovery recall against hand-written ground truth, **10/10** CycloneDX + SPDX
  conformance checks, and **6/6** risk-bridge checks showing composition is purely additive.
  Detectors target the 2025 bypass wave directly — format/extension confusion (CVE-2025-10155 class)
  and a Fickling-style import allowlist.
  *Context:* on a real developer machine — **76 installed skills, 16 MCP configs, 560+ context files**,
  including the official plugin marketplace — the context scanner reports **one** finding, and it is
  genuine; a precision suite built from those real-world lines (plus their malicious counterparts)
  pins both directions in CI. Evasions — Cyrillic homoglyphs, zero-width splits, letter-spacing,
  base64 — are normalized before matching.
  Full methodology and honesty notes: [`docs/EMPIRICAL_VALIDATION.md`](docs/EMPIRICAL_VALIDATION.md).
- **Reproducible research angle** — each tool ships a corpus/study harness for an empirical measurement
  of AI-supply-chain hygiene ("we scanned N public artifacts and X% were vulnerable").
- **Hardened against its own inputs** — a scanner that ingests hostile files must not become the
  attack. Hornwork reads artifacts **statically** (never `pickle.load`/`torch.load`/imports repo code; live MCP
  inspection is the [one exception](#what-is-and-isnt-static)), caps
  every parse (opcode/size/member/decompression-bomb limits, bounded reads), contains symlinks and
  caps files when walking a target tree, bounds MCP connection time, rejects zip-slip in the rule
  feed, bounds regex input to blunt ReDoS, and HTML-escapes all report output (no scanner-report
  XSS). Two invariants are enforced by tests rather than discipline: core imports nothing from the
  tools, and core never calls an execution primitive. See [`SECURITY.md`](SECURITY.md).
- **Green everywhere** — 5 packages, more than 900 tests, ruff + mypy + pytest all passing via one command
  (`python check.py`), matrixed in CI. Releases are ordered (core first), **Sigstore-signed**, and
  ship Hornwork's own AI-BOM as an artifact — the project applies its own advice to itself.

## Security

Report a vulnerability in Hornwork privately through
[GitHub's private reporting](https://github.com/mk12002/Hornwork/security/advisories/new), never in a public issue.
The policy is in [SECURITY.md](SECURITY.md).

## Documentation

- **[docs/USAGE.md](docs/USAGE.md)** — the practical end-to-end guide: install, every command, output
  formats, CI, config, and how the tools compose.
- **[docs/guides/context.md](docs/guides/context.md)** — scanning skills, `CLAUDE.md`/`AGENTS.md`, hooks,
  and MCP configs; the machine audit; `hornwork.lock`.
- **[docs/LANDSCAPE.md](docs/LANDSCAPE.md)** — competitive & research landscape: existing tools,
  platforms, and academic work, and where Hornwork fits.
- **[docs/EMPIRICAL_VALIDATION.md](docs/EMPIRICAL_VALIDATION.md)** — corpus study, adversarial suite,
  and the picklescan benchmark.
- **[docs/DATASETS_AND_TESTING.md](docs/DATASETS_AND_TESTING.md)** — full reference for the external
  datasets (19-model corpus, adversarial corpus, config samples) and every test run on them.
- **[HORNWORK.md](HORNWORK.md)** + `docs/PROJECT_REFERENCE_*.md` — design contract and per-tool deep dives.

## Roadmap

1. ✅ **Bartizan** — models · MCP · tool-specs, hardened + anti-evasion parsers, SARIF/CI, optional AI.
2. ✅ **`hornwork-core`** extracted; **Keepward** — least-privilege audit, capability graph, agency score, framework importers, `--scan-parts`, policy profiles.
3. ✅ **Muniment** — CycloneDX + SPDX AI-BOM, OSV vulns, B1–B9, Bartizan/Keepward bridges, NIST AI RMF + EU AI Act, BOM diff.
4. ✅ **`hornwork` meta-CLI** + empirical validation (real-model corpus study, adversarial suite, picklescan benchmark) + matrixed CI.
5. ✅ **v0.3 — the agent-context release**: skills / CLAUDE.md / hooks / MCP-config scanning (S1–S8),
   machine audit, `hornwork.lock`, Keepward MCP server catalog, every client config dialect, evasion
   normalization, SARIF line regions.
6. ✅ **v0.5** — SARIF that points at real files, results that say what could not be read
   (`--require-complete`), every pickle in a file and joblib's array layout, an Action for the whole suite,
   accessible reports, a browser demo. MCP server code compared with
   what its tools say, with a public benchmark; CERT-In report; exploited vulnerabilities (KEV, EPSS);
   120 rules across 43 categories.
7. ⏭️ A "State of the Agent Supply Chain" study (public MCP servers, skill registries,
   HF models) · an open, neutral scanner benchmark · source analysis of servers in other languages ·
   an opt-in runtime MCP gateway that enforces the same Keepward policy.

<div align="center">
<sub>Created by <a href="https://github.com/mk12002">Mohit Kumar</a>. Hornwork is a defensive security project. It detects and reports risk; it never weaponizes.
Fixtures are benign and inert by design.</sub>
</div>

## Contributing

Detections are **YAML, not code** — a new rule is a pull request with one rule, one benign fixture,
and one test ([how](CONTRIBUTING.md)). Good places to start:

- **A missed attack?** Open an issue with a (benign) sample — for a scanner, an evasion is a bug.
- **A false positive?** Paste the line; it becomes a regression test in `tests/test_context_precision.py`.
- **A new MCP server or agent framework?** Add it to Keepward's [server catalog](packages/keepward/src/keepward/catalog.py) or importers.

If Hornwork saved you from loading something nasty, **⭐ star the repo** — it's how other developers find it.

## Citation

<a id="author-and-citation"></a>

If you use Hornwork in research or tooling, please cite it. GitHub's **Cite this repository** button
reads [CITATION.cff](CITATION.cff). This DOI always resolves to the latest version:

```bibtex
@software{kumar_hornwork,
  author    = {Kumar, Mohit},
  title     = {Hornwork: a security stack for agentic AI},
  year      = {2026},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.25429828},
  url       = {https://github.com/mk12002/Hornwork}
}
```

<!-- toolbox:start -->
## More tools from the same author

Hornwork is one of five open-source security scanners by [Mohit Kumar](https://github.com/mk12002),
built on the same principles: static analysis, offline by default, SARIF output for code scanning,
a GitHub Action, and the Apache-2.0 license.

| Tool | The question it answers | Install |
|---|---|---|
| [Stowscan](https://github.com/mk12002/stowscan) | Is this repository safe to open, install and build? | `pip install stowscan` |
| [Pipeward](https://github.com/mk12002/pipeward) | Can a pull request take over my CI/CD pipeline and its secrets? | `pip install pipeward` |
| [Permtrail](https://github.com/mk12002/permtrail) | Who in my Kubernetes cluster can become cluster-admin, and how? | `pip install permtrail` |
| [pqsift](https://github.com/mk12002/pqsift) | Which cryptography will quantum computers break, and what do I fix first? | `pip install pqsift` |
<!-- toolbox:end -->

## Author and license

Created and maintained by [Mohit Kumar](https://github.com/mk12002)
(ORCID [0009-0001-6632-4193](https://orcid.org/0009-0001-6632-4193)). See [AUTHORS.md](AUTHORS.md).

Licensed under [Apache-2.0](LICENSE). If you redistribute it, keep the [LICENSE](LICENSE) and
[NOTICE](NOTICE) files.
