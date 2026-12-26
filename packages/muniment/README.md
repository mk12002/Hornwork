# 📋 Muniment

**AI-BOM generator + governance for AI systems.** The third tool and the **aggregator** of the
[Hornwork](https://github.com/mk12002/Hornwork/blob/main/README.md) suite — *Bartizan scans the parts, Keepward audits the assembly, Muniment
records it all.*

You can't govern what you can't see. Point Muniment at an AI project and — in one command — it
discovers every component (models, datasets, MCP servers, prompts, tools, dependencies, **notebooks**,
**skills**, **agent context files**),
resolves provenance / version / license, queries **OSV** for vulnerable deps, attaches risk by calling
**Bartizan** and **Keepward**, and emits a standards-based **CycloneDX** *or* **SPDX** AI-BOM plus a
governance report mapped to **NIST AI RMF** and the **EU AI Act**.

```bash
muniment scan ./project --format cyclonedx           # standards-based ML-BOM (or --format spdx)
muniment scan ./project --scan-risk --govern         # + Bartizan/Keepward risk inline + governance report
muniment scan ./project --format md --govern         # human governance summary + risk register
muniment scan ./project --profile cert-in            # CERT-In's 19 minimum elements for an AI-BOM: filled or missing
muniment scan ./project --online                     # live OSV, CISA KEV (exploited in the wild) and EPSS
muniment components ./project                          # list discovered components
muniment diff  ./v1 ./v2                               # AI-BOM drift between two versions
```

![Muniment scanning a project — B-code governance findings with Bartizan's model risk folded in via B5](https://raw.githubusercontent.com/mk12002/Hornwork/main/packages/muniment/docs/demo.svg?sanitize=true)

## The whole suite in one command

`muniment scan --scan-risk` is where Hornwork's thesis becomes literal — the inventory *plus* Bartizan's
findings on the parts *plus* Keepward's findings on the assemblies, unified into one artifact:

```
$ muniment scan ./project --scan-risk --govern

  HIGH    B4  Known-vulnerable dependency (GHSA-6757-jp84-gxfx)   pyyaml 5.3.1   # OSV: CVE-2020-14343
  HIGH    B7  Secret/credential referenced in the project        settings.py
  HIGH    M2  Artifact uses pickle-based serialization  ◀── Bartizan, inline on the model component
  MEDIUM  B3  Component has a restrictive license (cc-by-nc-4.0)  model/
  MEDIUM  B1  Component used without a pinned version             transformers
  MEDIUM  B6  Dataset lacks documented governance                data/train.csv
  ...
  → CycloneDX 1.6 written · NIST AI RMF: GOVERN/MAP/MEASURE gaps · EU AI Act: Art.10/13/15 gaps
```

## What it catches (B-codes)

| Code | Governance finding |
| --- | --- |
| **B1** | Undeclared / unpinned component |
| **B2** | Missing provenance |
| **B3** | License risk (restrictive / copyleft / unknown) |
| **B4** | Known-vulnerable dependency (via **OSV**; CRITICAL when CISA lists it as exploited) |
| **B5** ⭐ | High-risk component — **imported from Bartizan / Keepward** and surfaced inline |
| **B6** | Dataset governance gap |
| **B7** | Secret / credential reference exposure |
| **B8** | Unversioned / untracked prompt template |
| **B9** | Control gap (NIST AI RMF *and* EU AI Act mapping, advisory) |

## Discovers everything

Independent, additive discoverers inventory the project — adding a component type never touches the
others:

`models` (weight files + `from_pretrained` refs) · `datasets` (`load_dataset` + data files) ·
`mcp-servers` (every client dialect: `.mcp.json`, `.vscode/mcp.json`, Codex `config.toml`, Zed,
`claude_desktop_config.json`) · `prompts` (templates + inline system prompts) · `tools` (function/tool
specs) · `dependencies` (requirements / pyproject / package.json, AI frameworks flagged) ·
**`notebooks`** (`.ipynb` cells → models, datasets, and `!pip install` packages) · **`agents`**
(agent-manifest / OpenAI-Assistants / CrewAI configs → `agent` components carrying autonomy + wired
tools, so the BOM reflects assemblies, not just parts — aligned with the emerging CycloneDX Agent BOM) ·
**`skills`** (`SKILL.md` bundles → `skill` components with file count and `allowed-tools`) · **agent
context** (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, rule/command dirs → `prompt` components with
`kind="agent-context"`).

Under `--scan-risk`, Bartizan's **context scanner** (S1–S8) runs over the project too, and each finding
attaches to the component that owns it — the skill, the context file, the MCP server, or a synthesized
`agent-config` component for a settings file — with a B5 roll-up for HIGH+ risk.

## Standards-based output

- **CycloneDX 1.6** (`--format cyclonedx`, and `--cyclonedx 1.7` for the current version) — ML/AI component types, purls, hashes, findings as
  properties. Drops into any SBOM tooling.
- **SPDX 2.3** (`--format spdx`) — for pipelines standardized on SPDX.
- **VEX** (`--format vex`) — a CycloneDX VEX document seeded from the detected vulnerable dependencies
  (B4): each becomes a vulnerability entry marked *exploitable*, with the affected component and advisory,
  ready for a reviewer to flip to `not_affected` with a justification.
- **JSON / HTML / SARIF / Markdown** — the full `ScanResult` + AIBOM, a shareable report, code-scanning
  ingestion, or a human governance summary.

## Governance & drift

- `--govern` maps every finding to **NIST AI RMF** (Govern/Map/Measure/Manage) *and* **EU AI Act**
  articles (advisory — transparent and sourced, never a conformity claim), and produces a **risk
  register** (component → risk → severity → action).
- `--profile cert-in` compares the AI-BOM with the 19 minimum elements of
  [CERT-In's guideline](https://www.cert-in.org.in/PDF/TechnicalGuidelines-on-SBOM,QBOM&CBOM,AIBOM_and_HBOM_ver2.0.pdf) (India) and
  says where to get each missing one. What only you know, such as the intended use, goes in `muniment.toml`.
- `muniment diff ./old ./new` shows **AI-BOM drift** — components added, removed, or changed
  (version bumps, re-licensing) — so a review focuses on the delta, not the whole inventory. Exits
  non-zero when anything changed, so you can gate on unexpected drift.

## How it works

**Discoverers** build the AIBOM statically → **resolvers** attach provenance, classify licenses, and
query OSV (with an `--offline` seed for deterministic CI) → a governance analysis emits B-code signals
that **YAML rule packs** turn into findings → with `--scan-risk`, the **bridges** run Bartizan on
model/MCP components and Keepward on assemblies and attach their findings as B5 → with `--govern`, the
control mapping + risk register are produced. Everything reuses `hornwork-core`.

## Validation

Muniment's four claims — complete, conformant, governable, composable — are measured rather than
asserted (`python packages/muniment/scripts/study.py`):

| Study | Result |
| --- | --- |
| Discovery recall vs. hand-written ground truth | **15/15 components (100%)** — incl. models and datasets recovered from notebook cells |
| CycloneDX + SPDX conformance | **10/10** required-field and well-formedness checks |
| Governance coverage | NIST AI RMF **3/4** functions exercised · EU AI Act **5/6** articles |
| Risk-bridge fidelity (`--scan-risk`) | **6/6** — purely additive, no findings dropped or double-counted |

The load-bearing caveat: **n = 2 fixture projects, both authored here.** That makes this a regression
guarantee, not an estimate of recall on real repositories. Full methodology, per-component ground
truth, and honesty notes: [`docs/VALIDATION.md`](https://github.com/mk12002/Hornwork/blob/main/packages/muniment/docs/VALIDATION.md).

## Safety

Discoverers **parse statically and never execute** the target project. Fixtures are benign sample
projects; any "secret" is an obvious inert placeholder. See
[`docs/PROJECT_REFERENCE_MUNIMENT.md`](https://github.com/mk12002/Hornwork/blob/main/docs/PROJECT_REFERENCE_MUNIMENT.md).

---

Created and maintained by **[Mohit Kumar](https://github.com/mk12002)** · Apache-2.0 ·
[how to cite](https://github.com/mk12002/Hornwork#author-and-citation)
