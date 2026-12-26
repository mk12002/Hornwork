# Hornwork — the security stack for agentic AI

*Bartizan scans the parts. Keepward audits the assembly. Muniment records it all.*

This document defines how the three tools live together and the contract they share. Each tool also
has its own `CLAUDE.md` (build instructions) and `docs/PROJECT_REFERENCE_*.md` (deep design).

**Status (v0.3):** all three tools ship. `hornwork-core` is extracted and tool-agnostic; Bartizan,
Keepward, and Muniment are all built, tested green, and compose as designed
(`muniment scan --scan-risk` folds Bartizan + Keepward findings into the AI-BOM). v0.3 extends the
*parts* layer to **agent context** — skills, instruction files, agent settings/hooks, and MCP client
configs (Bartizan S1–S8) — adds the **machine audit** (`hornwork scan` with no project), the
**`hornwork.lock`** drift lockfile, and Keepward's **MCP server catalog**. The build plan below is
preserved as the record of *how* the suite was assembled; every step is complete.

---

## The suite

| Tool         | Scope                     | Question it answers                                   |
|--------------|---------------------------|------------------------------------------------------|
| **Bartizan**  | the *parts*               | Is this model / MCP server / skill / instruction file / agent setting itself malicious or unsafe? |
| **Keepward**   | the *assembly*            | Given how I wired the agent, does it have too much power? |
| **Muniment** | the *whole system*        | What is my AI system made of, and is it governable?  |

They compose: **Muniment** builds an inventory and calls **Bartizan** on each model/MCP server and
**Keepward** on each agent assembly, then aggregates everything into one governance artifact.

---

## Why a monorepo (decision)

- All three share a spine: `Finding` / `Severity` / rule engine / report renderers (terminal, JSON,
  HTML, SARIF) / the optional AI provider layer. Build it once, reuse three times.
- Muniment **calls Bartizan and Keepward as libraries** (`--scan-risk`), and Keepward calls Bartizan
  (`--scan-parts`). Trivial in a monorepo, painful across repos. Note the *packaging* dependency is
  deliberately soft: the siblings are declared as optional extras (`muniment[risk]`,
  `keepward[bridge]`) and each bridge catches `ImportError` and degrades, so
  `pip install muniment`
  still yields a working AI-BOM generator with a small footprint.
- One coherent product story beats three scattered demos for portfolio signal.
- Each package still ships its own CLI and is independently installable, so nothing is lost.

## Monorepo layout

```
hornwork/                                  # repo root (uv workspace)
  pyproject.toml                          # workspace declaration
  README.md                               # the suite story + install matrix
  HORNWORK.md                              # this file
  packages/
    hornwork-core/                         # the shared spine (a real, importable package)
      pyproject.toml
      hornwork_core/
        __init__.py
        findings.py                       # Finding, Severity, Location, ScanResult
        taxonomy.py                       # base taxonomy registry (tools extend it)
        rules.py                          # YAML rule-pack loader + matcher
        severity.py                       # scoring / normalization / exit codes
        scanner.py                        # abstract Scanner + orchestration base
        report/                           # terminal, json, html, sarif renderers
        ai/                               # provider protocol, ollama, openai_compat, anthropic, enrich
    bartizan/                              # tool 1 (migrated in — see below)
      pyproject.toml                      # depends on hornwork-core
      bartizan/ ...
    keepward/                               # tool 2
      pyproject.toml                      # depends on hornwork-core
      keepward/ ...
    muniment/                             # tool 3
      pyproject.toml                      # depends on hornwork-core, bartizan, keepward
      muniment/ ...
    hornwork/                              # the meta-CLI (one front door over all three)
      pyproject.toml                      # depends on hornwork-core, bartizan, keepward, muniment
      hornwork/cli.py                      # mounts each tool + `hornwork scan` full-pipeline
  docs/
    PROJECT_REFERENCE_BARTIZAN.md
    PROJECT_REFERENCE_KEEPWARD.md
    PROJECT_REFERENCE_MUNIMENT.md
    EMPIRICAL_VALIDATION.md               # corpus study + adversarial suite + picklescan benchmark
  check.py / noxfile.py                   # one-command quality gate across every package
```

Use **`uv` workspaces** (preferred) or Hatch/`pip -e` path dependencies. Each package declares its own
`project.scripts` entry point: `bartizan`, `keepward`, `muniment`.

```toml
# root pyproject.toml (workspace)
[tool.uv.workspace]
members = ["packages/*"]
```

---

## The shared `hornwork-core` contract

Everything the three tools have in common lives here, and **nothing tool-specific does**. The stable
public surface:

- `hornwork_core.findings`: `Severity`, `Location`, `Finding`, `ScanResult` (pydantic v2 models), plus
  `finding_key()` / `dedupe()` — the **one** definition of finding identity, shared by in-scan
  deduplication, baseline matching, and the SARIF `partialFingerprints` used for cross-run alert
  identity. Changing that tuple invalidates every baseline *and* resurrects every dismissed code-
  scanning alert, so it lives in exactly one place.
- `hornwork_core.taxonomy`: a `register_categories()` API so each tool adds its own codes
  (Bartizan: `M*`/`P*`; Keepward: `A*`; Muniment: `B*`) to a shared registry with titles/refs.
- `hornwork_core.rules`: the YAML rule schema, loader, `lint`, and a matcher over analyzer signals.
- `hornwork_core.report`: `render(result, fmt)` for `terminal | json | html | sarif`.
- `hornwork_core.severity`: `worst()`, `exit_code(threshold)`.
- `hornwork_core.ai`: `AIProvider` protocol + `ollama` (default, free/local), `openai_compat`
  (OpenAI/OpenRouter/LM Studio/vLLM, BYO key+base_url), `anthropic`; `enrich()` helpers. **Off by
  default**, gated by `enabled AND --ai`, capped by `max_findings_to_enrich`, keys from env only.
- `hornwork_core.scanner`: `Scanner` ABC (`resolve → analyze → rules → ScanResult`) that each tool
  subclasses. Optional `result_score()` / `result_meta()` hooks let a tool attach a headline score
  and structured metadata without bypassing the shared pipeline.
- `hornwork_core.config`: `AIConfig` plus `HornworkSettings`, the settings base every tool extends so
  all three layer configuration identically — **environment over TOML file over defaults**. Env wins
  because it is the operator's channel (CI, containers), while a committed config file may be
  controlled by the repository being scanned and must never weaken a pipeline.
- `hornwork_core.limits`: hostile-input caps, `read_bounded()`, and `walk_files()` — a bounded,
  symlink-contained directory walk shared by every tool that enumerates a target tree.

Design invariants shared by all tools: deterministic-first (fully useful with zero AI); defensive
only (detect/report, never weaponize; fixtures use benign inert markers); explainable findings
(what/where/why/severity/fix/reference); CI-friendly (JSON + SARIF + threshold exit code); detection
in YAML rule packs, not hardcoded.

---

## Migrating Bartizan into the monorepo (done)

Bartizan was built standalone with a `core/` folder; it was promoted to the shared package as follows.
This is complete — recorded here as the extraction contract that future refactors must preserve:

1. Create the workspace root and `packages/` layout above.
2. Move `bartizan/core/*` → `packages/hornwork-core/hornwork_core/*`; rename the import root
   `bartizan.core` → `hornwork_core` across Bartizan.
3. Move Bartizan's model/MCP scanners under `packages/bartizan/bartizan/scanners/`.
4. Bartizan's `M*`/`P*` categories now register into `hornwork_core.taxonomy` via `register_categories`.
5. Add `hornwork-core` as a workspace dependency in `packages/bartizan/pyproject.toml`.
6. Move `docs/PROJECT_REFERENCE.md` → `docs/PROJECT_REFERENCE_BARTIZAN.md`.
7. Run the test suite; Bartizan behavior must be unchanged. This is a pure refactor.

Definition of done for the migration: `bartizan` CLI works exactly as before, all tests pass, and
`hornwork-core` has no imports from `bartizan`, `keepward`, or `muniment` (core depends on nothing in the
suite; tools depend on core).

---

## Build order (all complete)

1. ✅ Migrate Bartizan → monorepo + extract `hornwork-core`.
2. ✅ **Keepward** (reuses core; adds the AgentSpec IR + capability graph, agency score, framework
   importers for manifest/MCP-config/OpenAI-Assistants/LangChain/CrewAI, `--recommend`, `--scan-parts`).
3. ✅ **Muniment** (reuses core; adds discoverers incl. notebooks + CycloneDX **and** SPDX; OSV vuln
   lookup; calls Bartizan + Keepward via risk bridges; NIST AI RMF + EU AI Act mapping; BOM diff).

4. ✅ **`hornwork` meta-CLI** (one front door + `hornwork scan` full pipeline) and **empirical
   validation** — a real-model corpus study, a 13-payload adversarial robustness suite, and a
   head-to-head picklescan benchmark (see `docs/EMPIRICAL_VALIDATION.md`). One-command quality gate
   (`python check.py`) matrixed in CI across all five packages.

5. ✅ **v0.3 — agent context.** Shared `hornwork_core.clients` (where every agent client keeps its
   config, and a parser for every MCP-config dialect) and `hornwork_core.textnorm` (evasion-resistant
   canonicalization); Bartizan's context scanner (S1–S8) + static MCP-config analysis + `bartizan lock`;
   Keepward's MCP server catalog; Muniment skill/context components and the context risk bridge; the
   `hornwork scan` machine audit; `unless:` rule suppressors; SARIF line regions.

6. ✅ **v0.5 — what a server does, not only what it says.** `hornwork_core.servercode` reads the Python, JavaScript and
   TypeScript code behind local MCP servers (used by Bartizan and Keepward). `hornwork observe` runs a server in a sealed container and lives in
   `packages/hornwork/src/hornwork/observe/`: `plan.py` (what to install and run, without secrets), `sandbox.py`
   (containers, fail-closed checks), `probe.py` (tries to escape), `sink.py` (the fake internet; standard library only,
   because it runs inside the container), `session.py` (a bounded MCP client). No scanner depends on it, and no
   scan calls it.

The suite composes end to end. Remaining roadmap items (PyPI publish, a larger cross-tool corpus
study, reading the source of downloaded MCP server packages, an opt-in runtime MCP gateway) are additive and
do not change the core contract.
