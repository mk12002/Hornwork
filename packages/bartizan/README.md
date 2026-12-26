# 🔒 Bartizan

**Static security scanner for the AI agent supply chain** — and the first tool in the
[Hornwork](https://github.com/mk12002/Hornwork/blob/main/README.md) suite (*Bartizan scans the parts*). Audit the untrusted third-party code you
plug into an agentic system — **ML model artifacts**, **MCP servers**, **agent tool-specs**, and
**agent context** (skills, `CLAUDE.md`/`AGENTS.md`, hooks and agent settings, MCP client configs) —
*before* they run.

One engine, one risk taxonomy, one report format, four scan targets. Think `trivy`/`nikto`, but for
the agent-tooling and model-loading layer. It reads pickle opcodes, configs, and tool schemas
**statically** — it never loads a model, invokes a tool, or imports repo code. The exception is
`scan mcp` on a stdio command, which has to [start the server](#safety) to list its tools. CLI-first,
deterministic-first; AI is an optional enrichment layer that is off by default.

**Formats it understands:** pickle (`.bin`/`.pt`/`.ckpt`/`.pkl`/joblib/dill) · safetensors · GGUF ·
ONNX · Keras (`.h5`/`.keras`) · numpy (`.npy`/`.npz` object arrays) · **TensorFlow SavedModel** ·
**Flax msgpack** · PMML · compressed (gzip, zlib, bz2, xz, lzma) and base64-nested pickles, several
pickles in one file, and joblib's arrays inside a pickle.

![Bartizan scanning a poisoned model fixture](https://raw.githubusercontent.com/mk12002/Hornwork/main/packages/bartizan/docs/demo.svg?sanitize=true)

```bash
bartizan scan model    ./path/to/model            # or hf:org/name  (pickle, safetensors, GGUF, ONNX, Keras, npy…)
bartizan scan mcp      "python server.py"         # stdio command (starts it!), or an sse/http URL
bartizan scan toolspec tools.json                 # OpenAI / Anthropic / Bedrock / LangChain tool definitions
bartizan scan context  .                          # skills, CLAUDE.md/AGENTS.md, hooks, MCP configs (static)
bartizan scan local                               # every agent client on this machine
bartizan lock          [--verify]                 # pin the reviewed agent supply chain in hornwork.lock
bartizan study         corpus.txt                 # scan many targets → aggregate stats
bartizan rules list                               # 102 rules; `rules update --from <feed>` to extend
```

## Why

Modern agents are assembled from third-party parts. **Model artifacts** decide *what the agent
knows*; **MCP servers** decide *what the agent can do*. Both are trust boundaries you download and
wire into a system that then acts semi-autonomously — and almost nobody inspects them first. A
*bartizan* is the watch-turret on a castle wall: nothing approaches the agent environment without being
seen, decompressed, and inspected.

## What it catches

| Model artifacts (M) | MCP servers (P) |
| --- | --- |
| **M1** pickle code execution (CRITICAL) | **P1** tool poisoning |
| **M2** unsafe deserialization surface | **P2** injection via tool output |
| **M3** suspicious payload signatures | **P3** hidden / obfuscated content |
| **M4** risky serialization format | **P4** over-permissioned tools |
| **M5** remote/custom code via config | **P5** cross-tool exfiltration |
| **M6** archive smuggling | **P6** secret / credential leakage |
| **M7** provenance & integrity gaps | **P7** rug-pull / TOFU · **P8** transport/auth · **P9** shadowing |

| Agent context (S) — skills, instruction files, agent settings, MCP client configs |
| --- |
| **S1** instruction injection · **S2** hidden content (invisible unicode, homoglyphs, HTML comments, decoded base64) · **S3** dangerous commands (pipe-to-shell, decode-and-exec, reverse shells) · **S4** credential access & exfiltration (incl. markdown-image exfil) · **S5** persistence & context self-propagation · **S6** unsafe agent configuration (repo hooks, permission bypass, unrestricted shell, endpoint overrides) · **S7** inspection–execution gap in skills (`.pyc`, binaries, `.pth`, install hooks) · **S8** skill manifest hygiene |
| MCP launch lines reuse **P4/P6/P7/P8**: filesystem servers rooted at `/`, inline credentials, unpinned `npx -y` packages, plaintext remotes, `--privileged` containers. |

Lines are matched in canonical form (NFKC, invisibles stripped, homoglyphs folded, letter-spacing
collapsed), so evasive spellings of a phrase hit the plain rule. Full guide:
[`docs/guides/context.md`](https://github.com/mk12002/Hornwork/blob/main/docs/guides/context.md).

Every finding states *what* was found, *where*, *why it matters*, a *severity*, a *remediation*, and
a *reference* (OWASP LLM Top 10 / OWASP Agentic Top 10 / MITRE ATLAS / CWE).

## See it in action

Benign, intentionally-vulnerable fixtures ship in-repo, so a fresh clone produces real findings on
the first run — no external downloads required.

**Scanning a poisoned model** (`bartizan scan model fixtures/model/poisoned`):

```
┌──────────────────────────────── Bartizan ─────────────────────────────────┐
│ MODEL scan  fixtures/model/poisoned                                       │
│ worst severity: CRITICAL    findings: 6                                   │
│ 1 critical  2 high  1 medium  2 low                                       │
└───────────────────────────────────────────────────────────────────────────┘
  CRITICAL  M1   Pickle references a shell/exec/eval callable    nt.system @ pytorch_model.bin
  HIGH      M2   Artifact uses pickle-based serialization        pytorch_model.bin
  HIGH      M2   Pickle stream contains a REDUCE/NEWOBJ opcode   pytorch_model.bin
  MEDIUM    M4   Model ships as pickle with no safetensors        pytorch_model.bin
  LOW       M7   Artifact has no model card
  LOW       M7   No published hashes to verify integrity
```

**Scanning a poisoned MCP server** (`bartizan scan mcp "python fixtures/mcp/poisoned_server.py"`):

```
  HIGH   P1   Tool description contains agent-directed override instructions   run_shell
  HIGH   P1   Tool description references sensitive files or credentials       run_shell, read_user_file
  HIGH   P3   Tool metadata contains hidden or obfuscated unicode              summarize
  HIGH   P4   Tool exposes shell / command execution                          run_shell
  HIGH   P5   Reachable sensitive-source → network-sink path across tools     run_shell → upload_to_url
  MEDIUM P4   Tool exposes raw network egress / wildcard scope                upload_to_url, read_user_file
```

The matching clean fixtures (`fixtures/model/clean`, `fixtures/mcp/clean_server.py`) scan with **zero
findings** and exit `0`.

## Install

```bash
pip install "bartizan[model,mcp]"          # from PyPI
pip install -e ../hornwork-core -e ".[dev,model,mcp]"   # from a checkout of this repo
```

## Output & CI

Pick a report format with `--format terminal|json|html|sarif`. The **SARIF** output plugs straight
into GitHub code scanning, and `--fail-on <severity>` exits non-zero when any finding is at or above
a threshold, so Bartizan can gate a build:

```bash
bartizan scan model hf:org/name --format sarif --fail-on high > bartizan.sarif
```

### Noise control for real pipelines

- **Baseline diff** — `--baseline prev.json` reports only findings *absent* from a prior scan, so
  CI gates on **regressions**, not the pre-existing backlog:
  ```bash
  bartizan scan model ./m --format json > baseline.json     # once, reviewed
  bartizan scan model ./m --format json --baseline baseline.json   # exits 0 unless something NEW appears
  ```
- **Waivers** — suppress advisory noise (e.g. the M4/M7 advisories that fire on every pickle) by
  rule-id or path glob in `bartizan.toml` (`suppress_rules` / `suppress_paths`). Suppressed counts are
  still reported for transparency.

### Hardening & anti-evasion

Bartizan ingests hostile artifacts, so it defends itself: archive inspection caps member count and
flags **decompression bombs** (extreme size/ratio), pickle disassembly is **opcode-capped and
streamed** (never loading a multi-GB file into memory), and base64-encoded **nested pickles** are
decoded one level deep to catch staged payloads. All limits are tunable via `BARTIZAN_LIMIT_*`. If a limit
or a damaged file stops the scan, the report says so (`M2-scan-incomplete`) instead of looking clean.

Two detectors target the 2025 scanner-bypass wave head-on:

- **Format/extension confusion (M6)** — Bartizan sniffs magic bytes, so a pickle renamed
  `model.safetensors` to dodge an extension-based classifier (the picklescan **CVE-2025-10155** bypass
  class) is flagged *and* disassembled anyway. Zero false positives on genuine safe-format files.
- **Allowlist mode (`--strict`, M3)** — Fickling-style: instead of only blocking known-bad imports, it
  reports every function or class that ordinary saved models do not refer to, also from trusted modules
  (`builtins.print`, `numpy.load`), catching novel callables a denylist has never seen.

### Proven, not just claimed

Bartizan is validated on real data and against a real competitor — see
[`docs/EMPIRICAL_VALIDATION.md`](https://github.com/mk12002/Hornwork/blob/main/docs/EMPIRICAL_VALIDATION.md):

- **Corpus study** over **19 public HuggingFace models** — 100% had a supply-chain finding, 95% ship
  pickle weights, 89% contain a `REDUCE` opcode. (`python scripts/build_corpus.py` then `bartizan study`.)
- **Adversarial suite** — 18 evasive-but-benign files (protocols 0–5, `STACK_GLOBAL`, gzip/zlib/bz2/xz,
  base64-staged, `.npy`, torch-zip, old PyTorch layout, joblib array, format-spoofed `.safetensors`). Bartizan
  flags **18/18**. They are this project's own; 0.4.0 missed four of them. Locked in
  by `tests/test_adversarial.py`.
- **[Benchmark](https://github.com/mk12002/Hornwork/blob/main/packages/bartizan/docs/BENCHMARK.md)**
  (`scripts/benchmark.py`) — on those files picklescan 1.0.5 flags 12, modelscan 0.8.8 and fickling 0.1.13
  flag 9 (25 December 2026). All four raise **0/18** false code-execution alarms on benign models.

### Corpus study & AI evaluation

`bartizan study corpus.txt` scans a list of targets (one `kind target` per line) and produces a
reproducible aggregate report — prevalence, category/severity histograms, top rules, and the Bartizan
+ rule versions — the engine behind a "we scanned N artifacts and X% had ≥1 finding" write-up. See
[`docs/STUDY_SAMPLE.md`](https://github.com/mk12002/Hornwork/blob/main/packages/bartizan/docs/STUDY_SAMPLE.md) for output over the bundled corpus. The AI semantic
detector has its own labeled eval (`python scripts/eval_ai.py`) reporting precision/recall/F1, so its
value is measured, not assumed.

### GitHub Action

A composite action ships in this repo ([`action.yml`](https://github.com/mk12002/Hornwork/blob/main/packages/bartizan/action.yml)). It installs Bartizan, runs a
scan, writes a report, and gates on the threshold — pair it with `upload-sarif` for code scanning:

```yaml
- uses: mk12002/Hornwork/packages/bartizan@v0.5.0
  with:
    scan-type: model               # or: mcp | toolspec | context
    target: fixtures/model/poisoned # a path, hf:org/name, an MCP command/URL, or "." for context
    format: sarif
    output: bartizan.sarif
    fail-on: high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: bartizan.sarif
```

See [`.github/workflows/bartizan-scan.yml`](https://github.com/mk12002/Hornwork/blob/main/.github/workflows/bartizan-scan.yml) for a complete,
build-gating example. Every input reaches the shell through `env:` and is validated, so the action
cannot become a script-injection path in your workflow.

### Lock the agent supply chain

```bash
bartizan lock               # write hornwork.lock (skills, context files, settings, MCP servers and their code)
bartizan lock --verify      # in CI: P7 findings on any change since it was locked
```

Secret values never enter the lockfile — only env/header *names* — and hashes ignore line endings.

## Extensible by design

Detection logic lives in **YAML rule packs** under [`src/bartizan/rules/`](https://github.com/mk12002/Hornwork/tree/main/packages/bartizan/src/bartizan/rules), not hardcoded.
Contributions are a first-class feature — add a rule pack, ship a benign fixture and a test, open a
PR. The full rule format, signal catalog, and predicate reference are in
[`CONTRIBUTING.md`](https://github.com/mk12002/Hornwork/blob/main/packages/bartizan/CONTRIBUTING.md).

## AI enrichment (optional, off by default)

Bartizan is fully useful with **zero AI configured** — every core finding is deterministic. The
optional AI layer only *enriches*: it adds a semantic second opinion (triage), can raise recall on
tool-poisoning descriptions the rules miss, and writes a short executive summary. It never replaces,
downgrades, or gates on a deterministic finding — AI output is tagged `source="ai"` / `ai_assessment`
and rendered as clearly-marked advisory content.

Two switches are required: `[ai].enabled = true` in config **and** the `--ai` flag. The default
provider is a **local Ollama** server (no key, no egress, no token cost); OpenAI-compatible and
Anthropic providers are also supported. API keys are read only from `BARTIZAN_AI_API_KEY`, never from
disk. See [`bartizan.toml.example`](https://github.com/mk12002/Hornwork/blob/main/packages/bartizan/bartizan.toml.example).

```bash
export BARTIZAN_AI_API_KEY=...          # only for openai_compat / anthropic
bartizan scan mcp "python server.py" --ai --format json
```

An address in the file can only be one on your own computer, because the file may come with the
project you scan and your key goes to that address. Set any other one with `BARTIZAN_AI__BASE_URL`.

If AI is unreachable or misconfigured, the scan degrades gracefully to deterministic-only output with
a warning — it never crashes or blocks.

## Safety

Bartizan is a **defensive** tool. It *detects and reports* risks; it never executes the artifacts it
scans (no `pickle.load`, no `torch.load`, no importing repo code, no invoking MCP tools), with one
exception that the protocol forces: a stdio MCP server must be started before it can list its tools.
`bartizan scan mcp "<command>"`, and `study` or `rules debug` on an `mcp` target, therefore run that
server's startup code with your privileges, and print a warning. Run untrusted servers in a container,
or use `bartizan scan toolspec` on exported definitions, which starts nothing.

Test fixtures that simulate malicious artifacts use **benign, inert markers** only.

See [`docs/PROJECT_REFERENCE_BARTIZAN.md`](https://github.com/mk12002/Hornwork/blob/main/docs/PROJECT_REFERENCE_BARTIZAN.md) for the full
design, and the repo-root [`README`](https://github.com/mk12002/Hornwork/blob/main/README.md) / [`HORNWORK.md`](https://github.com/mk12002/Hornwork/blob/main/HORNWORK.md) for how
Bartizan fits into the Hornwork suite.

---

Created and maintained by **[Mohit Kumar](https://github.com/mk12002)** · Apache-2.0 ·
[how to cite](https://github.com/mk12002/Hornwork#author-and-citation)
