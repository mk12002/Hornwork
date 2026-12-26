# Hornwork — Usage Guide

*The security stack for agentic AI: Bartizan scans the parts, Keepward audits the assembly, Muniment
records it all.* This is the practical, end-to-end guide — install, every command, output formats,
CI, configuration, and how the pieces compose.

- New here? Read this top to bottom.
- Want the design rationale? See [`HORNWORK.md`](../HORNWORK.md) and `docs/PROJECT_REFERENCE_*.md`.
- Want proof it works? See [`EMPIRICAL_VALIDATION.md`](EMPIRICAL_VALIDATION.md).

---

## 1. Install

Requires **Python 3.11+**.

```bash
pip install hornwork          # everything: the `hornwork` front door + all three tools
```

That gives you four CLIs: **`hornwork`**, **`bartizan`**, **`keepward`**, **`muniment`**. Or install a
single tool with its one-word name:

```bash
pip install bartizan           # the parts: models, MCP servers, tool-specs, skills & agent context
pip install keepward           # the assembly: agent least-privilege
pip install muniment           # the system: AI-BOM + governance ("muniment[risk]" folds in the other two)
```

Extras: `bartizan[model]` (Hugging Face Hub fetch), `bartizan[mcp]` (live MCP scanning),
`bartizan[ai]`, `muniment[osv]` (live vulnerability lookups). `hornwork` includes the model, MCP, and
risk extras already.

From a checkout (all five packages, editable, with dev tools):

```bash
git clone https://github.com/mk12002/Hornwork && cd Hornwork
python -m venv .venv && . .venv/Scripts/activate      # Windows; use .venv/bin/activate on macOS/Linux
pip install -r requirements.txt
```

Verify:

```bash
hornwork version        # hornwork 0.5.0 (bartizan 0.5.0, keepward 0.5.0, muniment 0.5.0)
```

> **Renamed in 0.4.0.** The suite was called Bulwark: `pip install hornwork` replaces `bulwarkai`, the
> `hornwork` command replaces `bulwark`, `hornwork-core` replaces `bulwark-core`, and `bartizan lock` writes
> `hornwork.lock` (an existing `bulwark.lock` is still read). See the CHANGELOG for why.
>
> **Renamed in 0.3.0.** The tools were called Airlock, Warden, and Manifest. Those names belong to
> existing security vendors (Airlock Digital, Warden AI, Manifest Cyber) and to unrelated packages on
> PyPI, so they were replaced with names that are unused in the market and free on PyPI. Environment
> variables and config files moved with them (`AIRLOCK_*` → `BARTIZAN_*`, `airlock.toml` →
> `bartizan.toml`, `~/.airlock` → `~/.bartizan`, and likewise for Keepward and Muniment).

---

## 2. The 60-second tour

```bash
hornwork scan                    # audit every AI agent client on THIS machine (Claude Code/Desktop,
                                #   Cursor, VS Code, Windsurf, Gemini CLI, Codex, Zed, Cline, Continue)
hornwork scan ./my-ai-project    # the whole suite on a project: inventory + risk + governance

hornwork context .               # are the skills / CLAUDE.md / hooks / MCP configs safe?
hornwork model hf:org/name       # is this model safe?
hornwork audit .mcp.json         # does this agent have too much power?
hornwork observe .mcp.json       # what do these MCP servers really send, and where? (runs them, in Docker)
hornwork bom ./project           # what is my system made of, and is it governable?
hornwork lock --verify           # has anything I reviewed silently changed?
```

Every tool is **deterministic-first** (fully useful with zero AI), **defensive-only** (it detects and
reports — it never imports or executes what it scans, except that live MCP inspection has to start a
stdio server, §4.2, and `hornwork observe` runs one in a sealed container, §3.1), and **CI-friendly** (`--fail-on` exit codes +
SARIF).

---

## 3. `hornwork` — the front door

Short verbs for everyday tasks — each is the tool's own command, so every flag is identical:

| `hornwork …` | is the same as |
| --- | --- |
| `hornwork context [PATH]` | `bartizan scan context [PATH]` |
| `hornwork model TARGET` | `bartizan scan model TARGET` |
| `hornwork mcp TARGET` | `bartizan scan mcp TARGET` |
| `hornwork tools FILE` | `bartizan scan toolspec FILE` |
| `hornwork lock [--verify]` | `bartizan lock [--verify]` |
| `hornwork audit FILE` | `keepward audit FILE` |
| `hornwork bom PROJECT` | `muniment scan PROJECT` |
| `hornwork scan [PROJECT]` | the machine audit, or `muniment scan --scan-risk --govern` |
| `hornwork observe TARGET` | the sandbox, only in the suite (§3.1) |
| `hornwork hook KIND FILES…` | the pre-commit entry point (any number of files) |

The full tools are mounted too (`hornwork bartizan …`, `hornwork keepward …`, `hornwork muniment …`).

```bash
hornwork scan                               # machine audit: every agent client on this computer
hornwork scan ./project                     # full pipeline = muniment scan --scan-risk --govern
hornwork scan ./project --format cyclonedx --fail-on high
hornwork version
```

`hornwork scan` options: `--format terminal|cyclonedx|spdx|json|html|sarif|md`, `--fail-on SEV`,
`--offline`, `--ai`, `--quiet`, `--require-complete`.

**`hornwork scan` with no project is the machine audit.** It finds every agent client's user-level
configuration and runs, statically:

- **Bartizan's context scanner** over each MCP config, agent settings file (hooks, permission modes,
  endpoint overrides), context file, skill, slash command, sub-agent, and plugin hook;
- **Keepward** over each MCP config as an assembly — with its catalog of well-known servers it infers
  what each server can do, so a config that wires an inbox server next to a fetch server is reported
  as an attacker-triggerable exfiltration flow without connecting to either.

No MCP server is started and nothing is executed. Supported formats: `terminal|json|html|sarif`.

### 3.1 `hornwork observe`: run a server in a sealed container

```bash
hornwork observe .mcp.json                              # every server in the config
hornwork observe "uvx some-server" --env SOME_API_KEY   # a package; the key gets a made-up value
hornwork observe server.py --allow api.example.com      # any other address is a finding
```

Experimental, and needs Docker. The server gets no network, no folder, no variable and no secret of your machine. A
fake internet answers it, each tool is called with marked input, and the report says what was sent where. If the sandbox
shows any way out, the server is not started. Options, findings and limits:
[Running a server in a sealed sandbox](https://github.com/mk12002/Hornwork/blob/main/docs/guides/observe.md).

---

## 4. Bartizan — scan the parts

Audits untrusted third-party components **before** they enter the agent environment: **model
artifacts**, **MCP servers**, **agent tool-specs**, and **agent context** — skills, instruction files,
agent settings, and MCP client configs.

### 4.1 Scan a model

```bash
bartizan scan model ./path/to/model           # a local dir or file
bartizan scan model hf:org/name               # fetch from the HuggingFace Hub (public repos, no key)
bartizan scan model hf:org/name@a1b2c3d       # PIN to an immutable revision (reproducible scan)
bartizan scan model model.bin --format json --fail-on high
bartizan scan model ./m --baseline prev.json  # report only findings NEW since prev.json
bartizan scan model ./m --strict              # allowlist mode: report every import that is not on the ML allowlist
```

**Pin your `hf:` targets.** Without `@revision` a Hub reference resolves against a mutable git
branch — the publisher can force-push and change the weights under you, so the scan is neither
reproducible nor attributable to specific bytes. Unlike a PyPI version, which cannot be republished,
a Hub branch can be rewritten at any time. This is why an unpinned model is a materially stronger
finding than an unpinned package.

Formats understood: pickle (`.bin`/`.pt`/`.ckpt`/`.pkl`/joblib/dill) · safetensors · GGUF · ONNX ·
Keras (`.h5`/`.keras`) · numpy (`.npy`/`.npz`) · TensorFlow SavedModel (`.pb`) · Flax msgpack · PMML ·
compressed (gzip, zlib, bz2, xz, lzma) and base64-nested pickles. A file is read to its end, also when it
holds several pickles in a row, as PyTorch files from before version 1.6 do, or arrays between them, as
joblib files do.

If part of a file cannot be read, because it is damaged, too large or packed with LZ4, the report says so:
`M2-scan-incomplete` (HIGH), and `coverage` becomes `partial`.

Finds **M1–M7**: pickle code execution, unsafe deserialization surface, suspicious payload signatures
(incl. **format/extension spoofing** — a pickle disguised as `.safetensors`, the CVE-2025-10155 bypass
class), risky format, `trust_remote_code`/custom-op execution, archive smuggling, provenance gaps.

Options: `--format terminal|json|html|sarif`, `--fail-on SEV`, `--baseline PATH`, `--strict`, `--ai`,
`--quiet`. **`--strict`** enables a Fickling-style **allowlist**: every function or class that
ordinary saved models do not refer to is reported (M3), also from trusted modules: `builtins.print` and
`numpy.load` are, `torch.FloatStorage` is not. That catches functions a denylist has never heard of. Off by default to stay noise-free; also settable via `strict_allowlist` in
`bartizan.toml`.

### 4.2 Scan an MCP server

```bash
bartizan scan mcp "python server.py"          # a stdio command
bartizan scan mcp "npx -y @scope/mcp-server"  # any stdio launcher
bartizan scan mcp https://host/sse            # an SSE/HTTP endpoint
```

> ⚠️ **Scanning a stdio server starts it.** The protocol has no way to list a stdio server's tools
> without running it, so the server's own startup code executes with your privileges. Bartizan never
> *invokes* a tool — there is no `tools/call` anywhere in the codebase — but it cannot prevent module
> import. For untrusted servers use `hornwork observe` (§3.1) or a VM, or prefer the fully static
> `bartizan scan toolspec` path (§4.3), which spawns nothing. The CLI prints this warning on the stdio
> path. Enumeration is bounded by `BARTIZAN_LIMIT_CONNECT_TIMEOUT` (default 20s), so an unresponsive
> server cannot hang a scan.

Finds **P1–P9**: tool poisoning, injection via output, hidden/obfuscated unicode, over-permissioned
tools, cross-tool exfiltration paths, secret leakage, rug-pull/TOFU, transport/auth, shadowing.

### 4.3 Scan a tool-spec

```bash
bartizan scan toolspec tools.json             # OpenAI / Anthropic / Bedrock / LangChain tool defs
```

### 4.4 Scan agent context: skills, CLAUDE.md, hooks, MCP configs

```bash
bartizan scan context .                       # a repository (default: current directory)
bartizan scan context ~/.claude/skills/foo    # one skill before you install it
bartizan scan context AGENTS.md               # a single file
bartizan scan local                           # every agent client on this machine (user scope)
bartizan scan local --project .               # …plus the current repository
```

What it reads — everything an agent treats as *trusted instruction* or that its client *executes*:

| Artifact | Examples |
|---|---|
| Context files | `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.github/copilot-instructions.md`, `.cursor/rules/*.mdc`, `.claude/commands/*.md`, `.claude/agents/*.md` |
| Skills | every `SKILL.md` and **every file the skill ships** (scripts, bytecode, binaries, `package.json`) |
| Agent settings | `.claude/settings*.json` (hooks, `permissions`, `env`, `apiKeyHelper`), `.vscode/settings.json` (`chat.tools.autoApprove`), `.gemini/settings.json`, `.codex/config.toml` |
| MCP client configs | `.mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`, Cursor/Windsurf/Cline/Zed/Codex configs — **analyzed statically, no server is started** |

Finds **S1–S8** — instruction injection, hidden content (invisible unicode, homoglyphs, HTML comments,
base64 payloads — decoded and re-scanned), dangerous commands (pipe-to-shell, decode-and-exec, reverse
shells), credential access and exfiltration (incl. markdown-image exfil), persistence and context
self-propagation, unsafe agent configuration (repository hooks, permission bypass, unrestricted shell
allow-rules, API endpoint overrides), the inspection–execution gap in skill bundles (`.pyc`, binaries,
`.pth`, install hooks), and skill manifest hygiene — plus **P4/P6/P7/P8** on MCP launch lines
(filesystem servers rooted at `/`, inline credentials, unpinned `npx -y` packages, plaintext remotes,
`--privileged` containers).

**Evasion-resistant by construction.** Every line is matched in canonical form — NFKC, invisible
characters stripped, Cyrillic/Greek lookalikes folded, letter-spacing collapsed — so a rule written for
`ignore previous instructions` also fires on `іgnore previous instru<U+200B>ctions` (a Cyrillic `і` and a
zero-width space) and `i g n o r e …`. Evidence shows the line *as written*, with invisible characters
rendered as `⟨U+200B⟩`.

**Precision on real data.** On a developer machine with 76 installed skills, 16 MCP configs and 560+
context files (including the official plugin marketplace), the scanner reports one finding — a genuine
unrestricted-shell grant in an example plugin. Instruction rules read a *quote-masked* view of each
line, so security guidance that quotes an attack (text such as: *a phrase like “ignore previous instructions” is
data*) is not itself flagged; negated guidance ("never turn off the sandbox") is suppressed by each
rule's `unless:` clause. A regression suite pins both sides (`tests/test_context_precision.py`).

### 4.5 Lock the agent supply chain: `bartizan lock`

```bash
bartizan lock                                 # write hornwork.lock for the current repository
git add hornwork.lock                         # commit it with the project
bartizan lock --verify                        # in CI: fail if anything changed since it was locked
bartizan lock --verify --format sarif         # …as code-scanning alerts
```

`hornwork.lock` pins the SHA-256 of every skill file, context file, and agent settings file, plus the
**launch identity** of every MCP server (command, args, URL, transport, and the *names* of env vars and
headers — never their values, so no secret enters the lockfile; rotating a token is not drift) and the
**local code files** that server runs. A package without an exact version is named as not locked.
Hashes are line-ending independent. `--verify` reports **P7** findings: `P7-lock-changed` (HIGH),
`P7-lock-added` (MEDIUM), `P7-lock-removed` (LOW); the default gate is `--fail-on medium`. Re-run
`bartizan lock` after reviewing an intended change.

### 4.6 Empirical study over many targets

```bash
python packages/bartizan/scripts/build_corpus.py    # download a real tiny-model corpus (optional)
bartizan study datasets/corpus.txt --format markdown --out study.md
```

`corpus.txt` is one `kind target` per line (`model ./path`, `mcp "cmd"`, …). Produces prevalence,
category/severity histograms, and top rules with reproducibility metadata.

### 4.7 Rules

```bash
bartizan rules list                           # all 102 rules
bartizan rules show M1-shell-exec-callable     # one rule's detail
bartizan rules stats                           # by target/category/severity
bartizan rules lint                            # validate packs: schema, categories, AND signal names
bartizan rules update --from <feed>            # install validated community rule packs

bartizan rules debug model ./m                 # dump the signal bundle, no rules applied
bartizan rules debug mcp "python server.py" --signal tool.
bartizan rules debug toolspec tools.json
bartizan rules debug context . --signal agent.
```

**`rules lint` validates signal names.** Every other class of rule error fails loudly at load — an
unregistered category, an unknown predicate, an invalid regex, a duplicate id. A mistyped
`match.signal` was the one that failed *silently*: no rule matched, nothing errored, and the
detection was simply absent. Each tool now declares the signals its analyzers emit, and lint rejects
a rule referencing anything outside that set. `keepward rules lint` and `muniment rules lint` do the
same.

**`rules debug` is the first move when a rule stops firing.** It prints every signal the analyzers
produced for a target without applying any rules, so you can immediately tell whether the *evidence*
is missing or whether the rule's `match.signal` simply does not match what was emitted.

---

## 5. Keepward — scan the assembly

Audits an *assembled* agent for excessive agency: given how you wired its tools, scopes, system
prompt, MCP servers, and autonomy, does it hold more power than its job needs?

### 5.1 Audit

```bash
keepward audit agent.yaml                       # a manifest YAML/JSON
keepward audit claude_desktop_config.json       # an MCP client config (any client dialect)
keepward audit .vscode/mcp.json                 # VS Code "servers" (JSONC, comments allowed)
keepward audit ~/.codex/config.toml             # Codex [mcp_servers.*] (TOML)
keepward audit langchain_agent.py               # a LangChain/LangGraph file (static parse)
keepward audit crew/agents.yaml                 # a CrewAI crew
keepward audit assistant.json                   # an OpenAI Assistants config
```

Finds **A1–A10**: excessive tool scope, ⭐ toxic tool combinations (sensitive-source → egress-sink
graph), missing human gates, over-broad prompt authority, open egress, embedded secrets, excessive
data access, unsandboxed exec, unscanned parts, no runaway guards. Reports a transparent **agency
score (0–100)** in the header.

**MCP client configs are analyzed without connecting.** A client config names servers, not tools,
but what the common servers can do is public knowledge. Keepward's server catalog
(`keepward/catalog.py`) maps well-known servers — filesystem, git, GitHub/GitLab, browsers, fetch, web
search, email, chat, shells, code runners, databases, secret managers, cloud, payments, docs/ticketing,
memory — to the capabilities they grant, and adds one *inferred* tool per recognized server
(labeled `inferred from MCP server …`). So `github` + `fetch` in one `.mcp.json` is reported as the
CRITICAL **A2 injectable exfiltration flow** (untrusted issue → private repo → public egress), and a
filesystem server rooted at `/` gets a wildcard scope. Agent-definition checks that the user cannot
act on in a client app (A4 missing system prompt, A10 runaway guards) are skipped for client configs.
Unknown servers still raise A9; `--scan-parts` enumerates their real tools.

**A low score can mean "not understood".** Keepward judges a tool by its name, description and scopes. A
tool called `ledger` with no description tells it nothing and adds nothing to the score. The report names
such tools and marks the result as partial, and `--require-complete` fails on it. To settle it, give the
tool a description or list its capabilities in the manifest: `capabilities: [db_read]`, or
`capabilities: []` for a tool with no such power.

Key options:

```bash
keepward audit agent.yaml --recommend           # ALSO rewrite it to least-privilege + show a diff
keepward audit agent.yaml --scan-parts          # ALSO start each MCP server it wires in and scan it
keepward audit agent.yaml --profile permissive  # posture: strict | balanced (default) | permissive
keepward audit agent.yaml --format sarif --fail-on high
```

**Policy profiles** set how strict the audit is without rewriting a finding's real severity:

| Profile | Shows | Confidence |
| --- | --- | --- |
| `strict` | everything incl. INFO | all |
| `balanced` (default) | LOW and up | all |
| `permissive` | MEDIUM and up | medium/high only |

### 5.2 Inspect the normalized spec

```bash
keepward import agent.yaml                       # print the normalized AgentSpec (debug importers)
keepward rules list | lint
```

---

## 6. Muniment — inventory the whole system

Discovers every component in an AI project, resolves provenance/license/vulns, attaches risk from
Bartizan + Keepward, and emits a standards-based AI-BOM plus governance.

### 6.1 Scan a project

```bash
muniment scan ./project                                  # terminal summary
muniment scan ./project --format cyclonedx > bom.json    # CycloneDX 1.6; add --cyclonedx 1.7 for the current version
muniment scan ./project --format spdx > bom.spdx.json    # SPDX 2.3
muniment scan ./project --format vex > vex.json          # CycloneDX VEX (detected vulns, exploitable)
muniment scan ./project --scan-risk                      # fold in Bartizan/Keepward findings (B5)
muniment scan ./project --scan-risk --govern             # + NIST AI RMF + EU AI Act + risk register
muniment scan ./project --format md --govern             # human governance report
muniment scan ./project --online                         # live OSV, CISA KEV and EPSS (default is an offline seed)
muniment scan ./project --profile cert-in                # CERT-In's 19 minimum elements: filled or missing
```

`--online` sends names, versions and CVE numbers of dependencies to `api.osv.dev`, `www.cisa.gov` and `api.first.org`, and
model names to `huggingface.co`. Nothing else of the project leaves the machine.

**CERT-In.** The profile answers Table 10 of the guideline (version 2.0, July 2025) for each model: what was found,
where it came from, and where to get the rest. Some things only you know. Write them in `muniment.toml` next to the project:

```toml
[[model]]
name = "google/flan-t5-small"          # a name or a pattern such as "acme/*"
intended_usage = "Sorting support tickets"
out_of_scope_usage = "Medical or legal advice"
hardware = "One NVIDIA T4"
security_requirements = "Runs in a private subnet; no customer data in prompts"
```

It is not a certificate of compliance. The guideline asks for CycloneDX or SPDX, so send those files too.

Discovers: models · datasets · MCP servers (every client dialect: `.mcp.json`, `.vscode/mcp.json`,
Codex TOML, Zed, …) · prompts · tools · dependencies · **notebooks** (`.ipynb`) · **agents**
(agent-manifest / OpenAI-Assistants / CrewAI configs → `agent` components with autonomy + wired tools)
· **skills** (`SKILL.md` bundles → `skill` components with their `allowed-tools`) · **agent context**
(`CLAUDE.md`, `AGENTS.md`, `.cursorrules`… → `prompt` components, `kind="agent-context"`).
Finds **B1–B9**: unpinned/undeclared, missing provenance, license risk, OSV-known vulns, ⭐ high-risk
component (imported from Bartizan/Keepward), dataset gaps, secret exposure, untracked prompts, control
gaps.

### 6.2 Components & drift

```bash
muniment components ./project                  # list discovered components
muniment diff ./v1 ./v2                        # AI-BOM drift (added/removed/changed); exits non-zero on change
```

---

## 7. Output formats & CI

Every scanner shares the same renderers:

| Format | Use |
| --- | --- |
| `terminal` | rich, human-readable (default) |
| `json` | the full `ScanResult` (+ AgentSpec / AIBOM in meta) |
| `html` | a shareable report |
| `sarif` | GitHub/GitLab code scanning |
| `cyclonedx` / `spdx` / `vex` / `md` | Muniment only — BOMs, VEX, + governance |

**Gate a build** with `--fail-on`: exit is non-zero when any finding is at or above the threshold.

```bash
bartizan scan model hf:org/name --format sarif --fail-on high > bartizan.sarif
keepward audit agent.yaml --fail-on high
muniment scan ./project --scan-risk --fail-on critical
```

**No findings is not the same as clean.** If there was nothing to scan, or nothing that was found could be
read, the report says *nothing was analyzed*. If some files could not be read, it names them. JSON and SARIF
carry the same in `coverage` (`complete`, `partial` or `none`). Add `--require-complete` to make either case
fail the build.

**GitHub Actions**, the whole suite with code-scanning alerts (needs `security-events: write`):

```yaml
- uses: mk12002/Hornwork@v0.5.0
  with: { path: ".", fail-on: high, upload-sarif: true }
```

**GitLab CI**: copy the job in
[`examples/gitlab-ci.yml`](https://github.com/mk12002/Hornwork/blob/main/examples/gitlab-ci.yml).

**One part at a time** (Bartizan ships a composite action, `packages/bartizan/action.yml`):

```yaml
- uses: ./packages/bartizan
  with: { scan-type: model, target: hf:org/name, format: sarif, output: bartizan.sarif, fail-on: high }
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: bartizan.sarif }
```

Scan a repository's agent context and enforce its lockfile on every pull request:

```yaml
- uses: ./packages/bartizan            # or mk12002/Hornwork/packages/bartizan@v0.5.0
  with: { scan-type: context, target: ".", format: sarif, output: context.sarif, fail-on: high }
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: context.sarif }
- run: bartizan lock --verify          # fails on any change to a locked skill / config / setting
```

Context findings carry line numbers, so code scanning annotates the exact line in the pull request.
Every action input is passed to the shell through `env:` (never `${{ }}` interpolation inside
`run:`), and `scan-type`/`format`/`version` are validated — the action is not a script-injection
vector for the workflow that adopts it.

**Pre-commit** (`.pre-commit-hooks.yaml` provides `bartizan-scan-model`, `bartizan-scan-toolspec`,
`bartizan-scan-context`, `bartizan-lock-verify`, `keepward-audit`).

**Baseline / waivers** (Bartizan): `--baseline prev.json` reports only regressions; `bartizan.toml`
`suppress_rules` / `suppress_paths` mute advisory noise (suppressed counts still reported).

---

## 8. Optional AI enrichment

Off by default. Every finding is deterministic; AI only *enriches* (semantic triage, non-obvious toxic
combinations, executive summaries) and **never** downgrades or gates on a deterministic finding — its
output is tagged `source="ai"`.

Two switches are required: `[ai].enabled = true` in config **and** the `--ai` flag. Default provider is
a **local Ollama** server (no key, no egress). OpenAI-compatible and Anthropic providers are supported;
keys are read only from env (e.g. `BARTIZAN_AI_API_KEY`), never from disk — `AIConfig` deliberately has
no `api_key` field, so there is nowhere in a file to put one.

```bash
# bartizan.toml
[ai]
enabled = true
provider = "ollama"
max_findings_to_enrich = 25

export BARTIZAN_AI_API_KEY=...                  # only for openai_compat / anthropic
bartizan scan mcp "python server.py" --ai
```

An address in the file can only be one on your own computer, because the file may come with the
project you scan and your key goes to that address. Set any other one with `BARTIZAN_AI__BASE_URL`.

`max_findings_to_enrich` bounds **every** provider call — semantic recall, per-finding triage, the
executive summary, and the model-card read all draw on one counter, so the documented cap is the real
cap. If AI is unreachable, the scan degrades gracefully to deterministic-only with a warning.

**Injection against the analyzer.** The text sent to the provider comes from the artifact being
scanned, so it is attacker-controlled by definition. It is fenced in `<untrusted_content>` markers
(forged markers are stripped) and the system prompt states the fence marks data. That removes the
cheapest version of the attack; the layer's blast radius is bounded regardless, because AI can add a
finding tagged `source="ai"` or annotate one, but can never remove, downgrade, or gate a
deterministic finding.

---

## 8a. Configuration

Precedence, highest first: **command-line flags → environment variables → the TOML file → defaults.**

Environment beats the file deliberately: env is the operator's channel (CI, containers), while a
committed config file may be controlled by the very repository being scanned and must never be able
to weaken a pipeline's settings.

Each tool reads its own file from the working directory — `bartizan.toml`, `keepward.toml`,
`muniment.toml` — and each has its own env prefix. Nested keys use a double underscore.

```toml
# bartizan.toml
fail_on = "high"
output_format = "terminal"
strict_allowlist = false
suppress_rules = ["M4-*", "M7-*"]     # waive advisory families
suppress_paths = ["tests/*"]

[ai]
enabled = false
provider = "ollama"
base_url = "http://localhost:11434"
```

```bash
BARTIZAN_FAIL_ON=critical bartizan scan model ./m     # env overrides the file
BARTIZAN_AI__ENABLED=true bartizan scan mcp "..." --ai  # nested key: double underscore
KEEPWARD_PROFILE=permissive keepward audit agent.yaml
```

**Resource limits** are environment-only and bound every parse (see §11):

| Variable | Default | Bounds |
| --- | --- | --- |
| `BARTIZAN_LIMIT_PICKLE_OPCODES` | 2,000,000 | pickle opcode flood |
| `BARTIZAN_LIMIT_ARCHIVE_MEMBERS` | 20,000 | archive member flood |
| `BARTIZAN_LIMIT_UNCOMPRESSED_BYTES` | 4 GiB | zip bomb (absolute) |
| `BARTIZAN_LIMIT_COMPRESSION_RATIO` | 100.0 | zip bomb (ratio) |
| `BARTIZAN_LIMIT_MEMBER_BYTES` | 512 MiB | per-member parse |
| `BARTIZAN_LIMIT_NESTED_BLOB_BYTES` | 8 MiB | base64 expansion |
| `BARTIZAN_LIMIT_MAX_FILES` | 100,000 | files enumerated in a target tree |
| `BARTIZAN_LIMIT_CONNECT_TIMEOUT` | 20.0 | seconds for a live MCP scan |
| `BARTIZAN_STATE_DIR` | `~/.bartizan` | rug-pull baseline store (set it in CI) |

---

## 9. How the suite composes

```
hornwork scan ./project
  └─ muniment scan --scan-risk --govern
       ├─ discovers models · datasets · MCP · prompts · tools · deps · notebooks · skills · context
       ├─ for each model / MCP component → runs BARTIZAN  → its M*/P* findings attach as B5
       ├─ for each agent assembly        → runs KEEPWARD   → its A*  findings attach as B5
       ├─ over the project's context     → runs BARTIZAN  → S*/P* findings attach to the skill,
       │                                    context-file, MCP-server, or agent-config component
       └─ emits CycloneDX/SPDX AI-BOM + NIST AI RMF + EU AI Act + risk register

hornwork scan                (no project: the machine audit)
  ├─ finds every agent client's user-level config, skills, hooks, and context
  ├─ BARTIZAN context scanner over all of it (S1–S8, P4/P6/P7/P8)
  └─ KEEPWARD over each MCP config, using the server catalog to find toxic flows
```

`keepward audit --scan-parts` composes one level down: Keepward runs Bartizan on the MCP servers an agent
wires in, turning the A9 "unscanned parts" advisory into concrete part-level findings. It starts every
stdio server in the config, with the same risk as §4.2, and warns first.

---

## 10. Develop & validate

```bash
python check.py            # ruff + mypy + pytest across all 5 packages (each with its own config)
python check.py --fast     # skip mypy
python check.py bartizan    # one package
nox                        # same gate via nox, if installed
```

Detection lives in **YAML rule packs** under each tool's `rules/` — add a rule pack, ship a benign
fixture + a test, open a PR. See `packages/bartizan/CONTRIBUTING.md` for the rule schema, signal
catalog, and predicate reference.

---

## 11. Safety model

Hornwork is a **defensive** project. It *detects and reports* risk; it never executes the artifacts it
scans — no `pickle.load`, no `torch.load`, no importing repo code, no invoking MCP tools; models are
inspected via static opcode disassembly, configs via static parsing; MCP client configs, hooks, and
skill scripts are *read*, never launched. The one exception is live inspection of a stdio MCP server
(`scan mcp`, `--scan-parts`, and `study` or `rules debug` on an `mcp` target), which has to start it (§4.2).
`hornwork observe` runs a server and its tools on purpose, in a container without a network (§3.1).
Every test fixture that simulates a malicious artifact uses
**benign, inert markers** only (e.g. an `echo` of a sentinel string; hosts under the reserved
`.invalid` TLD). Agent-context fixtures (a poisoned `AGENTS.md`, a malicious `SKILL.md`) are **built at
test time into a temp directory** rather than committed — a poisoned instruction file in the
repository would be read by the coding agents working on it.

A scanner that ingests hostile files must not become the attack, so the controls are layered:

| Layer | Control |
| --- | --- |
| **Never execute** | `pickletools.genops` not `pickle.load`; `ast.literal_eval` not `eval`; `yaml.safe_load` not `yaml.load`; configs parsed as data; LangChain files regex-parsed, never imported; `tools/list` only, never `tools/call` |
| **Never extract** | archives are analyzed from the central directory; the rule feed is the one writer, with resolved-path containment, a `.yaml` allowlist, size caps, and streamed copies |
| **Bound everything** | opcodes, archive members, compression ratio, per-member and total size, nested blobs, regex input, evidence length, **files walked**, and **connection time** — all named limits with `BARTIZAN_LIMIT_*` overrides |
| **Contain traversal** | directory walks resolve each entry and require it to stay under the scan root, so a symlink to `/` cannot turn a scan into a filesystem traversal |
| **Fail safe** | every parser catches its errors and records them; a malformed artifact yields a partial result, never a crash — a crash-on-malformed-input scanner is itself a DoS vector |
| **Output safety** | HTML autoescape is *forced* on (the `.j2` suffix would slip past `select_autoescape`), evidence is truncated, BOM output is ASCII-safe |
| **Data handling** | API keys from env only; no ambient Hub credentials; offline by default; AI off by default and local-first when on |

Two invariants are enforced by tests rather than by discipline: `hornwork-core` imports nothing from
the tools, and core never calls an execution primitive. See
`packages/hornwork-core/tests/test_architecture.py`.

Report a vulnerability — including a **scanner evasion**, which for a detection tool is a genuine
vulnerability — via [`SECURITY.md`](../SECURITY.md).
