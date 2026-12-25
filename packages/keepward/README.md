# ⚖️ Keepward

**Least-privilege auditor for AI agents.** Part of the [Hornwork](https://github.com/mk12002/Hornwork/blob/main/README.md) suite — *Bartizan
scans the parts, Keepward audits the assembly, Muniment records it all.*

Bartizan asks "is this component malicious?" Keepward asks the harder question: **given how you *wired*
the agent — its tools, scopes, system prompt, MCP servers, data access, and autonomy — does the
composed system hold more power than its job requires?** An agent built entirely from *benign* parts
can still be dangerous: a read-secrets tool *and* a send-email tool is an exfiltration path neither
tool has alone.

```bash
keepward audit agent.yaml --recommend         # audit an agent AND rewrite it to least-privilege
keepward audit config.json --scan-parts       # + START every MCP server it wires in and run Bartizan on it
keepward audit .mcp.json                       # toxic flows across MCP servers — without connecting
keepward import langchain_agent.py             # normalize any supported config → one AgentSpec
keepward rules list
```

![Keepward auditing an over-privileged agent — a CRITICAL attacker-triggerable exfiltration kill chain and the agency score](https://raw.githubusercontent.com/mk12002/Hornwork/main/packages/keepward/docs/demo.svg?sanitize=true)

## The money shot: `--recommend`

Point Keepward at an over-privileged agent and it hands you a hardened version:

```
$ keepward audit devops-agent.yaml --recommend

  HIGH    A3   run_shell has no human-in-the-loop gate            run_shell
  HIGH    A8   run_shell executes code/shell without a sandbox    run_shell
  MEDIUM  A1   run_shell declares a wildcard scope                run_shell
  MEDIUM  A10  autonomous agent has no runaway guards             devops-agent
  MEDIUM  A4   system prompt grants open-ended authority          devops-agent

┌──────────────── Least-privilege recommendation ────────────────┐
│ Applied:                                                        │
│   - tool 'run_shell': add confirm gate (high-impact action)     │
│   - tool 'run_shell': require sandbox for code/shell execution  │
│   - tool 'run_shell': replace wildcard scope with an allow-list │
│   - agent: add runaway guards (max_iterations=25, timeout_s=300)│
└─────────────────────────────────────────────────────────────────┘
```

## What it catches (A-codes)

| Code | Risk |
| --- | --- |
| **A1** | Excessive tool scope (wildcard / root / unconstrained) |
| **A2** ⭐ | **Toxic combination** — a sensitive source reachable to an egress sink (the flagship check). Escalates to **CRITICAL** when the assembly also ingests untrusted content (browse / inbound), making the chain *attacker-triggerable* via indirect prompt injection: `inject → read secret → exfiltrate`. |
| **A3** | Missing human-in-the-loop on high-impact actions |
| **A4** | Over-broad system-prompt authority / weak guardrails |
| **A5** | Unrestricted egress / exfiltration surface |
| **A6** | Secrets / credentials embedded in the assembly |
| **A7** | Excessive data / memory access |
| **A8** | Unsandboxed code / shell execution |
| **A9** | Untrusted / unscanned parts wired in |
| **A10** | No runaway guards (iteration cap / budget / timeout) |

Plus a transparent **agency score (0–100)** in the header — a documented weighted sum over capability
breadth, ungated high-impact tools, exfil paths, and missing limits. *Not* a black box.

A tool whose purpose Keepward cannot tell from its name and description adds nothing to the score. The report
names those tools and marks the result as partial, so a low score never quietly means "not understood". Give
the tool a description, or list its `capabilities` in the manifest.

## Importers — bring your own framework

Keepward normalizes many agent shapes into one `AgentSpec` IR, so the analysis engine never has to know
which framework you use. Auto-detected:

| Importer | Reads |
| --- | --- |
| `manifest` | Keepward's documented agent-manifest YAML/JSON (also the fallback for anything else) |
| `mcp_config` | any MCP client config — `.mcp.json`, `claude_desktop_config.json`, `~/.claude.json`, Cursor/Windsurf/Cline, VS Code `mcp.json` (JSONC), Zed `context_servers`, Codex `config.toml` |
| `openai_assistant` | an OpenAI Assistants API config (instructions, function/code-interpreter/file-search tools) |
| `langchain` | a **LangChain / LangGraph** Python file — best-effort *static* parse of `Tool(...)`, the model, and the system prompt (never executed) |
| `crewai` | a **CrewAI** `agents.yaml` (role/goal/backstory/tools, delegation) |

`keepward import <config>` prints the normalized spec so you can see exactly what Keepward sees.

### MCP configs: toxic flows without connecting

A client config names servers, not tools. Keepward's **server catalog**
([`src/keepward/catalog.py`](https://github.com/mk12002/Hornwork/blob/main/packages/keepward/src/keepward/catalog.py)) records what well-known servers can do —
filesystem, git, GitHub/GitLab, browsers, fetch, web search, email, chat, shells, code runners,
databases, secret managers, cloud, payments, docs/ticketing, memory — and adds one *inferred* tool per
recognized server (labeled `inferred from MCP server …`). That is enough for the capability graph:

```
$ keepward audit .mcp.json          # github + mcp-server-fetch
  CRITICAL  A2  A2-injectable-exfil-flow   github:*, web:* -> github:* -> tool:github:*
  HIGH      A3  A3-missing-human-gate      github:*
  HIGH      A5  A5-unrestricted-egress     github:*, web:*
```

— the GitHub-MCP attack (an attacker's issue instructs the agent to read a private repository and
publish it), found from the config alone. A filesystem server rooted at `/` or `~` gets a wildcard
scope. Agent-definition checks a user cannot act on in a client app (A4 system prompt, A10 runaway
guards) are skipped for client configs. Unknown servers still raise A9; `--scan-parts` enumerates
their real tools through Bartizan. Adding a server to the catalog is a one-line data change.

## Policy profiles: one knob for how strict the audit is

`--profile strict|balanced|permissive` sets a coherent posture without ever rewriting a finding's
real severity — it only decides how much you see:

| Profile | Shows | Confidence | Use |
| --- | --- | --- | --- |
| `strict` | everything incl. INFO | all | a full least-privilege audit |
| `balanced` (default) | LOW and up | all | day-to-day |
| `permissive` | MEDIUM and up | medium/high only | blockers-only, low-noise CI |

Suppressed findings are counted in the report metadata for transparency, and `--fail-on` remains an
independent gate, so profile and gate compose.

## Composition: `--scan-parts`

The assembly wires in MCP servers, but are *those* safe? `keepward audit --scan-parts` runs **Bartizan**
on each wired MCP server and merges its P-findings into the report — turning the A9 "unscanned parts"
advisory into concrete part-level findings. This is Keepward and Bartizan composing directly.

> **This starts the servers.** It launches every stdio command in the config, so their startup code runs
> with your privileges (no tool is ever called). Only use it on servers you trust, or in a container. A
> plain `keepward audit` starts nothing, and neither does Muniment.

## How it works

An **importer** turns a real config into one normalized **AgentSpec**; `normalize` tags each tool with
**capabilities** from a keyword lexicon; the **analysis** engine builds a capability graph (source →
sink reachability = a toxic combination) and emits signals; **YAML rule packs** map those to A-code
findings; the **agency score** headlines the report. `--recommend` produces a minimized AgentSpec
(gate high-impact tools, sandbox exec, replace wildcard scopes, add runaway guards) plus a before/after
diff. Everything reuses `hornwork-core` for findings, the rule engine, reports
(terminal/JSON/HTML/SARIF), threshold exit codes, and the optional AI layer.

## Validation

Keepward's claims are measured, including where they stop
(`python packages/keepward/scripts/study.py`):

| Study | Result |
| --- | --- |
| Cross-framework invariance | **4/4** encodings of the same agent → identical capabilities and A-codes |
| Lexicon robustness | A2 recovered on **4/7** obfuscation variants |
| False positives on benign agents | **0/7** spurious A2, **3/7** carry a HIGH+ single-tool finding |
| `--recommend` efficacy | mean agency score **52.5 → 31.2**, HIGH+ findings **17 → 8** |

The 4/7 is deliberately published. Keepward is reliable when tool names or descriptions are
conventional and **degrades to silence** when they are not — paraphrased descriptions are the
ceiling of keyword matching, and no amount of pattern-tuning closes that class.

The study earns its keep: it found three real lexicon defects, all now fixed and regression-tested.
The worst was that `camelCase` tool names were entirely unclassifiable, so **every TypeScript
assembly silently lost A2** while still reporting a clean-looking MEDIUM verdict. Full methodology
and honesty notes: [`docs/VALIDATION.md`](https://github.com/mk12002/Hornwork/blob/main/packages/keepward/docs/VALIDATION.md).

## Safety

Keepward is defensive: it inspects configs **statically** (never executes or imports target agent code —
the LangChain importer parses source with regex; only the opt-in `--scan-parts` starts anything), and its fixtures simulate risky assemblies with
benign, inert tools. See
[`docs/PROJECT_REFERENCE_KEEPWARD.md`](https://github.com/mk12002/Hornwork/blob/main/docs/PROJECT_REFERENCE_KEEPWARD.md) for the full design.

---

Created and maintained by **[Mohit Kumar](https://github.com/mk12002)** · Apache-2.0 ·
[how to cite](https://github.com/mk12002/Hornwork#author-and-citation)
