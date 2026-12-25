# Hornwork

**The security stack for agentic AI.** Three composable scanners that audit the whole
AI agent supply chain — from individual components up to the governable whole.

<div class="grid cards" markdown>

- :material-package-variant-closed: **Bartizan** — the *parts*
  Is this model, MCP server, tool-spec, skill, or instruction file itself malicious or unsafe?

- :material-graph-outline: **Keepward** — the *assembly*
  Given how I wired the agent, does it hold more power than its job needs?

- :material-clipboard-list: **Muniment** — the *system*
  What is my AI system made of, and is it governable?

</div>

## The problem

A modern AI agent is assembled from third-party parts you did not write and cannot see
inside: a model off a public hub, an MCP server from a gist, a pile of tools wired into
an autonomous loop, a skill from a registry, a `CLAUDE.md` that came with a clone, a
`requirements.txt` nobody audited.

Each is a trust boundary. Almost nobody inspects them. And a system built entirely from
*individually benign* parts can still be dangerous because of **how they are wired
together** — which no part-level scanner can see.

```mermaid
flowchart LR
    subgraph parts["The parts"]
        M[Model artifact]
        S[MCP server]
        T[Tool spec]
        K[Skills · CLAUDE.md · hooks]
    end
    subgraph assembly["The assembly"]
        A[Agent: tools + scopes + prompt + autonomy]
    end
    subgraph system["The system"]
        P[Project: models · datasets · prompts · deps]
    end

    M --> A
    S --> A
    T --> A
    K --> A
    A --> P

    parts -.scanned by.-> AL[Bartizan<br/>M1–M7 · P1–P9 · S1–S8]
    assembly -.scanned by.-> WD[Keepward<br/>A1–A10]
    system -.inventoried by.-> MF[Muniment<br/>B1–B9 + AI-BOM]
    S -.run by.-> OB[hornwork observe<br/>sealed sandbox]

    AL --> MF
    WD --> MF
```

## Install

```bash
pip install bartizan          # scan the parts
pip install keepward           # scan the assembly
pip install "muniment[risk]" # inventory the system, with risk folded in
pip install hornwork            # all three behind one front door
```

## Sixty seconds

```bash
# Audit every AI agent client on this machine (Claude Code, Cursor, VS Code, …)
hornwork scan

# The whole suite on a project
hornwork scan ./my-ai-project

# Or drive each layer directly
bartizan scan model    hf:org/name@revision
bartizan scan mcp      "python server.py"   # starts the server to list its tools
bartizan scan context  .                    # skills, CLAUDE.md, hooks, MCP configs
bartizan lock --verify                      # fail on drift from hornwork.lock
keepward audit agent.yaml --recommend
muniment scan ./project --scan-risk --govern
```

## Why it is credible

!!! success "Measured, not asserted"

    - **19 real public HuggingFace models** scanned — 100% had a supply-chain finding,
      100% published **no hashes** to verify integrity.
    - An **18-file evasion suite** of harmless pickles, made by this project: Bartizan catches
      **18/18**, picklescan 1.0.5 gets 12, modelscan 0.8.8 and fickling 0.1.13 get 9. It has not
      been tested independently.
    - On **18 benign models** all four scanners report **0/18** false alarms. *That* is
      the number that matters — catching attacks is easy if you cry wolf.

    - On a real developer machine — **76 installed skills, 16 MCP configs, 560+ context
      files** — the context scanner reports one finding, and it is genuine.

    Full methodology: [Validation](validation.md).

## Design commitments

| | |
|---|---|
| **Deterministic-first** | Fully useful with zero AI. The optional AI layer never removes, downgrades, or gates a deterministic finding. |
| **Inspection only** | Never `pickle.load`, never `torch.load`, never imports scanned code, never invokes an MCP tool. Enforced by a test. Live MCP inspection is opt-in, and has to start a stdio server to list its tools. |
| **Bounded** | Every parse has a named limit with an environment override — opcodes, archive members, compression ratio, files walked, connection time. |
| **Explainable** | Every finding states *what*, *where*, *why it matters*, *how bad*, *how to fix*, and *on what authority*. |
| **Standards-based** | CycloneDX + SPDX + VEX, SARIF for code scanning, OWASP LLM Top 10 / MITRE ATLAS / CWE / NIST AI RMF / EU AI Act references throughout. |

## Where to go next

- New here → [Quick start](quickstart.md)
- Using Claude Code, Cursor, or other coding agents → [Scanning skills & agent context](guides/context.md)
- Adding it to a pipeline → [CI integration](guides/ci.md)
- Want to understand the design → [Architecture](architecture.md)
- Evaluating the security posture → [Threat model](threat-model.md)

Created and maintained by [Mohit Kumar](https://github.com/mk12002) (ORCID [0009-0001-6632-4193](https://orcid.org/0009-0001-6632-4193)).
