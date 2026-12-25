# 🛡️ Hornwork — security for the AI agent supply chain

**Your AI agent runs code you never read. Hornwork reads it first.**

Models · MCP servers · agent skills · `CLAUDE.md` / `AGENTS.md` · hooks · agent configs ·
whole AI projects. Models, skills, hooks and configs are **only read, never loaded or executed**.
Live MCP inspection is opt-in and starts the server (see below). Works offline; no account or AI
required.

```bash
pip install hornwork

hornwork scan               # audit every AI agent client on this machine
hornwork scan ./project     # the whole suite on a project
```

![Hornwork at a glance](https://raw.githubusercontent.com/mk12002/Hornwork/main/docs/assets/blog/architecture.png)

## What one install gives you

| Command | What it answers |
| --- | --- |
| `hornwork scan` | Every agent client on your machine — Claude Code/Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex, Zed, Cline, Continue: MCP configs, hooks, permission modes, skills, instruction files |
| `hornwork context .` | Are this repo's skills / `CLAUDE.md` / hooks / MCP configs safe? (injection, hidden unicode, credential theft, persistence, unsafe settings) |
| `hornwork model hf:org/name@rev` | Does this model execute code when loaded? (pickle opcodes, evasions, disguised files) |
| `hornwork mcp "python server.py"` | Is this MCP server poisoned or over-permissioned? **Starts the server** to list its tools; never calls one |
| `hornwork observe "uvx some-server"` | What does this server really send, and where? **Runs it** in a container without a network, against a fake internet and with planted secrets. Experimental, needs Docker |
| `hornwork audit .mcp.json` | Does the assembled agent have too much power? Toxic flows, missing gates — and `--recommend` rewrites it to least privilege |
| `hornwork bom .` | AI Bill of Materials — CycloneDX 1.6 or 1.7 / SPDX 2.3, live OSV vulnerabilities, NIST AI RMF + EU AI Act mapping |
| `hornwork lock --verify` | Fail CI if a reviewed skill, setting, or MCP server silently changed |

All of it outputs terminal, JSON, HTML, or **SARIF** for GitHub code scanning, and gates CI with
`--fail-on high`. The three tools also install individually: `pip install bartizan` (the parts),
`keepward` (the assembly), `muniment` (the system).

> **The one thing that isn't static:** a live stdio MCP server has to be started before it can list its
> tools. `hornwork mcp "<command>"` and `keepward audit --scan-parts` therefore run the server's own startup
> code with your privileges, though they never call a tool. Both print a warning. For an untrusted server use
> [`hornwork observe`](https://github.com/mk12002/Hornwork/blob/main/docs/guides/observe.md), which runs it in a sealed container, or scan exported tool definitions with `hornwork tools tools.json`, which starts nothing.

## Proven on real attacks

18 / 18 reproducible proofs on live inputs, each with a screenshot of the real run
([full report](https://github.com/mk12002/Hornwork/blob/main/docs/PROOF.md)):

- **Real malicious Hugging Face models** — CRITICAL on both; on the real payloads Hornwork caught
  3/3 where picklescan and modelscan caught 2/3 and fickling 1/3, with 0 false alarms.
- **The published MCP tool-poisoning attack** — flagged on all three of its tells.
- **Anthropic's skills repo + GitHub's awesome-copilot** (2,000+ files) — low noise, every finding reviewed.
- **Payloads built to create a file if executed** — 0 files created across model, context, agent-config and AI-BOM scans.
- **AI-BOM of a real project** — 0 errors against the official CycloneDX and SPDX schemas.

![Real malicious models caught](https://raw.githubusercontent.com/mk12002/Hornwork/main/docs/proof/png/p03.png)

## Links

- **GitHub:** https://github.com/mk12002/Hornwork — ⭐ if it's useful
- **Docs:** https://mk12002.github.io/Hornwork/
- **Proof report:** https://github.com/mk12002/Hornwork/blob/main/docs/PROOF.md
- **Changelog:** https://github.com/mk12002/Hornwork/blob/main/CHANGELOG.md

Apache-2.0 · Python 3.11+ · defensive-only: Hornwork detects and reports; it never weaponizes.

---

Created and maintained by **[Mohit Kumar](https://github.com/mk12002)** · Apache-2.0 ·
[how to cite](https://github.com/mk12002/Hornwork#author-and-citation)
