# Quick start

Everything below runs against the repository's bundled fixtures, so it works on a fresh
clone with no network.

## Audit your own machine

```bash
hornwork scan
```

Finds every AI agent client you have — Claude Code, Claude Desktop, Cursor, VS Code,
Windsurf, Gemini CLI, Codex, Zed, Cline, Continue — and audits their MCP configs, hooks and
permission settings, installed skills, slash commands, and context files. It also runs
Keepward over each MCP config, so two servers that are harmless alone but form an
exfiltration path together are reported. Nothing is executed; no MCP server is started.

## Scan skills and agent context

The agent-context fixtures are built on demand (a poisoned `AGENTS.md` committed to the
repository would be read by the coding agents working on it):

```bash
python packages/bartizan/fixtures/context/build_fixtures.py /tmp/ctx
bartizan scan context /tmp/ctx/poisoned_repo
```

```
HIGH    S1  S1-override-instructions        AGENTS.md   (Cyrillic і + zero-width space)
HIGH    S6  S6-repository-hook              .claude/settings.json
HIGH    S7  S7-compiled-bytecode            .claude/skills/helper/__pycache__/…
HIGH    P4  P4-filesystem-root-exposed      .mcp.json
MEDIUM  P7  P7-unpinned-server-package      .mcp.json
…
```

Then pin what you reviewed and catch silent changes:

```bash
bartizan lock /tmp/ctx/clean_repo
bartizan lock /tmp/ctx/clean_repo --verify    # exit 1 once anything changes
```

## Scan a model

```bash
bartizan scan model packages/bartizan/fixtures/model/poisoned
```

```
CRITICAL  M1  M1-pickle-shell-exec   pytorch_model.bin
HIGH      M2  M2-pickle-present      pytorch_model.bin
MEDIUM    M4  M4-pickle-without-safetensors
LOW       M7  M7-no-hashes
```

The artifact is **never loaded**. Pickles are disassembled with `pickletools`, which
walks opcodes without executing them.

!!! tip "Pin your models"
    `hf:org/name` resolves against a *mutable* git branch — the publisher can force-push
    and change the weights under you. Use `hf:org/name@<revision>` to pin an immutable
    commit and make the scan reproducible.

## Audit an agent

```bash
keepward audit packages/keepward/fixtures/over_privileged/injectable.yaml
```

```
CRITICAL  A2  A2-injectable-exfil-flow   web_browser -> read_secrets -> tool:send_webhook
HIGH      A3  A3-missing-human-gate      run_shell
```

Every tool here is individually reasonable. The **combination** is not: the agent can
read untrusted web content, read secrets, and send data outward — so an attacker who
plants instructions on a page the agent reads can drive the whole chain.

Add `--recommend` to get a hardened spec and a diff:

```bash
keepward audit agent.yaml --recommend
```

## Inventory a project

```bash
muniment scan packages/muniment/fixtures/sample_project_risky --scan-risk --govern
```

Discovers models, datasets, MCP servers, prompts, tools, dependencies, notebooks, skills,
agent context files, and agent assemblies, then folds in Bartizan's and Keepward's findings and maps the gaps to
NIST AI RMF and EU AI Act controls.

```bash
muniment scan ./project --format cyclonedx > bom.json    # CycloneDX 1.6 AI-BOM
muniment scan ./project --format spdx      > bom.spdx.json
muniment scan ./project --format md        > governance.md
```

## The whole suite

```bash
hornwork scan ./project
```

Sugar for `muniment scan --scan-risk --govern` — the one command to try on a project
(and `hornwork scan` with no argument for your machine).

## Gate a build

```bash
bartizan scan model ./m --format sarif --fail-on high > bartizan.sarif
echo "exit=$?"   # 0 clean · 1 findings at/above threshold · 2 usage error
```

## Diagnose a rule

```bash
bartizan rules debug model ./m           # every signal available for this target
bartizan rules lint                      # rejects a typo'd signal name
bartizan rules show M1-pickle-shell-exec
```

## Next

- [Python API](reference/api.md) — everything above is available as a library
- [CI integration](guides/ci.md)
- [Scanning skills & agent context](guides/context.md)
- [`examples/`](https://github.com/mk12002/Hornwork/tree/main/examples) — runnable scripts
