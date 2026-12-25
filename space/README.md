---
title: Hornwork — AI Agent Supply-Chain Security
emoji: 🛡️
colorFrom: indigo
colorTo: gray
sdk: static
app_file: index.html
pinned: false
license: apache-2.0
short_description: Scan skills & CLAUDE.md, audit an AI agent, or scan a model.
tags:
  - security
  - ai-safety
  - supply-chain
  - agents
  - mcp
  - static-analysis
---

# 🛡️ Hornwork

**Security for the AI agent supply chain.** This Space demos the
[Hornwork](https://github.com/mk12002/Hornwork) suite. The scanners run inside your browser: nothing you
paste or choose is uploaded anywhere, and nothing is ever executed. For the full tool: `pip install hornwork && hornwork scan`.

## 📜 Scan a skill / CLAUDE.md (Bartizan)

Paste a `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, or `.cursorrules`. Bartizan looks for
instructions that hijack the agent ("ignore previous instructions"), hide actions from you,
point it at credential stores, exfiltrate data through markdown images, or persist by
rewriting other instruction files. Every line is normalised first — look-alike Cyrillic
letters, invisible zero-width and unicode-tag characters, letter-spacing, and base64 are
undone — so the usual hiding tricks don't work. The *Malicious skill* example uses several of
them; the *Normal CLAUDE.md* example shows it stays quiet on ordinary instructions.

## ⚖️ Audit an agent (Keepward)

Paste an agent config — Keepward's own manifest YAML, an OpenAI Assistants payload, a CrewAI
`agents.yaml`, or an `.mcp.json`. It normalizes all of them into one internal shape, builds
a capability graph, and looks for **source → sink reachability**.

The point is *composition*. A tool that reads secrets is fine. A tool that sends HTTP is
fine. Both wired into one agent is an exfiltration path that neither tool has alone — and
if the agent also ingests untrusted content, an attacker can trigger it by planting
instructions on a web page it visits. Keepward calls that `A2`, and escalates it to CRITICAL
when all three conditions hold.

"Harden it" then rewrites the config to least privilege: gate high-impact tools, sandbox
execution, replace wildcard scopes, add runaway guards. It will *not* delete a tool to
break a toxic combination — that changes what the agent is for, so it raises an advisory
and leaves the decision to you.

## 🔒 Scan a model (Bartizan)

Choose a model artifact. Bartizan disassembles pickle opcodes and reads format headers to
find code-execution payloads, `trust_remote_code`, archive smuggling, and provenance gaps.

**Bartizan never unpickles, imports, or executes what it scans.** It is a static analyzer —
which is what makes it safe to point at a file you don't trust. Here the file also never
leaves your computer. Files are capped at 25 MB; run it locally for real models.

On a benchmark of 18 evasive-but-benign pickle files made by this project — protocol variants,
`STACK_GLOBAL`, gzip/zlib compression, base64 staging, `.npy` object arrays, torch-style
zips, the old PyTorch layout, joblib arrays, and extension spoofing — Bartizan catches **18/18**,
against 12 for picklescan 1.0.5, 9 for modelscan 0.8.8, and 9 for fickling 0.1.13. All four post **0/18** false alarms on real benign models.

## Run it yourself

```bash
pip install bartizan keepward

bartizan scan model hf:org/name@revision
keepward audit agent.yaml --recommend
```

[GitHub](https://github.com/mk12002/Hornwork) ·
[Documentation](https://mk12002.github.io/Hornwork/) ·
[Validation & methodology](https://github.com/mk12002/Hornwork/blob/main/docs/EMPIRICAL_VALIDATION.md)

---

Hornwork is a **defensive** security project. It detects and reports risk; it never
weaponizes. Every fixture and example in this Space is benign and inert. Apache-2.0.

Created by [Mohit Kumar](https://github.com/mk12002) · Apache-2.0
