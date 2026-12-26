# Security Policy

Hornwork is a defensive security tool that, by design, **ingests hostile input** (untrusted model
artifacts, MCP servers, and agent configs). We take its own security seriously.

## Reporting a vulnerability

**Please do not open a public issue for security vulnerabilities.**

Report privately via one of:

- **GitHub Security Advisories** — the "Report a vulnerability" button under the repository's
  **Security** tab (preferred; keeps the report private and tracked).
- **Email** — the maintainer address listed on the GitHub profile, with `SECURITY` in the subject.

Please include:

- The affected package (`hornwork-core`, `bartizan`, `keepward`, `muniment`, or `hornwork`) and version.
- A description of the issue and its impact.
- Reproduction steps or a proof-of-concept (a **benign** one — see below).
- Any suggested remediation.

We aim to acknowledge reports within **72 hours** and to provide a remediation timeline after triage.

## Scope

Security-relevant issues include, but are not limited to:

- A crafted artifact that causes Hornwork to **execute code**, escape its static-analysis boundary, or
  invoke `pickle.load` / `torch.load` / import target code (this must **never** happen in a scan; only
  live MCP inspection and `hornwork observe` start a server, and they say so).
- **A way out of the `hornwork observe` sandbox**: a server that reaches the network, a file, a variable or a
  process of the host, or a run that starts although the sandbox is not sealed. Bugs in Docker or the kernel
  themselves belong to those projects, but tell us if Hornwork could have refused.
- A resource-exhaustion vector (decompression bomb, opcode blow-up, path traversal on extraction) that
  bypasses the limits in `hornwork_core.limits`.
- A **scan bypass** — an input that makes a scan crash, hang, or stop early so that *other* risks in
  the same tree go unreported (for example, a deeply nested JSON file; see
  `packages/hornwork/tests/test_hostile_inputs.py`).
- A scanner **evasion** — an artifact that is genuinely malicious but which Hornwork reports as clean.
  Evasion reports are especially welcome; the adversarial suite exists precisely to catch these.

## Proof-of-concept guidelines

Hornwork is a **defensive, detection-oriented** project. When submitting a PoC:

- Keep payloads **benign and inert** — e.g. a pickle whose payload runs `echo <marker>` or writes a
  harmless sentinel, never anything destructive, network-exfiltrating, or self-propagating.
- Do not include real malware, real secrets, or live C2.
- Mirror the pattern in `packages/bartizan/tests/test_adversarial.py`, which demonstrates code-execution
  detection without any harmful behavior.

## Supported versions

Hornwork is pre-1.0. Security fixes go into the next release, so use the latest one.

| Version | Supported |
|---|---|
| 0.5.x | ✅ |
| < 0.5 | ❌ |

## Our commitments

- **Inspection only.** Hornwork never deserializes or executes the models, code, skills, hooks or
  configs it scans; a regression here is a top-severity bug. Live MCP inspection is the one exception,
  described below. Enforced by a test, not only by discipline
  (`packages/hornwork-core/tests/test_architecture.py`).
- **Deterministic-first.** The optional AI layer is off by default and never gates or downgrades a
  deterministic finding. Text sent to a provider is fenced in spotlighting markers, because it comes
  from the artifact being scanned and is therefore attacker-controlled.
- **Benign fixtures only.** Every test artifact that simulates an attack uses inert markers.
  Agent-context fixtures (poisoned `AGENTS.md`, malicious `SKILL.md`, hostile hooks) are generated at
  test time into a temp directory and never committed, because a poisoned instruction file in this
  repository would be read by the coding agents that work on it.
- **Configs are read, never launched.** The context scanner and the machine audit parse MCP client
  configs, hooks, and skill scripts as data; no server is started and no command runs. A
  stdio MCP server starts only when you ask for live inspection: `hornwork mcp` / `bartizan scan mcp`,
  `keepward audit --scan-parts`, or `bartizan study` and `bartizan rules debug` on an `mcp` target. The
  server's startup code then runs with your privileges, so each of these warns first. Use a container
  for servers you do not trust.
- **Our own CI surface.** The GitHub Action passes every input through `env:` and validates it, so
  adopting the action cannot introduce a script-injection path into your workflow. It runs Python isolated
  from the checkout and does not write its report through a link.
- **Your AI key goes only where you say.** A config file may come with the project being scanned, so it can name only a
  provider address on your own computer. Any other address has to come from an environment variable.
- **Text from a project does not act on you.** Terminal codes, text-direction characters and CI commands in names or
  descriptions are spelled out in every output.
- **Bounded by default.** Every parse has a named limit with an `BARTIZAN_LIMIT_*` override — opcodes,
  archive members, compression ratio, member and total size, nested blobs, regex input, evidence
  length, files walked, and connection time. A malformed value falls back to the default rather than
  disabling the control or crashing the scan.
- **Limits are reported.** When a limit, damage or an unsupported format stops a pickle scan, the result is
  marked `partial` and a HIGH finding says what was not read. `--require-complete` fails on it.
- **No egress unless asked.** Vulnerability lookups are offline by default. `--online` sends package names, versions and CVE
  numbers to OSV, CISA and FIRST, and model names to Hugging Face; the AI layer is
  off and local-first when on, and no ambient credentials are sent to the Hugging Face Hub.

## Known operational caveat

Enumerating a **stdio** MCP server requires spawning it: the protocol has no other way to list its
tools. Bartizan never *invokes* a tool — there is no `tools/call` in the codebase — but it cannot
prevent the server's own module-level code from running with your privileges. The CLI warns on this
path. Scan untrusted servers in a container or VM, or use `bartizan scan toolspec`, which parses a
declared tool-definition file and runs the same P1–P9 rules with nothing spawned.
