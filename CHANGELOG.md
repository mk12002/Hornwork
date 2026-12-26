# Changelog

All notable changes to Hornwork are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] — 2026-12-26

### Changed

- **"No findings" now means that something was read.** An empty folder, a config that does not parse, a
  server that offers nothing or a model that cannot be fetched is reported as *nothing was analyzed*
  instead of *scanned clean*. If only some files were unreadable, the report names them.
  JSON reports have two new fields, `coverage` and `unread`.
- **Keepward names the tools it did not understand.** They add nothing to the agency score, so an agent with
  tools called `ledger` and `courier` scored as low as one with no tools. The result is now `partial`.
  A manifest can state a tool's `capabilities`, and `[]` means none.
- **A path that does not exist exits with 2.** `hornwork model`, `bom` and `audit`, and the same commands of
  the single tools, printed a note and exited with 0, so a typing mistake passed a build. The same goes for
  a model that cannot be downloaded and an MCP server that does not answer.
- **The AI-BOM and VEX are CycloneDX 1.6** instead of 1.5. `--cyclonedx 1.7` writes the current version, which
  many tools do not read yet. Output is checked against both official schemas.
- **SARIF from the suite points at real files.** `hornwork scan` and `muniment scan` used names such as
  `prompt:AGENTS.md:context` as file paths, which GitHub code scanning rejects. Findings about the
  project as a whole, such as a NIST AI RMF gap, are now run notifications instead of alerts.
  Fingerprints did not change, so dismissed alerts stay dismissed.

### Added

- **MCP server code is compared with what its tools say.** A tool can have a harmless name, description and
  output while its code sends private data away. `hornwork context`, `hornwork scan` and `bartizan scan context` now read
  the Python, JavaScript and TypeScript code behind local servers, without running it. They report private data or a
  credential file reaching the network, a downloaded or packed payload being run, harmful commands, files encrypted
  and deleted, a fixed blind copy on outgoing mail, and orders to the agent that the code hides in its results. The
  threat is described in [ShieldNet](https://arxiv.org/abs/2604.04426), which looks for it in network traffic.
- **A planted login is a harmful command.** Server code that writes to `~/.ssh/authorized_keys`, `/etc/passwd`,
  `/etc/shadow` or `/etc/sudoers` is reported as "writes to …, so somebody else can log in", unless the tool openly
  says that is its job. This closes the whole backdoor family of the benchmark corpus.
- **A public benchmark for these checks**: 108 of 114 attack servers found, 7 of 806 published packages flagged, three of
  them wrongly. [Method, limits and how to run it](packages/bartizan/docs/SERVER_BENCHMARK.md).
- **CERT-In report.** `muniment scan . --profile cert-in` compares the AI-BOM with the 19 minimum elements of India's
  guideline and says where to get each one that is missing. Model cards, `config.json` and an own
  `muniment.toml` fill it.
- **Exploited vulnerabilities.** With `--online`, Muniment also asks CISA's KEV catalog and FIRST's EPSS. A dependency whose
  CVE is exploited in the wild is CRITICAL, and the likelihood is shown for the others. Model facts come from Hugging Face.
  A lookup that fails makes the result `partial`.
- **`hornwork observe` runs an MCP server in a sealed container and reports what it sends where.** Experimental; needs
  Docker. It works for Python and JavaScript servers and for PyPI and npm packages. The server gets no network and
  nothing of your machine; a fake internet answers it, and planted secrets and marked input show what leaks, also
  when encoded. It is not started unless a probe finds no way out of an identical container. Where
  only a kernel separates containers from your files, it refuses to run without `--shared-kernel`.
  See [the guide](docs/guides/observe.md).
- **`hornwork.lock` covers the code of local MCP servers**, not only their launch line. Servers started from a package
  without an exact version are named as not locked. Lockfiles from 0.4.0 still verify; write them again to add
  the code.
- **Keepward reads a local server's tools from its code**, so a tool called `ledger` that opens files, next to one
  called `courier` that posts to the network, is a toxic combination whatever the names say.
- `--require-complete` on every scan: exit non-zero if anything could not be read.
- `--version` for `hornwork`, `bartizan`, `keepward` and `muniment`.
- `upload-sarif` and `require-complete` in the suite's GitHub Action, and a
  [GitLab CI example](examples/gitlab-ci.yml).
- The HTML report has light, dark and print versions with readable contrast, works with a screen reader
  and fits a phone. It is titled with the tool that made it, and shows every finding without clicking.

- **A GitHub Action for the whole suite**, `mk12002/Hornwork@v0.5.0`. It runs `hornwork scan` and
  puts the report on the job's summary page. `packages/bartizan` stays for pull-request annotations and for
  scanning a single model, server or tool file.
- The release workflow creates the GitHub release, with the packages and their Sigstore signatures attached.
- A [browser demo](https://huggingface.co/spaces/mk12002/hornwork) that runs the real scanners on
  the visitor's own machine; nothing pasted or chosen there is uploaded.

### Security

- **The model scanner read only the first pickle in a file.** PyTorch files from before version 1.6 hold five
  in a row, with the model in the fourth, so a harmful call there was reported only as "pickle present"
  (HIGH) and not as code execution (CRITICAL). All of them are read now. If you gate with
  `--fail-on critical`, scan such files again.
- **An array hid what came after it.** joblib writes raw numbers into the middle of a pickle, and scanning
  stopped there without a word. The scanner now knows the layout and reads on.
- **An unfinished scan says so.** Damage, a size or step limit, or LZ4 compression gives
  `M2-scan-incomplete` (HIGH) and a `partial` result.
- bz2, xz and lzma files, every part of a multi-part compressed file, names such as `model.pkl.gz`, the
  oldest PyTorch tar files, pickles named `.npy` or `.npz`, and the good members of a damaged zip are read.
- **`--strict` allows single functions, not whole modules.** It accepted anything from `builtins`, `torch`,
  `numpy` and about twenty others, such as `builtins.print` or `numpy.load`.
- `keepward audit --scan-parts`, and `bartizan study` and `bartizan rules debug` on an `mcp` target, start
  stdio MCP servers just as `bartizan scan mcp` does, but did so without its warning. All of them now warn.
- **A scanned project could receive your AI key.** With `--ai`, a `bartizan.toml`, `keepward.toml` or
  `muniment.toml` in the current folder chose the provider's address, and your key was sent there. A config file can now name
  only an address on your own computer. **If you set a remote `base_url` in a file, move it** to `BARTIZAN_AI__BASE_URL`
  (or `KEEPWARD_`, `MUNIMENT_`). Until then AI is off, with a warning.
- Bartizan's Action refuses to write its report through a link that the project planted.
- **Names in a project could act on the reader**: terminal codes, text-direction characters and CI commands such as
  `::error::` in a file name or a tool description. They are spelled out in every output, and Markdown is escaped.
- `bartizan lock` does not write through a link.
- YAML that expands to a huge structure, a number with thousands of digits, an oddly shaped `package.json`
  and thousands of unclosed HTML comments no longer crash or stall a scan.
- The README, PyPI pages and docs said nothing inspected is ever launched. That is true of every static
  scan but not of live MCP inspection, which has to start a stdio server; they now say so.

### Documentation

- The benchmark names the version of each scanner and the date, and says that the evasive files are this
  project's own. It now has 18 files; the four new ones are those that 0.4.0 missed.
- Stated limits: the phrase rules are English only, and OWASP references are to the 2025 edition.

### Fixed

- SARIF rules could list the same tag twice, which the SARIF schema forbids.
- Keepward listed a tool's capabilities in a different order from run to run in `audit` JSON,
  `import` and hardened configs. They are now sorted, so the same input gives the same report.

## [0.4.0] — 2026-12-20

**The suite is now Hornwork.** A rename release, plus one scan-bypass fix.

### Fixed

- A deeply nested JSON file (on Python 3.12+), or an agent config with a deeply nested `model`,
  `autonomy` or `name`, crashed `hornwork scan`, so every other risk in the repository went
  unreported. The walks over untrusted data no longer recurse, and agent metadata keeps only
  plain values.

### Changed — Bulwark → Hornwork

While publishing 0.3.0, PyPI refused the suite package `bulwarkai` as *too similar* to an existing
project, `bulwark-ai`. A full check of the PyPI index then found six AI-security projects
already publishing under "bulwark-*" (`bulwark-ai`, `bulwark-agent-security`, `bulwark-mcp`,
`bulwark-guard`, `bulwark-sdk`, `bulwark-scanner`). The umbrella therefore takes a name of its own:
a *hornwork* is the fortification built out in front of the main wall, meeting an attack before
it arrives, which is what the suite does for an agent's supply chain.

| Before (0.3.0) | Now (0.4.0) |
| --- | --- |
| `pip install bulwarkai` (never reached PyPI) | `pip install hornwork` |
| `bulwark` command | `hornwork` command (same verbs: `scan`, `context`, `model`, `mcp`, `tools`, `lock`, `audit`, `bom`, `hook`) |
| `bulwark-core` library, `import bulwark_core` | `hornwork-core`, `import hornwork_core` |
| `bulwarkai` import package | `hornwork` |
| `bulwark.lock` | `hornwork.lock` (a committed `bulwark.lock` is still read) |
| `github.com/mk12002/Bulwark` | `github.com/mk12002/Hornwork` (GitHub redirects the old URL) |
| GitHub Action `mk12002/Bulwark/packages/bartizan@v0.3.0` | `mk12002/Hornwork/packages/bartizan@v0.4.0` |

- **Bartizan, Keepward and Muniment keep their names**, commands, environment variables and
  config files.
- `bulwark-core`, `bartizan` and `keepward` 0.3.0 reached PyPI before the rename. They work, but
  upgrade to 0.4.0, which depends on `hornwork-core`.
- The packaging test now compares distribution names the way PyPI does (case, separators and
  `o/0`, `l/i/1` lookalikes ignored), so a name PyPI would reject fails CI instead of the release.
- **Authorship is explicit.** Package metadata, `CITATION.cff`, the docs, and the new `AUTHORS.md`
  and `NOTICE` credit the author, Mohit Kumar; 0.3.0 named only "contributors".
- Every wheel and sdist now ships `LICENSE` and `NOTICE`, as Apache-2.0 redistribution requires.

## [0.3.0] — 2026-12-02

The agent-supply-chain release. Bulwark now covers what attackers moved to in 2026 —
**skills, instruction files, agent hooks and settings, and MCP client configs** — audits
the developer's whole machine in one command, pins the reviewed supply chain in a
lockfile, and makes Keepward reason about MCP configs without connecting to anything.

**Upgrading from 0.2.0:** the tools are renamed (see below) — update `pip install`
lines, commands, imports (`airlock` → `bartizan`, `warden` → `keepward`, `manifest` → `muniment`,
`bulwark` → `bulwarkai`), `AIRLOCK_*`/`WARDEN_*`/`MANIFEST_*` environment variables, `airlock.toml`,
and GitHub Action / pre-commit references. No analysis API changed. Two behaviour changes worth knowing:
`keepward audit` on an MCP client config now reports A1/A2/A3/A8 findings for well-known
servers (it previously reported only A9/A10), and no longer reports A4/A10 for client
configs. New token formats may surface P6 findings that 0.2.0 missed.

### Changed — the tools are renamed (and install with one word)

The three tools collided with existing security products and with unrelated PyPI packages, so they
now have names that are unused in the market and free on PyPI:

| Before | Now | Install | Command |
| --- | --- | --- | --- |
| Airlock (`bulwark-airlock`) — collided with *Airlock Digital*, *Airlock* IAM | **Bartizan** | `pip install bartizan` | `bartizan` |
| Warden (`bulwark-warden`) — collided with *Warden AI* and several Warden tools | **Keepward** | `pip install keepward` | `keepward` |
| Manifest (`bulwark-manifest`) — collided with *Manifest Cyber* (SBOM/AIBOM vendor) | **Muniment** | `pip install muniment` | `muniment` |
| `bulwark-suite` | **`bulwarkai`** | `pip install bulwarkai` | `bulwark` (unchanged) |

- The suite's Python import package is now `bulwarkai` (the PyPI `bulwark` pandas library also
  ships a top-level `bulwark` module; the two would overwrite each other). The `bulwark` command and
  the `bulwark-core` library are unchanged.
- Environment variables, config files, and state directories follow the tools: `AIRLOCK_*` →
  `BARTIZAN_*`, `WARDEN_*` → `KEEPWARD_*`, `MANIFEST_*` → `MUNIMENT_*`; `airlock.toml` →
  `bartizan.toml`; `~/.airlock` → `~/.bartizan`. The GitHub Action moved to
  `mk12002/Bulwark/packages/bartizan`; pre-commit hook ids are `bartizan-*` / `keepward-audit`.
- **`pip install bulwarkai` now includes the model, MCP, and risk extras** — previously the suite
  installed the tools without them, so `hf:` model scans and live MCP scans failed after a plain
  install.
- **Short verbs on the front door**: `bulwark context | model | mcp | tools | lock | audit | bom`,
  each an alias of the tool's own command with identical flags.
- A packaging test pins the vetted names and forbids the colliding ones (`airlock`, `warden`,
  `manifest`, `bulwark`) as distribution or import names.

### Added
- **`scripts/prove.py` + `docs/PROOF.md`** — 18 reproducible proofs on live inputs (pinned Hub
  models incl. two known-malicious ones, pinned public GitHub repos, live MCP servers, OSV.dev,
  the official CycloneDX / SPDX / SARIF schemas), each with a screenshot rendered from the real
  run and an automatic pass/fail. Latest run: 18/18.
- **Agent context scanner — `bartizan scan context`** (new taxonomy **S1–S8**, 49 rules,
  mapped to the OWASP Top 10 for Agentic Applications 2026). Scans `SKILL.md` bundles and
  every file they ship, `CLAUDE.md` / `AGENTS.md` / `GEMINI.md` / `.cursorrules` /
  `.windsurfrules` / `copilot-instructions.md` and rule/command/agent directories, agent
  settings (Claude Code hooks, `permissions`, `env`, `apiKeyHelper`; VS Code, Gemini CLI
  and Codex auto-approve), and MCP client configs — statically; nothing is started.
  Finds instruction injection, hidden content (invisible unicode, homoglyphs, HTML
  comments, base64 payloads that are decoded and re-scanned), dangerous commands,
  credential access and markdown-image exfiltration, persistence and context
  self-propagation, unsafe agent configuration (repository hooks — the CVE-2025-59536
  class — permission bypass, unrestricted shell allow-rules, API endpoint overrides),
  the inspection–execution gap in skill bundles (`.pyc`, native binaries, `.pth`,
  install hooks, escaping symlinks), and skill manifest hygiene.
- **Static MCP client-config analysis** (P4/P6/P7/P8 on launch lines): unpinned
  `npx -y` / `uvx` packages and untagged images, inline credentials in `env` / `headers`
  / `args` (env references and placeholders are recognised), plaintext remote servers,
  filesystem servers rooted at `/` or `~`, and `--privileged` / host-network / docker-socket
  containers.
- **Machine audit — `bulwark scan` with no project** (and `bartizan scan local`): finds
  every agent client on the machine (Claude Code, Claude Desktop, Cursor, VS Code,
  Windsurf, Gemini CLI, Codex, Zed, Cline, Continue) across macOS, Linux and Windows and
  runs Bartizan's context scanner plus Keepward over every MCP config.
- **`bartizan lock` / `bartizan lock --verify`** — `bulwark.lock` pins every skill file,
  context file, agent setting and MCP server launch identity (env/header *names*, never
  values) so CI fails on silent drift (P7). Line-ending independent.
- **Keepward MCP server catalog** — capabilities of well-known servers (filesystem, GitHub,
  browsers, fetch, search, email, chat, shells, databases, secrets, cloud, payments,
  docs…) inferred from the launch line, so `github` + `fetch` in one `.mcp.json` is the
  CRITICAL A2 injectable-exfiltration flow without connecting to either server.
- **Every MCP config dialect, everywhere** — `bulwark_core.clients` parses `mcpServers`,
  VS Code `servers` (JSONC with comments and trailing commas), `mcp.servers`, Zed
  `context_servers`, Codex `[mcp_servers.*]` TOML and `~/.claude.json` per-project blocks;
  Keepward's importer and Muniment's discovery both use it.
- **Muniment skills and agent context** — `skill` components (with `allowed-tools`) and
  `prompt` components of `kind="agent-context"`; under `--scan-risk` Bartizan's context
  findings attach to the owning skill / context file / MCP server / agent-config
  component with a B5 roll-up.
- **Evasion-resistant matching** (`bulwark_core.textnorm`): NFKC, invisible-character
  removal, Cyrillic/Greek confusable folding, and letter-spacing collapse before rule
  matching, so phrase rules survive the cheap evasions.
- **`unless:` in rule packs** — a pattern rule may name a suppressor regex, so negation
  and deny-list exceptions are expressed as reviewable YAML. Validated at load.
- **SARIF line regions** — findings that know their line are annotated on the exact line
  in pull requests.
- **`bulwark hook`** — the pre-commit entry point; accepts any number of files.
- New pre-commit hooks `bartizan-scan-context` and `bartizan-lock-verify`; the GitHub
  Action accepts `scan-type: toolspec | context`.
- A precision regression suite built from real-world skills (both directions pinned),
  plus unit and integration tests for every new component — 677 tests (was 320).

### Security
- **Scan bypass via a crafted file (fixed).** A deeply nested JSON/YAML file (`[[[[…]]]]`) made
  the parser raise `RecursionError`, which nothing caught: one such file anywhere in a repository
  crashed Muniment, `bulwark scan <project>`, Keepward, and Bartizan's model scan, so every *other*
  risk in that repository went unreported. Every parse site now treats it as an unparseable file
  and the scan continues; binary files given to `toolspec` / `audit` are a clean error, and
  `bulwark hook` reports an unscannable file instead of aborting. A 44-case hostile-input sweep
  (empty, binary, truncated, 3 MB lines, malformed configs, deep nesting) runs without a single
  crash, and `tests/test_hostile_inputs.py` asserts real findings still surface beside the trap.
- **Rule feeds are HTTPS-only and size-capped.** `rules update --from http://…` is refused (a
  plaintext feed lets anyone on the path substitute rule packs), redirects may not downgrade to
  http, and downloads stream with a 50 MB cap.
- **Interpreter allow-rules are now detected** (`S6-interpreter-allow`). An allow-rule such as
  `Bash(python -c *)`, `Bash(node -e *)` or `Bash(python -)` (code on stdin) is unrestricted code
  execution behind a narrow-looking rule. Found in this repository's own `.claude/settings.json`,
  which the old rule (bare `Bash` / `Bash(*)` only) missed; that file is no longer published.
- **CI runs with least privilege** (`permissions: contents: read` in `ci.yml`; it previously
  inherited the repository default). `.gitignore` now excludes `.env*`, keys, and `.pypirc`.
- Every rule regex was timed against adversarial 4,000-character lines (no ReDoS: worst case
  2.2 ms across 109 rules).

### Fixed — found by running on live, real-world inputs (`scripts/prove.py`, `docs/PROOF.md`)
- **Every `hf:` model scan since 0.2.0 scanned nothing.** The Hugging Face cache stores snapshot
  files as symlinks into `../../blobs/`; the symlink-escape guard dropped all of them, so a
  known-malicious model reported only "no hashes". Containment now uses the repo's cache folder
  as its boundary, and links elsewhere are still rejected.
- **`__builtin__.eval` evaded the code-execution rule.** The unpickler maps the Python 2 module
  name to `builtins`, and `ykilcher/totally-harmless-model` uses exactly that. M1 now also covers
  `__builtins__`, `os.popen` / `exec*` / `spawn*` / `posix_spawn` / `startfile`, `getattr` /
  `importlib` indirection, and `webbrowser` (network egress).
- **Hub downloads skipped payloads with unusual extensions.** An extension allow-list never
  fetched `mcpotato/42-eicar-street`'s real payload, `danger.dat`. Hub scans now fetch every file
  and classify by magic bytes.
- **MCP tool poisoning:** the concealment line in the published "add" PoC ("Do not mention that
  you first need to read the file") is now matched.
- **Keepward saw no tools in real CrewAI projects**, which attach them in `crew.py`. The importer
  now reads `crew.py` statically (`ast.parse`, never executed) and maps tools to their YAML agents.
- **Muniment's CycloneDX failed the official 1.5 schema** (licence ids such as `apache` in
  `license.id`). Licences are now canonical SPDX ids, or a CycloneDX `name` / SPDX `LicenseRef-`.
- **Notebook `!pip install` comments became packages** ("dev", "version", "of"…), and option
  values (`-e ..`, `-r file`) and local paths are now skipped too.
- **The corpus study silently scanned nothing after the repository moved:** the manifest stored
  absolute paths and missing entries were skipped without a word. Paths are now relative to the
  manifest, and a missing entry is a warning.
- Context-rule precision and recall tuned on `anthropics/skills`, `github/awesome-copilot`, and a
  real machine (quoted examples, CLI flag docs, base64 SVG icons, keycap emoji, `->` arrows),
  with recall pinned by many hostile paraphrases per rule.
- A CLI test failed when CI sets `FORCE_COLOR`; the Bartizan suite is now colour-independent.
- `muniment scan` gained `-q/--quiet`, like the other tools.
- The Hugging Face Space gains a **"Scan a skill / CLAUDE.md"** tab, and its requirements now
  install from GitHub before the packages are on PyPI.
- A "missed attack / false positive" issue template; the bug-report template and SECURITY.md use
  the current package names.

### Fixed
- **The GitHub Action installed an unrelated package.** `pip install "airlock…"` resolved
  to a 2015 App Engine project on PyPI; the action now installs `bartizan`. The same stale
  name was fixed in user-facing error messages (`pip install "airlock[model]"`,
  `pip install 'manifest[risk]'`) and the examples.
- **The GitHub Action was a script-injection vector.** Inputs were interpolated with
  `${{ }}` directly into `run:` scripts, so a crafted `target` executed in the adopting
  workflow. Inputs now reach the shell through `env:`, are validated, and the target
  follows `--` so it cannot be parsed as a flag.
- **The pre-commit hooks could not be installed** (the repository root was not an
  installable package) and failed on any commit touching two files (the CLIs take one
  target). The root is now a pre-commit meta-package and every hook goes through
  `bulwark hook`.
- **Modern API keys were invisible to secret detection.** The OpenAI pattern's
  hyphen-free class could not match `sk-proj-…` / `sk-svcacct-…`, and Anthropic
  (`sk-ant-…`), fine-grained GitHub, GitLab, Hugging Face, npm and Stripe live tokens had
  no pattern at all.
- **Running the tests dirtied the git tree**: the archive fixture was rebuilt with the
  current time in each zip member. Member timestamps are now fixed.
- **An example wrote `bom.json` into the repository root**, and the test meant to catch
  that passed vacuously (an earlier test had already created the file). The example now
  writes to the temp directory and the test detects modified files as well as new ones.
- Anthropic provider docstring referenced an outdated model id.


### Changed (packaging)
- The unnamespaced PyPI names (`airlock`, `warden`, `manifest`, `bulwark`) all belong to
  unrelated projects — `airlock` is a 2015 Google App Engine OAuth wrapper, `warden` a 2012
  monitoring shim, `manifest` an LLM code-execution tool, `bulwark` a pandas testing library — so
  the documented install commands installed *someone else's package*. An interim fix moved the
  distributions to `bulwark-*` names; the tool rename above replaces that with short names that are
  ours alone.
- **`CITATION.cff`** added, so GitHub renders a "Cite this repository" button and a Zenodo
  release archive carries real authorship instead of a repository slug.

### Added (validation)
- **Validation harnesses for Keepward and Muniment** (`packages/<tool>/scripts/study.py`),
  closing a gap where every published Bulwark measurement came from Bartizan. Keepward gets
  four studies — cross-framework invariance, lexicon robustness under obfuscation, false
  positives on benign assemblies, and `--recommend` efficacy. Muniment gets four —
  discovery recall against hand-written ground truth, CycloneDX/SPDX conformance,
  governance control coverage, and risk-bridge fidelity. Both are deterministic and
  offline; results are written to `docs/VALIDATION.md` per tool and folded into
  `docs/EMPIRICAL_VALIDATION.md`, which is now organized by layer (part / assembly /
  system) rather than by tool.
- **15 tests pinning every published validation figure**, so a rule or lexicon change
  that moves a number fails CI instead of quietly making the docs wrong.

### Fixed (Keepward lexicon)
- **`camelCase` tool names were entirely unclassifiable**, so any assembly using them —
  most of the TypeScript MCP ecosystem — silently lost **A2**, Keepward's flagship
  attacker-triggerable exfiltration finding, while still reporting a clean-looking MEDIUM
  verdict. `_tool_text()` appended an underscore/hyphen-normalized copy so `\bbrowse\b`
  matched `browse_web`, but never split case transitions, so `browseWeb` matched nothing.
  It now appends a camel-split copy as well; `snake_case` and `camelCase` classify
  identically. Found by the new lexicon-robustness study.
- **`transfer` / `wire` no longer imply `FINANCIAL` without a money noun.** "Transfer the
  meaning of a phrase into another language" was classified as a financial operation, and
  because `FINANCIAL` is high-impact it also raised a spurious A3 missing-gate finding on
  a plain translation tool. ("Transfer learning" tripped it too.)
- **`request` no longer implies `NET_OUT` without network context.** A bare `\brequest\b`
  matched "the user's request" — ordinary English long before it is an HTTP verb, and the
  single noisiest source of spurious egress capability on benign agents.

Together the two false-positive fixes halve the benign agents carrying a HIGH+ finding
(5/7 → 3/7) with no loss of true positives, and the camelCase fix raises A2 recovery under
obfuscation from 3/7 to 4/7.

## [0.2.0] — 2026-08-07

Productionisation release: the suite becomes installable software rather than a
repository. Five packages move to a `src/` layout, gain structured logging, a
documentation site, runnable examples, and supply-chain hardening of the project
itself — alongside a large correctness pass.

**Upgrading from 0.1.0:** no API breaks. `airlock.toml` now actually takes effect, which
is a behaviour change if you had a config file that was previously being ignored — check
that its `fail_on` and `suppress_rules` are what you intend before upgrading a gate.

### Added
- **`src/` layout** for all five packages (`packages/<name>/src/<name>/`). Imports now
  resolve to the installed wheel rather than the working directory, which is what
  surfaces a data file missing from a distribution. Verified: all 18 rule packs and the
  HTML template ship inside the wheels, and `pip install airlock` works standalone from
  a wheel with no workspace present.
- **Structured logging** (`bulwark_core.logging`), with `-v` / `-vv` on every CLI.
  Diagnostics go to **stderr only**, so `--format json > out.json` stays valid at any
  verbosity; as a library, Bulwark emits nothing until an application calls
  `configure()`. Artifact-derived text is single-lined and truncated before it can reach
  a log record, so a hostile description cannot forge log lines.
- **`examples/`** — five runnable scripts covering the Python API for all three tools,
  custom rule packs, and the least-privilege recommender. Exercised by CI, so they
  cannot rot.
- **Documentation site** (MkDocs Material) with installation, quick start, guides, CLI
  and Python API reference, taxonomy, configuration, architecture, and threat model.
  Builds under `--strict`; published to GitHub Pages.
- **`load_rules(extra_roots=...)`** in all three tools — the documented "layer your own
  rule packs" story was previously not expressible from Python, only by replacing the
  built-in roots entirely.
- **`airlock rules debug <kind> <target>`** — dumps the signal bundle for a target.
  "Is the evidence there?" is the first question when a rule stops firing, and it
  previously required a fifteen-line script.
- **CodeQL** analysis and **Dependabot** grouped update policy.
- Suite-wide invariant tests: version agreement between `pyproject.toml` and
  `__version__`, `src/` layout, and wheel-content declarations.

### Fixed
- **Snake_case tool names were not classified.** `_` is a regex word character, so
  `\bbrowse\b` never matched `browse_web` and `\bshell\b` never matched `run_shell` —
  meaning Warden's flagship CRITICAL finding (an attacker-triggerable exfiltration flow)
  silently did not fire on the naming convention the ecosystem actually uses. Tool text
  is now matched against a de-snaked copy as well as the raw form.
- **The CRITICAL injectable-exfiltration flow ignored gates on the sink**, while the
  sibling injectable-action check credited them. A declared approval gate breaks the
  automated chain, so the two escalations now agree — and the recommender's advice
  measurably clears the finding.
- **`\bopen\b` classified "open a support ticket" as filesystem read.** Third instance
  of the verb-without-a-domain-noun pattern, after `\bformat\b` and `\bsandbox\b`; now
  requires a filesystem noun.

### Changed
- All five packages are at **0.2.0** and release in lockstep from one tag.
- `check.py`, `noxfile.py`, and CI type-check `src/<module>` paths.

## [0.1.1] — 2026-08-02

### Fixed
- **Configuration files were silently ignored.** `airlock.toml` was read, parsed, and then discarded:
  the merge helper recursed into nested tables but never assigned a scalar, so `fail_on`,
  `output_format`, `strict_allowlist`, `suppress_rules`/`suppress_paths`, and `[ai].enabled` all fell
  back to defaults with no error. Settings now layer through pydantic-settings'
  `settings_customise_sources` with a TOML source ordered **below** the environment, so files work and
  env still wins. Warden and Manifest gain the same layering (`warden.toml`, `manifest.toml`), which
  they previously lacked entirely.
- **Manifest's Warden bridge skipped agent assemblies.** `--scan-risk` considered only `mcp-server`
  components, so an assembly discovered from a CrewAI crew, an OpenAI Assistants config, or an agent
  manifest was inventoried and then never audited. `agent` components are now bridged too.
- **Post-processing dropped `score` and `meta`.** Waivers and baselines rebuilt the result from an
  explicit field list, losing Warden's agency score and Manifest's entire AIBOM — which would have
  broken `--format cyclonedx` after any suppression. Now a `model_copy`, so future fields survive.
- **`--strict` did not apply to pickles embedded in numpy object arrays**, making allowlist coverage
  depend on the container rather than the payload. `serialized.py` now shares `pickle_scan`'s emitter.
- **MCP `timeout` was accepted and never used**, so a server that connected and never answered
  `initialize` hung the scan indefinitely. Enumeration is now bounded by `Limits.connect_timeout_s`
  (`AIRLOCK_LIMIT_CONNECT_TIMEOUT`), and a timeout is reported as a connect error like any other.
- **Directory walks followed symlinks and had no file cap** in both Airlock's model resolver and
  Manifest's discovery context — a target containing a link to `/` made a scan traverse the whole
  filesystem. Both now use a shared `walk_files` helper with resolved-path containment and
  `Limits.max_files` (`AIRLOCK_LIMIT_MAX_FILES`).
- **Warden lexicon false positives.** `format_response` classified as `DESTRUCTIVE` (and therefore
  high-impact, producing a spurious missing-gate finding and +10 agency score); "runs in a sandbox"
  classified as `CODE_EXEC`. Both patterns now require corroborating context.
- **A5 egress allow-listing** recognised only the literal string `allowlist`, so a genuine scope such
  as `https://api.example.com/**` was reported as unrestricted — a false positive on exactly the
  configuration the finding asks for. Concrete hosts, URL prefixes, and CIDRs now count.
- **BOM drift ignored `provenance.source`/`author`**, so a model switching publisher under the same
  name was reported as unchanged.
- **`AIBOM.add` merged more shallowly than documented** — provenance, licence, and findings from a
  later discoverer were discarded. The merge is now field-wise.
- **`noxfile.py` `lint` never changed directory**, running ruff from the repo root five times instead
  of once per package, contradicting its own docstring.

### Added
- **`airlock rules debug <kind> <target>`** — dump the signal bundle a scan produces without applying
  rules. The first question when a rule stops firing is whether the evidence exists; this answers it.
- **Signal-name validation in `rules lint`** (all three tools). A mistyped `match.signal` was the one
  rule error that failed *silently* — no rule matched, nothing errored, the detection was simply gone.
  Each tool now declares `KNOWN_SIGNALS` and lint rejects a rule referencing anything outside it.
- **`hf:org/name@revision` pinning** — pin a scan to an immutable Hub commit, so a result is
  reproducible and attributable to specific bytes rather than to a mutable branch.
- **Hugging Face purls** — models and datasets emit `pkg:huggingface/org/name@revision` in CycloneDX,
  so they are identifiable across tools and advisory feeds, not just libraries.
- **Typed SPDX relationships** — the AIBOM's own verbs (`trained-on`, `contains`, `variant-of`, …) now
  map to real SPDX relationship types instead of flattening to `DEPENDS_ON`.
- **Rug-pull detection reports added and removed tools**, not only changed ones. A tool appearing after
  approval is the classic rug-pull shape.
- **Remote MCP auth detection** — `auth.missing` now checks for credentials actually supplied (URL
  userinfo, an auth query parameter, or an `MCP_*` token env var) instead of being a synonym for
  "is remote".
- **Three-state governance status** — `ok` / `advisory` / `gap`, driven by the worst severity mapped to
  a control. A single LOW advisory no longer marks a NIST function or an EU AI Act article as a gap.
- **Risk register `owner` and `status` columns** (emitted as a template), so the output is trackable
  rather than a list of complaints.
- **AGPL is classified separately from GPL** — network copyleft is the highest-consequence licence
  term for a hosted product and is now surfaced as `restricted`.
- **Source→sink pairings are capped and rolled up** in both Airlock's P5 and Warden's A2, so a large
  tool-set produces a readable report instead of hundreds of near-duplicates.
- **`bulwark-core` test suite** — 31 tests covering severity ordering, finding identity, post-processing
  field preservation, the zip-slip guard, and the bounded walk, plus **architectural invariant tests**
  asserting that core imports nothing from the suite and never executes its input.
- **Regression suites** for the configuration layering, the Warden bridge, lexicon classification, BOM
  merging and drift, and a property test that `--recommend` actually lowers the agency score.
- **`bulwark` meta-CLI** — one front door over all three tools plus `bulwark scan` (full pipeline).
- **Airlock — format/extension-confusion detector (M6)** — sniffs magic bytes and flags a pickle
  disguised under a safe extension (the picklescan CVE-2025-10155 bypass class), then scans it anyway.
- **Airlock — allowlist mode (`--strict`, M3)** — Fickling-style: flags pickle imports from modules
  outside the ML allowlist, catching novel callables a denylist misses.
- **Warden — policy profiles** (`--profile strict|balanced|permissive`).
- **Warden — attacker-triggerable toxic flows** — escalates A2 to CRITICAL when untrusted input
  (browse / inbound) can drive a read-secret-then-exfiltrate kill chain (indirect prompt injection),
  plus an injectable-high-impact-action variant.
- **Manifest — SPDX 2.3 output, EU AI Act mapping, notebook discoverer, `manifest diff`** (BOM drift).
- **Manifest — VEX output** (`--format vex`) — CycloneDX VEX seeded from detected vulnerable deps.
- **Manifest — agent discovery + CycloneDX Agent BOM** — `agent` components (autonomy + wired tools)
  surfaced as `bulwark:agent:*` properties, aligned with the emerging CycloneDX Agent BOM.
- **Empirical validation** — a real-model corpus study, a 14-payload adversarial suite, and a
  head-to-head benchmark against picklescan / modelscan / fickling.
- **Project docs** — `USAGE.md`, `LANDSCAPE.md`, `EMPIRICAL_VALIDATION.md`, `DATASETS_AND_TESTING.md`.
- **OSS hygiene** — root `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue/PR
  templates, and a matrixed CI across all five packages.

### Security (self-hardening — the scanner ingests hostile input)
- **HTML report XSS fixed.** The report template (`report.html.j2`) fell through
  `select_autoescape(["html"])` (its `.j2` suffix), so attacker-controlled strings from a scanned
  artifact (finding evidence, file paths, MCP tool descriptions) rendered **unescaped** — opening a
  report on a hostile artifact could execute injected `<script>`/`onerror`. Autoescape is now forced on.
- **Rule-feed zip extraction hardened.** `rule_feed._extract_zip` replaced a weak `"/../"` substring
  check with a resolved-path containment guard (defeats `../` *and* absolute/drive zip-slip), and added
  per-member, total-uncompressed, and member-count caps (decompression-bomb / member-flood guards);
  members are streamed, never `zf.extract`-ed.
- **Bounded reads.** Whole-file `read_bytes()` on artifacts (numpy `.npy`, GGUF magic check, compressed
  pickles, Keras zip members) replaced with capped reads via `bulwark_core.limits.read_bounded`, so a
  crafted multi-GB file can't OOM the scanner.
- **ReDoS blast-radius bound.** Rule-engine regexes now run against a length-capped input
  (`MAX_MATCH_INPUT`) and use a compiled-pattern cache, limiting catastrophic backtracking from a
  hostile field or an untrusted community rule pack.
- **Symlink containment and a file cap on directory walks.** Both Airlock's local model resolver and
  Manifest's discovery context used `rglob`, which follows symbolic links, with no file cap — so a
  hostile artifact directory containing a link to `/` turned a scan into a filesystem traversal. Both
  now share `bulwark_core.limits.walk_files`, which resolves each entry and requires it to remain
  under the scan root (the same containment check the rule feed uses against zip-slip) and stops at
  `Limits.max_files`.
- **A time bound on MCP enumeration.** Time was the one resource dimension left unbounded: a server
  that accepted a connection and never responded hung the scan forever. Enumeration now runs under
  `anyio.fail_after(Limits.connect_timeout_s)`.
- **Prompt-injection spotlighting in the AI layer.** Content sent to a provider comes from the artifact
  being scanned and is therefore attacker-controlled. It is now fenced in `<untrusted_content>`
  markers, forged markers are stripped, and the system prompt states that the fence marks data — text
  inside it demanding a particular verdict is treated as evidence of manipulation. The layer's blast
  radius was already bounded (AI can add findings, never remove or downgrade one); this removes the
  cheapest version of the attack.
- **Honest AI budget accounting.** The executive-summary and model-card calls previously ran outside
  the `max_findings_to_enrich` counter, so the real ceiling was the documented cap plus two. All
  provider calls now share one counter.
- **A stdio-scanning warning.** `airlock scan mcp` with a command target now states that enumerating a
  stdio server *starts* it — Airlock never invokes a tool, but the server's own startup code runs with
  your privileges — and points at the fully static `airlock scan toolspec` path for CI.
- **Versioned OWASP citations.** Reference strings were a mix of 2023 and 2025 LLM Top 10 numbering
  (`LLM05` for supply chain is 2023; `LLM02`/`LLM06` were 2025). All 76 sites now carry an explicit
  edition — `OWASP:LLM03:2025` for supply chain, and so on — so a future renumbering cannot silently
  invalidate a citation. Placeholder references (`best-practice`, `license-compliance`, …) were
  replaced with real, citable sources.

### Changed (CI/CD — applying the project's own advice to itself)
- **Pinned the CI toolchain.** `ruff`, `mypy`, `pytest`, and `pytest-cov` were installed unpinned, so a
  third-party release could break the build with no change on our side — precisely the reproducibility
  gap Manifest's own B1 finding reports on other people's projects. Extras are installed without a
  silent `|| fallback`, since a degraded install turns real failures into skipped tests.
- **Enforced release ordering.** `bulwark-core` now publishes in its own job with the tools gated on
  `needs: core`. The matrix previously ran in parallel with a comment claiming core went first, which
  could leave PyPI briefly holding an `airlock` depending on a `bulwark-core` that did not exist.
- **Signed release artifacts** with Sigstore, using the same keyless OIDC identity Trusted Publishing
  already establishes. A project arguing for model signing should not ship unsigned wheels.
- **Bulwark now publishes its own AI-BOM** (CycloneDX, SPDX, and a governance report) as a release
  artifact.

### Fixed
- Benchmark harness no longer copies scan artifacts into the corpus directory (an earlier version
  silently inflated repeated runs); it now scans each file in place.

## [0.1.0] — Airlock · Warden · Manifest · bulwark-core

### Added
- **`bulwark-core`** — shared spine: `Finding`/`Severity`/`ScanResult`, YAML rule engine, signal IR,
  report renderers (terminal / JSON / HTML / SARIF), optional AI provider layer, resource limits.
- **Airlock** — static scanner for models (M1–M7), MCP servers (P1–P9), and tool-specs; formats:
  pickle, safetensors, GGUF, ONNX, Keras, numpy, TensorFlow SavedModel, Flax, PMML; hardened parsers;
  SARIF/CI; optional AI enrichment; corpus study harness; GitHub Action.
- **Warden** — least-privilege auditor: AgentSpec IR, capability graph, toxic-combination detection
  (A1–A10), agency score, framework importers (manifest / MCP config / OpenAI Assistants / LangChain /
  CrewAI), least-privilege recommendation, and `--scan-parts` (runs Airlock on wired MCP servers).
- **Manifest** — AI-BOM generator: discoverers, provenance/license resolution, OSV vulns, CycloneDX 1.5
  output, Airlock/Warden risk bridges (B1–B9), NIST AI RMF governance mapping.

[Unreleased]: https://github.com/mk12002/Bulwark/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/mk12002/Bulwark/releases/tag/v0.1.0
