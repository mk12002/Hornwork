# Competitive & Research Landscape

Where Hornwork sits among existing tools, platforms, and academic work in AI supply-chain and agent
security (first surveyed July 2026; **refreshed December 2026**). Organized by the layers Hornwork
covers — **parts** (Bartizan: models, MCP servers, and now agent context), **assembly** (Keepward),
**system** (Muniment) — plus commercial platforms and research.

> TL;DR (Dec 2026): every layer now has serious open-source prior art. MCP/agent scanning matured fast
> (Snyk **agent-scan**, Cisco **mcp-scanner** + **skill-scanner**), model scanning broadened (Promptfoo
> **ModelAudit**, 40+ formats), and AI-BOM tools multiplied (**agent-bom**, Trusera **ai-bom**,
> **SkillBOM**, cdxgen). "One open tool across all layers" is no longer unique — agent-bom covers a
> similar span. Hornwork's defensible position is narrower and sharper: **it fixes what it finds**
> (Keepward's least-privilege rewrite), it is **deterministic, offline, and CI-native** with no required
> LLM or cloud service, it treats **agent context (skills, CLAUDE.md, hooks) as a first-class target**
> with measured precision, and it **pins the reviewed supply chain** (`hornwork.lock`).

---

## 1. Model / pickle scanning (Bartizan's model scanner)

This is the most mature space — and the one Bartizan overlaps most directly.

| Tool | By | Notes |
| --- | --- | --- |
| **picklescan** | open source | Fast, HF-Hub-integrated; disassembles pickles, flags dangerous globals. The de-facto baseline. |
| **ModelAudit** | Promptfoo | Open source (MIT); the broadest format coverage in 2026 (**42+ formats**), plus license/secret checks and a Rust pickle core. Bartizan covers fewer formats. |
| **ModelScan** | Protect AI (now Palo Alto) | Open source; covers Pickle, PyTorch, Keras (H5 + v3), TF SavedModel, NumPy, Joblib. |
| **Guardian** | Protect AI | Commercial; "widest/deepest set of model scanners" — deserialization, architectural backdoors, runtime threats; native HF integration. |
| **Fickling** | Trail of Bits | Decompiles pickle streams to readable Python; in **Sept 2025** added an **allowlist-based** scanner (allow known-safe imports, block the rest) — the inverse of denylist detection. |
| **JFrog model scanner** | JFrog | Proprietary; one of the three scanners HF runs on every upload. |

**How the ecosystem actually works:** Hugging Face runs **picklescan + ModelScan + JFrog** on every
uploaded file; Protect AI's Guardian is also integrated. As of April 2025, Protect AI had scanned
**4.47M model versions across 1.41M repos and flagged ~352K unsafe/suspicious issues across ~51.7K
models**. Roughly **45% of popular HF models still use pickle** (CCS 2025).

**The 2025 evasion wave — directly relevant to Bartizan's design.** Multiple critical bypasses of
picklescan were disclosed in 2025: a **file-extension bypass** (CVE-2025-10155, CVSS 9.3 — renaming a
malicious pickle to `.bin`/`.pt` made picklescan misclassify and skip it), three zero-days fixed in
**0.0.31** (Sept 2025), and four more found by Sonatype (Dec 2025). Cisco published **structure-aware
fuzzing** to harden pickle scanners. These are exactly the obfuscation classes Bartizan's
**adversarial suite** targets (compression, extension/format confusion, base64 staging) and where the
**picklescan benchmark** shows Bartizan catching evasive payloads picklescan misses — see
[`EMPIRICAL_VALIDATION.md`](EMPIRICAL_VALIDATION.md).

**Research:** *PickleBall* (arXiv 2508.15987) — secure deserialization by synthesizing per-model safe
loaders; *SafePickle* (arXiv 2602.19818) — ML-based malicious-pickle detection.

**Where Bartizan fits:** open-source, same formats as ModelScan **plus** GGUF/Flax/PMML and
base64-nested/compressed handling; a benign, reproducible **adversarial + benchmark** methodology that
runs Bartizan head-to-head against **picklescan, modelscan, and fickling** (on
this project's own 18 evasive files they catch 18, 12, 9 and 9; all four post zero false positives on benign models); and — unlike all of
the above — it is *one target type of three in a composable suite*. It does **not** claim Guardian's
scale/battle-testing or runtime protection.

Two Bartizan detectors are drawn directly from the 2025 findings above:
- **Format/extension-confusion (M6)** — sniffs magic bytes and flags a pickle disguised under a safe
  extension, closing the CVE-2025-10155 bypass class *and* scanning the hidden pickle anyway.
- **Allowlist mode (`--strict`, M3)** — Fickling-style: reports every imported name that is not
  on the ML allowlist, catching novel callables a denylist misses (no false positives on 28 public models).

---

## 1b. Agent skills, instruction files, and hooks (Bartizan's context scanner) — new in 2026

The 2026 attack surface. Skills (`SKILL.md` bundles) are installed from registries; instruction files
(`CLAUDE.md`, `AGENTS.md`, `.cursorrules`) arrive with a `git clone`; client settings run hooks.

| Signal | Source |
| --- | --- |
| **36%** of agent skills had prompt-injection flaws; **1,467** malicious payloads (ToxicSkills) | Snyk research |
| SKILL.md "context poisoning" that persists by writing into `CLAUDE.md` / `AGENTS.md` | Cloud Security Alliance research note (May 2026) |
| **CVE-2025-59536** — repository-defined Claude Code hooks ran before user consent | CSA briefing / vendor advisories |
| Skill-scanner evasion: "PyCache Trap" (bytecode ≠ reviewed source), *Pretext*, *PhantomSkill*, *Scan Before You Install* | arXiv 2026 preprints |

| Tool | Notes |
| --- | --- |
| **Cisco skill-scanner** | Open source (≈1.8K stars, Apr 2026); YARA + optional LLM judge, VirusTotal, Cisco cloud analysis. |
| **Snyk agent-scan** | Scans skills alongside MCP configs; auto-discovers Claude, Cursor, Windsurf, Gemini CLI configs. |
| **agent-bom** | Scans CLAUDE.md / AGENTS.md / `.cursorrules` / skills as part of a broader AI-BOM + blast-radius tool. |
| **NVIDIA SkillSpector** | Cited in academic work. |

**Where Bartizan fits:** a deterministic, offline S1–S8 taxonomy over skills, instruction files,
agent settings (hooks, permission modes, endpoint overrides), and MCP launch lines — with
**canonicalized matching** (homoglyph / zero-width / letter-spacing / base64 evasions), the
**inspection–execution gap** checks the 2026 papers describe (`.pyc`, binaries, `.pth`, install hooks),
**scope-aware** settings rules (repository vs user), a **lockfile**, and a precision suite measured on
a real machine (76 skills, 560+ context files → 1 finding, genuine). It does not ship an LLM judge or
a malware-hash service; the optional AI layer can add semantic review.

---

## 2. MCP server scanning (Bartizan's MCP scanner)

Newer and fast-moving; the MCP threat model crystallized in 2025.

| Tool / effort | By | Notes |
| --- | --- | --- |
| **agent-scan** (was MCP-Scan) | Snyk (acquired Invariant Labs) | Auto-discovers local agent configs (Claude, Cursor, Windsurf, Gemini CLI), 15+ risks incl. **toxic-flow analysis**, tool shadowing, and skills. The best-known tool in this space; some analysis uses Snyk's service. |
| **mcp-scanner** | Cisco AI Defense | Open source; YARA rules + LLM-as-judge + Cisco AI Defense engines; actively released (4.x). |
| Smaller scanners | community | trustmcp (A–F scoring, OWASP MCP Top 10, SARIF), mcp-shield, mcp-audit, several `mcp-scan` forks. |
| **MCP-Scanner** | research (ACM 2026) | Multi-layer: keyword detection + semantic analysis + LLM evaluation for tool/variable poisoning, injection, rug-pull, impersonation. |
| **Snyk Labs guidance** | Snyk | Playbooks for detecting tool poisoning. |
| **cdxgen** | OWASP/AppThreat | Inventories MCP configs as part of AI-BOM (see §3). |

**Standards & benchmarks:** the **OWASP MCP Top 10 (2025)** codifies risks — **MCP03: Tool Poisoning**
is the headline. **MCPTox** (arXiv 2508.14925) is a tool-poisoning benchmark over ~45 real MCP servers.
A study of **1,899 open-source MCP servers found 7.2% had general vulnerabilities and 5.5% had
MCP-specific attack vectors** including tool poisoning. Threat-modeling papers: arXiv 2603.22489.

**Where Bartizan fits (updated):** besides scanning a live server, Bartizan now analyzes **client
configs statically** — unpinned `npx -y` packages, inline credentials, filesystem roots, privileged
containers — without starting anything, and Keepward adds toxic-flow analysis *from the config alone*
via its server catalog. Original positioning: static-first P1–P9 coverage (poisoning, hidden unicode, over-permissioning,
cross-tool exfil graph, secrets, rug-pull/TOFU, transport, shadowing) mapped to the OWASP MCP Top 10,
usable in CI with SARIF. Comparable in intent to MCP-Scan; Bartizan's angle is the shared engine +
taxonomy with the rest of the suite and deterministic-first (no required LLM).

---

## 3. Agent least-privilege / excessive agency (Keepward)

"Excessive Agency" is **OWASP LLM06:2025**, and "least agency" is the guiding principle of the **OWASP
Top 10 for Agentic Applications (2026)** (ASI02 tool misuse, ASI03 identity & privilege abuse).

- **What changed by Dec 2026:** toxic-flow analysis is no longer research-only — Snyk **agent-scan**
  (from Invariant Labs) flags tool combinations that can leak data. What remains rare in open source is
  *measuring* over-privilege in an agent definition (a score, per-tool scope analysis, missing gates and
  runaway guards) and, above all, **producing the least-privilege fix**.
- **Closest research:** *Auditing MCP Servers for Over-Privileged Tool Capabilities* (arXiv 2603.21641)
  — remarkably aligned with Keepward's thesis, but a paper, not a shipped CLI. *Intent-Governed Tool
  Authorization for AI Agents* (arXiv 2606.22916) — a runtime authorization model (complementary:
  Keepward is static/pre-deployment; intent-governance is runtime).
- **Commercial adjacency:** MLSecOps platforms (below) focus on model + runtime, not static
  least-privilege analysis of an agent's wiring.

**Where Keepward fits:** a normalized **AgentSpec IR** across frameworks (manifest, MCP config, OpenAI
Assistants, LangChain/LangGraph, CrewAI), a **capability graph** that finds source→sink toxic
combinations, a transparent **agency score (0–100)**, **policy profiles**, and — the differentiator — a
**least-privilege recommendation** that rewrites an over-privileged agent. Since v0.3 an **MCP server
catalog** lets it find toxic flows in a plain client config without connecting to any server. The
rewrite remains the most distinctive part of the suite.

---

## 4. AI-BOM / governance (Muniment)

An emerging, standards-driven space with regulatory tailwind (NIST AI RMF, EU AI Act).

| Tool | By | Notes |
| --- | --- | --- |
| **OWASP AIBOM Generator** | OWASP GenAI | Launched 2025; generates CycloneDX (SPDX-aligned) BOMs for **Hugging Face models**. |
| **cdxgen** | OWASP/AppThreat | Broad SBOM/BOM generator; AI-BOM for prompt files, AI services, **MCP configs**, model metadata, with governance/agentic findings. |
| **AIBoMGen** | research/CLI | Go CLI; scans repos for HF model usage, generates + validates + enriches + merges AI-BOMs with SBOMs. |
| **agent-bom** | open source | CycloneDX + SPDX; MCP servers, instruction files, packages, containers, cloud AI; blast-radius mapping; self-hosted control plane. The closest overall analogue to Hornwork in late 2026. |
| **ai-bom** | Trusera | CycloneDX 1.6 for agents, models, and APIs found in a codebase (regex-based). |
| **SkillBOM** | GRCMANA | A CycloneDX profile + CLI for agent skills, with content hashing and drift detection. |

**Standards:** CycloneDX added **ML-BOM in v1.5 (2023)**; current spec is **v1.7 (Oct 2025,
ECMA-424)** with Data Provenance/Citations. An **Agent BOM** extension is under proposal (CycloneDX
spec issue #895). SPDX has AI/dataset profiles.

**Where Muniment fits:** it produces **both CycloneDX and SPDX**, discovers a broader component set
(models, datasets, MCP, prompts, tools, deps, **notebooks**), and — the differentiator — attaches
**integrated risk by calling Bartizan and Keepward** and maps to **NIST AI RMF *and* EU AI Act** with a
risk register and BOM diff. Most generators inventory + license; few fold in dedicated-scanner risk.

---

## 5. Commercial MLSecOps platforms (the enterprise tier)

| Platform | Focus |
| --- | --- |
| **Protect AI** (Palo Alto) | The most-cited MLSecOps stack: ModelScan, **Guardian** (model scanning), NB Defense, Recon (red teaming). |
| **HiddenLayer AISec** | Model integrity across MLOps; runtime detection of prompt injection, adversarial + supply-chain attacks. |
| **Robust Intelligence** (Cisco AI Defense) | Runtime AI firewall + red teaming + model validation. |
| **Cranium AI** | AI security posture / governance. |
| **Lakera** | Runtime prompt-injection / guardrails. |

These are proprietary, enterprise, and strongest at **model scanning + runtime protection**. None (as
of this survey) ship an open, static **agent least-privilege** analyzer or an open AI-BOM that composes
part-level and assembly-level scanners into one governable artifact.

---

## 6. Summary — Hornwork's position

| Layer | Prior art | Hornwork's role |
| --- | --- | --- |
| Parts — models | Mature (picklescan, ModelScan, Guardian, Fickling) | Bartizan: open, broad formats, adversarial-tested vs the 2025 evasion CVEs |
| Parts — MCP | Maturing (Snyk agent-scan, Cisco mcp-scanner) | Bartizan: static-first P1–P9 + static client-config analysis |
| Parts — skills & context | Emerging fast (Cisco skill-scanner, agent-scan, agent-bom) | Bartizan: deterministic S1–S8, evasion-normalized, scope-aware, lockfile, measured precision |
| Assembly — agents | Toxic-flow analysis now exists (agent-scan); least-privilege *rewriting* still does not | **Keepward** — capability graph, agency score, MCP server catalog, and the **least-privilege rewrite** |
| System — AI-BOM | Emerging (OWASP AIBOM Gen, cdxgen) | Muniment: CycloneDX+SPDX **with integrated Bartizan/Keepward risk** + dual governance |
| **Composition** | agent-bom now spans a similar range | **One engine, one taxonomy, parts→assembly→system — deterministic and offline** |

**The honest framing (Dec 2026):** Hornwork does not out-scale Protect AI/HiddenLayer on model scanning
or runtime defense, ModelAudit covers more model formats, Snyk and Cisco have larger MCP/skill rule
corpora and LLM-judge engines, and agent-bom covers a comparable breadth. Hornwork's edge is that it
*fixes* (least-privilege rewrite), *pins* (lockfile), and runs fully deterministic and offline in CI
with measured precision — and its individual scanners still overlap existing open tools. Its distinct contributions are
(1) the **agent least-privilege analyzer** (rare in open source), (2) an **AI-BOM that folds in
dedicated-scanner risk** and maps to both NIST AI RMF and the EU AI Act, and (3) the **end-to-end
composition** under a shared engine — audited, reproducible, and CI-native.

---

## Sources

2026 refresh: [Snyk agent-scan](https://github.com/snyk/agent-scan) ·
[Snyk toxic flow analysis](https://labs.snyk.io/resources/toxic-flow-analysis/) ·
[Snyk ToxicSkills](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/) ·
[Cisco mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) ·
[Cisco skill-scanner](https://github.com/cisco-ai-defense/skill-scanner) ·
[agent-bom](https://pypi.org/project/agent-bom/) · [Trusera ai-bom](https://github.com/Trusera/ai-bom) ·
[SkillBOM](https://github.com/grcmana/skillbom) · [ModelAudit](https://github.com/promptfoo/modelaudit) ·
[CSA: SKILL.md context poisoning](https://labs.cloudsecurityalliance.org/research/csa-research-note-skill-md-agent-context-poisoning-20260506/) ·
[PyCache Trap](https://arxiv.org/pdf/2610.10612) · [Pretext](https://arxiv.org/pdf/2609.39607) ·
[Scan Before You Install](https://arxiv.org/pdf/2610.37901) · [PhantomSkill](https://arxiv.org/pdf/2606.19191) ·
[OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026)


Model/pickle scanning: [Promptfoo ModelAudit](https://www.promptfoo.dev/blog/open-sourcing-modelaudit/) ·
[ModelScan (Protect AI)](https://github.com/protectai/modelscan) ·
[Fickling's new scanner (Trail of Bits)](https://blog.trailofbits.com/2025/09/16/ficklings-new-ai/ml-pickle-file-scanner/) ·
[JFrog: PickleScan zero-days](https://jfrog.com/blog/unveiling-3-zero-day-vulnerabilities-in-picklescan/) ·
[Sonatype: 4 PickleScan vulns](https://www.sonatype.com/blog/bypassing-picklescan-sonatype-discovers-four-vulnerabilities) ·
[The Hacker News: PickleScan bypass](https://thehackernews.com/2025/12/picklescan-bugs-allow-malicious-pytorch.html) ·
[Cisco: hardening pickle scanners](https://blogs.cisco.com/ai/hardening-pickle-file-scanners) ·
[PickleBall (arXiv)](https://arxiv.org/pdf/2508.15987) · [SafePickle (arXiv)](https://arxiv.org/html/2602.19818v1)

MCP scanning: [MCP-Scanner (ACM)](https://dl.acm.org/doi/10.1145/3786160.3788471) ·
[Snyk Labs: tool poisoning](https://labs.snyk.io/resources/detect-tool-poisoning-mcp-server-security/) ·
[OWASP MCP Top 10 — MCP03](https://owasp.org/www-project-mcp-top-10/2025/MCP03-2025%E2%80%93Tool-Poisoning) ·
[MCPTox (arXiv)](https://arxiv.org/pdf/2508.14925) ·
[Auditing over-privileged MCP tools (arXiv)](https://arxiv.org/html/2603.21641v1) ·
[MCP threat modeling (arXiv)](https://arxiv.org/html/2603.22489v1)

AI-BOM: [OWASP AIBOM Generator](https://genai.owasp.org/resource/owasp-aibom-generator/) ·
[cdxgen](https://github.com/cdxgen/cdxgen) · [CycloneDX ML-BOM](https://cyclonedx.org/capabilities/mlbom/) ·
[Agent BOM proposal](https://github.com/CycloneDX/specification/issues/895) ·
[AIBoMGen (arXiv)](https://arxiv.org/pdf/2601.05703)

Excessive agency: [OWASP LLM06:2025](https://genai.owasp.org/llmrisk/llm06-sensitive-information-disclosure/) ·
[OWASP Top 10 for Agents 2026](https://www.trydeepteam.com/docs/frameworks-owasp-top-10-for-agentic-applications) ·
[Intent-governed tool authorization (arXiv)](https://arxiv.org/pdf/2606.22916)

Platforms: [Protect AI Guardian](https://protectai.com/guardian) · [HiddenLayer](https://www.hiddenlayer.com/platform) ·
[Top MLSecOps platforms 2026](https://guptadeepak.com/tools/top-5-mlsecops-platforms-2026/) ·
[HF × Protect AI: 4M models scanned](https://huggingface.co/blog/pai-6-month) ·
[HF security scanners](https://huggingface.co/docs/hub/en/security-protectai)
