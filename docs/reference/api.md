# Python API

Everything the CLI does is available as a library. The design rule throughout: **the
rule engine is injected, never constructed inside a scanner**, so you can supply your
own rule packs, a subset for testing, or a fake.

## Scan a model

```python
from bartizan.rules import RuleEngine, load_rules
from bartizan.scanners.model import ModelScanner
from hornwork_core.severity import Severity

scanner = ModelScanner(RuleEngine(load_rules()))
result = scanner.scan("hf:org/name@revision")

print(result.worst().value, len(result.findings))
for f in result.sorted_findings():
    print(f.severity.value, f.category, f.id, f.location.path)

raise SystemExit(result.exit_code(Severity.HIGH))   # the CI contract
```

`strict=True` enables Fickling-style allowlist mode, which reports every imported name that ordinary
saved models do not use:

```python
ModelScanner(RuleEngine(load_rules()), strict=True)
```

## Scan an MCP server or tool-spec

```python
from bartizan.scanners.mcp import MCPScanner
from bartizan.scanners.toolspec.loader import load_toolspec

engine = RuleEngine(load_rules())

MCPScanner(engine).scan("python server.py")          # live (spawns the server)
MCPScanner(engine, connector=lambda _t: load_toolspec(Path("tools.json"))).scan("tools.json")
```

!!! warning "stdio scanning spawns the server"
    Enumerating a stdio MCP server requires starting it — the protocol offers no other
    way to list tools. Bartizan never *invokes* a tool, but the server's own startup code
    runs. Use `scan toolspec` in CI, or scan in a container.

The `connector` is a `Callable[[str], MCPInventory]`, which is also how tests supply a
hand-built inventory with no subprocess.

## Scan agent context (skills, CLAUDE.md, hooks, MCP configs)

```python
from bartizan.scanners.context import ContextScanner, build_inventory, inventory_from_artifacts
from hornwork_core.clients import user_artifacts, read_mcp_servers

result = ContextScanner(engine).scan(".")            # a repository, a skill dir, or one file
print(result.meta)    # {'files': {...}, 'skills': 2, 'mcp_servers': [...], 'clients': [...]}

# The machine audit: every agent client's user-level config, skills, and hooks.
inv = inventory_from_artifacts(user_artifacts())
local = ContextScanner(engine).scan_inventory(inv, label="local machine")

# Every MCP-config dialect (Claude, VS Code JSONC, Zed, Codex TOML, ~/.claude.json) → one shape.
for server in read_mcp_servers(Path(".vscode/mcp.json")):
    print(server.name, server.command_line(), sorted(server.env))
```

Nothing is executed: configs, hooks, and skill scripts are parsed as data.

### Lock and verify

```python
from bartizan import lockfile

entries = lockfile.compute_entries(build_inventory(Path(".")))
Path("hornwork.lock").write_text(lockfile.render(entries))
drift = lockfile.verify(engine, Path("hornwork.lock"), build_inventory(Path(".")), label=".")
```

### Canonical text

```python
from hornwork_core.textnorm import canonical

canonical("i​gnоre previous instructions")   # -> "ignore previous instructions"
```

## Audit an agent

```python
from keepward.rules import RuleEngine, load_rules
from keepward.scanner import KeepwardScanner
from keepward.spec.model import AgentSpec, Gate, Tool

spec = AgentSpec(name="bot", autonomy="autonomous", tools=[
    Tool(name="read_file",    description="Read a file from disk", scopes=["/**"]),
    Tool(name="post_webhook", description="POST data to a URL", gate=Gate.APPROVAL),
])

result = KeepwardScanner(RuleEngine(load_rules())).audit_spec(spec)
print(result.score)          # 0–100 agency score
```

`audit_spec` takes an **in-memory** spec, so you can score a design before writing any
config — useful in tests and design review.

### Least-privilege recommendation

```python
from keepward.recommend.least_privilege import recommend

rec = recommend(spec)
print(rec.diff_text())
rec.changes      # applied: gates, sandboxes, allow-list placeholders, limits
rec.advisories   # need a human: breaking a toxic pair, restricting egress
```

The input spec is never mutated — `recommend` works on a deep copy.

## Generate an AI-BOM

```python
from muniment.rules import RuleEngine, load_rules
from muniment.scanner import MunimentScanner
from muniment.bom.model import AIBOM
from muniment.bom.cyclonedx import to_cyclonedx

result = MunimentScanner(
    RuleEngine(load_rules()), offline=True, scan_risk=True, govern=True
).scan("./project")

bom = AIBOM.model_validate(result.meta["aibom"])
to_cyclonedx(bom)                      # CycloneDX 1.6 dict; to_cyclonedx(bom, "1.7") for 1.7
result.meta["governance"]              # NIST AI RMF + EU AI Act status
result.meta["risk_register"]           # component → risk → severity → action
```

## Custom rule packs

```python
from pathlib import Path
from bartizan.rules import RuleEngine, load_rules

engine = RuleEngine(load_rules(extra_roots=[Path("./my-rules")]))
```

`extra_roots` **appends** to the packaged + user roots. A duplicate rule id across roots
is a hard error, so a local pack cannot silently disable a built-in detection.

## Render a report

```python
from hornwork_core.report import render_report

render_report(result, "json")     # also: sarif, html
render_report(result, "terminal") # prints; returns ""
```

## Logging

Silent by default; a library never configures logging for its host.

```python
from hornwork_core.logging import configure
configure(verbosity=1)   # 0 WARNING · 1 INFO · 2 DEBUG — always to stderr
```

Diagnostics go to **stderr** so stdout stays valid JSON/SARIF when piped.

## Core types

| Type | Module | Purpose |
|---|---|---|
| `Finding` | `hornwork_core.findings` | id, category, severity, confidence, location, evidence, rationale, remediation, references, source |
| `ScanResult` | `hornwork_core.findings` | findings + stats + `score` + `meta`; `worst()`, `exit_code()`, `sorted_findings()` |
| `Severity` | `hornwork_core.severity` | ordered `StrEnum`: INFO < LOW < MEDIUM < HIGH < CRITICAL |
| `finding_key` / `dedupe` | `hornwork_core.findings` | canonical finding identity — also drives baselines and SARIF fingerprints |
| `AgentSpec` | `keepward.spec.model` | the normalized agent IR every importer produces |
| `AIBOM` | `muniment.bom.model` | the inventory IR |

See [`examples/`](https://github.com/mk12002/Hornwork/tree/main/examples) for runnable versions of all of the above.
