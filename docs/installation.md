# Installation

Requires **Python 3.11+**.

## Install what you need

Each tool is independently installable — someone who wants a model scanner should not
inherit an SBOM generator.

=== "One tool"

    ```bash
    pip install bartizan      # models, MCP servers, tool-specs
    pip install keepward       # agent assemblies
    pip install muniment     # AI-BOM + governance
    ```

=== "Everything"

    ```bash
    pip install hornwork        # mounts all three behind one CLI
    ```

=== "From source"

    ```bash
    git clone https://github.com/mk12002/Hornwork && cd Hornwork
    python -m venv .venv && . .venv/Scripts/activate   # bin/activate on macOS/Linux
    pip install -r requirements.txt
    ```

## Optional extras

Heavy dependencies are behind extras and imported lazily, so a scan that does not need
them never pays for them.

| Extra | Pulls in | Needed for |
|---|---|---|
| `bartizan[model]` | `huggingface_hub` | `hf:` targets |
| `bartizan[mcp]` | `mcp` SDK | live MCP server scans |
| `bartizan[ai]` | `httpx` | the optional AI layer, community rule feed over HTTP |
| `keepward[bridge]` | `bartizan` | `keepward audit --scan-parts` |
| `muniment[risk]` | `bartizan`, `keepward` | `muniment scan --scan-risk` |
| `muniment[osv]` | `httpx` | live OSV vulnerability lookups |

```bash
pip install "bartizan[model,mcp]"
pip install "muniment[risk,osv]"
```

Without an extra, the feature degrades with a clear message rather than a traceback:

```console
$ muniment scan ./project --scan-risk
WARNING  bartizan is not installed; skipping model risk (pip install 'muniment[risk]')
```

## Verify

```bash
hornwork version
bartizan rules stats     # 102 rules loaded (Bartizan); keepward 12, muniment 6
```

## What gets installed

Four console scripts: `hornwork`, `bartizan`, `keepward`, `muniment`.

Rule packs ship **inside** the wheels, so detections work from a `pip install` with no
extra data files to fetch.
