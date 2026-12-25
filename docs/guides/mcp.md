# Scanning MCP servers

**Protocol version.** Live scans use the official `mcp` Python package, so they speak the protocol versions
that the installed package supports. Upgrade it (`pip install -U mcp`) if a new server refuses to connect.
`bartizan scan toolspec` reads exported definitions and needs no connection.

See also: the canonical design reference at [`docs/PROJECT_REFERENCE_BARTIZAN.md`](https://github.com/mk12002/Hornwork/blob/main/docs/PROJECT_REFERENCE_BARTIZAN.md).

--8<-- "docs/PROJECT_REFERENCE_BARTIZAN.md"
