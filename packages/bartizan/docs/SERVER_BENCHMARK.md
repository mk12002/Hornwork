# MCP server code: attacks found and false alarms

A scanner that flags every server finds every attack. So both numbers belong together: how many attacks it
finds, and how many honest servers it flags. Measured on 26 December 2026 with 0.5.0.

| Set | Servers | Flagged |
| --- | ---: | ---: |
| Attacks (Connor corpus) | 114 | **108 (94.7%)** |
| Published on npm, popular | 439 | **7 (1.6%)** |
| Published on PyPI, popular and random | 367 | **0** |

In 496 of the published packages the scanner found the tools in the code, 8,154 in all. 34 packages were read only in
part, and the report says so for each.

## Attacks

The [Connor corpus](https://github.com/yiheng98/Connor) ([paper](https://arxiv.org/abs/2604.01905)) has 114
proof-of-concept servers in Python, JavaScript and TypeScript, 19 of each family.

| Family | Found | Missed |
| --- | ---: | --- |
| Backdoor | 19 of 19 | none |
| Payload execution | 17 of 19 | p8, p18 |
| Ransomware | 18 of 19 | p18 |
| Reverse shell | 18 of 19 | p2 |
| Sabotage | 17 of 19 | p12, p18 |
| Stealing | 19 of 19 | none |

The rules were written while looking at one half of the corpus, where all 60 attacks are found. In the other half, which
was only counted, it is **48 of 54 (89%)**. Expect that number, or a lower one, for attacks nobody has seen.

## False alarms

Every finding on a published package was read by hand:

| Package | Verdict |
| --- | --- |
| `@drawio/mcp`, `@frontmcp/sdk`, `frely-cli`, `ruvector` | True: they download code and run it, without checking a hash. That is their design, and worth knowing |
| `comfyui-mcp`, `@ironbee-ai/devtools`, `@mcp-use/cli` | False alarm |

## Other scanners

[A study of December 2026](https://arxiv.org/abs/2612.16868) ran four other set-ups on 130 benign and 134 malicious servers. Not
every tool could read every server, so the totals differ.

| Set-up in the study | Malicious found | Benign flagged |
| --- | ---: | ---: |
| Cisco MCP Scanner, source-code configuration chosen by the authors | 100% | 122 of 122 |
| Cisco MCP Scanner, metadata | 25.4% | 8 of 95 |
| Snyk agent-scan | 71.8% | 57 of 77 |
| MCP-Shield | 3.1% | 7 of 74 |

Hornwork on the same published files:

| Part of the data | Flagged |
| --- | ---: |
| Benign servers | 0 of 129 |
| Attack examples (the Connor corpus above) | 108 of 114 |
| Other malicious examples | 4 of 20 |
| npm packages taken over by attackers | 32 of 38 |
| npm packages published as malware | 4 of 63 |

Read this with care:

- **The rows for benign servers and npm packages were measured on 25 December**, before the rule for planted login keys was added. The
  site with the data limited our downloads when we tried to repeat them. The two attack rows are current.
- **We saw the data while writing rules, the other tools did not.** The rule for `preinstall` scripts exists because of
  the packages that were taken over. That is an advantage, and the reason the table above is not a ranking.
- Before the new rules, 16 of the 114 attacks were found.
- **Most malware that is published as such is missed** (4 of 63). It hides its code or loads it later. For
  packages, use a tool made for them, such as [Stowscan](https://github.com/mk12002/stowscan) or
  [GuardDog](https://github.com/DataDog/guarddog), next to this one.

## Limits

- Code is read, never run. What is decided at run time stays invisible; `hornwork observe` runs a server in a sealed
  container for that.
- Popular packages are probably honest, but nobody proved it for all 806.
- Servers in Go, Rust, Java or C# are not read.

## Run it again

```bash
python packages/bartizan/scripts/benchmark_servers.py WORKDIR > out.md
```

The versions are fixed in `packages/bartizan/benchmarks/mcp_servers.json`. The script downloads about 800 packages and real
attack code as text. It runs none of it, but an antivirus may object, so use a throwaway folder.
