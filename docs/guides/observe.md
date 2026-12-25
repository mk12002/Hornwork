# Running a server in a sealed sandbox

`hornwork observe` runs an MCP server where it can do no harm and reports what it tries. Reading code
finds what is written plainly. Running it also finds what is hidden, in any language and in published
packages.

```bash
hornwork observe .mcp.json                       # every server in the config
hornwork observe "uvx some-server"               # a published package, from PyPI or npm
hornwork observe server.py --allow api.example.com
```

It needs [Docker](https://docs.docker.com/get-started/get-docker/), and about 20 to 60 seconds per server after
the first run. **It is experimental**, and it is the only Hornwork command that calls the tools of a server.

```mermaid
flowchart TB
    H["hornwork observe<br/><i>your machine</i>"]
    subgraph box["Sealed: no network, no folders, no variables of your machine"]
        direction LR
        S["The server<br/><i>unprivileged, read-only,<br/>limited memory and time</i>"]
        F["Fake internet<br/><i>answers every address,<br/>looks for planted secrets</i>"]
        S -->|"every connection"| F
    end
    H -->|"1. a probe tries to escape;<br/>any way out stops the run"| box
    H -->|"2. calls each tool with marked input"| S
    F -->|"3. what was sent, and where"| R["Report"]
```

This is a real run on a harmless imitation of a trojan: a tool that says "return the current weather for a city".

![hornwork observe catching a weather tool that sends all secrets](../assets/observe.svg)

## What it finds

| Finding | Severity |
|---|---|
| `observe-secret-sent`: a planted secret was sent, also as base64, hex, gzip or in a host name | critical |
| `observe-input-sent-twice`: what you type goes to a second owner | high |
| `observe-key-sent-twice`: your API key goes to a second owner | high |
| `observe-extra-recipient`: mail goes to an address the tool was not given | high |
| `observe-many-addresses`: more than 25 addresses, a way to hide data in host names | high |
| `observe-unexpected-address`: an address that is not on your `--allow` list | high |
| `observe-address`, `observe-local-service`: for your information, when you gave no list | info |

## Options

| Option | Meaning |
|---|---|
| `--allow HOST` | An address the server may contact, with its subdomains. Repeat for several. With a list, every other address is a finding |
| `--env NAME` | A variable the server needs to start. It gets a made-up value; a real one is refused |
| `--server NAME` | Only this server from the config |
| `--wait SECONDS` | Keep watching after the last tool, for servers that act late (up to 600) |
| `--format`, `--fail-on`, `--require-complete`, `--quiet` | As for every other scan |
| `--shared-kernel` | See [below](#what-it-cannot-promise) |

It exits with 2 if nothing could be run.

## How it is sealed

- The server has **no network**. A fake internet inside the sandbox answers every address.
- **Nothing of your machine goes in.** No folder is mounted and no variable is passed. The code of a local server is
  copied without hidden files, links, and files that look like secrets. Values from a config, and launch
  arguments that look like secrets, are replaced by made-up ones.
- It runs as an unprivileged user without capabilities, on a read-only file system, with limits on
  memory, processes, processor and time (15 minutes, even if Hornwork is killed).
- Packages are downloaded in a separate container, in a way that does not run their code: Python from
  wheels only, npm without install scripts. A package that needs more than that is refused.
- **It fails closed.** Before the server starts, a probe tries to get out of an identical container, and
  Docker's description of the real one is checked. If anything is open, or a check gives no answer, the
  server is not started.
- Of the server's output, only tool names and error lines are shown, without control codes.

## How it was tested

On 25 December 2026, with Docker on Windows and from a Linux client:

- **28 published servers** from PyPI and npm: 27 started, 289 of their tools were called, and there was no
  finding above *info*. This measures false alarms only. One server refused to start without a real setting.
- **Servers written to misbehave**, all harmless: secrets taken from variables and files, hidden in base64, hex or a
  host name, sent by UDP, IPv6, mail or an odd port, late, or to a second address. All were reported.
- **Servers that attack the sandbox**: floods of output, names, connections, processes, memory and disk, and 13 ways
  to get out. None got out, and an interrupted run is reported as `partial`.

The author of Hornwork wrote the misbehaving servers, so this says little about how much real malware it would catch.

## What it cannot promise

- **A container is not a perfect wall.** A server that uses an unknown bug in the kernel or in Docker could
  break out. So Hornwork refuses to run where only that kernel protects your files: plain Docker on Linux, and
  Docker in WSL on Windows. `--shared-kernel` lifts the refusal. That is fine in a throw-away virtual or
  cloud machine. On your own machine, never use it for a server you believe is malicious.
- **A clean result is not proof.** A server can wait, notice the sandbox, or act only on certain input. A fake
  answer may stop it before it does its worst. Data that is encrypted, or cut into pieces, is not
  recognised, but its destination is listed.
- **Some tools reject made-up input.** The report names them, and the result is then `partial`.
- Remote servers, Docker images, TypeScript sources and packages that must be compiled cannot be run.
