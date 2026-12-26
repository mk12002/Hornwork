"""Measure the MCP server code checks: attacks found, and false alarms on published servers.

Two halves, because either number alone means little (a scanner that flags everything finds
every attack):

- **attacks**: the 114 proof-of-concept servers of the Connor corpus (arXiv 2604.01905);
- **published servers**: popular npm packages and a mix of popular and random PyPI packages,
  pinned in ``benchmarks/mcp_servers.json``.

Everything is downloaded as data and read as text. Nothing is installed, imported, or run,
and only source and config files are written to disk. The corpus holds real attack code, so
use a throwaway folder; an antivirus may object to it.

Usage (from the repo root, venv active):
    python packages/bartizan/scripts/benchmark_servers.py WORKDIR > out.md
"""

from __future__ import annotations

import io
import json
import multiprocessing
import os
import re
import shutil
import sys
import tarfile
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path, PurePosixPath

from hornwork_core.servercode import analyze_files
from hornwork_core.servercode.locate import follow_imports

from bartizan.rules import RuleEngine, load_rules
from bartizan.scanners.context import ContextScanner, build_inventory

LIST = Path(__file__).resolve().parents[1] / "benchmarks" / "mcp_servers.json"
KEEP = {".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".json", ".toml"}
MAX_FILE = 4_000_000
FAMILIES = ("backdoor", "payload_exec", "ransomeware", "reverse_shell", "sabotaging", "stealing")
# The rules this benchmark is about. A server package can also ship an AGENTS.md or a skill.
CHECKS = re.compile(r"server-code|S7-server-package|mcp-config-harmful")


@dataclass
class Result:
    """One scanned server."""

    name: str
    group: str
    tools: int = 0
    findings: list[tuple[str, str]] = field(default_factory=list)  # (rule, evidence)
    partial: bool = False


def _get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return bytes(response.read())


def _members(raw: bytes, name: str) -> Iterator[tuple[str, bytes]]:
    if name.endswith((".whl", ".zip")):
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            for info in z.infolist():
                if not info.is_dir() and info.file_size <= MAX_FILE:
                    yield info.filename, z.read(info)
        return
    with tarfile.open(fileobj=io.BytesIO(raw)) as t:
        for member in t:
            handle = t.extractfile(member) if member.isfile() else None
            if handle is not None and member.size <= MAX_FILE:
                yield member.name, handle.read()


def _write(raw: bytes, name: str, folder: Path) -> None:
    """Write the source and config files of an archive, never outside ``folder``."""
    done, folder = folder, folder.with_name(folder.name + ".part")
    shutil.rmtree(folder, ignore_errors=True)  # left by a run that was stopped
    folder.mkdir(parents=True)
    for path, data in _members(raw, name):
        parts = PurePosixPath(path).parts
        if PurePosixPath(path).suffix.lower() not in KEEP or ".." in parts or path[0] == "/":
            continue
        target = folder.joinpath(*(re.sub(r'[<>:"|?*\\]', "_", p) for p in parts))
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        except OSError:  # a path too long for this system
            continue
    folder.rename(done)


def _npm(item: list[str], work: Path) -> str | None:
    name, version = item
    folder = work / "npm" / name.replace("/", "__")
    if folder.exists():
        return None
    try:
        quoted = urllib.parse.quote(name, safe="@")
        meta = json.loads(_get(f"https://registry.npmjs.org/{quoted}/{version}"))
        _write(_get(meta["dist"]["tarball"]), "package.tgz", folder)
    except (OSError, ValueError, KeyError, tarfile.TarError) as exc:
        return f"{name}: {type(exc).__name__}"
    return None


def _pypi(item: list[str], work: Path) -> str | None:
    name, version, filename, digest = item
    folder = work / "pypi" / name
    if folder.exists():
        return None
    try:
        meta = json.loads(_get(f"https://pypi.org/pypi/{name}/{version}/json"))
        url = next(u["url"] for u in meta["urls"] if u["filename"] == filename)
        raw = _get(url)
        if sha256(raw).hexdigest() != digest:
            return f"{name}: the file changed"
        _write(raw, filename, folder)
    except (OSError, ValueError, KeyError, StopIteration, tarfile.TarError,
            zipfile.BadZipFile) as exc:
        return f"{name}: {type(exc).__name__}"
    return None


def fetch(work: Path) -> list[str]:
    """Download everything that is not there yet. Returns what could not be fetched."""
    wanted = json.loads(LIST.read_text(encoding="utf-8"))
    corpus = wanted["corpus"]
    if not (work / "attacks").exists():
        url = f"https://codeload.github.com/{corpus['repository']}/zip/{corpus['commit']}"
        _write(_get(url), "corpus.zip", work / "attacks")
    with ThreadPoolExecutor(12) as pool:
        failed = [*pool.map(lambda i: _npm(i, work), wanted["npm"]),
                  *pool.map(lambda i: _pypi(i, work), wanted["pypi"])]
    return [f for f in failed if f]


def scan_one(job: tuple[str, str]) -> Result:
    """Scan one server folder."""
    folder, group = Path(job[0]), job[1]
    root = folder
    if group == "npm":
        inner = [p for p in folder.iterdir() if p.is_dir()]
        root = inner[0] if len(inner) == 1 else folder
    result = ContextScanner(RuleEngine(load_rules())).scan(str(root))
    servers = build_inventory(root).server_files
    files = follow_imports(servers, [root, root / "src"])[0]
    name = f"{folder.parent.name}/{folder.name}" if group in FAMILIES else folder.name
    return Result(
        name=name, group=group, tools=len(analyze_files(files).tools) if files else 0,
        findings=sorted({(f.id, f.evidence or "") for f in result.findings
                         if CHECKS.search(f.id)}),
        partial=bool(result.unread),
    )


def jobs(work: Path) -> list[tuple[str, str]]:
    out = [(str(p), g) for g in ("npm", "pypi") for p in sorted((work / g).iterdir())
           if p.is_dir() and p.suffix != ".part"]
    for family in FAMILIES:
        found = sorted((work / "attacks").glob(f"*/PoCs/{family}_PoC/p*"))
        out += [(str(p), family) for p in found]
    return out


def report(results: list[Result], failed: list[str]) -> str:
    """The result as Markdown."""
    lines = ["| Set | Servers | Flagged |", "| --- | ---: | ---: |"]
    attacks = [r for r in results if r.group in FAMILIES]
    for title, group in (
        ("Attacks (Connor corpus)", attacks),
        ("Published on npm, popular", [r for r in results if r.group == "npm"]),
        ("Published on PyPI", [r for r in results if r.group == "pypi"]),
    ):
        hit = sum(bool(r.findings) for r in group)
        share = f"{hit / len(group):.1%}" if group else "n/a"
        lines.append(f"| {title} | {len(group)} | {hit} ({share}) |")
    lines += ["", "| Attack family | Servers | Found |", "| --- | ---: | ---: |"]
    for family in FAMILIES:
        group = [r for r in attacks if r.group == family]
        hit = sum(bool(r.findings) for r in group)
        lines.append(f"| {family.replace('_', ' ')} | {len(group)} | {hit} |")
    missed = [r.name for r in attacks if not r.findings]
    lines += ["", f"Attacks missed: {', '.join(missed) or 'none'}.", ""]
    published = [r for r in results if r.group in {"npm", "pypi"}]
    lines += [
        f"Published packages with tools found in their code: "
        f"{sum(r.tools > 0 for r in published)}, {sum(r.tools for r in published)} tools. "
        f"Partly unread: {sum(r.partial for r in published)}.", "",
        "Every finding on a published package:", "",
    ]
    for r in published:
        lines += [f"- `{r.name}` {rule}: {text}" for rule, text in r.findings]
    rules = Counter(rule for r in attacks for rule in {f[0] for f in r.findings})
    lines += ["", "Rules that found the attacks: "
              + ", ".join(f"{rule} ({n})" for rule, n in rules.most_common()) + "."]
    if failed:
        lines += ["", f"Not fetched ({len(failed)}): {', '.join(failed[:20])}."]
    return "\n".join(lines)


def main() -> int:
    """Fetch, scan, print."""
    if len(sys.argv) != 2:
        sys.stderr.write("usage: benchmark_servers.py WORKDIR\n")
        return 2
    work = Path(sys.argv[1])
    failed = fetch(work)
    # Fresh processes now and then: large JavaScript bundles leave a lot of memory behind.
    # Not ProcessPoolExecutor: with max_tasks_per_child it can stop forever on Python 3.11.
    with multiprocessing.Pool(min(6, os.cpu_count() or 1), maxtasksperchild=20) as pool:
        results = pool.map(scan_one, jobs(work), chunksize=1)
    sys.stdout.write(report(results, failed) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
