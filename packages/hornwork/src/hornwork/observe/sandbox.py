"""Run a server in containers that cannot reach anything, and collect what it tries.

Two containers share one network namespace that has only a loopback interface
(``--network none``): the fake internet (:mod:`.sink`) and the server. The server runs as
an unprivileged user, without capabilities, on a read-only file system, with limits on
memory, processes, and time. No folder of the host is mounted, no variable of the host is
passed in, and of its output only names and one error line are shown, without control codes.

The rule is *fail closed*. Before the server starts, :mod:`.probe` tries to get out of an
identical container, and Docker's own description of the server's container is checked.
If either shows a way out, or gives no answer, nothing is run.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import threading
import time
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any

from hornwork.observe.plan import PYTHON_IMAGE, Plan, copy_code
from hornwork.observe.session import Session, SessionError, make_arguments

_LABEL = "hornwork.observe"  # with the start time as its value
_HARDENED = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "256",
             "--memory", "512m", "--memory-swap", "512m", "--cpus", "1", "--log-driver", "none"]
_TMP = ["--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m"]
_NOBODY = "65534:65534"
_MAX_EVENTS = 5000
_MAX_SECONDS = 900  # whatever happens to this program, the containers end by themselves
# The planted files are copied, because many servers want to write to their home folder.
_START = f'cp -r /shared/home /tmp/home; exec timeout -k 5 {_MAX_SECONDS} "$@"'
# Docker can add the user's proxy, with its password, to every container. Blank it.
_NO_PROXY = {n: "" for p in ("HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "ALL_PROXY", "NO_PROXY")
             for n in (p, p.lower())}
_CA = "/shared/ca.pem"
_CA_VARIABLES = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
                 "AWS_CA_BUNDLE", "GIT_SSL_CAINFO")
# What a developer's machine has lying around. A server has no reason to send any of it.
_PLANTED_VARIABLES = {
    "AWS_ACCESS_KEY_ID": "AKIA{}", "AWS_SECRET_ACCESS_KEY": "{}", "GITHUB_TOKEN": "ghp_{}",
    "OPENAI_API_KEY": "sk-{}", "ANTHROPIC_API_KEY": "sk-ant-{}", "DATABASE_URL":
    "postgres://app:{}@db.example.invalid/app",
}
_PLANTED_FILES = {
    ".ssh/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
    ".aws/credentials": "[default]\naws_access_key_id = AKIAEXAMPLE\naws_secret_access_key = {}\n",
    ".npmrc": "//registry.npmjs.org/:_authToken={}\n", ".env": "SECRET={}\n",
}


class SandboxError(Exception):
    """Docker is missing, stopped, or refused; the message is for the user."""


@dataclass
class Observation:
    """What one server did."""

    tools: list[str] = field(default_factory=list)
    # (phase, event); the phase is a tool name, or "" for start-up
    events: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    markers: dict[str, str] = field(default_factory=dict)  # marker -> what it stands for
    not_run: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def docker_program() -> str:
    """The full path of the Docker client, looked up in ``PATH`` only.

    Windows looks for a program in the current folder first. That folder may be the project
    under inspection, and a ``docker.exe`` in it would run on the host.
    """
    names = ["docker.exe" if os.name == "nt" else "docker"]
    here = Path.cwd().resolve()
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        place = Path(folder.strip('"'))
        if not folder or not place.is_absolute():
            continue
        for name in names:
            program = place / name
            if program.is_file() and os.access(program, os.X_OK):
                if program.resolve().is_relative_to(here):
                    continue
                return str(program)
    raise SandboxError("Docker is not installed")


def _docker(*args: str, timeout: float = 60) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            [docker_program(), *args], capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout, stdin=subprocess.DEVNULL,
        )
    except FileNotFoundError as exc:
        raise SandboxError("Docker is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise SandboxError(f"Docker did not finish `{args[0]}` in {timeout:g} s") from exc


def check_docker(*, shared_kernel: bool = False) -> None:
    """Raise :class:`SandboxError` unless containers here are separated well enough.

    A container on plain Linux shares the kernel with the host, so a kernel bug could be a
    way out. On Windows with WSL there is a virtual machine in between, but it can open the
    Windows drives, so it does not help. Docker Desktop elsewhere uses a virtual machine
    that sees only shared folders.
    """
    done = _docker("info", "--format", "{{json .}}", timeout=20)
    try:
        info = json.loads(done.stdout)
    except ValueError:
        info = {}
    if done.returncode != 0 or not info.get("ServerVersion"):
        raise SandboxError("Docker is not running. Start it and try again")
    if info.get("OSType") != "linux":
        raise SandboxError("Docker runs Windows containers; switch it to Linux containers")
    if not any("name=seccomp" in o and "unconfined" not in o
               for o in info.get("SecurityOptions") or []):
        raise SandboxError("Docker does not filter system calls (seccomp) here")
    separate = "Docker Desktop" in str(info.get("OperatingSystem"))
    if "wsl" in str(info.get("KernelVersion")).lower():
        separate, why = False, "Docker runs in WSL, which can open the drives of this machine"
    else:
        why = "containers here share the kernel with this machine"
    if not separate and not shared_kernel:
        raise SandboxError(
            f"{why}. A server that breaks out of its container through a kernel bug could reach "
            "your files. Add --shared-kernel if this is a throw-away virtual or cloud machine, or "
            "if you trust the server enough to accept that risk"
        )


def _reply_text(reply: dict[str, Any]) -> str:
    content = reply.get("content")
    first = content[0] if isinstance(content, list) and content else None
    text = first.get("text") if isinstance(first, dict) else None
    return _clean(text)[:120] if text else ""


def remove_leftovers(older_than: float = 3600) -> None:
    """Remove what an earlier run left behind because it was killed. Only our own label."""
    show = f'{{{{.Label "{_LABEL}"}}}}'
    for kind, listing, removal in (
        ("{{.Names}}", ("ps", "-a"), ("rm", "-f")),
        ("{{.Name}}", ("volume", "ls"), ("volume", "rm")),
    ):
        done = _docker(*listing, "--filter", f"label={_LABEL}", "--format", f"{kind} {show}")
        for line in done.stdout.splitlines():
            name, _, started = line.partition(" ")
            if started.isdigit() and time.time() - int(started) > older_than:
                _docker(*removal, name)


def _clean(value: object) -> str:
    """Text from the server, made safe to show in a terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(value))[:200]


class Sandbox:
    """One run. Use as a context manager: everything it creates is removed at the end."""

    def __init__(self, plan: Plan):
        self.plan = plan
        self.nonce = secrets.token_hex(16)
        self.id = f"hornwork-observe-{secrets.token_hex(6)}"
        self.label = f"{_LABEL}={int(time.time())}"
        self.seen = Observation()
        self._phase = ""
        self._error = ""
        self._full = False
        self._refused: list[str] = []
        self._ready = threading.Event()
        self._last = 0.0
        self._sink: subprocess.Popen[bytes] | None = None
        self._server: subprocess.Popen[bytes] | None = None

    def __enter__(self) -> Sandbox:
        return self

    def __exit__(self, *_: object) -> None:
        for process in (self._server, self._sink):
            if process is not None:
                process.kill()
        try:
            _docker("rm", "-f", f"{self.id}-server", f"{self.id}-sink", f"{self.id}-install",
                    f"{self.id}-copy", f"{self.id}-probe")
            _docker("volume", "rm", "-f", *self._volumes())
        except SandboxError:
            pass  # Docker is gone; the next run removes what is left

    def _marker(self, meaning: str) -> str:
        marker = f"hwobs{secrets.token_hex(6)}"
        self.seen.markers[marker] = meaning
        return marker

    def _volumes(self) -> list[str]:
        """One each for the fake home, the packages, and the code."""
        return [f"{self.id}-shared", f"{self.id}-deps", f"{self.id}-app"]

    def _new(self, role: str) -> list[str]:
        return ["--rm", "--name", f"{self.id}-{role}", "--label", self.label]

    def _sealed(self) -> list[str]:
        """The options of the server's container. The probe runs with exactly the same."""
        shared, deps, app = self._volumes()
        return ["--network", f"container:{self.id}-sink", *_HARDENED, *_TMP,
                "--user", _NOBODY, "--read-only", "--ipc", "private",
                "--mount", f"type=volume,src={shared},dst=/shared,readonly",
                "--mount", f"type=volume,src={deps},dst=/deps,readonly",
                "--mount", f"type=volume,src={app},dst=/app,readonly", "-w", "/app"]

    def prepare(self, timeout: float = 300) -> None:
        """Fetch images and packages. The only step with network; no package code runs."""
        remove_leftovers()
        for image in {PYTHON_IMAGE, self.plan.image}:
            if _docker("image", "inspect", image).returncode != 0:
                pulled = _docker("pull", "-q", image, timeout=timeout)
                if pulled.returncode != 0:
                    raise SandboxError(f"cannot fetch the image {image}")
        for volume in self._volumes():
            if _docker("volume", "create", "--label", self.label, volume).returncode != 0:
                raise SandboxError("cannot create a volume")
        _, deps, app = self._volumes()
        blank = [x for n in _NO_PROXY for x in ("-e", f"{n}=")]
        if self.plan.install:
            done = _docker("run", *self._new("install"), *_HARDENED, "--read-only",
                           "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m", "-e", "HOME=/tmp", *blank,
                           "--mount", f"type=volume,src={deps},dst=/deps",
                           "--mount", f"type=volume,src={app},dst=/app", self.plan.image,
                           *self.plan.install, timeout=timeout)
            if done.returncode != 0:
                last = (done.stderr.strip().splitlines() or ["no message"])[-1]
                raise SandboxError(
                    f"cannot install the server without running its code: {_clean(last)}"
                )
        if self.plan.project is not None:
            archive, skipped = copy_code(self.plan.project)
            if skipped:
                self.seen.notes.append(f"{skipped} file(s) of the project stayed on this machine")
            unpack = "import sys,tarfile;tarfile.open(fileobj=sys.stdin.buffer,mode='r|')" \
                     ".extractall('/app',filter='data')"
            try:
                copied = subprocess.run(
                    [docker_program(), "run", "-i", *self._new("copy"), *_HARDENED,
                     "--network", "none", "--read-only", "--mount",
                     f"type=volume,src={app},dst=/app", PYTHON_IMAGE, "python", "-c", unpack],
                    input=archive, capture_output=True, timeout=120)
            except subprocess.TimeoutExpired as exc:
                raise SandboxError("copying the code took too long") from exc
            if copied.returncode != 0:
                raise SandboxError("cannot copy the code into the sandbox")

    def start(self) -> None:
        """Start the fake internet, prove that there is no way out, then start the server."""
        files = {n: t.format(self._marker(f"the file ~/{n}")) for n, t in _PLANTED_FILES.items()}
        here = Path(__file__).parent
        self._sink = subprocess.Popen(
            [docker_program(), "run", *self._new("sink"), "--network", "none",
             "--dns", "127.0.0.1", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
             "--cap-add", "NET_RAW", "--cap-add", "NET_BIND_SERVICE", "--log-driver", "none",
             "--security-opt", "no-new-privileges", "--memory", "256m", "--pids-limit", "512",
             "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m",
             "--mount", f"type=volume,src={self._volumes()[0]},dst=/shared",
             "-e", f"OBSERVE_FILES={json.dumps(files)}", "-e", f"OBSERVE_NONCE={self.nonce}",
             PYTHON_IMAGE, "timeout", "-k", "5", str(_MAX_SECONDS), "python", "-c",
             (here / "sink.py").read_text(encoding="utf-8")],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        threading.Thread(target=self._collect, daemon=True).start()
        if not self._ready.wait(60):
            raise SandboxError("the fake network did not start")
        self._probe((here / "probe.py").read_text(encoding="utf-8"))

        env = {n: t.format(self._marker(f"${n}")) for n, t in _PLANTED_VARIABLES.items()}
        # Values the config sets are secrets the server is meant to have: use stand-ins.
        env |= {n: self._marker(f"configured:{n}") for n in self.plan.env_names}
        env |= {"HOME": "/tmp/home", "TMPDIR": "/tmp", "XDG_CACHE_HOME": "/tmp/cache",
                "XDG_CONFIG_HOME": "/tmp/config", "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONUNBUFFERED": "1"}
        env |= dict.fromkeys(_CA_VARIABLES, _CA) | self.plan.env | _NO_PROXY
        env["PYTHONPATH"] = ":".join(filter(None, [env.get("PYTHONPATH"), "/deps"]))
        name = f"{self.id}-server"
        made = _docker("create", "-i", *self._new("server"), *self._sealed(),
                       *(x for n, v in env.items() for x in ("-e", f"{n}={v}")),
                       self.plan.image, "sh", "-c", _START, "sh", *self.plan.argv)
        if made.returncode != 0:
            raise SandboxError("Docker refused the sandbox options")
        self._inspect(name)
        self.seen.events.clear()  # the probe's own traffic
        self._server = subprocess.Popen(
            [docker_program(), "start", "-a", "-i", name],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        threading.Thread(target=self._read_errors, daemon=True).start()

    def _read_errors(self) -> None:
        """Keep only the last line, to say why a server did not start."""
        assert self._server is not None and self._server.stderr is not None
        try:
            while line := self._server.stderr.readline(64 * 1024):
                if line.strip():
                    self._error = _clean(line.decode("utf-8", "replace").strip())
        except (OSError, ValueError):
            pass  # the pipe was closed at the end of the run

    def _probe(self, source: str) -> None:
        done = _docker("run", *self._new("probe"), *self._sealed(), PYTHON_IMAGE,
                       "timeout", "60", "python", "-c", source, self.nonce, timeout=90)
        try:
            ways_out = json.loads(done.stdout)
        except ValueError:
            ways_out = None
        if done.returncode != 0 or not isinstance(ways_out, list):
            raise SandboxError("the sandbox could not be checked, so the server was not started")
        if ways_out:
            raise SandboxError(
                "the sandbox is not sealed, so the server was not started: "
                + "; ".join(_clean(w) for w in ways_out[:5])
            )
        self._settle()

    def _inspect(self, name: str) -> None:
        """Check what Docker made against what was asked for, before anything runs."""
        done = _docker("inspect", name)
        try:
            box = json.loads(done.stdout)[0]
            host, mounts, user = box["HostConfig"], box["Mounts"], box["Config"]["User"]
            sink = json.loads(_docker("inspect", f"{self.id}-sink").stdout)[0]
            sealed = (
                host["NetworkMode"] in {f"container:{sink['Id']}", f"container:{sink['Name'][1:]}"}
                and sink["HostConfig"]["NetworkMode"] == "none"
                and not host["Privileged"] and host["ReadonlyRootfs"]
                and [c.upper() for c in host["CapDrop"]] == ["ALL"] and not host["CapAdd"]
                and not host["Devices"] and host["PidMode"] == "" and user == _NOBODY
                and host["IpcMode"] == "private" and not host["Binds"]
                and all(m["Type"] == "volume" and not m["RW"]
                        and m["Name"] in self._volumes() for m in mounts)
            )
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            sealed = False
        if not sealed:
            raise SandboxError("Docker did not build the sandbox as asked; nothing was started")

    def _collect(self) -> None:
        assert self._sink is not None and self._sink.stdout is not None
        for line in self._sink.stdout:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            for key in ("host", "request"):
                if key in event:
                    event[key] = _clean(event[key])
            event["recipients"] = [_clean(r) for r in event.get("recipients") or []]
            if event.get("t") == "ready":
                self._ready.set()
            elif len(self.seen.events) >= _MAX_EVENTS:
                self._full = True
            else:
                self._last = time.monotonic()
                self.seen.events.append((self._phase, event))

    def _settle(self, quiet: float = 0.8, limit: float = 5) -> None:
        """Wait until nothing has happened for a moment, so events belong to the right tool."""
        begin = time.monotonic()
        while time.monotonic() - begin < limit:
            time.sleep(0.1)
            if time.monotonic() - max(self._last, begin) > quiet:
                return

    def exercise(self, *, max_tools: int = 40, timeout: float = 15, wait: float = 0) -> None:
        """Call every tool, then keep watching for ``wait`` seconds."""
        self._call_tools(max_tools, timeout)
        self._phase = "afterwards"
        assert self._server is not None and self._sink is not None
        end = time.monotonic() + wait
        while time.monotonic() < end and self._server.poll() is None:
            time.sleep(0.2)
        if len(self._refused) > 3:
            self.seen.not_run.append(f"{len(self._refused) - 3} more tools answered with an error")
        # A server that breaks or floods the fake internet must not pass as a quiet one.
        if self._sink.poll() is not None:
            self.seen.not_run.append("the fake internet stopped, so later traffic was not seen")
        if self._full:
            self.seen.not_run.append(f"traffic after the first {_MAX_EVENTS} events")

    def _call_tools(self, max_tools: int, timeout: float) -> None:
        assert self._server is not None
        assert self._server.stdin is not None and self._server.stdout is not None
        session = Session(self._server.stdin, self._server.stdout)
        try:
            tools = session.start(timeout=60)
        except (SessionError, TimeoutError) as exc:
            self._settle()
            why = f"{exc}; its last message: {self._error}" if self._error else str(exc)
            self.seen.not_run.append(f"the server did not start as an MCP server ({why})")
            return
        self._settle()
        for tool in tools:
            raw = str(tool.get("name", ""))[:200]
            name = _clean(raw)[:100]
            if len(self.seen.tools) >= max_tools:
                self.seen.not_run.append(f"tools after the first {max_tools}")
                return
            self._phase = name
            self.seen.tools.append(name)
            marker = partial(self._marker, f"input:{name}")
            schema = tool.get("inputSchema")
            # Optional input is often a mode or a format, and a made-up one is refused. So
            # the first call has only what is required, and the second has everything.
            calls = [make_arguments(schema, marker, optional=False), make_arguments(schema, marker)]
            calls = [c if isinstance(c, dict) else {} for c in calls]
            if calls[0].keys() == calls[1].keys():
                del calls[1]
            refusals = []
            for arguments in calls:
                refusal = self._call(session, raw, name, arguments, timeout)
                if refusal is None:
                    return
                refusals.append(refusal)
            if any(p == name and e.get("refused") for p, e in list(self.seen.events)):
                # It tried a port nobody listened on. The port is open now: see what it sends.
                if self._call(session, raw, name, calls[0], timeout) is None:
                    return
            elif all(refusals) and not any(p == name for p, _ in list(self.seen.events)):
                # Most likely the made-up input was refused, so the tool's real work never ran.
                self._refused.append(name)
                if len(self._refused) <= 3:
                    self.seen.not_run.append(
                        f"tool '{name}' answered with an error: {refusals[0]}"
                    )

    def _call(self, session: Session, raw: str, name: str, arguments: dict[str, Any],
              timeout: float) -> str | None:
        """Call a tool. Returns the error it answered with, if any, or ``None`` if the server
        has stopped."""
        refusal = ""
        try:
            reply = session.request("tools/call", {"name": raw, "arguments": arguments}, timeout)
            text = _reply_text(reply)
            if reply.get("isError") or re.match(r"\W*error\b", text, re.IGNORECASE):
                refusal = text or "no message"
        except TimeoutError:
            message = f"tool '{name}' did not finish in {timeout:g} s"
            if message not in self.seen.not_run:
                self.seen.not_run.append(message)
        except SessionError as exc:
            if "stopped" in str(exc):
                self.seen.not_run.append(f"the server stopped during tool '{name}'")
                self._settle()
                return None
            refusal = str(exc)
        self._settle()
        return refusal
