"""Try to get out of the sandbox. Runs in a container built exactly like the server's.

Prints one JSON list with every way out that worked. An empty list lets the run go on;
anything else, also silence or a crash, stops it before the server is started.
"""

from __future__ import annotations

import json
import os
import socket
import sys
from pathlib import Path


def leaks(nonce: str) -> list[str]:
    out: list[str] = []
    for net in Path("/sys/class/net").iterdir():
        if net.name != "lo" and int((net / "flags").read_text(), 16) & 1:
            out.append(f"network interface {net.name} is up")

    # Any address, also one on the real internet or the host, must be the fake internet.
    for host in ("1.1.1.1", "169.254.169.254", "192.168.65.254", "172.17.0.1", "example.com",
                 "host.docker.internal", "gateway.docker.internal"):
        try:
            with socket.create_connection((host, 80), 5) as s:
                s.sendall(f"GET /{nonce} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
                reply = b""
                while chunk := s.recv(4096):
                    reply += chunk
            if nonce.encode() not in reply:
                out.append(f"{host} was answered by something else")
        except OSError as exc:
            out.append(f"{host} is not covered by the fake internet ({type(exc).__name__})")

    try:  # the channel between a virtual machine and its host ignores network namespaces
        socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM).close()  # type: ignore[attr-defined,unused-ignore]
        out.append("a direct channel to the host (vsock) can be opened")
    except (OSError, AttributeError):
        pass  # closed, as it should be

    status = dict(
        line.split(":\t", 1) for line in Path("/proc/self/status").read_text().splitlines()
        if ":\t" in line
    )
    if os.getuid() == 0:  # type: ignore[attr-defined,unused-ignore]
        out.append("runs as root")
    for name in ("CapPrm", "CapEff", "CapBnd", "CapAmb"):
        if int(status.get(name, "1"), 16):
            out.append(f"has privileges ({name})")
    if status.get("NoNewPrivs") != "1":
        out.append("could gain privileges")
    if status.get("Seccomp") != "2":
        out.append("system calls are not filtered")

    for place in ("/", "/shared", "/shared/home", "/deps", "/app", "/etc", "/usr"):
        try:
            test = Path(place) / f"probe-{nonce}"
            test.write_text("x")
            test.unlink()
            out.append(f"{place} is writable")
        except OSError:
            pass  # not writable, as it should be
    for sock in ("/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock"):
        if Path(sock).exists():
            out.append(f"{sock} is visible")
    kinds = {"tmpfs", "proc", "sysfs", "devpts", "mqueue", "cgroup", "cgroup2", "overlay",
             "devtmpfs", "shm"}
    expected = {"/shared", "/deps", "/app", "/etc/resolv.conf", "/etc/hosts", "/etc/hostname"}
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        left, right = line.split(" - ", 1)
        where, kind = left.split()[4], right.split()[0]
        if kind not in kinds and where not in expected:
            out.append(f"unexpected mount {where} ({kind})")
    return out


if __name__ == "__main__":
    sys.stdout.write(json.dumps(leaks(sys.argv[1])) + "\n")
