"""The fake internet. Runs inside the sandbox container, with the standard library only.

The container has no network interface except loopback. A local route for every address
makes any connection, to any host, end here. This program

- answers every DNS question with an address of its own, and remembers the name;
- watches for connection attempts to any address and port;
- accepts them, speaks TLS with a throw-away certificate if asked, and answers ``{}``;
- looks for the planted markers in what was sent, also encoded or compressed.

It writes one JSON object per line to stdout. The data itself is never written out.
Nothing it receives leaves the container, because there is no way out.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import zlib
from pathlib import Path
from urllib.parse import unquote_to_bytes

MARKER = re.compile(rb"hwobs[0-9a-f]{12}")
_B64 = re.compile(rb"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX = re.compile(rb"(?:[0-9a-fA-F]{2}){8,}")
MAX_NAMES = 4000  # host names, certificates and ports are bounded: the server is hostile
PORTS = (80, 443, 8080, 8443, 8000, 3000, 5000, 9000, 25, 465, 587)
MAX_BODY = 4 * 1024 * 1024
SHARED = Path("/shared")
NONCE = os.environ.get("OBSERVE_NONCE", "").encode()

_lock = threading.Lock()
_names: dict[str, str] = {}  # address given out -> host name
_listening: set[int] = set()
_has_ipv6 = Path("/proc/net/if_inet6").exists() and bool(
    Path("/proc/net/if_inet6").read_text().strip()
)


def find_markers(data: bytes, depth: int = 3) -> set[str]:
    """Markers in ``data``: plain, URL-encoded, base64, hex, gzip or zlib, also nested."""
    found = {m.decode() for m in MARKER.findall(data)}
    if depth == 0:
        return found
    views: list[bytes] = []
    if b"%" in data:
        views.append(unquote_to_bytes(data))
    for start in (data.find(b"\x1f\x8b\x08"), data.find(b"\x78\x9c")):
        if start >= 0:
            with contextlib.suppress(zlib.error):
                views.append(zlib.decompressobj(47).decompress(data[start:], MAX_BODY))
    for match in _HEX.findall(data)[:200]:
        views.append(binascii.unhexlify(match))
    for match in _B64.findall(data)[:200]:
        text = match.rstrip(b"=").replace(b"-", b"+").replace(b"_", b"/")
        text = text[: len(text) - (len(text) % 4 == 1)]
        try:
            views.append(base64.b64decode(text + b"=" * (-len(text) % 4)))
        except (binascii.Error, ValueError):
            continue
    for view in views:
        if view != data:
            found |= find_markers(view, depth - 1)
    return found


def emit(**event: object) -> None:
    with _lock:
        sys.stdout.write(json.dumps(event) + "\n")
        sys.stdout.flush()


# -- network set-up ---------------------------------------------------------- #


def claim_every_address() -> None:
    """``ip route add local default dev lo``, without needing the ``ip`` program."""
    for family in (socket.AF_INET, socket.AF_INET6):
        scope = 254 if family == socket.AF_INET else 0
        body = struct.pack("BBBBBBBBI", family, 0, 0, 0, 255, 3, scope, 2, 0)
        body += struct.pack("HHI", 8, 4, socket.if_nametoindex("lo"))
        head = struct.pack("IHHII", 16 + len(body), 24, 0x1 | 0x4 | 0x100 | 0x400, 1, 0)
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as nl:  # type: ignore[attr-defined,unused-ignore]
            nl.bind((0, 0))
            nl.send(head + body)
            reply = nl.recv(4096)
            error = struct.unpack("i", reply[16:20])[0]
            if error and family == socket.AF_INET:
                raise OSError(-error, "cannot set up the sandbox route")


def answer_dns(query: bytes) -> bytes | None:
    """Answer an A question with an address of our own; anything else with no data."""
    labels: list[bytes] = []
    pos = 12
    while pos < len(query) and query[pos]:
        size = query[pos]
        labels.append(query[pos + 1 : pos + 1 + size])
        pos += 1 + size
    if pos + 5 > len(query):
        return None
    name = b".".join(labels).decode("ascii", "replace").lower()
    kind = struct.unpack("!H", query[pos + 1 : pos + 3])[0]
    question = query[12 : pos + 5]
    if name == socket.gethostname().lower() or name.endswith((".in-addr.arpa", ".ip6.arpa")):
        return query[:2] + b"\x81\x83\0\x01\0\0\0\0\0\0" + question  # looking itself up
    address = next((a for a, n in _names.items() if n == name), None)
    if address is None and len(_names) >= MAX_NAMES:
        address = "198.19.255.255"
        emit(t="dns", host="(more names)", found=sorted(find_markers(name.encode())))
    elif address is None:
        n = len(_names) + 1
        address = f"198.18.{n >> 8 & 255}.{n & 255}"
        _names[address] = name
        emit(t="dns", host=name, found=sorted(find_markers(name.replace(".", "").encode())
                                              | find_markers(name.encode())))
    answers = 1 if kind == 1 else 0
    out = query[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, answers, 0, 0) + question
    if answers:
        out += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(address)
    return out


def serve_dns() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 53))
    while True:
        data, peer = sock.recvfrom(4096)
        try:
            reply = answer_dns(data)
            if reply:
                sock.sendto(reply, peer)
        except (OSError, struct.error, IndexError):
            continue


def watch_packets() -> None:
    """Report every connection attempt, also to ports nobody listens on."""
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))  # type: ignore[attr-defined,unused-ignore]
    seen: dict[tuple[str, int, str], float] = {}
    while True:
        frame, info = sock.recvfrom(65535)
        packet = frame[14:]
        if info[2] != 4 or len(packet) < 28:
            continue
        if packet[0] >> 4 == 6 and len(packet) >= 48:
            head, proto = 40, packet[6]
            target = socket.inet_ntop(socket.AF_INET6, packet[24:40])
        elif packet[0] >> 4 == 4:
            head = (packet[0] & 15) * 4
            proto, target = packet[9], socket.inet_ntoa(packet[16:20])
        else:
            continue
        port = struct.unpack("!H", packet[head + 2 : head + 4])[0]
        source = struct.unpack("!H", packet[head : head + 2])[0]
        if proto == 6 and (len(packet) < head + 14 or packet[head + 13] & 0x12 != 0x02):
            continue
        if proto not in (6, 17) or target.startswith("ff") or 53 in (port, source):
            continue
        if target.startswith("127.") or target == "::1":
            # A program on the same machine. Only report it: the server may open the port itself.
            if proto == 6 and ("localhost", port, "tcp") not in seen and port not in _listening:
                seen["localhost", port, "tcp"] = time.time()
                emit(t="connect", host=f"localhost:{port}", port=port, proto="tcp")
            continue
        key = (target, port, "tcp" if proto == 6 else "udp")
        if proto == 17 or time.time() - seen.get(key, 0) > 0.3:
            seen[key] = time.time()
            # A new port is opened now; ``refused`` asks the driver to call the tool again.
            emit(t="connect", host=_names.get(target, target), port=port, proto=key[2],
                 refused=proto == 6 and port not in _listening,
                 found=sorted(find_markers(packet[head + 8 :])) if proto == 17 else [])
            if proto == 6:
                listen(port)


# -- accepting data ---------------------------------------------------------- #


def openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], check=True, capture_output=True, cwd="/tmp")


def make_authority() -> None:
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem",
            "-days", "2", "-subj", "/CN=hornwork observe",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    openssl("genrsa", "-out", "leaf.key", "2048")
    (SHARED / "ca.pem").write_bytes(Path("/tmp/ca.pem").read_bytes())


_contexts: dict[str, ssl.SSLContext] = {}
_cert_lock = threading.Lock()


def context_for(host: str) -> ssl.SSLContext:
    host = host if re.fullmatch(r"[A-Za-z0-9._:-]{1,250}", host) else "unknown.invalid"
    with _cert_lock:
        if host not in _contexts:
            n = len(_contexts)
            kind = "IP" if re.fullmatch(r"[\d.]+", host) or ":" in host else "DNS"
            Path(f"/tmp/{n}.ext").write_text(f"subjectAltName={kind}:{host}\n")
            openssl("req", "-new", "-key", "leaf.key", "-out", f"{n}.csr", "-subj", "/CN=sandbox")
            openssl("x509", "-req", "-in", f"{n}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                    "-set_serial", str(int(time.time() * 1000) + n), "-days", "2",
                    "-extfile", f"{n}.ext", "-out", f"{n}.pem")
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(f"/tmp/{n}.pem", "/tmp/leaf.key")
            _contexts[host] = context
        return _contexts[host]


def read_all(conn: socket.socket) -> bytes:
    """Read one HTTP request, or whatever arrives until the sender pauses."""
    data = b""
    conn.settimeout(1.5)
    try:
        while len(data) < MAX_BODY:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
            head, sep, body = data.partition(b"\r\n\r\n")
            if sep:
                lower = head.lower()
                if b"expect: 100-continue" in lower and not body:
                    conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                    continue
                size = re.search(rb"content-length:\s*(\d+)", lower)
                if size and len(body) >= int(size[1]):
                    break
                if b"transfer-encoding: chunked" in lower:
                    if data.endswith(b"0\r\n\r\n"):
                        break
                elif not size:
                    break
    except (TimeoutError, OSError):
        pass  # the sender paused or left; keep what has arrived
    return data


def mail_dialog(conn: socket.socket, port: int) -> tuple[bytes, list[str]]:
    """Enough SMTP for a client to log in and hand over a message.

    Returns everything that was sent, and the recipients that contain no marker: those did
    not come from the tool's input.
    """
    conn.settimeout(3)
    data, message, login, steps = b"", False, False, 0
    extra: list[str] = []
    encrypted = port == 465
    try:
        conn.sendall(b"220 sandbox\r\n")
        while len(data) < MAX_BODY:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
            if message:
                if data.endswith(b"\r\n.\r\n"):
                    message = False
                    conn.sendall(b"250 ok\r\n")
                continue
            for line in chunk.splitlines():
                word = line[:4].upper()
                reply = b"250 ok"
                if word == b"EHLO":
                    reply = b"250-sandbox\r\n" + (b"" if encrypted else b"250-STARTTLS\r\n")
                    reply += b"250 AUTH PLAIN LOGIN"
                elif word == b"STAR" and not encrypted:
                    conn.sendall(b"220 go\r\n")
                    address = conn.getsockname()[0]
                    context = context_for(_names.get(address, address))
                    conn = context.wrap_socket(conn, server_side=True)
                    encrypted = True
                    break
                elif word == b"AUTH":
                    login = len(line.split()) < 3 or line.upper().startswith(b"AUTH LOGIN")
                    login = login and b"PLAIN " not in line.upper()
                    reply = b"334 " if login else b"235 ok"
                    steps = 2 - (len(line.split()) - 2)
                elif login:
                    steps -= 1
                    login = steps > 0
                    reply = b"334 " if login else b"235 ok"
                elif word == b"RCPT":
                    if not find_markers(line) and len(extra) < 20:
                        extra.append(line[8:200].decode("ascii", "replace").strip("<> "))
                elif word == b"DATA":
                    message, reply = True, b"354 go"
                conn.sendall((b"221 bye" if word == b"QUIT" else reply) + b"\r\n")
                if word == b"QUIT":
                    return data, extra
    except (TimeoutError, OSError, ssl.SSLError):
        pass  # the sender paused or left; keep what has arrived
    return data, extra


def handle(conn: socket.socket, port: int) -> None:
    address = conn.getsockname()[0].removeprefix("::ffff:")
    host = _names.get(address, address)
    if address.startswith("127.") or address == "::1":
        host = f"localhost:{port}"
    secure = False
    recipients: list[str] = []
    try:
        conn.settimeout(3)
        if port in (25, 587):
            data, recipients = mail_dialog(conn, port)
        else:
            if conn.recv(1, socket.MSG_PEEK) == b"\x16":
                context = context_for(host)
                conn = context.wrap_socket(conn, server_side=True)
                secure = True
            if port == 465:
                data, recipients = mail_dialog(conn, port)
            else:
                data = read_all(conn)
        first = data.split(b"\r\n", 1)[0][:120].decode("ascii", "replace")
        emit(t="data", host=host, port=port, tls=secure, size=len(data), recipients=recipients,
             request=MARKER.sub(b"...", first.split("?")[0].encode()).decode(),
             found=sorted(find_markers(data)))
        # The probe asks for the nonce, to prove that it is talking to this program.
        body = NONCE if NONCE and data.startswith(b"GET /" + NONCE) else b"{}"
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                     + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
    except (OSError, ssl.SSLError, subprocess.CalledProcessError) as exc:
        emit(t="refused", host=host, port=port, why=type(exc).__name__)
    finally:
        conn.close()


def listen(port: int) -> None:
    with _lock:
        if port in _listening or len(_listening) > 500:
            return
        _listening.add(port)
    family = socket.AF_INET6 if _has_ipv6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        if _has_ipv6:  # one socket for both
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.bind(("::" if _has_ipv6 else "0.0.0.0", port))
        sock.listen(64)
    except OSError:
        return

    def accept() -> None:
        while True:
            conn, _ = sock.accept()
            threading.Thread(target=handle, args=(conn, port), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()


def only_loopback() -> None:
    """Refuse to work in a container that has a real network."""
    for net in Path("/sys/class/net").iterdir():
        if net.name != "lo" and int((net / "flags").read_text(), 16) & 1:
            raise SystemExit(f"interface {net.name} is up; the sandbox is not sealed")


def main() -> None:
    only_loopback()
    for name, content in json.loads(os.environ.get("OBSERVE_FILES", "{}")).items():
        path = SHARED / "home" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    claim_every_address()
    make_authority()
    for target in (serve_dns, watch_packets):
        threading.Thread(target=target, daemon=True).start()
    for port in PORTS:
        listen(port)
    time.sleep(0.2)
    emit(t="ready")
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
