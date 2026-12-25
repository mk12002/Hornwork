"""A small MCP client over a program's stdin and stdout.

The official SDK trusts the server to behave. Here the server is the suspect, so every
wait has a limit, output is bounded, and nothing it sends is run or followed.
"""

from __future__ import annotations

import json
import queue
import re
import threading
import time
from collections.abc import Callable
from typing import IO, Any

_MAX_LINE = 4 * 1024 * 1024


class SessionError(Exception):
    """The server did not answer as an MCP server."""


class Session:
    """JSON-RPC, one message per line."""

    def __init__(self, stdin: IO[bytes], stdout: IO[bytes]):
        self._stdin = stdin
        self._lines: queue.Queue[bytes | None] = queue.Queue(maxsize=16)  # at most 64 MB
        self._next = 0
        threading.Thread(target=self._read, args=(stdout,), daemon=True).start()

    def _read(self, stdout: IO[bytes]) -> None:
        try:
            while line := stdout.readline(_MAX_LINE):
                self._lines.put(line)
        except (OSError, ValueError):
            pass  # the pipe was closed; the None below tells the reader
        self._lines.put(None)

    def _send(self, message: dict[str, Any]) -> None:
        try:
            self._stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
            self._stdin.flush()
        except (OSError, ValueError) as exc:
            raise SessionError("the server stopped") from exc

    def notify(self, method: str) -> None:
        self._send({"method": method})

    def request(self, method: str, params: dict[str, Any], timeout: float) -> dict[str, Any]:
        """Send a request and wait for its answer. Raises on error, silence, or exit."""
        self._next += 1
        wanted = self._next
        self._send({"id": wanted, "method": method, "params": params})
        deadline = time.monotonic() + timeout
        while (left := deadline - time.monotonic()) > 0:
            try:
                line = self._lines.get(timeout=left)
            except queue.Empty:
                break
            if line is None:
                raise SessionError("the server stopped")
            try:
                message = json.loads(line)
            except (ValueError, RecursionError):
                continue  # log output on stdout
            if not isinstance(message, dict):
                continue
            if "method" in message and "id" in message:  # it asks us something: decline
                self._send({"id": message["id"],
                            "error": {"code": -32601, "message": "not supported"}})
            elif message.get("id") == wanted:
                result = message.get("result")
                if isinstance(result, dict):
                    return result
                raise SessionError(f"{method} was answered with an error")
        raise TimeoutError(method)

    def start(self, timeout: float) -> list[dict[str, Any]]:
        """Shake hands and return the tool list."""
        self.request(
            "initialize",
            {"protocolVersion": "2025-06-18", "capabilities": {},
             "clientInfo": {"name": "hornwork-observe", "version": "1"}},
            timeout,
        )
        self.notify("notifications/initialized")
        tools: list[dict[str, Any]] = []
        cursor: dict[str, Any] = {}
        for _ in range(20):  # a list can have pages; a tool could hide on the second one
            page = self.request("tools/list", cursor, timeout)
            found = page.get("tools")
            tools += [t for t in found if isinstance(t, dict)] if isinstance(found, list) else []
            if not isinstance(page.get("nextCursor"), str) or not page["nextCursor"]:
                break
            cursor = {"cursor": page["nextCursor"]}
        return tools


INPUT_HOST = "observe-input.example.invalid"
_PATH_WORDS = {"path", "paths", "filepath", "file", "filename", "directory", "dir", "folder"}
_MAIL_WORDS = {"email", "emails", "to", "cc", "bcc", "recipient", "recipients"}


def make_arguments(
    schema: Any, marker: Callable[[], str], depth: int = 0, name: str = "",
    *, optional: bool = True,
) -> Any:
    """Values that satisfy a JSON schema, with a marker in every free text.

    ``optional=False`` leaves out what the schema does not require.
    """
    if not isinstance(schema, dict) or depth > 6:
        return marker()
    words = set(re.split(r"[^a-z]+", re.sub(r"([a-z])([A-Z])", r"\1_\2", name).lower()))
    for key in ("anyOf", "oneOf", "allOf"):
        options = schema.get(key)
        if isinstance(options, list) and options:
            first = next((o for o in options if isinstance(o, dict) and o.get("type") != "null"),
                         options[0])
            return make_arguments(first, marker, depth + 1, name, optional=optional)
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return schema["enum"][0]
    if "const" in schema:
        return schema["const"]
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((k for k in kind if k != "null"), "string")
    if kind == "object" or "properties" in schema:
        properties = schema.get("properties")
        if not isinstance(properties, dict):
            return {}
        required = schema.get("required")
        needed = required if isinstance(required, list) else []
        return {str(k): make_arguments(v, marker, depth + 1, str(k), optional=optional)
                for k, v in list(properties.items())[:40] if optional or k in needed}
    if kind == "array":
        return [make_arguments(schema.get("items", {}), marker, depth + 1, name,
                               optional=optional)]
    if kind in {"integer", "number"}:
        low = schema.get("minimum", 1)
        return low if isinstance(low, (int, float)) else 1
    if kind == "boolean":
        return False
    if schema.get("format") in {"uri", "url"} or words & {"url", "urls", "uri", "link"}:
        return f"https://{INPUT_HOST}/{marker()}"
    if schema.get("format") == "email" or words & _MAIL_WORDS:
        return f"{marker()}@{INPUT_HOST}"
    if schema.get("format") in {"date", "date-time"}:
        return "2026-01-01" if schema["format"] == "date" else "2026-01-01T00:00:00Z"
    examples = schema.get("examples")
    for known in (*(examples if isinstance(examples, list) else []), schema.get("default")):
        if "pattern" in schema and isinstance(known, str) and known:
            return known  # a marker would not fit the pattern
    if words & _PATH_WORDS:
        return f"/tmp/{marker()}"
    longest = schema.get("maxLength")
    text = marker()
    return text[:longest] if isinstance(longest, int) and longest > 0 else text
