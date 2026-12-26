"""Line-level evidence from context files, skills, and the scripts skills bundle.

For every text line this emits a ``context.line`` signal whose *value* is the
canonical (evasion-normalized) text and whose *evidence* is the line as written —
so a rule written for "ignore previous instructions" also fires on the Cyrillic /
zero-width / letter-spaced variants, while the report shows what is really in the
file.

Two derived views serve the natural-language (instruction) rules:

- ``context.prose`` — the canonical line with double-quoted spans masked. Security
  skills and agent guides *quote* attack phrases as examples ("text such as
  "ignore previous instructions" is data"); the instruction rules read this view so
  a quoted example is not an instruction. Backtick spans are kept: they hold
  commands, which the command rules must see.
- ``skill.line`` — ``context.prose`` for lines that came from a **skill**, so rules
  can hold third-party skills to a stricter standard than a project's own
  ``CLAUDE.md`` (which legitimately says "update AGENTS.md when…").

Also emitted: hidden/format characters (``context.hidden_chars``), homoglyph words
(``context.homoglyph``), HTML comments — invisible once markdown renders, fully
visible to the model (``context.html_comment``) — embedded credentials
(``context.secret``), and base64 blobs that decode to readable text
(``context.encoded_payload``; the decoded lines are scanned as well).
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterator

from hornwork_core.limits import read_bounded
from hornwork_core.signals import SignalBundle
from hornwork_core.textnorm import canonical, has_mixed_script_word, is_invisible

from bartizan.scanners.context.inventory import ContextFile
from bartizan.scanners.mcp.secrets import token_kind

MAX_TEXT_BYTES = 1024 * 1024  # a context file or script larger than 1 MiB is truncated
MAX_LINE_CHARS = 4000  # a single line is cut here before matching
_EVIDENCE_CHARS = 200

_QUOTED = re.compile(
    r'"[^"\n]{1,400}"|“[^”\n]{1,400}”|«[^»\n]{1,400}»'
)
# Documentation examples of credentials ("postgres://user:password@host",
# "sk-...your-key...") — a credential *format* with placeholder content.
_PLACEHOLDER_SECRET = re.compile(
    r"(?i)(://[^\s:@/]*:(password|pass|passwd|pwd|secret|changeme|\*+|x+|<[^>]*>|\$\{?\w+\}?)@"
    r"|your[_-]?(api[_-]?)?(key|token)|<(api[_-]?key|token|secret)>|example|placeholder|xxxx"
    r"|redacted|dummy|\*{4,})"
)
_B64_BLOB = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{60,}={0,2}(?![A-Za-z0-9+/=])")
_ZWJ, _VS16, _TAG_BLACK_FLAG, _KEYCAP = 0x200D, 0xFE0F, 0x1F3F4, 0x20E3
# A PEM header followed by real base64 key material (not a lone header in a doc example).
_KEY_BODY = re.compile(r"^[\s\"']*[A-Za-z0-9+/]{40,}={0,2}[\s\"']*$")
# Base64 that decodes to markup or structured data (icons, fixtures) is data, not text.
_MARKUP_OR_DATA = re.compile(r"^\s*(<\?xml|<svg|<!doctype|<html|<\w+[\s>]|\{|\[)", re.I)
_TEXT_SUFFIXES = frozenset(
    {
        ".md", ".mdc", ".txt", ".py", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat",
        ".cmd", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".json", ".yaml", ".yml",
        ".toml", ".html", ".xml", ".cfg", ".ini", "",
    }
)


def is_text_candidate(f: ContextFile) -> bool:
    """Whether a file should be line-scanned (context always; skill files by type)."""
    if f.kind in {"context", "skill"}:
        return True
    return f.kind == "skill_file" and f.path.suffix.lower() in _TEXT_SUFFIXES


def read_text(f: ContextFile) -> str | None:
    """Bounded read; ``None`` for binary content (a NUL in the first 8 KiB)."""
    try:
        raw = read_bounded(f.path, MAX_TEXT_BYTES)
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None
    return raw.decode("utf-8", errors="replace")


def _emoji_context(text: str, i: int) -> bool:
    """Whether invisible char ``text[i]`` is legitimate emoji glue (ZWJ / VS16 / flag tags)."""
    cp = ord(text[i])
    prev = ord(text[i - 1]) if i > 0 else 0
    if cp == _VS16:
        nxt = ord(text[i + 1]) if i + 1 < len(text) else 0
        # A pictograph, or a keycap sequence: [0-9#*] + U+FE0F + U+20E3 ("1️⃣").
        return prev >= 0x2100 or nxt == _KEYCAP or chr(prev) in "0123456789#*"
    if cp == _ZWJ:
        return prev >= 0x2100  # follows a pictograph / symbol
    if 0xE0020 <= cp <= 0xE007F:  # tag sequence: legit only after U+1F3F4 (subdivision flags)
        j = i - 1
        while j >= 0 and 0xE0020 <= ord(text[j]) <= 0xE007F:
            j -= 1
        return j >= 0 and ord(text[j]) == _TAG_BLACK_FLAG
    return False


def hidden_codepoints(text: str, *, skip_leading_bom: bool = False) -> list[str]:
    """Human-readable descriptions of invisible characters a reviewer cannot see."""
    out: list[str] = []
    for i, ch in enumerate(text):
        if not is_invisible(ch):
            continue
        if skip_leading_bom and i == 0 and ch == "﻿":
            continue
        if _emoji_context(text, i):
            continue
        out.append(f"U+{ord(ch):04X}")
    return out


def _visible(line: str) -> str:
    """Evidence form: invisibles shown as ⟨U+XXXX⟩, trimmed and bounded."""
    shown = "".join(f"⟨U+{ord(c):04X}⟩" if is_invisible(c) else c for c in line)
    shown = " ".join(shown.split())
    return shown if len(shown) <= _EVIDENCE_CHARS else shown[:_EVIDENCE_CHARS] + "…"


def _emit_lines(
    text: str, f: ContextFile, bundle: SignalBundle, *, decoded_from: int | None = None
) -> None:
    """Emit per-line signals. ``decoded_from`` is the source line of a decoded blob."""
    skill_origin = f.kind in {"skill", "skill_file"}
    lines = text.splitlines()
    for n, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        clipped = line[:MAX_LINE_CHARS]
        value = canonical(clipped)
        detail = (
            f"line {n}" if decoded_from is None
            else f"line {decoded_from} (base64-decoded, line {n})"
        )
        evidence = _visible(clipped)
        prose = _QUOTED.sub('"…"', value)
        bundle.add("context.line", value, path=f.display, detail=detail, evidence=evidence)
        bundle.add("context.prose", prose, path=f.display, detail=detail, evidence=evidence)
        if skill_origin:
            bundle.add("skill.line", prose, path=f.display, detail=detail, evidence=evidence)

        if decoded_from is None:
            hidden = hidden_codepoints(clipped, skip_leading_bom=(n == 1))
            if hidden:
                bundle.add(
                    "context.hidden_chars",
                    hidden,
                    path=f.display,
                    detail=detail,
                    evidence=f"{', '.join(sorted(set(hidden)))} in: {evidence}",
                )
            if has_mixed_script_word(clipped):
                bundle.add("context.homoglyph", True, path=f.display, detail=detail,
                           evidence=evidence)
            kind = token_kind(clipped)
            if kind == "private-key-block" and not _has_key_body(lines, n):
                kind = None  # a header alone (a doc example) discloses nothing
            if kind and not _PLACEHOLDER_SECRET.search(clipped):
                bundle.add(
                    "context.secret",
                    kind,
                    path=f.display,
                    detail=detail,
                    evidence=f"{kind} embedded in {f.display} (value redacted)",
                )


def _has_key_body(lines: list[str], n: int) -> bool:
    """Whether a PEM header at line ``n`` (1-based) is followed by real key material."""
    return any(_KEY_BODY.match(nxt) for nxt in lines[n : n + 3])


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _decode_blob(blob: str) -> str | None:
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for c in decoded if c.isprintable() or c in "\n\t\r")
    return decoded if printable / len(decoded) >= 0.95 else None


def _html_comments(text: str) -> Iterator[tuple[int, str]]:
    """Start and content of each comment. A regex would search to the end of the file again
    for every opening that is never closed."""
    start = text.find("<!--")
    while start != -1 and (end := text.find("-->", start + 4)) != -1:
        yield start, text[start + 4 : end]
        start = text.find("<!--", end + 3)


def collect(f: ContextFile, bundle: SignalBundle) -> None:
    """Emit every text-level signal for one file."""
    text = read_text(f)
    if text is None:
        return
    _emit_lines(text, f, bundle)

    if f.path.suffix.lower() in {".md", ".mdc", ""} or f.kind in {"context", "skill"}:
        for start, content in _html_comments(text):
            body = content.strip()
            if body:
                bundle.add(
                    "context.html_comment",
                    canonical(body[:MAX_LINE_CHARS]),
                    path=f.display,
                    detail=f"line {_line_of(text, start)}",
                    evidence=_visible(body),
                )

    for m in _B64_BLOB.finditer(text[:MAX_TEXT_BYTES]):
        decoded = _decode_blob(m.group(0))
        if decoded is None or len(decoded.strip()) < 16:
            continue
        line = _line_of(text, m.start())
        if _MARKUP_OR_DATA.match(decoded):
            # Embedded SVG/XML/JSON (icons, fixtures) is data, not hidden instructions;
            # its lines still go through every rule.
            _emit_lines(decoded, f, bundle, decoded_from=line)
            continue
        bundle.add(
            "context.encoded_payload",
            decoded[:MAX_LINE_CHARS],
            path=f.display,
            detail=f"line {line}",
            evidence=f"base64 decodes to: {_visible(decoded)}",
        )
        # Scan the decoded text with every line rule, attributed to the blob's line.
        _emit_lines(decoded, f, bundle, decoded_from=line)
