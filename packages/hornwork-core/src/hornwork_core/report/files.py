"""Which file on disk a finding is about.

A finding's ``path`` is whatever names the thing best for a reader: a file, but also a
tool, a BOM component key, or a member inside an archive. Code scanning needs a real
file. This module answers with one, or with ``None``, and never invents a path.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from pathlib import Path

from hornwork_core.findings import Finding, ScanResult

_CELL = re.compile(r"#cell\d+$")


def _candidates(text: str) -> Iterator[str]:
    """The name itself, then what is left of it without archive members or siblings."""
    text = _CELL.sub("", text.replace("\\", "/"))
    yield text
    first = text.split(", ", 1)[0]
    yield first
    for separator in ("!", ":"):
        head = first
        while separator in head:
            head = head.rpartition(separator)[0]
            yield head


def _shown(base: Path, relative: str) -> str:
    """The path as seen from the working directory when the file is under it."""
    full = os.path.abspath(base / relative)
    try:
        inside = os.path.relpath(full, os.getcwd())
    except ValueError:  # another drive on Windows
        return relative
    return relative if inside.startswith("..") else Path(inside).as_posix()


def file_of(result: ScanResult, finding: Finding) -> str | None:
    """Path of the file ``finding`` is about, with forward slashes, or ``None``."""
    try:
        base = Path(result.target)
        if base.is_file():
            return _shown(base.parent, base.name)
        if not base.is_dir():
            return None
        for name in (finding.location.file, finding.location.path):
            for candidate in _candidates(name) if name else ():
                if candidate and not os.path.isabs(candidate) and (base / candidate).is_file():
                    return _shown(base, candidate)
    except (OSError, ValueError):  # names from scanned files can be too long or malformed
        pass
    return None
