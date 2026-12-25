"""Pickle opcode inspection (M1/M2/M3) — inspection only, never execution.

Uses :func:`pickletools.genops`, which *parses* the opcode stream without running
it. We resolve the callables referenced by ``GLOBAL``/``STACK_GLOBAL``, note the
presence of ``REDUCE``/``NEWOBJ`` construction opcodes, and collect embedded
strings. Handles raw pickle files (streamed, never fully loaded) and zip-wrapped
archives (PyTorch ``.pt``/``.bin``/``.ckpt`` are zips containing ``data.pkl``).

A file may hold several pickles in a row. PyTorch files from before the zip format
hold five, and the model is the fourth, so reading goes on after each ``STOP``.

A scan that stops early says so: :attr:`PickleAnalysis.incomplete` becomes the
``pickle.incomplete`` signal, because silence there would look like safety.

Hardening: opcode counts and member sizes are capped (see :mod:`hornwork_core.limits`)
so a hostile stream cannot hang or OOM the scanner. Base64-encoded nested pickles
are decoded one level deep to catch staged payloads.
"""

from __future__ import annotations

import base64
import binascii
import bz2
import io
import lzma
import pickletools
import re
import tarfile
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from hornwork_core.limits import DEFAULT_LIMITS, Limits, read_bounded
from hornwork_core.signals import SignalBundle

from bartizan.scanners.model.loader import ArtifactFile
from bartizan.scanners.model.pickle_stack import PickleStack, RawArray

_ZIP_MAGIC = b"PK\x03\x04"
_PICKLE_PROTO = b"\x80"

_STRING_OPCODES = {
    "SHORT_BINUNICODE",
    "BINUNICODE",
    "BINUNICODE8",
    "UNICODE",
    "SHORT_BINSTRING",
    "BINSTRING",
    "STRING",
}
_GLOBAL_OPCODES = {"GLOBAL", "INST"}
_STACK_GLOBAL_OPCODES = {"STACK_GLOBAL"}
_REDUCE_OPCODES = {"REDUCE", "NEWOBJ", "NEWOBJ_EX", "OBJ", "BUILD"}

_B64_RE = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")

# Fickling-style allowlist (opt-in "strict" mode): the functions and classes that
# ordinary saved models refer to. Everything else is reported as *unexpected*, which
# catches a harmful function that no denylist has heard of. Names are listed one by
# one, or as a narrow family: trusting a whole module such as ``numpy`` or ``builtins``
# would also trust every function in it that runs code or opens files.
_SAFE_CALLABLES = frozenset(
    {
        "argparse.Namespace",
        "copyreg._reconstructor",
        "copy_reg._reconstructor",
        "_codecs.encode",
        "decimal.Decimal",
        "joblib.numpy_pickle.NumpyArrayWrapper",
        "numpy.dtype",
        "numpy.ndarray",
        "numpy.matrix",
        "numpy.core.multiarray._reconstruct",
        "numpy.core.multiarray.scalar",
        "numpy.core.numeric._frombuffer",
        "numpy._core.multiarray._reconstruct",
        "numpy._core.multiarray.scalar",
        "numpy._core.numeric._frombuffer",
        "numpy.random.bit_generator.SeedSequence",
        "numpy.random.bit_generator.__pyx_unpickle_SeedSequence",
        "pandas._libs.arrays.__pyx_unpickle_NDArrayBacked",
        "pandas._libs.internals._unpickle_block",
        "pandas.core.indexes.base._new_Index",
        "pandas.core.internals.managers.BlockManager",
        "pandas.core.internals.managers.SingleBlockManager",
        "sklearn.utils._bunch.Bunch",
        "torch.Size",
        "torch.device",
        "torch.dtype",
        "torch.storage._load_from_bytes",
        "torch.serialization._get_layout",
        "torch._tensor._rebuild_from_type_v2",
        "torch.nn.parameter.Parameter",
        "torch.nn.parameter.Buffer",
        "transformers.training_args.TrainingArguments",
    }
)
_SAFE_FAMILIES = re.compile(
    r"(?:builtins|__builtin__)\."
    r"(?:set|frozenset|slice|range|xrange|complex|bytearray|bytes|int|long|float|bool|str|unicode"
    r"|list|dict|tuple|object)"
    r"|collections\.(?:OrderedDict|defaultdict|deque|Counter)"
    r"|datetime\.(?:datetime|date|time|timedelta|timezone)"
    r"|numpy\.(?:bool_?|str_|bytes_|void|u?int\d*|float\d+|complex\d+|(?:datetime|timedelta)64)"
    r"|numpy\.dtypes\.[A-Z]\w*DType"
    r"|numpy\.random\._pickle\.__\w+_ctor"
    r"|numpy\.random\._\w+\.(?:MT19937|PCG64|PCG64DXSM|Philox|SFC64)"
    r"|torch\.(?:[A-Z]\w*Storage|storage\.\w*Storage|u?int\d+|b?float\d*|half|double|long|short"
    r"|char|bool|complex\d+|q[u]?int\d+)"
    r"|torch\._utils\._rebuild_\w+"
    # Classes of model layers and estimators. Class names only, never functions.
    r"|torch\.nn\.modules\.\w+\.[A-Z]\w*"
    r"|sklearn(?:\.\w+)+\.[A-Z]\w*"
    r"|scipy\.sparse(?:\.\w+)?\.\w+_(?:matrix|array)"
    r"|torch\.nn\.functional\.[a-z]\w*"
    r"|pandas\.(?:DataFrame|Series|\w*Index|\w+Dtype|arrays\.[A-Z]\w*)"
    r"|pandas\.core\.(?:frame|series|indexes\.\w+)\.[A-Z]\w*"
    r"|transformers\.(?:trainer_utils|models(?:\.\w+)+\.configuration_\w+)\.[A-Z]\w*"
)


def _is_expected(callable_name: str) -> bool:
    """Is this one of the names an ordinary saved model refers to?"""
    return callable_name in _SAFE_CALLABLES or bool(_SAFE_FAMILIES.fullmatch(callable_name))


# The number PyTorch writes first in a file from before the zip format. Such a file is
# five pickles (marker, version, system details, model, storage keys), then raw numbers.
_TORCH_LEGACY_MAGIC = 0x1950A86A20F9469CFC6C
_TORCH_LEGACY_PICKLES = 5

# A function reference as it looks in raw bytes, for the part of a file that cannot be
# disassembled. GLOBAL is "c<module>\n<name>\n"; STACK_GLOBAL follows two short strings.
_RAW_GLOBAL = re.compile(rb"c([A-Za-z_][\w.]{1,80})\r?\n([A-Za-z_][\w.]{0,80})\r?\n")
_RAW_STACK_GLOBAL = re.compile(
    rb"\x8c.([A-Za-z_][\w.]{0,80})(?:\x94|q.)?\x8c.([A-Za-z_][\w.]{0,80})(?:\x94|q.)?\x93", re.S
)
_MAX_DEPTH = 5  # arrays of objects that hold arrays of objects
_CALLABLE_NAME = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+")


@dataclass
class PickleAnalysis:
    """Structured result of disassembling one pickle stream."""

    imports: list[tuple[str, int]] = field(default_factory=list)  # (callable, pos)
    strings: list[str] = field(default_factory=list)
    nested_imports: list[str] = field(default_factory=list)  # resolved in decoded blobs
    has_reduce: bool = False
    opcode_count: int = 0
    streams: int = 0  # pickles read, one after another
    truncated: bool = False  # opcode cap hit
    error: str | None = None
    incomplete: str = ""  # why part of a pickle was not read, in words


def _resolve_global_arg(arg: object) -> str | None:
    """Resolve a GLOBAL opcode argument ('module name') to 'module.name'."""
    if not isinstance(arg, str):
        return None
    module, _, name = arg.partition(" ")
    name = name.strip()
    module = module.strip()
    if module and name:
        return f"{module}.{name}"
    return module or name or None


_MEMO_STORE_AUTO = {"MEMOIZE"}
_MEMO_STORE_INDEXED = {"PUT", "BINPUT", "LONG_BINPUT"}
_MEMO_GET = {"GET", "BINGET", "LONG_BINGET"}


def _run_genops(reader: BinaryIO, limits: Limits) -> PickleAnalysis:
    """Disassemble every pickle in ``reader``, one after another, with a shared opcode cap."""
    result = PickleAnalysis()
    legacy_torch = False
    while True:
        start = reader.tell()
        head = reader.read(2)
        if not head:
            if not result.streams:
                result.error = "ValueError: the file is empty"
            break
        reader.seek(start)
        one = _run_one(reader, limits, limits.max_pickle_opcodes - result.opcode_count)
        first = result.streams == 0
        has_header = head[:1] == _PICKLE_PROTO and len(head) == 2 and head[1] <= 5
        real = [i for i in one.imports if _CALLABLE_NAME.fullmatch(i[0])]
        failed = one.error is not None or one.truncated
        result.opcode_count += one.opcode_count
        if not first and failed and not (has_header or real):
            break  # ordinary bytes after the last pickle, such as tensor data
        result.streams += 1
        result.imports += one.imports if first else real
        room = max(limits.max_strings - len(result.strings), 0)
        result.strings += one.strings[:room]
        result.has_reduce = result.has_reduce or one.has_reduce
        result.truncated = result.truncated or one.truncated
        if first:
            result.error = one.error
            legacy_torch = one.first_number == _TORCH_LEGACY_MAGIC
        if failed:
            if has_header or real:
                result.incomplete = (
                    f"stopped after {limits.max_pickle_opcodes} steps"
                    if one.truncated
                    else f"the pickle at byte {start} could not be read to its end"
                )
                _sweep(reader, start, result, limits)
            break
        if legacy_torch and result.streams == _TORCH_LEGACY_PICKLES:
            break  # only raw tensor data follows
    return result


def _sweep(
    reader: BinaryIO, start: int, result: PickleAnalysis, limits: Limits, size: int = 1 << 62
) -> None:
    """Look for function references in up to ``size`` bytes that are not known to be opcodes.

    A broken pickle still runs up to the break, so what comes after matters. This finds
    the two common spellings only, which is why such a result is marked as incomplete.
    """
    seen = {name for name, _ in result.imports}
    chunk, overlap, read = 1 << 22, 512, 0
    reader.seek(start)
    tail = b""
    size = min(size, limits.max_member_bytes)
    while read < size:
        block = reader.read(min(chunk, size - read))
        if not block:
            break
        data = tail + block
        base = start + read - len(tail)
        read += len(block)
        for pattern in (_RAW_GLOBAL, _RAW_STACK_GLOBAL):
            for match in pattern.finditer(data):
                name = b".".join(match.groups()).decode("ascii", "replace")
                if name not in seen and len(seen) < limits.max_strings * 10:
                    seen.add(name)
                    result.imports.append((name, base + match.start()))
        tail = data[-overlap:]


def _step_over_array(
    reader: BinaryIO,
    array: RawArray,
    result: PickleAnalysis,
    limits: Limits,
    budget: int,
    depth: int,
) -> None:
    """Move past the array data joblib wrote here, looking at it on the way.

    joblib skips these bytes, but plain ``pickle.load`` would run them as opcodes, so
    they are also a place to hide a call.
    """
    left = budget - result.opcode_count
    if array.pickled:
        inner = _run_one(reader, limits, left, depth)
        result.opcode_count += inner.opcode_count
        result.imports += inner.imports
        result.has_reduce = result.has_reduce or inner.has_reduce
        result.truncated = result.truncated or inner.truncated
        if inner.error:
            raise ValueError(f"nested pickle: {inner.error}")
        return
    if array.aligned:
        filler = reader.read(1)
        reader.seek(filler[0] if filler else 0, io.SEEK_CUR)
    start = reader.tell()
    as_opcodes = _run_one(reader, limits, min(left, 10_000), _MAX_DEPTH)
    found = [i for i in as_opcodes.imports if _CALLABLE_NAME.fullmatch(i[0])]
    result.imports += found
    result.has_reduce = result.has_reduce or bool(found)
    _sweep(reader, start, result, limits, size=array.size)
    reader.seek(start + array.size)


@dataclass
class _OneStream(PickleAnalysis):
    first_number: int | None = None


def _run_one(reader: BinaryIO, limits: Limits, budget: int, depth: int = 0) -> _OneStream:
    """Disassemble one pickle, up to its ``STOP``.

    Resolves ``STACK_GLOBAL`` operands via a memo-aware view of the string stack:
    a module/name reused through the pickle memo (``BINGET``) is re-pushed so the
    global still resolves — catching payloads the naive "last two strings" misses.
    """
    result = _OneStream()
    string_stack: list[str] = []
    memo: dict[int, str | None] = {}
    prev_string: str | None = None
    stack = PickleStack()
    try:
        for opcode, arg, pos in pickletools.genops(reader):
            if result.opcode_count >= budget:
                result.truncated = True
                break
            result.opcode_count += 1
            name = opcode.name
            cur_string: str | None = None
            if result.first_number is None and isinstance(arg, int) and name.startswith("LONG"):
                result.first_number = arg

            if name in _STRING_OPCODES and isinstance(arg, str):
                cur_string = arg
                string_stack.append(arg)
                if len(result.strings) < limits.max_strings:
                    result.strings.append(arg[: limits.max_string_len])
            elif name in _MEMO_STORE_AUTO:
                memo[len(memo)] = prev_string
                cur_string = prev_string
            elif name in _MEMO_STORE_INDEXED and isinstance(arg, int):
                memo[arg] = prev_string
                cur_string = prev_string
            elif name in _MEMO_GET and isinstance(arg, int):
                recalled = memo.get(arg)
                if isinstance(recalled, str):
                    cur_string = recalled
                    string_stack.append(recalled)

            if name in _GLOBAL_OPCODES:
                resolved = _resolve_global_arg(arg)
                if resolved:
                    result.imports.append((resolved, pos if isinstance(pos, int) else -1))
            elif name in _STACK_GLOBAL_OPCODES:
                resolved = stack.stack_global()
                if resolved is None and len(string_stack) >= 2:
                    resolved = ".".join(string_stack[-2:])  # the best guess left
                if resolved:
                    result.imports.append((resolved, pos if isinstance(pos, int) else -1))

            if name in _REDUCE_OPCODES:
                result.has_reduce = True
            prev_string = cur_string
            array = stack.feed(opcode, arg)
            if array is not None and depth < _MAX_DEPTH:
                _step_over_array(reader, array, result, limits, budget, depth + 1)
    except Exception as exc:  # genops raises on truncated/invalid streams
        result.error = f"{type(exc).__name__}: {exc}"
    return result


def analyze_stream(data: bytes, limits: Limits = DEFAULT_LIMITS) -> PickleAnalysis:
    """Disassemble a raw pickle byte stream, then decode nested base64 pickles."""
    result = _run_genops(io.BytesIO(data), limits)
    _scan_nested(result, limits)
    return result


def _looks_like_pickle(blob: bytes) -> bool:
    return blob[:1] == _PICKLE_PROTO or blob[:2] == _ZIP_MAGIC[:2]


def _scan_nested(result: PickleAnalysis, limits: Limits) -> None:
    """Decode base64-looking strings; if they are pickles, disassemble one level."""
    for s in result.strings:
        if not _B64_RE.match(s):
            continue
        try:
            blob = base64.b64decode(s, validate=True)
        except (binascii.Error, ValueError):
            continue
        if not blob or len(blob) > limits.max_nested_blob_bytes or not _looks_like_pickle(blob):
            continue
        inner = _run_genops(io.BytesIO(blob), limits)
        for name, _pos in inner.imports:
            result.nested_imports.append(name)


def _unread(reason: str) -> PickleAnalysis:
    return PickleAnalysis(error=reason, incomplete=reason)


def _analyze_zip(path: Path, limits: Limits) -> dict[str, PickleAnalysis]:
    """Analyze pickle members inside a zip, streaming from disk with size caps."""
    out: dict[str, PickleAnalysis] = {}
    try:
        with zipfile.ZipFile(path) as zf:
            for idx, info in enumerate(zf.infolist()):
                if idx >= limits.max_archive_members:
                    out[""] = _unread(f"only the first {idx} members of the archive were read")
                    break
                if info.filename.lower().endswith(".pkl"):
                    out[info.filename] = _analyze_member(zf, info, limits)
    except (zipfile.BadZipFile, OSError) as exc:
        out[""] = _unread(f"the archive could not be opened ({type(exc).__name__}: {exc})")
    return out


def _analyze_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limits: Limits) -> PickleAnalysis:
    """Read one member. Damage in it must not hide what was read before, or its neighbours."""
    if info.file_size > limits.max_member_bytes:
        return _unread("member exceeds size limit; skipped")
    data, problem = bytearray(), ""
    try:
        with zf.open(info) as fh:
            # zipfile drops the last block when the checksum is wrong, so check it here.
            # PyTorch ignores it, and a "damaged" member may still load there.
            vars(fh)["_expected_crc"] = None
            while len(data) <= limits.max_member_bytes and (block := fh.read(1 << 16)):
                data += block
        if zlib.crc32(data) != info.CRC:
            problem = "the member does not match its checksum"
    # Damaged data, a password or an unknown compression method.
    except (zipfile.BadZipFile, OSError, EOFError, RuntimeError, zlib.error, lzma.LZMAError) as exc:
        problem = f"the member could not be read to its end ({type(exc).__name__}: {exc})"
    analysis = (
        analyze_stream(bytes(data), limits) if data else PickleAnalysis(error=problem or None)
    )
    if problem:
        analysis.incomplete = problem
    return analysis


def _analyze_tar(path: Path, limits: Limits) -> dict[str, PickleAnalysis]:
    """The oldest PyTorch layout: a tar file whose members are pickles."""
    out: dict[str, PickleAnalysis] = {}
    try:
        with tarfile.open(path, mode="r:") as tf:
            for idx, info in enumerate(tf):
                if idx >= limits.max_archive_members:
                    out[""] = _unread(f"only the first {idx} members of the archive were read")
                    break
                member = tf.extractfile(info) if info.isfile() else None
                if member is None:
                    continue
                if info.size > limits.max_member_bytes:
                    out[info.name] = _unread("member exceeds size limit; skipped")
                    continue
                data = member.read(limits.max_member_bytes)
                if info.name.lower().endswith("pickle") or _looks_like_pickle(data):
                    out[info.name] = analyze_stream(data, limits)
    except (tarfile.TarError, OSError, EOFError) as exc:
        out[""] = _unread(f"the archive could not be opened ({type(exc).__name__}: {exc})")
    return out


_GZIP_MAGIC = b"\x1f\x8b"
_ZLIB_FIRST = 0x78
_ZLIB_SECOND = {0x01, 0x9C, 0xDA, 0x5E}
_LZ4_MAGIC = b"\x04\x22\x4d\x18"
_LZMA_MEMORY = 256 * 1024 * 1024


def _decompressor(head: bytes) -> Callable[[], Any] | None:
    """What unpacks a file that starts like this: the formats joblib writes."""
    if head[:2] == _GZIP_MAGIC:
        return lambda: zlib.decompressobj(16 + zlib.MAX_WBITS)
    if len(head) >= 2 and head[0] == _ZLIB_FIRST and head[1] in _ZLIB_SECOND:
        return zlib.decompressobj
    if head[:3] == b"BZh":
        return bz2.BZ2Decompressor
    if head[:5] == b"\xfd7zXZ" or head[:3] == b"\x5d\x00\x00":
        return lambda: lzma.LZMADecompressor(memlimit=_LZMA_MEMORY)
    return None


def _decompress(head: bytes, path: Path, limits: Limits) -> tuple[bytes, str] | None:
    """Bounded decompression, returning the data and why it is not all of it, if so.

    ``None`` means the file is not compressed. Every part of a file made of several
    compressed parts is read, because loaders do the same.
    """
    new = _decompressor(head)
    if new is None:
        return None
    limit = limits.max_member_bytes
    out = bytearray()
    try:
        # Bound the *compressed* read too: a multi-GB compressed pickle would OOM on
        # a full read before we ever bound the decompressed output.
        raw = read_bounded(path, limit + 1)
        problem = "the compressed file is larger than the size limit" if len(raw) > limit else ""
        while raw and len(out) < limit:
            part = new()
            out += part.decompress(raw, limit - len(out))
            if not part.eof:
                full = len(out) >= limit
                return bytes(out), problem or (
                    "the unpacked file is larger than the size limit"
                    if full
                    else "the compressed data ends early"
                )
            raw = part.unused_data
            if out and _decompressor(raw[:6]) is None:
                break  # padding or unrelated bytes, not another compressed part
        return bytes(out), problem
    except (OSError, EOFError, ValueError, zlib.error, lzma.LZMAError) as exc:
        return bytes(out), f"the file could not be unpacked ({type(exc).__name__}: {exc})"


def analyze_file(file: ArtifactFile, limits: Limits = DEFAULT_LIMITS) -> dict[str, PickleAnalysis]:
    """Analyze one artifact file, returning {member_name: analysis}.

    Raw pickles are streamed (never fully read into memory); zip archives are
    opened from disk; compressed pickles (gzip, zlib, bz2, xz, lzma) are decompressed
    (bounded) and then inspected. Member name is "" for a raw pickle.
    """
    try:
        with file.path.open("rb") as fh:
            head = fh.read(6)
            fh.seek(0)
            if head[:4] == _ZIP_MAGIC:
                return _analyze_zip(file.path, limits)
            if head[:4] == _LZ4_MAGIC:
                return {"": _unread("LZ4 compression is not supported")}
            unpacked = _decompress(head, file.path, limits)
            if unpacked is not None:
                data, problem = unpacked
                analysis = analyze_stream(data, limits)
                analysis.incomplete = problem or analysis.incomplete
                return {"": analysis}
            fh.seek(257)
            if fh.read(5) == b"ustar":
                return _analyze_tar(file.path, limits)
            fh.seek(0)
            return {"": analyze_stream_from(fh, limits)}
    except OSError as exc:  # pragma: no cover - unreadable file
        return {"": PickleAnalysis(error=f"unreadable: {exc}", incomplete=f"unreadable: {exc}")}


def analyze_stream_from(reader: BinaryIO, limits: Limits = DEFAULT_LIMITS) -> PickleAnalysis:
    """Disassemble a raw pickle directly from a binary reader (streamed)."""
    result = _run_genops(reader, limits)
    _scan_nested(result, limits)
    return result


def _member_label(relpath: str, member: str) -> str:
    return f"{relpath}::{member}" if member else relpath


def emit_analyses(
    relpath: str,
    analyses: dict[str, PickleAnalysis],
    bundle: SignalBundle,
    *,
    strict: bool = False,
) -> None:
    """Emit pickle signals for one file's disassembly result(s).

    Shared by the pickle collector and the format-confusion analyzer, so a pickle
    hidden under a non-pickle extension still produces full M1/M2 findings. When
    ``strict`` is set, also emit ``pickle.unexpected_module`` for imports that are not
    on the ML allowlist (Fickling-style).
    """
    for member, analysis in analyses.items():
        label = _member_label(relpath, member)
        if analysis.incomplete:
            bundle.add(
                "pickle.incomplete", analysis.incomplete, path=label, evidence=analysis.incomplete
            )
        if analysis.has_reduce:
            bundle.add("pickle.has_reduce", True, path=label)
        for callable_name, pos in analysis.imports:
            bundle.add(
                "pickle.imports",
                callable_name,
                path=label,
                detail=f"opcode@{pos}" if pos >= 0 else None,
                evidence=callable_name,
            )
            if strict and not _is_expected(callable_name):
                bundle.add(
                    "pickle.unexpected_module",
                    callable_name,
                    path=label,
                    detail=callable_name.split(".", 1)[0],
                    evidence=f"{callable_name} (not on the ML allowlist)",
                )
        for nested in analysis.nested_imports:
            bundle.add(
                "pickle.imports",
                nested,
                path=label,
                detail="nested-base64",
                evidence=f"{nested} (in a base64-encoded nested pickle)",
            )
        for s in analysis.strings:
            bundle.add("pickle.strings", s, path=label, evidence=_safe(s))


def collect(
    files: list[ArtifactFile],
    bundle: SignalBundle,
    limits: Limits = DEFAULT_LIMITS,
    *,
    strict: bool = False,
) -> None:
    """Emit pickle signals for every pickle-family file into the bundle."""
    for file in files:
        if not file.is_pickle:
            continue
        bundle.add("model.pickle_file", file.relpath, path=file.relpath)
        analyses = analyze_file(file, limits)
        emit_analyses(file.relpath, analyses, bundle, strict=strict)


def _safe(text: str) -> str:
    """Collapse whitespace so evidence stays on one line."""
    return " ".join(text.split())


def has_pickle(path: Path) -> bool:
    """Best-effort: does the file at ``path`` look pickle-based (raw or zip)?"""
    try:
        with path.open("rb") as fh:
            head = fh.read(2)
    except OSError:
        return False
    return head[:1] == _PICKLE_PROTO or head[:2] == _ZIP_MAGIC[:2]
