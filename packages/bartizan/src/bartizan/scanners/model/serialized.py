"""Non-pickle serialized formats: numpy object arrays, Keras Lambda, ONNX (M1/M5/M6).

- **numpy** ``.npy``/``.npz``: an *object*-dtype array embeds a pickle, so it is a
  code-execution vector under ``numpy.load(allow_pickle=True)``. We locate the
  embedded pickle and run the standard opcode inspection over it.
- **Keras** ``.h5``/``.hdf5``/``.keras``: ``Lambda`` layers store marshalled Python
  that Keras executes on load — a real RCE vector.
- **ONNX** ``.onnx``: flag external-data references that use traversal paths and
  custom Python operators (``PyOp``/``pyfunc``).

Everything is byte-level inspection — no numpy/keras/onnx import, nothing executed.
"""

from __future__ import annotations

import ast
import zipfile

from hornwork_core.limits import DEFAULT_LIMITS, Limits, read_bounded
from hornwork_core.signals import SignalBundle

from bartizan.scanners.model.loader import ArtifactFile
from bartizan.scanners.model.pickle_scan import analyze_stream, emit_analyses

_NPY_MAGIC = b"\x93NUMPY"
_HDF5_MAGIC = b"\x89HDF\r\n\x1a\n"
_MAX_HEADER = 1 << 16
_SCAN_BYTES = 4 * 1024 * 1024  # cap raw byte-scan reads


# --------------------------------------------------------------------------- #
# numpy
# --------------------------------------------------------------------------- #


def _parse_npy_object_pickle(data: bytes, limits: Limits) -> bytes | None:
    """If ``data`` is an object-dtype .npy, return the embedded pickle bytes."""
    if data[:6] != _NPY_MAGIC:
        return None
    major = data[6]
    try:
        if major == 1:
            hlen = int.from_bytes(data[8:10], "little")
            hstart = 10
        else:
            hlen = int.from_bytes(data[8:12], "little")
            hstart = 12
    except IndexError:
        return None
    if hlen <= 0 or hlen > _MAX_HEADER:
        return None
    header = data[hstart : hstart + hlen].decode("latin1", errors="replace")
    try:
        meta = ast.literal_eval(header.strip())
    except (ValueError, SyntaxError):
        return None
    if not isinstance(meta, dict) or "O" not in str(meta.get("descr", "")):
        return None  # not an object array → no embedded pickle → safe
    payload = data[hstart + hlen :]
    return payload[: limits.max_member_bytes] if payload else None


def _emit_pickle(
    label: str, blob: bytes, bundle: SignalBundle, limits: Limits, *, strict: bool = False
) -> None:
    """Run pickle inspection over an embedded stream and emit the usual signals.

    Delegates to :func:`~bartizan.scanners.model.pickle_scan.emit_analyses` so an
    embedded pickle produces the *identical* signal set to a standalone one —
    including ``pickle.unexpected_module`` under ``--strict``. Emitting these signals
    locally would make allowlist coverage depend on the container rather than the
    payload, which is exactly the inconsistency format-confusion attacks exploit.
    """
    bundle.add("model.pickle_file", label, path=label, evidence=f"embedded pickle in {label}")
    analysis = analyze_stream(blob, limits)
    emit_analyses(label, {"": analysis}, bundle, strict=strict)


def _emit_incomplete(label: str, reason: str, bundle: SignalBundle) -> None:
    bundle.add("pickle.incomplete", reason, path=label, evidence=reason)


def _collect_numpy(
    file: ArtifactFile, bundle: SignalBundle, limits: Limits, *, strict: bool = False
) -> None:
    if file.suffix == ".npz":
        # A .npz is a zip; open it from disk (streamed, seeks the central directory)
        # rather than slurping it into memory, and cap each member.
        try:
            with zipfile.ZipFile(file.path) as zf:
                for idx, info in enumerate(zf.infolist()):
                    if (
                        idx >= limits.max_archive_members
                        or info.file_size > limits.max_member_bytes
                    ):
                        _emit_incomplete(file.relpath, "past the archive size limit", bundle)
                        break
                    blob = _parse_npy_object_pickle(zf.read(info), limits)
                    if blob:
                        _emit_pickle(
                            f"{file.relpath}::{info.filename}", blob, bundle, limits, strict=strict
                        )
            return
        except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
            if zipfile.is_zipfile(file.path):
                _emit_incomplete(file.relpath, f"unreadable archive ({exc})", bundle)
                return
        # Not a zip at all: numpy looks at the content, not the name, so go on below.
    # Raw .npy: bounded read — header + a capped slice of the payload is all we parse;
    # never slurp a hostile multi-GB array whole.
    try:
        raw = read_bounded(file.path, limits.max_member_bytes + _MAX_HEADER)
    except OSError:
        return
    if raw[:1] == b"\x80":  # numpy.load falls back to pickle when the array header is absent
        _emit_pickle(file.relpath, raw, bundle, limits, strict=strict)
        return
    blob = _parse_npy_object_pickle(raw, limits)
    if blob:
        _emit_pickle(f"{file.relpath} (object array)", blob, bundle, limits, strict=strict)


# --------------------------------------------------------------------------- #
# Keras
# --------------------------------------------------------------------------- #


def _collect_keras(file: ArtifactFile, bundle: SignalBundle) -> None:
    if file.suffix == ".keras":
        _collect_keras_zip(file, bundle)
        return
    try:
        with file.path.open("rb") as fh:
            head = fh.read(8)
            body = fh.read(_SCAN_BYTES)
    except OSError:
        return
    if head != _HDF5_MAGIC:
        return
    if b"Lambda" in body and (b"function" in body or b"module" in body):
        bundle.add(
            "model.keras_lambda",
            file.relpath,
            path=file.relpath,
            evidence="HDF5 model contains a Lambda layer (embedded Python executed on load)",
        )


def _collect_keras_zip(file: ArtifactFile, bundle: SignalBundle) -> None:
    try:
        with zipfile.ZipFile(file.path) as zf:
            for info in zf.infolist():
                if not info.filename.endswith(".json"):
                    continue
                if info.file_size > DEFAULT_LIMITS.max_member_bytes:
                    continue  # oversized member — skip (bomb guard)
                name = info.filename
                # Streamed, capped read — do not decompress a whole member into memory.
                with zf.open(info) as fh:
                    text = fh.read(_SCAN_BYTES).decode("utf-8", errors="replace")
                if '"class_name": "Lambda"' in text or '"class_name":"Lambda"' in text:
                    bundle.add(
                        "model.keras_lambda",
                        file.relpath,
                        path=file.relpath,
                        detail=name,
                        evidence="Keras config declares a Lambda layer (embedded Python)",
                    )
                    return
    except (zipfile.BadZipFile, OSError):
        return


# --------------------------------------------------------------------------- #
# ONNX
# --------------------------------------------------------------------------- #


def _collect_onnx(file: ArtifactFile, bundle: SignalBundle) -> None:
    try:
        with file.path.open("rb") as fh:
            body = fh.read(_SCAN_BYTES)
    except OSError:
        return
    if b"../" in body or b"..\\" in body:
        bundle.add(
            "model.onnx_external",
            file.relpath,
            path=file.relpath,
            evidence="ONNX references an external-data path containing '..' (traversal)",
        )
    for marker in (b"PyOp", b"pyfunc"):
        if marker in body:
            bundle.add(
                "model.onnx_custom_op",
                file.relpath,
                path=file.relpath,
                detail=marker.decode(),
                evidence=f"ONNX references a custom Python operator ({marker.decode()})",
            )
            break


# --------------------------------------------------------------------------- #
# TensorFlow SavedModel / frozen graph (protobuf)
# --------------------------------------------------------------------------- #

# Op types that execute arbitrary Python/host code inside a TF graph on load/run.
_TF_DANGEROUS_OPS = (b"PyFunc", b"PyFuncStateless", b"EagerPyFunc")
# Ops that read/write the host filesystem when the graph runs.
_TF_IO_OPS = (b"ReadFile", b"WriteFile", b"MergeV2Checkpoints", b"SaveV2")


def _collect_tensorflow(file: ArtifactFile, bundle: SignalBundle) -> None:
    try:
        with file.path.open("rb") as fh:
            body = fh.read(_SCAN_BYTES)
    except OSError:
        return
    # Only treat protobuf that looks like a TF graph (SavedModel / GraphDef).
    if b"tensorflow" not in body and b"saved_model" not in body and b"node" not in body:
        return
    for marker in _TF_DANGEROUS_OPS:
        if marker in body:
            bundle.add(
                "model.tf_custom_op",
                file.relpath,
                path=file.relpath,
                detail=marker.decode(),
                evidence=f"TensorFlow graph contains a {marker.decode()} op (executes Python)",
            )
            break
    for marker in _TF_IO_OPS:
        if marker in body:
            bundle.add(
                "model.tf_io_op",
                file.relpath,
                path=file.relpath,
                detail=marker.decode(),
                evidence=f"TensorFlow graph contains a filesystem op ({marker.decode()})",
            )
            break


# --------------------------------------------------------------------------- #


def collect(
    files: list[ArtifactFile],
    bundle: SignalBundle,
    limits: Limits = DEFAULT_LIMITS,
    *,
    strict: bool = False,
) -> None:
    """Dispatch each non-pickle serialized file to its analyzer."""
    for file in files:
        if file.is_numpy:
            _collect_numpy(file, bundle, limits, strict=strict)
        elif file.is_keras:
            _collect_keras(file, bundle)
        elif file.is_onnx:
            _collect_onnx(file, bundle)
        elif file.is_tensorflow:
            _collect_tensorflow(file, bundle)
