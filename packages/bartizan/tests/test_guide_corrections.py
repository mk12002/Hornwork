"""Cases reported while writing the learning guide for 0.4.0.

Every pickle here is harmless and is never loaded.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import pickle
import random
import struct
import sys
import tarfile
import zipfile
import zlib
from pathlib import Path

import pytest
from hornwork_core.findings import ScanResult
from hornwork_core.limits import Limits

from bartizan.rules import RuleEngine, load_rules
from bartizan.scanners.model import ModelScanner, pickle_scan
from bartizan.scanners.model.loader import _artifact_file

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from adversarial import joblib_array, torch_legacy

RAW = b"cos\nsystem\n(S'echo inert'\ntR."  # names os.system; nothing here runs it
SAFE = pickle.dumps({"weights": [1, 2, 3]}, protocol=4)


def scan(tmp_path: Path, name: str, data: bytes, *, strict: bool = False) -> ScanResult:
    (tmp_path / name).write_bytes(data)
    return ModelScanner(RuleEngine(load_rules()), strict=strict).scan(str(tmp_path / name))


def ids(result: ScanResult) -> set[str]:
    return {f.id for f in result.findings}


# -- several pickles in one file --------------------------------------------------


@pytest.mark.parametrize(
    "data",
    [SAFE + RAW, SAFE * 5 + RAW, torch_legacy(RAW), SAFE + b"\x80\x04" + RAW],
    ids=["second", "sixth", "old-pytorch", "second-with-header"],
)
def test_every_pickle_in_a_file_is_read(tmp_path, data):
    result = scan(tmp_path, "m.pt", data)
    assert "M1-pickle-shell-exec" in ids(result)
    assert result.coverage == "complete"


def test_the_position_is_counted_from_the_start_of_the_file(tmp_path):
    result = scan(tmp_path, "m.pkl", SAFE + RAW)
    (finding,) = [f for f in result.findings if f.id == "M1-pickle-shell-exec"]
    assert finding.location.detail == f"opcode@{len(SAFE)}"


def test_tensor_data_after_the_last_pickle_is_not_a_finding(tmp_path):
    benign = torch_legacy(SAFE)
    rng = random.Random(7)
    for tail in (b"", bytes(4096), rng.randbytes(1 << 18), struct.pack("<q", 640) * 9):
        result = scan(tmp_path, "m.pt", benign + tail)
        assert ids(result) == ids(scan(tmp_path, "one.pt", SAFE))
        assert result.coverage == "complete"


# -- a scan that could not finish says so -------------------------------------------


@pytest.mark.parametrize("position", ["before", "after"])
def test_a_broken_pickle_is_reported_and_its_calls_are_still_found(tmp_path, position):
    # Python runs a pickle up to the point where it breaks.
    broken = (
        b"\x80\x04" + RAW[:-1] + b"\xff\xff"
        if position == "before"
        else (SAFE[:-1] + b"\xff" + bytes(50) + RAW)
    )
    result = scan(tmp_path, "m.pkl", broken)
    assert {"M1-pickle-shell-exec", "M2-scan-incomplete"} <= ids(result)
    assert result.coverage == "partial" and "m.pkl" in result.coverage_note()


def test_the_step_limit_is_reported():
    data = pickle.dumps(list(range(500)), protocol=4)[:-1] + b"0" + RAW
    analysis = pickle_scan.analyze_stream(data, Limits(max_pickle_opcodes=100))
    assert analysis.truncated and "100 steps" in analysis.incomplete
    assert "os.system" in [name for name, _ in analysis.imports]


def test_the_step_limit_is_shared_by_all_pickles_in_a_file():
    analysis = pickle_scan.analyze_stream(SAFE * 50, Limits(max_pickle_opcodes=100))
    assert analysis.truncated and analysis.opcode_count <= 100


def test_a_file_that_is_no_pickle_is_not_called_incomplete(tmp_path):
    result = scan(tmp_path, "weights.bin", random.Random(3).randbytes(1 << 16))
    assert "M2-scan-incomplete" not in ids(result)


# -- strict mode ----------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "builtins print",
        "builtins open",
        "numpy load",
        "torch load",
        "torch.hub load",
        "joblib load",
        "functools partial",
        "sklearn.utils parallel_backend",
        "numpy.testing measure",
    ],
)
def test_strict_mode_reports_functions_of_trusted_modules(tmp_path, name):
    data = f"c{name.replace(' ', chr(10))}\n(tR.".encode()
    assert "M3-unexpected-pickle-import" in ids(scan(tmp_path, "m.pkl", data, strict=True))


@pytest.mark.parametrize(
    "name",
    [
        "collections OrderedDict",
        "torch FloatStorage",
        "torch float16",
        "torch._utils _rebuild_tensor_v2",
        "torch._utils _rebuild_parameter",
        "torch.nn.modules.linear Linear",
        "numpy dtype",
        "numpy float64",
        "numpy.core.multiarray _reconstruct",
        "numpy._core.multiarray scalar",
        "numpy.random._pickle __randomstate_ctor",
        "sklearn.linear_model._logistic LogisticRegression",
        "sklearn.tree._tree Tree",
        "scipy.sparse._csr csr_matrix",
        "pandas.core.frame DataFrame",
        "transformers.training_args TrainingArguments",
        "transformers.trainer_utils IntervalStrategy",
        "datetime datetime",
        "builtins set",
        "_codecs encode",
    ],
)
def test_strict_mode_accepts_what_ordinary_models_refer_to(tmp_path, name):
    data = f"c{name.replace(' ', chr(10))}\n(tR.".encode()
    assert "M3-unexpected-pickle-import" not in ids(scan(tmp_path, "m.pkl", data, strict=True))


# -- containers -----------------------------------------------------------------

PACK = {
    "gzip": gzip.compress,
    "zlib": zlib.compress,
    "bz2": bz2.compress,
    "xz": lzma.compress,
    "lzma": lambda data: lzma.compress(data, format=lzma.FORMAT_ALONE),
}


@pytest.mark.parametrize("kind", PACK)
def test_every_compression_joblib_writes_is_unpacked(tmp_path, kind):
    result = scan(tmp_path, "m.joblib", PACK[kind](SAFE + RAW))
    assert "M1-pickle-shell-exec" in ids(result) and result.coverage == "complete"


@pytest.mark.parametrize("kind", ["gzip", "bz2", "xz"])
def test_all_parts_of_a_compressed_file_are_read(tmp_path, kind):
    # Loaders join the parts of a multi-part file, so reading only the first is not enough.
    data = b"\x80\x04" + RAW
    assert "M1-pickle-shell-exec" in ids(
        scan(tmp_path, "m.bin", PACK[kind](data[:5]) + PACK[kind](data[5:]))
    )


def test_a_compressed_pickle_is_recognized_by_its_full_name(tmp_path):
    assert "M1-pickle-shell-exec" in ids(scan(tmp_path, "model.pkl.gz", gzip.compress(RAW)))
    assert not ids(scan(tmp_path, "notes.txt.gz", gzip.compress(RAW))) & {"M1-pickle-shell-exec"}


@pytest.mark.parametrize("kind", PACK)
def test_unpacking_stops_at_the_size_limit_and_says_so(tmp_path, kind):
    path = tmp_path / "m.bin"
    path.write_bytes(PACK[kind](b"\x80\x04" + bytes(1 << 20)))
    (analysis,) = pickle_scan.analyze_file(
        _artifact_file(path, tmp_path), Limits(max_member_bytes=1 << 16)
    ).values()
    assert "size limit" in analysis.incomplete


@pytest.mark.parametrize(
    "data",
    [gzip.compress(SAFE)[:-12], bz2.compress(SAFE)[:-6], b"\x04\x22\x4d\x18" + bytes(20)],
    ids=["cut-gzip", "cut-bz2", "lz4"],
)
def test_what_cannot_be_unpacked_is_reported(tmp_path, data):
    assert "M2-scan-incomplete" in ids(scan(tmp_path, "m.bin", data))


def _zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def test_one_damaged_member_does_not_hide_the_others(tmp_path):
    data = _zip({"a/data.pkl": RAW, "b/data.pkl": SAFE + b"MARK"})
    result = scan(tmp_path, "m.pt", data.replace(b"MARK", b"MARX", 1))  # wrong checksum
    assert {"M1-pickle-shell-exec", "M2-scan-incomplete"} <= ids(result)


def test_a_member_with_a_wrong_checksum_is_still_read(tmp_path):
    # PyTorch does not check it, so such a file can load there.
    data = _zip({"a/data.pkl": RAW}).replace(b"echo inert", b"echo INERT", 1)
    assert {"M1-pickle-shell-exec", "M2-scan-incomplete"} <= ids(scan(tmp_path, "m.pt", data))


def test_the_oldest_pytorch_tar_layout_is_read(tmp_path):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        info = tarfile.TarInfo("pickle")
        info.size = len(RAW)
        archive.addfile(info, io.BytesIO(RAW))
    assert "M1-pickle-shell-exec" in ids(scan(tmp_path, "m.pt", buffer.getvalue()))


@pytest.mark.parametrize("name", ["weights.npy", "weights.npz"])
def test_a_pickle_named_like_an_array_is_read(tmp_path, name):
    # numpy.load looks at the content, not at the name.
    assert "M1-pickle-shell-exec" in ids(scan(tmp_path, name, b"\x80\x04" + RAW))


# -- joblib writes arrays into the middle of a pickle -------------------------------


def test_what_follows_a_joblib_array_is_read(tmp_path):
    result = scan(tmp_path, "m.joblib", joblib_array(RAW[:-1]))
    assert "M1-pickle-shell-exec" in ids(result) and result.coverage == "complete"
    clean = scan(tmp_path, "clean.joblib", joblib_array(b"K\x01"), strict=True)
    assert "M1-pickle-shell-exec" not in ids(clean) and clean.coverage == "complete"
    assert not ids(clean) & {"M3-unexpected-pickle-import", "M2-scan-incomplete"}


def test_a_call_inside_the_array_data_is_seen(tmp_path):
    # joblib skips these bytes, but plain pickle.load would run them.
    data = joblib_array(b"K\x01", filler=bytes(100) + RAW)
    assert "M1-pickle-shell-exec" in ids(scan(tmp_path, "m.joblib", data))


def test_an_array_larger_than_the_file_is_incomplete(tmp_path):
    data = joblib_array(b"K\x01").replace(struct.pack("<i", 512), struct.pack("<i", 1 << 30))
    assert scan(tmp_path, "m.joblib", data).coverage == "partial"


def _text(value: str) -> bytes:
    return b"\x8c" + bytes([len(value)]) + value.encode()


@pytest.mark.parametrize(
    "names",
    [
        _text("os") + _text("system") + _text("junk") + b"0",  # pushed and thrown away
        _text("os") + b"(" + _text("a") + _text("b") + b"1" + _text("system"),  # POP_MARK
        _text("system") + b"q\x010" + _text("os") + b"h\x01",  # out of order, from the memo
        _text("os") + b"K\x050" + _text("system"),
    ],
)
def test_the_name_is_found_however_the_stack_was_filled(tmp_path, names):
    data = b"\x80\x04" + names + b"\x93" + _text("echo inert") + b"\x85R."
    assert "M1-pickle-shell-exec" in ids(scan(tmp_path, "m.pkl", data))


def test_an_empty_folder_is_not_analyzed(tmp_path):
    result = ModelScanner(RuleEngine(load_rules())).scan(str(tmp_path))
    assert (result.coverage, result.findings) == ("none", [])
    assert result.stats["low"] == 0
