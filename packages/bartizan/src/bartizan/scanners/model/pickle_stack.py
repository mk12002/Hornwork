"""A model of the pickle stack that follows values without ever building them.

Two questions about a pickle cannot be answered from single opcodes:

- which two strings does ``STACK_GLOBAL`` take from the stack, when others were pushed,
  copied or thrown away in between;
- how many raw bytes follow an array in a joblib file. joblib writes the numbers of each
  array straight into the pickle, after the object that describes it. Without the size
  the rest of the file cannot be read.

The stack here holds plain strings, whole numbers, tuples and :class:`Built`, a record of
"this name was applied to these arguments". Nothing is looked up, imported or called.
"""

from __future__ import annotations

import pickletools
import re
from dataclasses import dataclass, field
from typing import Any

_JOBLIB_ARRAY = "joblib.numpy_pickle.NumpyArrayWrapper"
_DTYPE_CODE = re.compile(r"[<>|=]?([a-zA-Z?])(\d+)")
_MAX_STACK = 100_000
# Opcodes that push the text or number they carry.
_LITERALS = {
    op.name
    for op in pickletools.opcodes
    if op.arg is not None and not op.stack_before and len(op.stack_after) == 1
} - {"PERSID", "GLOBAL", "INST", "EXT1", "EXT2", "EXT4"}


class _Unknown:
    """A value that does not matter here."""


_MARK = _Unknown()
_UNKNOWN = _Unknown()


@dataclass
class Built:
    """An object the pickle would create: a name, its arguments, and its attributes."""

    name: str
    args: Any = None
    state: dict[Any, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RawArray:
    """Array data that joblib placed at the current position of the file."""

    size: int  # in bytes; 0 when ``pickled``
    aligned: bool  # one byte with a length, and that many filler bytes, come first
    pickled: bool  # an array of Python objects: another pickle comes first


class PickleStack:
    """Follows a pickle opcode by opcode."""

    def __init__(self) -> None:
        self._stack: list[Any] = []
        self._memo: dict[int, Any] = {}

    def stack_global(self) -> str | None:
        """The name a ``STACK_GLOBAL`` that comes next would refer to."""
        pair = self._stack[-2:]
        if len(pair) == 2 and all(isinstance(part, str) for part in pair):
            return ".".join(pair)
        return None

    def feed(self, opcode: pickletools.OpcodeInfo, arg: Any) -> RawArray | None:
        """Apply one opcode. Returns the array data that follows it, if any does."""
        name, stack = opcode.name, self._stack
        if len(stack) > _MAX_STACK:
            del stack[: _MAX_STACK // 2]  # no question reaches this far down
        if name == "MARK":
            stack.append(_MARK)
        elif name in {"MEMOIZE", "PUT", "BINPUT", "LONG_BINPUT"}:
            if stack:
                self._memo[len(self._memo) if name == "MEMOIZE" else arg] = stack[-1]
        elif name in {"GET", "BINGET", "LONG_BINGET"}:
            stack.append(self._memo.get(arg, _UNKNOWN))
        elif name == "DUP":
            stack.append(stack[-1] if stack else _UNKNOWN)
        elif name in {"GLOBAL", "STACK_GLOBAL"}:
            found = self.stack_global() if name == "STACK_GLOBAL" else str(arg).replace(" ", ".")
            if name == "STACK_GLOBAL":
                self._pop(2)
            stack.append(Built(found) if found else _UNKNOWN)
        elif name in {"TUPLE", "TUPLE1", "TUPLE2", "TUPLE3", "EMPTY_TUPLE"}:
            count = {"EMPTY_TUPLE": 0, "TUPLE1": 1, "TUPLE2": 2, "TUPLE3": 3}.get(name)
            stack.append(tuple(self._pop_mark() if count is None else self._pop(count)))
        elif name in {"EMPTY_DICT", "DICT"}:
            items = self._pop_mark() if name == "DICT" else []
            stack.append(_pairs(items))
        elif name in {"SETITEM", "SETITEMS"}:
            items = self._pop(2) if name == "SETITEM" else self._pop_mark()
            if stack and isinstance(stack[-1], dict):
                stack[-1].update(_pairs(items))
        elif name in {"REDUCE", "NEWOBJ"}:
            called, args = self._pop(2)
            stack.append(Built(called.name, args) if isinstance(called, Built) else _UNKNOWN)
        elif name == "BUILD":
            (state,) = self._pop(1)
            target = stack[-1] if stack else None
            if isinstance(target, Built) and isinstance(state, dict):
                target.state = state
                if target.name == _JOBLIB_ARRAY:
                    return _raw_array(state)
        elif isinstance(arg, str | int) and name in _LITERALS:
            stack.append(arg)
        else:
            self._generic(opcode)
        return None

    def _generic(self, opcode: pickletools.OpcodeInfo) -> None:
        before = opcode.stack_before
        if pickletools.markobject in before:
            self._pop_mark()
            before = before[: before.index(pickletools.markobject)]
        self._pop(len(before))
        self._stack.extend(_UNKNOWN for _ in opcode.stack_after)

    def _pop(self, count: int) -> list[Any]:
        taken = self._stack[-count:] if count else []
        del self._stack[len(self._stack) - len(taken) :]
        return [_UNKNOWN] * (count - len(taken)) + taken

    def _pop_mark(self) -> list[Any]:
        for index in range(len(self._stack) - 1, -1, -1):
            if self._stack[index] is _MARK:
                items = self._stack[index + 1 :]
                del self._stack[index:]
                return items
        return []


def _pairs(items: list[Any]) -> dict[Any, Any]:
    keys, values = items[::2], items[1::2]
    return {k: v for k, v in zip(keys, values, strict=False) if isinstance(k, str | int)}


def _raw_array(state: dict[Any, Any]) -> RawArray | None:
    shape, dtype = state.get("shape"), state.get("dtype")
    if not (isinstance(shape, tuple) and all(type(n) is int and n >= 0 for n in shape)):
        return None
    if not (isinstance(dtype, Built) and isinstance(dtype.args, tuple) and dtype.args):
        return None
    code = _DTYPE_CODE.fullmatch(str(dtype.args[0]))
    if code is None:
        return None
    kind, width = code.group(1), int(code.group(2)[:9])
    size = width * (4 if kind == "U" else 1)
    for count in shape:
        size = min(size * count, 1 << 62)
    aligned = type(state.get("numpy_array_alignment_bytes")) is int
    return RawArray(0, False, True) if kind == "O" else RawArray(size, aligned, False)
