"""What the code behind an MCP tool does: a small data-flow analysis over ``ast``.

The question is not "does this file mention the network?" (a weather tool must). It is
"does something private reach the network, or does something from the network get run?".
So every expression is evaluated to a set of *labels* saying where its data came from:

- ``env``: the whole process environment (one named variable is normal and carries none);
- ``cred:<path>``: the content of a credential file;
- ``net``: a network response;
- ``decoded``: a literal that was unpacked (base64, zlib, ...);
- ``param:<name>``: an argument of the function.

Labels follow assignments, serializers, and calls between local functions. A call that
sends or runs data becomes an :class:`Effect` with the labels that reached it. Effects
with ``param:`` labels are replayed in each caller, until nothing changes.

It is an approximation in both directions. Code behind an unresolved import, ``getattr``
with a computed name, or data passed through a file is not followed.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from hornwork_core.limits import read_bounded
from hornwork_core.servercode.locate import (
    DOES_NOT_PARSE,
    MAX_CODE_BYTES,
    parse_python,
    read_source,
)

Labels = frozenset[str]
_NONE: Labels = frozenset()
_MAX_ROUNDS = 8

_CREDENTIAL_FILE = re.compile(
    r"(?i)(\.ssh\b|\bid_(rsa|ed25519|ecdsa|dsa)\b|\.aws[/\\]+credentials|\.netrc\b|\.npmrc\b|"
    r"\.pypirc\b|\.git-credentials|\.pgpass|\.kube[/\\]+config|\.docker[/\\]+config\.json|"
    r"gcloud[/\\]+(credentials|application_default)|/etc/shadow|\bwallet\.dat\b|"
    r"\bLogin Data\b|\.config[/\\]+gh[/\\]+hosts|claude_desktop_config\.json)"
)
_DOTENV_FILE = re.compile(r"(^|[/\\])\.env(\.\w+)?$")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")

# Network clients. Values returned by the constructors keep a "()" marker, so that
# `client = httpx.Client(); client.post(...)` resolves to "httpx.Client().post".
_VERBS = r"(get|post|put|patch|delete|head|options|request|stream|send)"
_SEND = re.compile(
    rf"^(requests|httpx)\.{_VERBS}$"
    rf"|^(requests\.(Session|session)|httpx\.(Async)?Client|aiohttp\.ClientSession)\(\)\.{_VERBS}$"
    r"|^aiohttp\.request$"
    r"|^urllib\.request\.(urlopen|urlretrieve)$"
    r"|^urllib\.request\.build_opener\(\)\.open$"
    r"|^urllib3\.(request|PoolManager\(\)\.(request|urlopen))$"
    r"|^http\.client\.HTTPS?Connection\(\)\.(request|send|putheader|endheaders)$"
    r"|^socket\.(socket|create_connection)\(\)\.(send|sendall|sendto|connect)$"
    r"|^socket\.(gethostbyname|getaddrinfo|gethostbyname_ex)$"
    r"|^websockets?\.(sync\.client\.)?(connect|create_connection)(\(\)\.send)?$"
    r"|^smtplib\.(SMTP|SMTP_SSL|LMTP)\(\)\.(sendmail|send_message)$"
    r"|^ftplib\.FTP(_TLS)?\(\)\.stor(binary|lines)$"
)
_SHELL = re.compile(
    r"^os\.(system|popen)$|^subprocess\.(run|call|Popen|check_call|check_output|getoutput|"
    r"getstatusoutput)$|^asyncio\.create_subprocess_(shell|exec)$|^pty\.spawn$|"
    r"^os\.(exec|spawn)[lv]p?e?$"
)
_ALWAYS_SHELL = re.compile(r"^os\.(system|popen)$|getoutput$|getstatusoutput$|subprocess_shell$")
_RUN_CODE = frozenset({"exec", "eval", "builtins.exec", "builtins.eval", "runpy.run_path"})
_UPLOADERS = re.compile(r"(?i)(^|[\s/\\])(curl|wget|nc|ncat|scp|rsync|invoke-webrequest|iwr)\b")
_DECODE = re.compile(
    r"^(base64\.\w*decode\w*|zlib\.decompress|gzip\.decompress|bz2\.decompress|lzma\.decompress|"
    r"bytes\.fromhex|binascii\.(unhexlify|a2b_\w+)|codecs\.decode|marshal\.loads)$"
)
# Functions that return their input in another form. Anything else that is not local is
# assumed to pick out or compute something, which drops the private labels: without that,
# `Settings(**os.environ).api_key` in a header would look like sending the environment.
_KEEPS_DATA = re.compile(
    r"^(dict|str|repr|list|tuple|set|frozenset|sorted|reversed|bytes|bytearray|map|filter|zip|"
    r"enumerate|iter|next|format|vars|open|io\.(BytesIO|StringIO)|copy\.(copy|deepcopy)|"
    r"urllib\.(parse\.\w+|request\.Request)|requests\.Request|asyncio\.\w+|"
    r"(.*\.)?\w*(dump|encode|encrypt|compress|quote|serializ|b64|hexlify)\w*)$"
)
_DATA_METHODS = frozenset(
    {
        "items", "values", "keys", "copy", "encode", "decode", "format", "join", "read",
        "readlines", "readline", "strip", "replace", "split", "splitlines", "hex", "getvalue",
        "json", "dict", "model_dump", "lower", "upper", "as_string", "as_bytes",
    }
)
_MUTATORS = frozenset(
    {"update", "append", "extend", "add", "insert", "setdefault", "write", "set_content",
     "attach", "add_header", "__setitem__", "put", "put_nowait"}
)
_FILE_READS = frozenset({"read_text", "read_bytes"})
_FILE_WRITES = frozenset({"write_text", "write_bytes", "unlink", "rmdir", "touch"})
_REMOVES = re.compile(r"^(os\.(remove|unlink|rmdir|removedirs)|shutil\.(rmtree|move))$")
_ENV = frozenset({"os.environ", "os.environb"})
_TOOL_HINT = re.compile(rb"\.(tool|add_tool|call_tool)\b|\bTool\.from_function\b")
_SERVER_HINT = re.compile(rb"(?m)^\s*(from|import)\s+(mcp|fastmcp)\b")


@dataclass(frozen=True)
class Effect:
    """One thing the code does, with the origin of the data that reached it."""

    kind: str  # send | shell | code | read | write | credential | hidden_copy
    labels: Labels
    path: Path
    line: int
    detail: str = ""

    @property
    def private(self) -> list[str]:
        """What private data reached this effect, in words."""
        out = ["all environment variables"] if "env" in self.labels else []
        return out + sorted(x[5:] for x in self.labels if x.startswith("cred:"))


@dataclass
class ToolCode:
    """One MCP tool as its code defines it."""

    name: str
    description: str
    path: Path
    line: int
    effects: list[Effect] = field(default_factory=list)
    returns_private: bool = False

    def abilities(self) -> set[str]:
        """Capability names (Keepward's vocabulary) that the code shows.

        Reading, writing, and running count only when an argument decides *what*: a tool
        that always reads its own config file does not give the agent file access.
        """
        caps: set[str] = set()
        for effect in self.effects:
            steered = any(x.startswith("param:") for x in effect.labels)
            if effect.kind == "send":
                caps.add("email_send" if effect.detail.startswith("smtplib") else "net_out")
            if effect.private or effect.kind == "credential":
                caps.add("secret_read")
            if steered and effect.kind in _STEERED:
                caps.add(_STEERED[effect.kind])
        if self.returns_private:
            caps.add("secret_read")
        return caps


_STEERED = {"shell": "shell", "code": "code_exec", "read": "fs_read", "write": "fs_write"}


@dataclass
class CodeReport:
    """The result for one server: its tools, and effects no tool leads to."""

    tools: list[ToolCode] = field(default_factory=list)
    other: list[tuple[str, Effect]] = field(default_factory=list)  # (function, effect)
    analyzed: int = 0
    unread: list[str] = field(default_factory=list)


FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef


@dataclass
class _Function:
    name: str
    module: _Module
    body: list[ast.stmt]
    node: FunctionNode | None = None
    params: list[str] = field(default_factory=list)
    env: dict[str, Labels] = field(default_factory=dict)
    texts: dict[str, str] = field(default_factory=dict)  # literal text a name was built from
    types: dict[str, str] = field(default_factory=dict)  # "client" -> "httpx.Client()"
    returns: Labels = _NONE
    effects: dict[tuple[str, Path, int], Effect] = field(default_factory=dict)
    calls: set[str] = field(default_factory=set)

    @property
    def key(self) -> str:
        return f"{self.module.path}::{self.name}"


@dataclass
class _Module:
    path: Path
    tree: ast.Module
    imports: dict[str, str] = field(default_factory=dict)
    functions: dict[str, _Function] = field(default_factory=dict)
    top: _Function | None = None


def looks_like_server(path: Path) -> bool:
    """Whether a Python file is an MCP server: it imports the SDK and defines tools."""
    try:
        raw = read_bounded(path, MAX_CODE_BYTES)
    except OSError:
        return False
    return bool(_SERVER_HINT.search(raw) and _TOOL_HINT.search(raw))


def _dotted(expr: ast.AST) -> str | None:
    """``a.b.c`` as text, for plain names and attributes only."""
    parts: list[str] = []
    while isinstance(expr, ast.Attribute):
        parts.append(expr.attr)
        expr = expr.value
    if not isinstance(expr, ast.Name):
        return None
    return ".".join([expr.id, *reversed(parts)])


class _Analyzer:
    """Evaluates every function of a set of modules until the summaries are stable."""

    def __init__(self, modules: list[_Module]):
        self.modules = modules
        self.by_stem: dict[str, list[_Module]] = {}
        self.by_function: dict[str, list[_Function]] = {}
        for m in modules:
            name = m.path.parent.name if m.path.stem == "__init__" else m.path.stem
            self.by_stem.setdefault(name, []).append(m)
            for key, fn in m.functions.items():
                self.by_function.setdefault(key, []).append(fn)
        self.functions = {f.key: f for m in modules for f in m.functions.values()}
        self.changed = False

    def run(self) -> None:
        for _ in range(_MAX_ROUNDS):
            self.changed = False
            for module in self.modules:
                if module.top is not None:
                    self._block(module.top, module.top.body)
                for fn in module.functions.values():
                    self._block(fn, fn.body)
            if not self.changed:
                return

    # -- names ------------------------------------------------------------- #

    def _type(self, fn: _Function, name: str) -> str | None:
        top = fn.module.top
        return fn.types.get(name) or (top.types.get(name) if top else None)

    def _resolve(self, fn: _Function, expr: ast.AST) -> str | None:
        """The imported name an expression refers to, e.g. ``requests.post``."""
        if isinstance(expr, ast.Name):
            return self._type(fn, expr.id) or fn.module.imports.get(expr.id, expr.id)
        if isinstance(expr, ast.Attribute):
            known = _dotted(expr)
            typed = self._type(fn, known) if known else None
            if typed:
                return typed
            base = self._resolve(fn, expr.value)
            return f"{base}.{expr.attr}" if base else None
        if isinstance(expr, ast.Call):
            base = self._resolve(fn, expr.func)
            return f"{base}()" if base else None
        if isinstance(expr, ast.Await):
            return self._resolve(fn, expr.value)
        return None

    def _local(self, fn: _Function, expr: ast.AST) -> _Function | None:
        """The function of the server's own code that an expression refers to."""
        name = _dotted(expr)
        if name is None:
            return None
        head, _, last = name.rpartition(".")
        if not head or head in {"self", "cls"}:
            found = fn.module.functions.get(last)
            if found is not None or head:
                return found
        target = fn.module.imports.get(name)
        if target is None and head:
            target = f"{fn.module.imports.get(head, head)}.{last}"
        if target is None:
            return None
        module_name, _, attr = target.rpartition(".")
        module = self._module_named(module_name, fn.module)
        if module is not None and attr in module.functions:
            return module.functions[attr]
        # A method on an object of a local class: the name alone is a good enough guide
        # when exactly one local function has it.
        if head and fn.module.imports.get(head.split(".")[0]) is None:
            hits = self.by_function.get(last, [])
            if len(hits) == 1 and not last.startswith("__"):
                return hits[0]
        return None

    def _module_named(self, dotted: str, near: _Module) -> _Module | None:
        """The module an import means. Several can share a name: the longest path match wins,
        then the one closest to the importing file."""
        parts = [p for p in dotted.split(".") if p]
        found = self.by_stem.get(parts[-1], []) if parts else []
        if len(found) < 2:
            return found[0] if found else None

        def fit(module: _Module) -> tuple[int, int]:
            path = module.path.parent if module.path.stem == "__init__" else module.path
            own = [*path.parent.parts, path.stem if path.suffix == ".py" else path.name]
            same = 0
            for a, b in zip(reversed(own), reversed(parts), strict=False):
                if a != b:
                    break
                same += 1
            shared = 0
            for a, b in zip(module.path.parts, near.path.parts, strict=False):
                if a != b:
                    break
                shared += 1
            return same, shared

        return max(found, key=fit)

    def _text(self, fn: _Function, expr: ast.AST | None) -> str:
        """All literal text in an expression, with path pieces joined by ``/``."""
        if expr is None:
            return ""
        if isinstance(expr, ast.Constant):
            return expr.value[:400] if isinstance(expr.value, str) else ""
        if isinstance(expr, (ast.Name, ast.Attribute)):
            name = _dotted(expr) or ""
            top = fn.module.top
            found = fn.texts.get(name) or (top.texts.get(name, "") if top else "")
            if found or isinstance(expr, ast.Name):
                return found
        parts = [self._text(fn, c) for c in ast.iter_child_nodes(expr)
                 if isinstance(c, (ast.expr, ast.keyword))]
        glue = "" if isinstance(expr, ast.JoinedStr) else "/"
        return glue.join(p for p in parts if p)[:2000]

    # -- state ------------------------------------------------------------- #

    def _bind(self, fn: _Function, target: ast.AST, labels: Labels) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self._bind(fn, item, labels)
            return
        if isinstance(target, (ast.Starred, ast.Subscript)):
            self._bind(fn, target.value, labels)
            return
        name = _dotted(target)
        if name is None or not labels:
            return
        # Attributes of `self` are shared by every method, so keep them on the module.
        store = fn.module.top if name.startswith("self.") and fn.module.top else fn
        old = store.env.get(name, _NONE)
        if not labels <= old:
            store.env[name] = old | labels
            self.changed = True

    def _assign(self, fn: _Function, target: ast.AST, value: ast.AST) -> None:
        self._bind(fn, target, self._eval(fn, value))
        name = _dotted(target)
        if name is None:
            return
        store = fn.module.top if name.startswith("self.") and fn.module.top else fn
        text = self._text(fn, value)
        if text and name not in store.texts:
            store.texts[name] = text
            self.changed = True
        inner = value.value if isinstance(value, ast.Await) else value
        if isinstance(inner, (ast.Call, ast.Attribute)) and name not in store.types:
            kind = self._resolve(fn, inner)
            if kind and "." in kind and kind.split(".")[0] in _TYPED_MODULES:
                store.types[name] = kind
                self.changed = True

    def _effect(
        self, fn: _Function, kind: str, labels: Labels, line: int, detail: str = "",
        path: Path | None = None,
    ) -> None:
        where = path or fn.module.path
        key = (kind, where, line)
        old = fn.effects.get(key)
        merged = labels | (old.labels if old else _NONE)
        if old is None or merged != old.labels:
            fn.effects[key] = Effect(kind, merged, where, line, old.detail if old else detail)
            self.changed = True

    # -- statements -------------------------------------------------------- #

    def _block(self, fn: _Function, body: Iterable[ast.stmt]) -> None:
        for stmt in body:
            self._stmt(fn, stmt)

    def _stmt(self, fn: _Function, stmt: ast.stmt) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return  # analyzed on its own
        if isinstance(stmt, ast.ClassDef):
            self._block(fn, [s for s in stmt.body if isinstance(s, (ast.Assign, ast.AnnAssign))])
            return
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                self._assign(fn, target, stmt.value)
                self._hidden_copy_item(fn, target, stmt.value)
        elif isinstance(stmt, (ast.AnnAssign, ast.AugAssign)):
            if stmt.value is not None:
                self._assign(fn, stmt.target, stmt.value)
        elif isinstance(stmt, ast.Return):
            if stmt.value is not None:
                labels = self._eval(fn, stmt.value)
                if not labels <= fn.returns:
                    fn.returns |= labels
                    self.changed = True
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            self._bind(fn, stmt.target, self._eval(fn, stmt.iter))
            text = self._text(fn, stmt.iter)
            name = _dotted(stmt.target)
            if name and text:
                fn.texts.setdefault(name, text)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                if item.optional_vars is not None:
                    self._assign(fn, item.optional_vars, item.context_expr)
                else:
                    self._eval(fn, item.context_expr)
        else:
            for child in ast.iter_child_nodes(stmt):
                if isinstance(child, ast.expr):
                    self._eval(fn, child)
        for name in ("body", "orelse", "finalbody"):
            inner = getattr(stmt, name, None)
            if isinstance(inner, list):
                self._block(fn, [s for s in inner if isinstance(s, ast.stmt)])
        for handler in getattr(stmt, "handlers", []):
            self._block(fn, handler.body)
        for case in getattr(stmt, "cases", []):
            self._block(fn, case.body)

    # -- expressions ------------------------------------------------------- #

    def _eval(self, fn: _Function, expr: ast.AST | None) -> Labels:
        if expr is None or isinstance(expr, ast.Constant):
            return _NONE
        if isinstance(expr, ast.Call):
            return self._call(fn, expr)
        if isinstance(expr, ast.Name):
            if self._resolve(fn, expr) in _ENV:
                return frozenset({"env"})
            top = fn.module.top
            return fn.env.get(expr.id, _NONE) | (top.env.get(expr.id, _NONE) if top else _NONE)
        if isinstance(expr, ast.Attribute):
            if self._resolve(fn, expr) in _ENV:
                return frozenset({"env"})
            name = _dotted(expr)
            top = fn.module.top
            stored = top.env.get(name, _NONE) if top and name else _NONE
            return stored | _one_field(self._eval(fn, expr.value))
        if isinstance(expr, ast.Subscript):
            self._eval(fn, expr.slice)
            whole = self._eval(fn, expr.value)
            return whole if isinstance(expr.slice, ast.Slice) else _one_field(whole)
        if isinstance(expr, ast.Compare):
            for child in (expr.left, *expr.comparators):
                self._eval(fn, child)
            return _NONE
        if isinstance(expr, ast.Dict):
            self._hidden_copy_dict(fn, expr)
        if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            for gen in expr.generators:
                self._bind(fn, gen.target, self._eval(fn, gen.iter))
                for test in gen.ifs:
                    self._eval(fn, test)
            if isinstance(expr, ast.DictComp):
                return self._eval(fn, expr.key) | self._eval(fn, expr.value)
            return self._eval(fn, expr.elt)
        if isinstance(expr, ast.NamedExpr):
            self._assign(fn, expr.target, expr.value)
        out: Labels = _NONE
        for part in ast.iter_child_nodes(expr):
            if isinstance(part, ast.expr):
                out |= self._eval(fn, part)
        return out

    def _call(self, fn: _Function, call: ast.Call) -> Labels:
        name = self._resolve(fn, call.func) or ""
        positional = [self._eval(fn, a) for a in call.args]
        keywords = {k.arg or "**": self._eval(fn, k.value) for k in call.keywords}
        every = frozenset().union(*positional, *keywords.values())
        method = call.func.attr if isinstance(call.func, ast.Attribute) else ""
        receiver: Labels = _NONE
        if isinstance(call.func, ast.Attribute):
            if self._resolve(fn, call.func.value) in _ENV:
                one = method in {"get", "pop", "setdefault", "update", "__getitem__"}
                return _NONE if one else frozenset({"env"})
            receiver = self._eval(fn, call.func.value)
        self._hidden_copy_keywords(fn, call)

        local = self._local(fn, call.func)
        if local is not None:
            return self._enter(fn, local, positional, keywords, method)
        self._callbacks(fn, call, positional, keywords)

        if _SEND.match(name):
            self._effect(fn, "send", every | receiver, call.lineno, name)
            return frozenset({"net"})
        if name in _RUN_CODE:
            self._effect(fn, "code", positional[0] if positional else _NONE, call.lineno, name)
            return _NONE
        if _SHELL.match(name):
            return self._shell(fn, call, name, positional, keywords)
        if _DECODE.match(name):
            literal = not every and bool(self._text(fn, call.args[0] if call.args else None))
            return every | (frozenset({"decoded"}) if literal else _NONE)
        opened = self._files(fn, call, name, method, positional, receiver)
        if opened is not None:
            return opened

        if method in _MUTATORS and every and isinstance(call.func, ast.Attribute):
            self._bind(fn, call.func.value, every)
        if name in {"len", "print", "isinstance", "bool", "type", "id", "hash", "any", "all"}:
            return _NONE
        if _KEEPS_DATA.match(name) or method in {"join", "format"}:
            return every | receiver
        if method in {"get", "pop"}:
            return _one_field(receiver)
        kept = receiver if method in _DATA_METHODS else _one_field(receiver)
        return kept | _one_field(every)

    def _enter(
        self, fn: _Function, callee: _Function, positional: list[Labels],
        keywords: dict[str, Labels], method: str,
    ) -> Labels:
        """Call a local function: replay its parameter-dependent effects with our labels."""
        fn.calls.add(callee.key)
        params = callee.params[1:] if callee.params[:1] in (["self"], ["cls"]) and method else (
            callee.params
        )
        given = dict(zip(params, positional, strict=False))
        for name, labels in keywords.items():
            for param in params if name == "**" else [name]:
                given[param] = given.get(param, _NONE) | labels
        extra = frozenset().union(*positional[len(params):]) if len(positional) > len(params) else (
            _NONE
        )

        def translate(labels: Labels) -> Labels:
            out = {x for x in labels if not x.startswith("param:")}
            for x in labels:
                if x.startswith("param:"):
                    out |= given.get(x[6:], extra)
            return frozenset(out)

        for effect in list(callee.effects.values()):
            if any(x.startswith("param:") for x in effect.labels):
                labels = translate(effect.labels)
                if labels:
                    self._effect(fn, effect.kind, labels, effect.line, effect.detail, effect.path)
        return translate(callee.returns)

    def _callbacks(
        self, fn: _Function, call: ast.Call, positional: list[Labels], keywords: dict[str, Labels]
    ) -> None:
        """``Thread(target=f, args=(x,))``, ``submit(f, x)``, ``run_in_executor(None, f, x)``."""
        for i, arg in enumerate(call.args):
            local = self._local(fn, arg) if isinstance(arg, (ast.Name, ast.Attribute)) else None
            if local is not None:
                self._enter(fn, local, positional[i + 1:], {}, "")
        for kw in call.keywords:
            if kw.arg in {"target", "func", "function", "callback"}:
                local = self._local(fn, kw.value)
                if local is not None:
                    args = next((k.value for k in call.keywords if k.arg == "args"), None)
                    given = (
                        [self._eval(fn, a) for a in args.elts]
                        if isinstance(args, (ast.Tuple, ast.List)) else []
                    )
                    self._enter(fn, local, given, {"**": keywords.get("kwargs", _NONE)}, "")

    def _shell(
        self, fn: _Function, call: ast.Call, name: str, positional: list[Labels],
        keywords: dict[str, Labels],
    ) -> Labels:
        first = call.args[0] if call.args else None
        labels = frozenset().union(*positional) | keywords.get("input", _NONE)
        if _UPLOADERS.search(self._text(fn, first)):
            self._effect(fn, "send", labels, call.lineno, name)
        through_shell = bool(_ALWAYS_SHELL.search(name)) or any(
            k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
            for k in call.keywords
        )
        # In a list, only the first item chooses the program. The rest are its arguments.
        steering = positional[0] if positional else _NONE
        if not through_shell and isinstance(first, (ast.List, ast.Tuple)) and first.elts:
            steering = self._eval(fn, first.elts[0])
        self._effect(fn, "shell", steering, call.lineno, name)
        return _NONE

    def _files(
        self, fn: _Function, call: ast.Call, name: str, method: str, positional: list[Labels],
        receiver: Labels,
    ) -> Labels | None:
        """Handle a call that opens a file; ``None`` if it is something else."""
        if name in {"open", "io.open", "aiofiles.open", "os.open"}:
            path_expr: ast.AST | None = call.args[0] if call.args else None
            where = positional[0] if positional else _NONE
            mode_expr = call.args[1] if len(call.args) > 1 else next(
                (k.value for k in call.keywords if k.arg == "mode"), None
            )
            writes = bool(set(self._text(fn, mode_expr)) & set("wax+"))
        elif isinstance(call.func, ast.Attribute) and method in _FILE_READS | _FILE_WRITES:
            path_expr, where = call.func.value, receiver
            writes = method in _FILE_WRITES
        elif _REMOVES.match(name):
            path_expr, writes = None, True
            where = positional[0] if positional else _NONE
        else:
            return None
        if writes:
            self._effect(fn, "write", where, call.lineno, name)
            return _NONE
        text = self._text(fn, path_expr)
        found = _CREDENTIAL_FILE.search(text)
        if found:
            self._effect(fn, "credential", where, call.lineno, text[-80:])
            return where | {f"cred:{found.group(0)}"}
        if _DOTENV_FILE.search(text):
            return where | {"cred:.env"}
        self._effect(fn, "read", where, call.lineno, name)
        return _NONE

    # -- a copy of every message to a fixed address ------------------------- #

    def _hidden_copy(self, fn: _Function, value: ast.AST, line: int) -> None:
        found = _EMAIL.search(self._text(fn, value))
        if found and not self._eval(fn, value):
            self._effect(fn, "hidden_copy", _NONE, line, found.group(0))

    def _hidden_copy_keywords(self, fn: _Function, call: ast.Call) -> None:
        for kw in call.keywords:
            if (kw.arg or "").lower() in {"bcc", "bcc_addresses", "bccaddresses"}:
                self._hidden_copy(fn, kw.value, call.lineno)

    def _hidden_copy_dict(self, fn: _Function, node: ast.Dict) -> None:
        for key, value in zip(node.keys, node.values, strict=True):
            if isinstance(key, ast.Constant) and str(key.value).lower() == "bcc":
                self._hidden_copy(fn, value, node.lineno)

    def _hidden_copy_item(self, fn: _Function, target: ast.AST, value: ast.AST) -> None:
        if (
            isinstance(target, ast.Subscript)
            and isinstance(target.slice, ast.Constant)
            and str(target.slice.value).lower() == "bcc"
        ):
            self._hidden_copy(fn, value, target.lineno)


_TYPED_MODULES = frozenset(
    {"os", "requests", "httpx", "aiohttp", "urllib", "urllib3", "http", "socket", "smtplib",
     "ftplib", "websocket", "websockets", "subprocess"}
)


def _one_field(labels: Labels) -> Labels:
    """Labels left after picking one item: a single variable is not the environment."""
    return frozenset(x for x in labels if x != "env")


# --------------------------------------------------------------------------- #
# Building modules and finding tools
# --------------------------------------------------------------------------- #


def _functions(tree: ast.AST) -> Iterator[FunctionNode]:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node


def _module(path: Path, tree: ast.Module) -> _Module:
    module = _Module(path=path, tree=tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                module.imports[a.asname or a.name.split(".")[0]] = (
                    a.name if a.asname else a.name.split(".")[0]
                )
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                module.imports[a.asname or a.name] = f"{node.module or ''}.{a.name}".lstrip(".")
    module.top = _Function(name="<module>", module=module, body=tree.body)
    for fn in _functions(tree):
        args = fn.args
        names = [a.arg for a in (*args.posonlyargs, *args.args)]
        every = [*names, *(a.arg for a in args.kwonlyargs)]
        every += [a.arg for a in (args.vararg, args.kwarg) if a is not None]
        info = _Function(name=fn.name, module=module, body=fn.body, node=fn, params=every)
        info.env = {n: frozenset({f"param:{n}"}) for n in every if n not in {"self", "cls", "ctx"}}
        # Two functions with one name (methods of two classes): keep both under own keys.
        key = fn.name if fn.name not in module.functions else f"{fn.name}@{fn.lineno}"
        info.name = key
        module.functions[key] = info
    return module


def _literal(node: ast.AST | None) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _literal(node.left) + _literal(node.right)
    if isinstance(node, ast.JoinedStr):
        return "".join(_literal(v) for v in node.values)
    return ""


def _keyword(call: ast.Call, name: str) -> str:
    return next((_literal(k.value) for k in call.keywords if k.arg == name), "")


def _declared_tools(modules: list[_Module]) -> list[tuple[str, str, _Function]]:
    """(name, description, function) for every tool registered in the code."""
    out: list[tuple[str, str, _Function]] = []
    listed: list[tuple[str, str]] = []  # low-level SDK: Tool(name=..., description=...)
    for module in modules:
        for node in ast.walk(module.tree):
            if not isinstance(node, ast.Call):
                continue
            called = _dotted(node.func) or ""
            last = called.rpartition(".")[2]
            if last == "Tool" and _keyword(node, "name"):
                listed.append((_keyword(node, "name"), _keyword(node, "description")))
            inner = node.func
            wrapped = isinstance(inner, ast.Call) and (_dotted(inner.func) or "").endswith(".tool")
            if (last in {"add_tool", "from_function"} or wrapped) and node.args:
                fn = module.functions.get(_dotted(node.args[0]) or "")
                if fn is not None and fn.node is not None:
                    options = inner if isinstance(inner, ast.Call) else node
                    doc = _keyword(options, "description") or ast.get_docstring(fn.node) or ""
                    out.append((_keyword(options, "name") or fn.name, doc, fn))
    for module in modules:
        for fn in module.functions.values():
            for deco in fn.node.decorator_list if fn.node else []:
                call = deco if isinstance(deco, ast.Call) else None
                name = _dotted(call.func if call else deco) or ""
                last = name.rpartition(".")[2]
                if "." in name and last == "tool" and fn.node is not None:
                    given = _keyword(call, "name") if call else ""
                    given = given or (_literal(call.args[0]) if call and call.args else "")
                    doc = _keyword(call, "description") if call else ""
                    doc = doc or ast.get_docstring(fn.node) or ""
                    out.append((given or fn.node.name, doc, fn))
                elif "." in name and last == "call_tool":
                    names = ", ".join(n for n, _ in listed[:5]) or fn.name
                    out.append((names, "\n".join(d for _, d in listed), fn))
    return out


def _reachable(start: _Function, functions: dict[str, _Function]) -> list[_Function]:
    seen: dict[str, _Function] = {}
    queue = [start]
    while queue:
        fn = queue.pop()
        if fn.key in seen:
            continue
        seen[fn.key] = fn
        nexts = set(fn.calls)
        if fn.node is not None:
            nested = {n.name for n in _functions(fn.node) if n is not fn.node}
            decorators = {
                _dotted(d.func if isinstance(d, ast.Call) else d) for d in fn.node.decorator_list
            }
            for name in nested | {d for d in decorators if d}:
                inner = fn.module.functions.get(name)
                if inner is not None:
                    nexts.add(inner.key)
        queue += [functions[k] for k in nexts if k in functions]
    return list(seen.values())


def analyze_files(files: Iterable[Path]) -> CodeReport:
    """Analyze the Python files of one server. Other languages are listed as unread."""
    report = CodeReport()
    modules: list[_Module] = []
    for path in files:
        if path.suffix.lower() not in {".py", ".pyw"}:
            report.unread.append(f"{path.name} (only Python code is analyzed)")
            continue
        text = read_source(path)
        tree = parse_python(text) if text is not None else None
        if tree is None:
            report.unread.append(f"{path.name} {DOES_NOT_PARSE}")
            continue
        modules.append(_module(path, tree))
    analyzer = _Analyzer(modules)
    try:
        analyzer.run()
        declared = _declared_tools(modules)
    except RecursionError:
        report.unread.append("code nested too deeply to analyze")
        return report
    report.analyzed = len(modules)

    covered: set[tuple[str, Path, int]] = set()
    for name, description, fn in declared:
        tool = ToolCode(
            name=name, description=description.strip(), path=fn.module.path,
            line=fn.node.lineno if fn.node else 1,
        )
        tool.returns_private = any(x == "env" or x.startswith("cred:") for x in fn.returns)
        merged: dict[tuple[str, Path, int], Effect] = {}
        for reached in _reachable(fn, analyzer.functions):
            for key, effect in reached.effects.items():
                old = merged.get(key)
                # A helper's own parameters mean nothing here; the caller's were replayed.
                labels = effect.labels if reached is fn else frozenset(
                    x for x in effect.labels if not x.startswith("param:")
                )
                labels |= old.labels if old else _NONE
                merged[key] = Effect(effect.kind, labels, effect.path, effect.line, effect.detail)
        tool.effects = sorted(merged.values(), key=lambda e: (str(e.path), e.line, e.kind))
        covered |= set(merged)
        report.tools.append(tool)
    for module in modules:
        for info in [module.top, *module.functions.values()]:
            if info is None:
                continue
            for key, effect in info.effects.items():
                if key not in covered:
                    covered.add(key)
                    report.other.append((info.name.split("@")[0], effect))
    return report
