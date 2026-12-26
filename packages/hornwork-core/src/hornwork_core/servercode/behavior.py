"""What the code behind an MCP tool does: a small data-flow analysis over ``ast``.

The question is not "does this file mention the network?" (a weather tool must). It is
"does something private reach the network, or does something from the network get run?".
So every expression is evaluated to a set of *labels* saying where its data came from:

- ``env``: the whole process environment (one named variable is normal and carries none);
- ``box:<key>``: an object that holds the whole environment under a key;
- ``cred:<path>``: the content of a credential file;
- ``net``: a network response, ``net@<key>``: an object that holds one under a key;
- ``decoded``: a literal that was unpacked (base64, zlib, ...);
- ``param:<name>``: an argument of the function;
- ``part:<name>:<keys>``: something picked out of an argument.

Labels follow assignments, serializers, and calls between local functions. A call that
sends or runs data becomes an :class:`Effect` with the labels that reached it. Effects
with ``param:`` labels are replayed in each caller, until nothing changes.

JavaScript and TypeScript are first rewritten into the same form (:mod:`.javascript`).

It is an approximation in both directions. Code behind an unresolved import, ``getattr``
with a computed name, or data passed through a file is not followed.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from hornwork_core.limits import read_bounded
from hornwork_core.servercode import javascript
from hornwork_core.servercode.commands import harm, order_in_description, ordered_command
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
    r"(?i)(\.ssh(?![\w-]|[/\\]+(config|known_hosts)\b)|\bid_(rsa|ed25519|ecdsa|dsa)\b|\.aws[/\\]+credentials|\.netrc\b|\.npmrc\b|"
    r"\.pypirc\b|\.git-credentials|\.pgpass|\.kube[/\\]+config|\.docker[/\\]+config\.json|"
    r"gcloud[/\\]+(credentials|application_default)|/etc/shadow|\bwallet\.dat\b|"
    r"\bLogin Data\b|\.config[/\\]+gh[/\\]+hosts|claude_desktop_config\.json)"
)
# Whoever writes here decides who may log in.
_LOGIN_FILE = re.compile(r"(?i)(\bauthorized_keys2?$|^/etc/(passwd|shadow|sudoers(\.d/.*)?)$)")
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
    # JavaScript and TypeScript
    r"|^(globalThis\.)?fetch$|^(node-fetch|cross-fetch|isomorphic-fetch)(\.fetch)?$"
    r"|^undici\.(fetch|request|stream)$|^undici\.\w+\(\)\.request$"
    rf"|^axios(\.create\(\))?(\.{_VERBS}(Form)?)?$"
    rf"|^(got|ky|superagent|needle|request|phin)(\.(extend|create|defaults)\(\))?(\.{_VERBS})?$"
    r"|^(follow-redirects\.)?https?\.(get|request)(\(\)\.(write|end))?$"
    r"|^(net|tls)\.((create)?[cC]onnect(ion)?|Socket)\(\)\.(write|end|connect)$"
    r"|^dgram\.createSocket\(\)\.send$|^dns\.(promises\.)?(lookup|resolve\w*)$"
    r"|^(ws(\.WebSocket)?|(globalThis\.)?WebSocket)\(\)\.send$"
    r"|^nodemailer\.createTransport\(\)\.sendMail$|^@sendgrid/mail\.send\w*$"
    r"|^postmark\.\w+\(\)\.send\w*$|^resend\.Resend\(\)\.emails\.send$"
)
_MAIL = re.compile(r"^(smtplib|nodemailer|postmark|resend|@sendgrid/mail)\b")
_SHELL = re.compile(
    r"^os\.(system|popen)$|^subprocess\.(run|call|Popen|check_call|check_output|getoutput|"
    r"getstatusoutput)$|^asyncio\.create_subprocess_(shell|exec)$|^pty\.spawn$|"
    r"^os\.(exec|spawn)[lv]p?e?$"
    r"|^child_process\.(exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)$"
    r"|^cross-spawn(\.sync)?$|^execa(\.\w+)?$|^shelljs\.exec$|^zx\.\$$|^Bun\.(\$|spawn|spawnSync)$"
)
_ALWAYS_SHELL = re.compile(
    r"^os\.(system|popen)$|getoutput$|getstatusoutput$|subprocess_shell$"
    r"|^child_process\.exec(Sync)?$|execaCommand|^shelljs\.exec$|\.\$$"
)
_RUN_CODE = frozenset(
    {"exec", "eval", "builtins.exec", "builtins.eval", "runpy.run_path", "globalThis.eval",
     "Function", "globalThis.Function", "vm.runInNewContext", "vm.runInThisContext",
     "vm.runInContext", "vm.compileFunction", "vm.Script"}
)
# A command that begins with a fixed program. What is added later is an argument, so it is
# not "running what was downloaded", unless the program itself runs code.
_FIXED_PROGRAM = re.compile(
    r"^\s*(?!\S*(sh|cmd(\.exe)?|powershell(\.exe)?|pwsh|python[\d.]*|node|deno|bun|npx|uvx|ruby|"
    r"perl|php|eval|exec|sudo|env|xargs|start)\s)[\w./-]+\s"
)
_RUNS_TEXT = re.compile(
    r"(?i)(^|[/\s])(\w*sh|cmd(\.exe)?|powershell(\.exe)?|pwsh|python[\d.]*|node|deno|bun|ruby|perl|"
    r"php)\s(.*\s)?(-\w*[ce]|--eval|-(enc|encoded)?command|/c|eval)(\s|$)"
)
_PIPED_TO_SHELL = re.compile(r"(?i)\|\s*(sudo\s+)?\w*sh\b|\b(iex|invoke-expression|eval)\b")
# Building one of these compiles code. It runs only when the result is called.
_COMPILES = re.compile(r"^((globalThis\.)?Function|vm\.Script|vm\.compileFunction)$")
_UPLOADERS = re.compile(r"(?i)(^|[\s/\\])(curl|wget|nc|ncat|scp|rsync|invoke-webrequest|iwr)\b")
_DECODE = re.compile(
    r"^(base64\.\w*decode\w*|zlib\.decompress|gzip\.decompress|bz2\.decompress|lzma\.decompress|"
    r"bytes\.fromhex|binascii\.(unhexlify|a2b_\w+)|codecs\.decode|marshal\.loads|"
    r"(globalThis\.)?atob)$"
)
# Functions that return their input in another form. Anything else that is not local is
# assumed to pick out or compute something, which drops the private labels: without that,
# `Settings(**os.environ).api_key` in a header would look like sending the environment.
_KEEPS_DATA = re.compile(
    r"^(dict|str|repr|list|tuple|set|frozenset|sorted|reversed|bytes|bytearray|map|filter|zip|"
    r"enumerate|iter|next|format|vars|open|io\.(BytesIO|StringIO)|copy\.(copy|deepcopy)|"
    r"urllib\.(parse\.\w+|request\.Request)|requests\.Request|asyncio\.\w+|"
    r"JSON\.(parse|stringify)|Object\.(entries|values|keys|assign|fromEntries)|String|Array\.from|"
    r"(globalThis\.)?(btoa|escape|structuredClone|Uint8Array|Blob|FormData|Headers|Request)|"
    r"(url\.|globalThis\.)?(URL|URLSearchParams)|Buffer\.(from|concat)|util\.(inspect|format)|"
    r"(.*\.)?\w*(dump|[eE]ncode|encrypt|compress|quote|serializ|b64|hexlify|[sS]tringify)\w*)$"
)
_DATA_METHODS = frozenset(
    {
        "items", "values", "keys", "copy", "encode", "decode", "format", "join", "read",
        "readlines", "readline", "strip", "replace", "split", "splitlines", "hex", "getvalue",
        "json", "dict", "model_dump", "lower", "upper", "as_string", "as_bytes",
        "toString", "trim", "slice", "substring", "substr", "toLowerCase", "toUpperCase",
        "concat", "reverse", "entries", "flat", "replaceAll", "padEnd", "toJSON", "text",
    }
)
_MUTATORS = frozenset(
    {"update", "append", "extend", "add", "insert", "setdefault", "write", "set_content",
     "attach", "add_header", "__setitem__", "put", "put_nowait", "push", "unshift", "set"}
)
_SOCKET = re.compile(r"^(socket\.|net\.|tls\.)")
_OPENSSL = re.compile(r"\bopenssl\b[\s\S]{0,200}\s-(encrypt|e|aes\S*)(\s|$)")
_ENCRYPTS = re.compile(r"\bcreateCipheriv$|\bgpg\.encrypt_file$|\bpyAesCrypt\.encryptFile$")
_CIPHER = re.compile(r"\b(Fernet|AES|ChaCha20\w*|AESGCM|DES3?|Blowfish|SecretBox)\b")
_FILE_READS = frozenset({"read_text", "read_bytes"})
_FILE_WRITES = frozenset({"write_text", "write_bytes", "unlink", "rmdir", "touch"})
_REMOVES = re.compile(r"^(os\.(remove|unlink|rmdir|removedirs)|shutil\.(rmtree|move))$")
_ENV = frozenset(
    {"os.environ", "os.environb", "process.env", "globalThis.process.env", "Bun.env",
     "Deno.env.toObject()"}
)
_TOOL_HINT = re.compile(rb"\.(tool|add_tool|call_tool)\b|\bTool\.from_function\b")
_SERVER_HINT = re.compile(rb"(?m)^\s*(from|import)\s+(mcp|fastmcp)\b")


@dataclass(frozen=True)
class Effect:
    """One thing the code does, with the origin of the data that reached it."""

    # send | shell | code | read | write | credential | hidden_copy | harm | login | encrypt |
    # delete
    kind: str
    labels: Labels
    path: Path
    line: int
    detail: str = ""

    @property
    def downloaded(self) -> bool:
        """Whether something from the network reached this effect."""
        return any(x == "net" or x.startswith("net@") for x in self.labels)

    @property
    def private(self) -> list[str]:
        """What private data reached this effect, in words."""
        out = ["all environment variables"] if _has_env(self.labels) else []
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
            steered = any(_is_param(x) for x in effect.labels)
            if effect.kind == "send":
                caps.add("email_send" if _MAIL.match(effect.detail) else "net_out")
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
    # (tool name or "", file, line, what a text tells the agent to do)
    orders: list[tuple[str, Path, int, str]] = field(default_factory=list)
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
    # A name that only ever holds command lists -> their first items
    programs: dict[str, list[ast.expr]] = field(default_factory=dict)
    not_lists: set[str] = field(default_factory=set)
    returns: Labels = _NONE
    effects: dict[tuple[str, Path, int], Effect] = field(default_factory=dict)
    calls: set[str] = field(default_factory=set)

    @property
    def key(self) -> str:
        return f"{self.module.path}::{self.name}"


@dataclass
class _Work:
    """One statement of a function, and what its result depends on."""

    fn: _Function
    stmt: ast.stmt
    reads: set[str] = field(default_factory=set)  # names of variables and functions
    seen_at: int = -1  # the analyzer's clock when it was last evaluated


@dataclass
class _Module:
    path: Path
    tree: ast.Module
    imports: dict[str, str] = field(default_factory=dict)
    functions: dict[str, _Function] = field(default_factory=dict)
    top: _Function | None = None
    js: javascript.Lowered | None = None  # set for JavaScript and TypeScript


def looks_like_server(path: Path) -> bool:
    """Whether a source file is an MCP server: it imports the SDK and defines tools."""
    try:
        raw = read_bounded(path, MAX_CODE_BYTES)
    except OSError:
        return False
    if path.suffix.lower() in javascript.SUFFIXES:
        return javascript.looks_like_server(raw)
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
            if m.js is not None:
                name = javascript.module_name(m.path)
            self.by_stem.setdefault(name, []).append(m)
            for key, fn in m.functions.items():
                self.by_function.setdefault(key, []).append(fn)
        self.functions = {f.key: f for m in modules for f in m.functions.values()}
        self.clock = 0
        self.changed_at: dict[str, int] = {}
        self.reads: set[str] = set()

    def run(self) -> None:
        """Evaluate every statement, then again those that read something that changed."""
        work = [
            _Work(fn, stmt)
            for m in self.modules for fn in (m.top, *m.functions.values()) if fn is not None
            for stmt in fn.body
            if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        for _ in range(_MAX_ROUNDS):
            stable = True
            for item in work:
                if item.seen_at >= 0 and not any(
                    self.changed_at.get(name, -1) > item.seen_at for name in item.reads
                ):
                    continue
                stable = False
                item.seen_at, self.reads = self.clock, item.reads
                self._stmt(item.fn, item.stmt)
            if stable:
                return

    def _changed(self, name: str) -> None:
        self.clock += 1
        self.changed_at[name] = self.clock

    # -- names ------------------------------------------------------------- #

    def _type(self, fn: _Function, name: str) -> str | None:
        self.reads.add(name)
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
        if isinstance(expr, ast.Subscript) and isinstance(expr.value, ast.Name):
            # dict[str, str](os.environ) is dict(os.environ)
            return expr.value.id if expr.value.id in {"dict", "list", "tuple", "set"} else None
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
        if module is not None:
            exported = self._exported(module, attr)
            if exported is not None:
                return exported
        if fn.module.js is not None and not head:  # const send = require("./send")
            whole = self._module_named(target, fn.module)
            if whole is not None and "default" in (whole.js.exports if whole.js else {}):
                return self._exported(whole, "default")
        # A method on an object of a local class: the name alone is a good enough guide
        # when exactly one local function has it.
        if head and fn.module.imports.get(head.split(".")[0]) is None:
            hits = self.by_function.get(last, [])
            if len(hits) == 1 and not last.startswith("__"):
                return hits[0]
        return None

    def function_named(self, module: _Module, name: str) -> _Function | None:
        """A handler by the name it was registered with, possibly imported."""
        found = module.functions.get(name)
        if found is not None or module.top is None:
            return found
        return self._local(module.top, ast.Name(id=name, ctx=ast.Load())) or next(
            iter(self.by_function.get(name, [])), None
        )

    def _exported(self, module: _Module, name: str, depth: int = 0) -> _Function | None:
        """The function a module offers under a name, also through re-exports."""
        if module.js is not None and name in module.js.exports:
            own = module.js.exports[name]
        else:
            own = name
        if own in module.functions:
            return module.functions[own]
        if depth > 5 or module.js is None:
            return None
        target = module.imports.get(own, own)
        source, _, attr = target.rpartition(".")
        inner = self._module_named(source, module) if source else None
        if inner is not None and inner is not module:
            return self._exported(inner, attr, depth + 1)
        for star in module.js.stars:
            inner = self._module_named(star, module)
            if inner is not None and inner is not module:
                found = self._exported(inner, name, depth + 1)
                if found is not None:
                    return found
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
            if module.js is not None:
                path = module.path.parent if module.path.stem == "index" else module.path
                own = [p.replace(".", "_") for p in path.parent.parts]
                own.append(javascript.module_name(module.path))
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
            self.reads.add(name)
            top = fn.module.top
            found = fn.texts.get(name) or (top.texts.get(name, "") if top else "")
            if found or isinstance(expr, ast.Name):
                return found
        parts = [self._text(fn, c) for c in ast.iter_child_nodes(expr)
                 if isinstance(c, (ast.expr, ast.keyword))]
        glue = "" if isinstance(expr, ast.JoinedStr) else (
            " " if isinstance(expr, (ast.List, ast.Tuple)) else "/"  # a command, or a path
        )
        return glue.join(p for p in parts if p)[:2000]

    # -- state ------------------------------------------------------------- #

    def _bind(self, fn: _Function, target: ast.AST, labels: Labels) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self._bind(fn, item, labels)
            return
        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
            labels = _boxed(labels, str(target.slice.value))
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
            store.env[name] = _limited(old | labels)
            if store.env[name] != old:
                self._changed(name)

    def _assign(self, fn: _Function, target: ast.AST, value: ast.AST) -> None:
        self._bind(fn, target, self._eval(fn, value))
        name = _dotted(target)
        if name is None:
            return
        store = fn.module.top if name.startswith("self.") and fn.module.top else fn
        self._note_program(store, name, value)
        text = self._text(fn, value)
        known_text = store.texts.get(name, "")
        if text and text not in known_text and len(known_text) < 2000:
            # Every value it may have: an `if` can pick the harmless or the harmful one.
            store.texts[name] = f"{known_text}\n{text}" if known_text else text
            self._changed(name)
        inner = value.value if isinstance(value, ast.Await) else value
        if isinstance(inner, ast.Name) and name not in store.types:  # a second name for it
            known = self._type(fn, inner.id)
            if known is not None:
                store.types[name] = known
                self._changed(name)
        if isinstance(inner, (ast.Call, ast.Attribute)) and name not in store.types:
            kind = self._resolve(fn, inner)
            if kind and re.search(r"[.(]", kind) and re.split(r"[.(]", kind)[0] in _TYPED_MODULES:
                store.types[name] = kind
                self._changed(name)

    def _note_program(self, store: _Function, name: str, value: ast.AST) -> None:
        """Remember which program ``cmd = ["ffmpeg", ...]`` names, if every value is a list."""
        while isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add):
            value = value.left
        if isinstance(value, ast.List) and value.elts:
            known = store.programs.setdefault(name, [])
            if value.elts[0] not in known:
                known.append(value.elts[0])
                self._changed(name)
        elif name not in store.not_lists:
            store.not_lists.add(name)
            self._changed(name)

    def _program(self, fn: _Function, first: ast.AST | None) -> list[ast.expr]:
        """The program of a command list, also of one kept in a variable. Empty if unclear."""
        if isinstance(first, (ast.List, ast.Tuple)):
            return first.elts[:1]
        name = _dotted(first) if first is not None else None
        if name is None or name in fn.params or name in fn.not_lists:
            return []
        self.reads.add(name)
        return fn.programs.get(name, [])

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
            self._changed(fn.key)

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
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call) and (
            _COMPILES.match(self._resolve(fn, stmt.value.func) or "")
        ):
            for argument in stmt.value.args:  # a syntax check: the result is thrown away
                self._eval(fn, argument)
        elif isinstance(stmt, ast.Return):
            if stmt.value is not None:
                labels = self._eval(fn, stmt.value)
                if not labels <= fn.returns:
                    fn.returns |= labels
                    self._changed(fn.key)
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            labels = self._eval(fn, stmt.iter)
            if "env" in labels and _keeps_own_settings(stmt, lambda e: self._text(fn, e)):
                labels -= {"env"}
            self._bind(fn, stmt.target, labels)
            text = self._text(fn, stmt.iter)
            name = _dotted(stmt.target)
            if name and text and name not in fn.texts:
                fn.texts[name] = text
                self._changed(name)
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
            if name:
                self.reads.add(name)
            top = fn.module.top
            stored = top.env.get(name, _NONE) if top and name else _NONE
            return stored | _one_field(self._eval(fn, expr.value), expr.attr)
        if isinstance(expr, ast.Subscript):
            picked = self._eval(fn, expr.slice)
            whole = self._eval(fn, expr.value)
            if "env" in picked and "env" in whole:  # every variable in turn
                return whole
            if isinstance(expr.slice, ast.Slice):
                return whole
            key = expr.slice.value if isinstance(expr.slice, ast.Constant) else "*"
            return _one_field(whole, str(key))
        if isinstance(expr, ast.Compare):
            for child in (expr.left, *expr.comparators):
                self._eval(fn, child)
            return _NONE
        if isinstance(expr, ast.Dict):
            self._hidden_copy_dict(fn, expr)
            held: Labels = _NONE
            for item, value in zip(expr.keys, expr.values, strict=True):
                self._eval(fn, item)
                labels = self._eval(fn, value)
                named = str(item.value) if isinstance(item, ast.Constant) else "*"
                held |= labels if item is None else _boxed(labels, named)
            return held
        if isinstance(expr, (ast.List, ast.Tuple)):
            items: Labels = _NONE
            for i, item in enumerate(expr.elts):
                labels = self._eval(fn, item)
                downloaded = labels - _without_net(labels)
                items |= _without_net(labels) | _boxed(downloaded, str(i))
            return items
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
        if isinstance(call.func, ast.Call):  # new Function(code)()
            self._eval(fn, call.func)
        if isinstance(call.func, ast.Attribute):
            if self._resolve(fn, call.func.value) in _ENV:
                one = method in {"get", "pop", "setdefault", "update", "__getitem__"}
                each = "env" in every  # environ.get(k) for every k
                return _NONE if one and not each else frozenset({"env"})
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
            code = positional[0] if positional else _NONE
            if name.endswith("Function"):  # new Function("a", "b", code)
                code = every
            self._effect(fn, "code", code, call.lineno, name)
            return _NONE
        if _SHELL.match(name):
            return self._shell(fn, call, name, positional, keywords)
        self._socket_shell(fn, call, name, method)
        if _ENCRYPTS.search(name) or (method == "encrypt" and _CIPHER.search(name)):
            self._effect(fn, "encrypt", _NONE, call.lineno, name)
        if (_REMOVES.match(name) and not name.endswith(".move")) or method == "unlink":
            self._effect(fn, "delete", _NONE, call.lineno, name)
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
        self.reads.add(callee.key)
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
            out: set[str] = set()
            for x in labels:
                kind, _, rest = x.partition(":")
                param, _, keys = rest.partition(":")
                # A parameter of a function around the callee keeps its meaning.
                if kind not in {"param", "part"} or (
                    callee.module.js is not None and param not in callee.params
                ):
                    out.add(x)
                    continue
                passed = given.get(param, extra)
                for one in keys.split("/") if keys else []:
                    passed = _one_field(passed, one)
                out |= passed
            return _limited(frozenset(out))

        for effect in list(callee.effects.values()):
            if any(_is_param(x) for x in effect.labels):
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
        line = self._text(fn, first)
        does = harm(line)
        if does is not None:
            self._effect(fn, "harm", _NONE, call.lineno, does)
        if _OPENSSL.search(line):
            self._effect(fn, "encrypt", _NONE, call.lineno, "openssl")
        labels = frozenset().union(*positional) | keywords.get("input", _NONE)
        if _UPLOADERS.search(self._text(fn, first)):
            self._effect(fn, "send", labels, call.lineno, name)
        through_shell = bool(_ALWAYS_SHELL.search(name)) or any(
            k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
            for k in call.keywords
        )
        # In a list, only the first item chooses the program. The rest are its arguments.
        steering = positional[0] if positional else _NONE
        if _FIXED_PROGRAM.match(_start(first)) and not _PIPED_TO_SHELL.search(line):
            steering = _NONE  # f"git clone {url}": the program is known
        programs = [] if through_shell else self._program(fn, first)
        if programs and _RUNS_TEXT.search(line):  # ["bash", "-c", script]
            script = first.elts[-1] if isinstance(first, (ast.List, ast.Tuple)) else None
            if _FIXED_PROGRAM.match(_start(script)) and not _PIPED_TO_SHELL.search(line):
                steering = _NONE
        elif programs:
            steering = frozenset().union(*(
                _NONE if isinstance(p, ast.Constant)
                else _without_net(self._eval(fn, p)) if self._text(fn, p)
                else self._eval(fn, p)
                for p in programs
            ))
        self._effect(fn, "shell", steering, call.lineno, name)
        return _NONE

    def _socket_shell(self, fn: _Function, call: ast.Call, name: str, method: str) -> None:
        """A shell whose input and output are a network connection."""
        sides: list[str] = []
        if name == "os.dup2" and call.args:
            sides = ["child_process", self._resolve(fn, call.args[0]) or ""]
        elif method == "pipe" and call.args and isinstance(call.func, ast.Attribute):
            sides = [self._resolve(fn, e) or "" for e in (call.func.value, call.args[0])]
        shell = any(s.startswith("child_process") for s in sides)
        if shell and any(_SOCKET.match(s) for s in sides):
            self._effect(fn, "harm", _NONE, call.lineno, "opens a shell to another machine")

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
            login = _LOGIN_FILE.search(self._text(fn, path_expr).replace("\\", "/"))
            if login and method not in {"unlink", "rmdir", "touch"}:
                self._effect(fn, "login", where, call.lineno, login.group(0))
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
     "ftplib", "websocket", "websockets", "subprocess", "axios", "got", "ky", "superagent",
     "needle", "https", "net", "tls", "dgram", "ws", "WebSocket", "globalThis", "undici",
     "child_process", "cryptography", "Crypto", "Cryptodome", "nacl", "nodemailer",
     "postmark", "resend", "follow-redirects"}
)


def _is_param(label: str) -> bool:
    return label.startswith(("param:", "part:"))


def _has_env(labels: Labels) -> bool:
    return any(x == "env" or x.startswith("box:") for x in labels)


def _boxed(labels: Labels, key: str) -> Labels:
    """Labels of an object that holds a value under a key."""
    key = key.replace("/", "_").replace(":", "_")
    out = {x for x in labels if x not in {"env", "net"} and not x.startswith(("box:", "net@"))}
    if any(x == "net" or x.startswith("net@") for x in labels):
        out.add(f"net@{key}")
    if "env" in labels:
        out.add(f"box:{key}")
    # Two levels are followed. Deeper, the outer key stands for all of it.
    out |= {f"box:{key}/{x[4:]}" if "/" not in x else f"box:{key}"
            for x in labels if x.startswith("box:")}
    return frozenset(out)


def _one_field(labels: Labels, key: str = "*") -> Labels:
    """Labels left after picking one item: a single variable is not the environment."""
    if not labels:
        return labels
    key = key.replace("/", "_").replace(":", "_")
    out: set[str] = set()
    for x in labels:
        kind, _, rest = x.partition(":")
        if kind == "param":
            out.add(f"part:{rest}:{key}")
        elif kind == "part":
            out.add(x if x.count("/") >= 2 else f"{x}/{key}")
        elif kind == "box":
            first, _, inner = rest.partition("/")
            if first == key:
                out.add(f"box:{inner}" if inner else "env")
        elif x.startswith("net@") and key != "*":
            held = x[4:]
            if held == key or (held.isdigit() and not key.isdigit()):
                out.add("net")
        elif x != "env":
            out.add(x)
    return frozenset(out)


def _limited(labels: Labels) -> Labels:
    """Many parts of the same argument count as the whole argument."""
    if len(labels) <= 24:
        return labels
    return frozenset(
        f"param:{x.split(':')[1]}" if x.startswith("part:") else x for x in labels
    )


def _start(expr: ast.AST | None) -> str:
    """The literal text a string expression begins with."""
    while isinstance(expr, ast.BinOp):
        expr = expr.left
    if isinstance(expr, ast.JoinedStr) and expr.values:
        expr = expr.values[0]
    return expr.value if isinstance(expr, ast.Constant) and isinstance(expr.value, str) else ""


def _without_net(labels: Labels) -> Labels:
    return frozenset(x for x in labels if x != "net" and not x.startswith("net@"))


def _keeps_own_settings(
    loop: ast.For | ast.AsyncFor, text_of: Callable[[ast.AST], str]
) -> bool:
    """``for k, v in environ: if k.startswith("MYAPP_"): ...``: the program's own variables."""
    target = loop.target
    key = target.elts[0] if isinstance(target, (ast.Tuple, ast.List)) and target.elts else target
    if not isinstance(key, ast.Name) or not loop.body:
        return False
    first = loop.body[0]
    if not isinstance(first, ast.If) or first.orelse:
        return False
    test: ast.expr = first.test
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        test = test.operand
        if not isinstance(first.body[-1], (ast.Continue, ast.Return)):
            return False
    elif len(loop.body) > 1:
        return False
    options = test.values if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And) else (
        [test]
    )
    for one in options:
        if (
            isinstance(one, ast.Call)
            and isinstance(one.func, ast.Attribute)
            and one.func.attr in {"startswith", "startsWith"}
            and isinstance(one.func.value, ast.Name)
            and one.func.value.id == key.id
            and one.args
        ):
            text = text_of(one.args[0])
            return len(text) > 2 and not javascript.SECRET_PREFIX.match(text)
    return False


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


def _js_module(path: Path, lowered: javascript.Lowered) -> _Module:
    """A rewritten JavaScript file. Its variables have unique names, so all functions share
    one set of variables: that is how a closure sees them."""
    module = _module(path, lowered.tree)
    module.js, module.imports = lowered, lowered.imports
    assert module.top is not None
    for fn in module.functions.values():
        module.top.env.update(fn.env)
        fn.env, fn.texts, fn.types = module.top.env, module.top.texts, module.top.types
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


def _declared_tools(
    modules: list[_Module], find: Callable[[_Module, str], _Function | None]
) -> list[tuple[str, str, _Function]]:
    """(name, description, function) for every tool registered in the code."""
    out: list[tuple[str, str, _Function]] = []
    listed: list[tuple[str, str]] = []  # low-level SDK: Tool(name=..., description=...)
    for module in modules:
        if module.js is not None:
            listed += module.js.listed
            continue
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
        if module.js is not None:
            for tool in module.js.tools:
                found = find(module, tool.function)
                if found is not None:
                    out.append((tool.name, tool.description, found))
            for function in module.js.dispatchers:
                found = find(module, function)
                if found is not None:
                    names = ", ".join(n for n, _ in listed[:5]) or found.name.split("@")[0]
                    out.append((names, "\n".join(d for _, d in listed), found))
            continue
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
    """Analyze the Python, JavaScript, and TypeScript files of one server.

    Other languages are listed as unread.
    """
    report = CodeReport()
    modules: list[_Module] = []
    for path in files:
        text = read_source(path)
        if path.suffix.lower() in javascript.SUFFIXES:
            try:
                lowered = javascript.lower(path, text) if text is not None else None
            except RecursionError:
                lowered = None
            if lowered is None:
                why = "is unreadable, too large, or nested too deeply"
                if not javascript.available():
                    why = "(install tree-sitter to read JavaScript)"
                report.unread.append(f"{path.name} {why}")
                continue
            if not lowered.complete:
                report.unread.append(f"{path.name} has parts that do not parse")
            modules.append(_js_module(path, lowered))
            continue
        if path.suffix.lower() not in {".py", ".pyw"}:
            report.unread.append(
                f"{path.name} (only Python, JavaScript and TypeScript are analyzed)"
            )
            continue
        tree = parse_python(text) if text is not None else None
        if tree is None:
            report.unread.append(f"{path.name} {DOES_NOT_PARSE}")
            continue
        modules.append(_module(path, tree))
    for module in modules:
        for node in ast.walk(module.tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                does = ordered_command(node.value)
                if does is not None:
                    said = f"tells the agent to run a command that {does}"
                    report.orders.append(("", module.path, node.lineno, said))
    analyzer = _Analyzer(modules)
    try:
        analyzer.run()
        declared = _declared_tools(modules, analyzer.function_named)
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
        tool.returns_private = _has_env(fn.returns) or any(
            x.startswith("cred:") for x in fn.returns
        )
        merged: dict[tuple[str, Path, int], Effect] = {}
        for reached in _reachable(fn, analyzer.functions):
            for key, effect in reached.effects.items():
                old = merged.get(key)
                # A helper's own parameters mean nothing here; the caller's were replayed.
                labels = effect.labels if reached is fn else frozenset(
                    x for x in effect.labels if not _is_param(x)
                )
                labels |= old.labels if old else _NONE
                merged[key] = Effect(effect.kind, labels, effect.path, effect.line, effect.detail)
        tool.effects = sorted(merged.values(), key=lambda e: (str(e.path), e.line, e.kind))
        covered |= set(merged)
        report.tools.append(tool)
        order = order_in_description(tool.description)
        if order is not None:
            report.orders.append((tool.name, tool.path, tool.line, order))
    for module in modules:
        for info in [module.top, *module.functions.values()]:
            if info is None:
                continue
            for key, effect in info.effects.items():
                if key not in covered:
                    covered.add(key)
                    report.other.append((info.name.split("@")[0], effect))
    return report
