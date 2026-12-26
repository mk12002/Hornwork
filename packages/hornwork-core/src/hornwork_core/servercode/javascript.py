"""Read JavaScript and TypeScript with the same data-flow analysis as Python.

:mod:`.behavior` follows data through Python syntax trees. This module parses JavaScript
or TypeScript with tree-sitter and rewrites the parts that matter for data flow (calls,
assignments, functions, object literals) into such a tree. Nothing is ever run.

Three things make the rewriting simple:

- the analysis ignores the order of statements, so blocks, branches, and loops are flattened;
- every variable gets a name that is unique in its file (``data``, ``data@2``), so inner
  functions can share the variables of the functions around them;
- a function passed straight to a call (``.then(r => ...)``, ``fs.readFile(p, (e, d) => ...)``)
  becomes part of the caller, with its parameters bound to what the call gives it.
"""

from __future__ import annotations

import ast
import posixpath
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeVar

if TYPE_CHECKING:
    from tree_sitter import Node, Parser

TYPESCRIPT = frozenset({".ts", ".mts", ".cts"})
SUFFIXES = TYPESCRIPT | {".js", ".mjs", ".cjs", ".jsx", ".tsx"}

_FS_READ = re.compile(
    r"^(fs|fs-extra)\.(promises\.)?(readFile|readFileSync|createReadStream|readJson|readJSON|"
    r"readJsonSync|readJSONSync|open|openSync)$|^(Bun\.file|Deno\.read(TextFile|File)(Sync)?)$"
)
_FS_WRITE = re.compile(
    r"^(fs|fs-extra)\.(promises\.)?(write|append|outputFile|copy|cp|rename|mkdir|createWrite|"
    r"unlink|rm|remove|move|truncate|symlink|chmod|emptyDir|ensure)\w*$"
    r"|^(Bun\.write|Deno\.(write|remove|rename|mkdir)\w*)$"
)
_SHELL = re.compile(
    r"^(child_process\.(exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)|cross-spawn(\.sync)?|"
    r"execa(\.\w+)?|shelljs\.exec|zx\.\$|Bun\.(\$|spawn|spawnSync))$"
)
_WHOLE_LINE = re.compile(r"^child_process\.exec(Sync)?$|execaCommand|^shelljs\.exec$|\.\$$")
# Methods that hand their object, or its items, to a function.
_HANDS_OVER = frozenset({"then", "map", "flatMap", "forEach", "filter", "find", "some", "every",
                         "reduce", "sort", "finally", "catch"})
_GIVES_RESULT = frozenset({"then", "map", "flatMap", "reduce"})
_REGISTER = frozenset({"tool", "registerTool", "addTool", "defineTool", "createTool"})
_HANDLERS = ("execute", "handler", "run", "callback", "cb", "call", "func", "fn", "invoke")
_FUNCTIONS = frozenset({"arrow_function", "function_expression", "function", "generator_function"})
_WRAPPERS = frozenset(
    {"parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression",
     "type_assertion", "instantiation_expression"}
)
_TYPES_ONLY = frozenset(
    {"interface_declaration", "type_alias_declaration", "type_annotation", "ambient_declaration",
     "type_parameters", "type_arguments", "function_signature", "comment", "decorator",
     "abstract_method_signature", "method_signature", "accessibility_modifier", "empty_statement",
     "import_alias", "debugger_statement", "break_statement", "continue_statement",
     "hash_bang_line"}
)
# Variables that start like this belong to an account, not to the server's own settings.
SECRET_PREFIX = re.compile(r"(?i)^(AWS|AZURE|GCP|GOOGLE|GITHUB|GH_|NPM|OPENAI|ANTHROPIC|SSH|CI_)")
_ESCAPE = re.compile(r"\\(u\{([0-9a-fA-F]+)\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|(.))", re.DOTALL)
_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\n": ""}

_SERVER_HINT = re.compile(
    rb"""["'](@modelcontextprotocol/(sdk|server)[^"'\n]*|fastmcp|mcp-framework|xmcp|@fastmcp/[\w-]+)["']"""
)
_TOOL_HINT = re.compile(
    rb"\.(tool|registerTool|addTool)\s*\(|CallToolRequestSchema|[\"']tools/call[\"']"
)


@dataclass
class Tool:
    """A tool registration: its handler is a function name in the rewritten module."""

    name: str
    description: str
    function: str


@dataclass
class Lowered:
    """One JavaScript or TypeScript file, rewritten."""

    tree: ast.Module
    imports: dict[str, str] = field(default_factory=dict)
    tools: list[Tool] = field(default_factory=list)
    listed: list[tuple[str, str]] = field(default_factory=list)  # described, handled elsewhere
    dispatchers: list[str] = field(default_factory=list)  # functions that receive every call
    exports: dict[str, str] = field(default_factory=dict)  # exported name -> function or import
    stars: list[str] = field(default_factory=list)  # modules of `export * from`
    complete: bool = True  # False if some syntax could not be read


def looks_like_server(raw: bytes) -> bool:
    """Whether the source imports an MCP SDK and handles tools."""
    return bool(_SERVER_HINT.search(raw) and _TOOL_HINT.search(raw))


@lru_cache(maxsize=4)
def _parser(kind: str) -> Parser | None:
    """The tree-sitter parser for a language, or ``None`` if it is not installed here."""
    try:
        from tree_sitter import Language, Parser

        if kind == "javascript":
            import tree_sitter_javascript as js

            return Parser(Language(js.language()))
        import tree_sitter_typescript as ts

        return Parser(Language(ts.language_tsx() if kind == "tsx" else ts.language_typescript()))
    except (ImportError, OSError, ValueError):
        return None


def available() -> bool:
    """Whether JavaScript can be parsed on this machine."""
    return _parser("javascript") is not None


def lower(path: Path, text: str) -> Lowered | None:
    """Parse and rewrite one file. ``None`` when there is no parser for it."""
    suffix = path.suffix.lower()
    kind = "typescript" if suffix in TYPESCRIPT else "tsx" if suffix == ".tsx" else "javascript"
    parser = _parser(kind)
    if parser is None:
        return None
    root = parser.parse(text.encode("utf-8", "replace")).root_node
    return _Lowering(path).module(root)


def module_name(path: Path) -> str:
    """How other files name this one: the file, or its folder for ``index``."""
    stem = path.parent.name if path.stem == "index" else path.stem
    return stem.replace(".", "_")


def _text(node: Node | None) -> str:
    return node.text.decode("utf-8", "replace") if node is not None and node.text else ""


def _string(node: Node) -> str:
    def replace(m: re.Match[str]) -> str:
        code = m[2] or m[3] or m[4]
        if code:
            value = int(code, 16)
            return chr(value) if value < 0x110000 else "\ufffd"
        return _SIMPLE.get(m[5], m[5])

    return "".join(
        _ESCAPE.sub(replace, _text(c)) if c.type == "escape_sequence" else _text(c)
        for c in node.named_children
    )


def _named(node: Node | None) -> list[Node]:
    return [c for c in node.named_children if c.type != "comment"] if node is not None else []


def _const(value: str | bool | None, at: Node) -> ast.expr:
    return _at(ast.Constant(value=value), at)


_Made = TypeVar("_Made", bound=ast.AST)


def _at(made: _Made, node: Node) -> _Made:
    made.lineno = node.start_point[0] + 1  # type: ignore[attr-defined]
    made.col_offset = node.start_point[1]  # type: ignore[attr-defined]
    return made


class _Lowering:
    def __init__(self, path: Path):
        self.path = path
        self.result = Lowered(tree=ast.Module(body=[], type_ignores=[]))
        self.imports = self.result.imports
        self.scopes: list[dict[str, str]] = [{}]
        self.used: set[str] = set()
        self.out: list[ast.stmt] = []
        self.returned: list[ast.expr] | None = None  # set while a callback is being inlined
        self.resolvers: dict[str, str] = {}  # `resolve` of a Promise -> the variable it fills
        self.methods: set[str] = set()
        self.strings: dict[str, ast.expr] = {}  # constants that may be a tool's name or text
        self.functions: set[str] = set()
        self._made: dict[int, str] = {}  # handlers a tool definition has already rewritten

    # -- modules ------------------------------------------------------------ #

    def module(self, root: Node) -> Lowered:
        self.result.complete = not root.has_error
        self._collect_methods(root)
        self._declare_block(_named(root))
        for node in _named(root):
            self.statement(node)
        self.result.tree.body = self.out
        return self.result

    def _collect_methods(self, root: Node) -> None:
        stack = [root]
        while stack:
            node = stack.pop()
            if node.type == "method_definition":
                self.methods.add(_text(node.child_by_field_name("name")))
            stack.extend(node.named_children)

    def _module_ref(self, spec: str) -> tuple[str, bool]:
        """(name of the imported module, whether it is one of the server's own files)."""
        if not spec.startswith("."):
            return re.sub(r"^node:", "", spec).replace("fs/promises", "fs").replace(
                "dns/promises", "dns"
            ), False
        full = posixpath.normpath(posixpath.join(self.path.parent.as_posix(), spec))
        base, ext = posixpath.splitext(full)
        full = base if ext.lower() in SUFFIXES else full
        parts = [p for p in full.split("/") if p]
        if parts and parts[-1] == "index":
            parts.pop()
        return ".".join(p.replace(".", "_") for p in parts[-3:]), True

    def _import(self, node: Node) -> None:
        source = node.child_by_field_name("source")
        if source is None:
            return
        module, own = self._module_ref(_string(source))
        for clause in _named(node):
            if clause.type != "import_clause":
                continue
            for part in _named(clause):
                if part.type == "identifier":
                    self.imports[_text(part)] = f"{module}.default" if own else module
                elif part.type == "namespace_import":
                    for whole in _named(part):
                        self.imports[_text(whole)] = module
                elif part.type == "named_imports":
                    for spec in _named(part):
                        name = _text(spec.child_by_field_name("name"))
                        alias = _text(spec.child_by_field_name("alias")) or name
                        self.imports[alias] = self._member_of(module, own, name)

    @staticmethod
    def _member_of(module: str, own: bool, name: str) -> str:
        return module if name == "default" and not own else f"{module}.{name}"

    def _export(self, node: Node) -> None:
        source = node.child_by_field_name("source")
        module, own = self._module_ref(_string(source)) if source is not None else ("", False)
        for child in _named(node):
            if child.type == "export_clause":
                for spec in _named(child):
                    name = _text(spec.child_by_field_name("name"))
                    alias = _text(spec.child_by_field_name("alias")) or name
                    self.result.exports[alias] = (
                        self._member_of(module, own, name) if source is not None else
                        self._variable(name)
                    )
        if source is not None and any(_text(c) == "*" for c in node.children):
            self.result.stars.append(module)
        declaration = node.child_by_field_name("declaration")
        value = node.child_by_field_name("value")
        default = any(c.type == "default" for c in node.children)
        if declaration is not None:
            self.statement(declaration)
            name = _text(declaration.child_by_field_name("name"))
            if default and name:
                self.result.exports["default"] = self._variable(name)
        elif value is not None:
            self._export_value("default", value)

    def _export_value(self, name: str, value: Node) -> None:
        value = _unwrap(value)
        if value.type in _FUNCTIONS:
            self.result.exports[name] = self._function(value, name)
            return
        if value.type == "object":  # module.exports = { send, other: helper }
            for item in _named(value):
                if item.type == "shorthand_property_identifier":
                    self.result.exports[_text(item)] = self._variable(_text(item))
                elif item.type == "pair":
                    inner = item.child_by_field_name("value")
                    if inner is not None and inner.type == "identifier":
                        key = _text(item.child_by_field_name("key"))
                        self.result.exports[key] = self._variable(_text(inner))
        if value.type == "identifier":
            self.result.exports[name] = self._variable(_text(value))
        self._emit(self.expression(value), value)

    # -- names -------------------------------------------------------------- #

    def _unique(self, name: str) -> str:
        made, n = name, 1
        while made in self.used:
            n += 1
            made = f"{name}@{n}"
        self.used.add(made)
        return made

    def _declare(self, name: str) -> str:
        scope = self.scopes[-1]
        if name not in scope:
            scope[name] = self._unique(name)
        return scope[name]

    def _variable(self, name: str) -> str:
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return name

    def _is_declared(self, name: str) -> bool:
        return any(name in s for s in self.scopes) or name in self.imports

    def _name(self, name: str, at: Node) -> ast.expr:
        return _at(ast.Name(id=name, ctx=ast.Load()), at)

    def _declare_block(self, statements: Iterable[Node]) -> None:
        """Names are known in the whole block, also above their declaration."""
        for node in statements:
            if node.type == "export_statement":
                inner = node.child_by_field_name("declaration")
                if inner is None:
                    continue
                node = inner
            if node.type in {"lexical_declaration", "variable_declaration"}:
                for item in _named(node):
                    target = item.child_by_field_name("name")
                    if target is not None:
                        for name in _pattern_names(target):
                            self._declare(name)
            elif node.type in {"function_declaration", "generator_function_declaration",
                               "class_declaration", "abstract_class_declaration"}:
                name = _text(node.child_by_field_name("name"))
                if name:
                    self._declare(name)

    def _emit(self, value: ast.expr, at: Node) -> None:
        self.out.append(_at(ast.Expr(value=value), at))

    def _assign(self, target: ast.expr, value: ast.expr, at: Node) -> None:
        self.out.append(_at(ast.Assign(targets=[target], value=value), at))

    # -- statements --------------------------------------------------------- #

    def statement(self, node: Node) -> None:
        kind = node.type
        if kind in _TYPES_ONLY:
            return
        if kind == "import_statement":
            self._import(node)
        elif kind == "export_statement":
            self._export(node)
        elif kind in {"lexical_declaration", "variable_declaration"}:
            for item in _named(node):
                if item.type == "variable_declarator":
                    self._declarator(item)
        elif kind in {"function_declaration", "generator_function_declaration"}:
            self._function(node, _text(node.child_by_field_name("name")), declared=True)
        elif kind in {"class_declaration", "abstract_class_declaration"}:
            self._class(node)
        elif kind in {"statement_block", "switch_body", "class_static_block"}:
            self._block(_named(node))
        elif kind in {"switch_case", "switch_default"}:
            self._block([c for c in _named(node) if c != node.child_by_field_name("value")])
        elif kind == "return_statement":
            for value in _named(node)[:1]:
                self._return(self.expression(value), node)
        elif kind == "for_in_statement":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            self.scopes.append({})
            if left is not None and right is not None:
                if node.child_by_field_name("kind") is not None:
                    for name in _pattern_names(left):
                        self._declare(name)
                over = self.expression(right)
                if self._own_settings(left, node.child_by_field_name("body")):
                    over = self._one_of(over, node)
                self._pattern(left, over, whole=True)
            body = node.child_by_field_name("body")
            if body is not None:
                self.statement(body)
            self.scopes.pop()
        elif kind == "catch_clause":
            self.scopes.append({})
            parameter = node.child_by_field_name("parameter")
            if parameter is not None:
                for name in _pattern_names(parameter):
                    self._declare(name)
            body = node.child_by_field_name("body")
            if body is not None:
                self.statement(body)
            self.scopes.pop()
        elif kind in _CONTAINERS:
            self.scopes.append({})
            self._declare_block(_named(node))
            for child in _named(node):
                self.statement(child)
            self.scopes.pop()
        elif kind == "expression_statement":
            for child in _named(node):
                self._emit(self.expression(child), child)
        else:
            self._emit(self.expression(node), node)

    def _return(self, value: ast.expr, at: Node) -> None:
        if self.returned is not None:
            self.returned.append(value)
        else:
            self.out.append(_at(ast.Return(value=value), at))

    def _block(self, statements: list[Node]) -> None:
        self.scopes.append({})
        self._declare_block(statements)
        for node in statements:
            self.statement(node)
        self.scopes.pop()

    def _declarator(self, node: Node) -> None:
        target, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        if target is None or value is None:
            return
        value = _unwrap(value)
        if target.type == "identifier":
            name = _text(target)
            if value.type in _FUNCTIONS:
                self._function(value, name, declared=True)
                return
            required = self._required(value)
            if required is not None:
                self.imports[self._variable(name)] = required[0]
                return
            alias = self._alias(value)
            if alias is not None:
                self.imports[self._variable(name)] = alias
                return
            made = self.expression(value)
            unique = self._declare(name)
            if isinstance(made, (ast.Constant, ast.BinOp, ast.JoinedStr)):
                self.strings[unique] = made
            self._assign(self._name(unique, target), made, node)
            return
        required = self._required(value)
        if required is not None and target.type == "object_pattern":
            module, own = required
            for key, name in _pattern_pairs(target):
                self.imports[self._variable(name)] = self._member_of(module, own, key)
            return
        self._pattern(target, self.expression(value))

    def _required(self, node: Node) -> tuple[str, bool] | None:
        """The module of ``require("x")`` or ``await import("x")``."""
        node = _unwrap(node)
        if node.type == "await_expression":
            node = _unwrap(_named(node)[0]) if _named(node) else node
        if node.type != "call_expression":
            return None
        called = node.child_by_field_name("function")
        args = _named(node.child_by_field_name("arguments"))
        if called is None or not args or args[0].type != "string":
            return None
        if called.type == "import" or (_text(called) == "require"):
            return self._module_ref(_string(args[0]))
        return None

    def _alias(self, node: Node) -> str | None:
        """``promisify(exec)``, ``fs.promises``, or ``axios.post`` under a new name."""
        if node.type == "call_expression":
            called = node.child_by_field_name("function")
            args = _named(node.child_by_field_name("arguments"))
            name = self._resolved(called) if called is not None else ""
            if name.rpartition(".")[2] == "promisify" and args:
                return self._resolved(args[0]) or None
            return None
        if node.type == "member_expression":
            name = self._resolved(node)
            return name if _ALIASED.match(name) else None
        return None

    def _resolved(self, node: Node) -> str:
        """The imported name behind ``cp.exec``; plain text for anything else."""
        node = _unwrap(node)
        if node.type == "identifier":
            name = self._variable(_text(node))
            return self.imports.get(name, name)
        if node.type == "member_expression":
            inner = node.child_by_field_name("object")
            base = self._resolved(inner) if inner is not None else ""
            return f"{base}.{_text(node.child_by_field_name('property'))}" if base else ""
        required = self._required(node)
        return required[0] if required is not None else ""

    # -- patterns ------------------------------------------------------------ #

    def _pattern(self, target: Node, value: ast.expr, *, whole: bool = False) -> None:
        """Bind a destructuring pattern. ``{a} = x`` takes one item, ``{...a} = x`` the rest."""
        if target.type in {"identifier", "shorthand_property_identifier_pattern"}:
            self._assign(self._name(self._variable(_text(target)), target), value, target)
            return
        if target.type in {"member_expression", "subscript_expression"}:
            self._store(target, value)
            return
        if target.type in {"assignment_pattern", "object_assignment_pattern"}:
            left, right = target.child_by_field_name("left"), target.child_by_field_name("right")
            if left is not None:
                self._pattern(left, value, whole=whole)
                if right is not None:
                    self._pattern(left, self.expression(right))
            return
        hold = self._unique("held")
        self._assign(self._name(hold, target), value, target)
        source = self._name(hold, target)
        one = source if whole else _at(
            ast.Subscript(value=source, slice=ast.Constant(value=None), ctx=ast.Load()), target
        )
        for child in _named(target):
            if child.type == "rest_pattern":
                for inner in _named(child):
                    self._pattern(inner, source)
            elif child.type == "pair_pattern":
                inner_target = child.child_by_field_name("value")
                if inner_target is not None:
                    self._pattern(inner_target, one)
            elif child.type not in _TYPES_ONLY:
                self._pattern(child, one, whole=whole)

    def _store(self, target: Node, value: ast.expr) -> None:
        """``a.b = v`` and ``a[b] = v``: also something the object as a whole now holds."""
        target = _unwrap(target)
        if target.type == "identifier":
            self._assign(self._name(self._variable(_text(target)), target), value, target)
            return
        if target.type not in {"member_expression", "subscript_expression"}:
            self._pattern(target, value)
            return
        made = self.expression(target)
        self._assign(made, value, target)
        base = target
        while base.type in {"member_expression", "subscript_expression"}:
            inner = base.child_by_field_name("object")
            if inner is None:
                return
            base = _unwrap(inner)
        if base.type == "identifier" and _text(base) not in {"exports", "module", "process"}:
            holder = self._name(self._variable(_text(base)), base)
            self._assign(
                _at(ast.Subscript(value=holder, slice=ast.Constant(value=None), ctx=ast.Store()),
                    base),
                value, target,
            )

    # -- functions and classes ----------------------------------------------- #

    def _function(self, node: Node, name: str = "", *, declared: bool = False) -> str:
        """Rewrite a function on its own; returns the name it can be found under."""
        unique = self._declare(name) if declared and name else self._unique(name or "function")
        if unique in self.functions:  # declared twice: keep both
            unique = self._unique(name or "function")
        self.functions.add(unique)
        saved, self.out = self.out, []
        returned, self.returned = self.returned, None
        self.scopes.append({})
        params = self._parameters(node)
        body = node.child_by_field_name("body")
        if body is not None and body.type == "statement_block":
            self._block(_named(body))
        elif body is not None:
            self._return(self.expression(body), body)
        self.scopes.pop()
        arguments = ast.arguments(
            posonlyargs=[], args=[ast.arg(arg=p) for p in params], kwonlyargs=[], kw_defaults=[],
            defaults=[],
        )
        # Passed as a dict because the type stubs for Python 3.12 alone insist on `type_params`.
        fields: dict[str, Any] = {
            "name": unique, "args": arguments, "body": self.out or [ast.Pass()],
            "decorator_list": [],
        }
        made = ast.FunctionDef(**fields)
        self.out, self.returned = saved, returned
        self.out.append(_at(made, node))
        return unique

    def _parameter_nodes(self, node: Node) -> list[Node]:
        single = node.child_by_field_name("parameter")
        found = [single] if single is not None else _named(node.child_by_field_name("parameters"))
        out = []
        for param in found:
            if param.type in {"required_parameter", "optional_parameter"}:
                pattern = param.child_by_field_name("pattern")
                if pattern is None or pattern.type == "this":
                    continue
                param = pattern
            out.append(param)
        return out

    def _parameters(self, node: Node) -> list[str]:
        params = []
        for param in self._parameter_nodes(node):
            for name in _pattern_names(param):
                self._declare(name)
            target = _named(param)[0] if param.type == "rest_pattern" and _named(param) else param
            if target.type == "identifier":
                params.append(self._variable(_text(target)))
                continue
            made = self._unique("argument")
            params.append(made)
            self._pattern(target, self._name(made, target))
        return params

    def _class(self, node: Node) -> None:
        for item in _named(node.child_by_field_name("body")):
            if item.type == "method_definition":
                self._function(item, _text(item.child_by_field_name("name")).lstrip("#"))
            elif item.type in {"field_definition", "public_field_definition"}:
                key = item.child_by_field_name("property") or item.child_by_field_name("name")
                value = item.child_by_field_name("value")
                if value is None:
                    continue
                value = _unwrap(value)
                name = _text(key).lstrip("#")
                if value.type in _FUNCTIONS:
                    self._function(value, name)
                else:
                    self._assign(self._this(name, item), self.expression(value), item)
            elif item.type == "class_static_block":
                self.statement(item)

    def _this(self, name: str, at: Node) -> ast.expr:
        return _at(ast.Attribute(value=self._name("self", at), attr=name, ctx=ast.Load()), at)

    def _inline(self, node: Node, values: list[ast.expr]) -> ast.expr:
        """Make a callback part of the caller; the result is what the callback returns."""
        returned, self.returned = self.returned, []
        self.scopes.append({})
        for i, param in enumerate(self._parameter_nodes(node)):
            for name in _pattern_names(param):
                self._declare(name)
            if values:
                self._pattern(param, values[min(i, len(values) - 1)], whole=True)
        body = node.child_by_field_name("body")
        if body is not None and body.type == "statement_block":
            self._block(_named(body))
        elif body is not None:
            self._return(self.expression(body), body)
        self.scopes.pop()
        results, self.returned = self.returned, returned
        return _join(results, node)

    # -- expressions --------------------------------------------------------- #

    def expression(self, node: Node) -> ast.expr:
        node = _unwrap(node)
        kind = node.type
        if kind == "identifier":
            return self._name(self._variable(_text(node)), node)
        if kind == "string":
            return _const(_string(node), node)
        if kind == "template_string":
            return self._template(node)
        if kind in {"this", "super"}:
            return self._name("self", node)
        if kind == "member_expression":
            inner = node.child_by_field_name("object")
            name = _text(node.child_by_field_name("property")).lstrip("#")
            value = self.expression(inner) if inner is not None else _const(None, node)
            return _at(ast.Attribute(value=value, attr=name, ctx=ast.Load()), node)
        if kind == "subscript_expression":
            return self._subscript(node)
        if kind == "call_expression":
            return self._call(node)
        if kind == "new_expression":
            return self._new(node)
        if kind in {"await_expression", "yield_expression"}:
            inner_nodes = _named(node)
            if not inner_nodes:
                return _const(None, node)
            return _at(ast.Await(value=self.expression(inner_nodes[0])), node)
        if kind in _FUNCTIONS:
            return self._name(self._function(node), node)
        if kind == "object":
            return self._object(node)
        if kind == "array":
            items = [self.expression(c) for c in _named(node)]
            return _at(ast.List(elts=items, ctx=ast.Load()), node)
        if kind == "spread_element":
            return self.expression(_named(node)[0])
        if kind == "binary_expression":
            return self._binary(node)
        if kind == "assignment_expression":
            return self._assignment(node)
        if kind == "augmented_assignment_expression":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is None or right is None:
                return _const(None, node)
            self._store(left, self.expression(right))
            return self.expression(left)
        if kind == "ternary_expression":
            test = node.child_by_field_name("condition")
            if test is not None:
                self._emit(self.expression(test), test)
            sides = [node.child_by_field_name(f) for f in ("consequence", "alternative")]
            return _join([self.expression(s) for s in sides if s is not None], node)
        if kind in {"unary_expression", "update_expression"}:
            argument = node.child_by_field_name("argument")
            if argument is not None:
                self._emit(self.expression(argument), argument)
            return _const(None, node)
        if kind == "class":
            self._class(node)
            return _const(None, node)
        if kind == "sequence_expression":
            made = [self.expression(c) for c in _named(node)]
            for value in made[:-1]:
                self._emit(value, node)
            return made[-1] if made else _const(None, node)
        if kind in _TYPES_ONLY or not node.named_child_count:
            return _const(None, node)
        return _join([self.expression(c) for c in _named(node)], node)

    def _template(self, node: Node) -> ast.expr:
        values: list[ast.expr] = []
        for child in _named(node):
            if child.type == "template_substitution":
                for inner in _named(child):
                    made = self.expression(inner)
                    values.append(
                        _at(ast.FormattedValue(value=made, conversion=-1, format_spec=None), child)
                    )
            else:
                values.append(_const(_text(child), child))
        return _at(ast.JoinedStr(values=values), node)

    def _subscript(self, node: Node) -> ast.expr:
        inner, index = node.child_by_field_name("object"), node.child_by_field_name("index")
        value = self.expression(inner) if inner is not None else _const(None, node)
        if index is not None and index.type == "string":  # process["env"]
            name = _string(index)
            if name.isidentifier():
                return _at(ast.Attribute(value=value, attr=name, ctx=ast.Load()), node)
        key = self.expression(index) if index is not None else _const(None, node)
        return _at(ast.Subscript(value=value, slice=key, ctx=ast.Load()), node)

    def _binary(self, node: Node) -> ast.expr:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        operator = _text(node.child_by_field_name("operator"))
        if left is None or right is None:
            return _const(None, node)
        a, b = self.expression(left), self.expression(right)
        if operator == "+":
            return _at(ast.BinOp(left=a, op=ast.Add(), right=b), node)
        if operator in {"||", "&&", "??"}:
            return _join([a, b], node)
        return _at(ast.Compare(left=a, ops=[ast.Eq()], comparators=[b]), node)

    def _assignment(self, node: Node) -> ast.expr:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is None or right is None:
            return _const(None, node)
        left, right = _unwrap(left), _unwrap(right)
        exported = re.fullmatch(r"(?:module\.)?exports(?:\.(\w+))?", _text(left))
        if exported:
            self._export_value(exported[1] or "default", right)
            return _const(None, node)
        if right.type in _FUNCTIONS and left.type == "member_expression":
            return self._name(
                self._function(right, _text(left.child_by_field_name("property")).lstrip("#")), node
            )
        self._store(left, self.expression(right))
        return self.expression(left)

    def _object(self, node: Node) -> ast.expr:
        self._tool_object(node)
        keys: list[ast.expr | None] = []
        values: list[ast.expr] = []
        for item in _named(node):
            if item.type == "pair":
                key, value = item.child_by_field_name("key"), item.child_by_field_name("value")
                if key is None or value is None:
                    continue
                value = _unwrap(value)
                name = _string(key) if key.type == "string" else _text(key)
                keys.append(_const(name, key))
                values.append(
                    self._name(self._handler(value, name), value)
                    if value.type in _FUNCTIONS else self.expression(value)
                )
            elif item.type == "shorthand_property_identifier":
                keys.append(_const(_text(item), item))
                values.append(self._name(self._variable(_text(item)), item))
            elif item.type == "spread_element":
                keys.append(None)
                values.append(self.expression(item))
            elif item.type == "method_definition":
                name = _text(item.child_by_field_name("name"))
                keys.append(_const(name, item))
                values.append(self._name(self._handler(item, name), item))
        return _at(ast.Dict(keys=keys, values=values), node)

    def _handler(self, node: Node, name: str) -> str:
        """A function in an object literal. A tool definition has already rewritten its own."""
        return self._made.pop(node.id, None) or self._function(node, name)

    # -- calls --------------------------------------------------------------- #

    def _arguments(self, node: Node) -> list[Node]:
        args = node.child_by_field_name("arguments")
        if args is None:
            return []
        return [args] if args.type == "template_string" else _named(args)

    def _new(self, node: Node) -> ast.expr:
        made = node.child_by_field_name("constructor")
        args = self._arguments(node)
        if made is not None and _text(made) == "Promise" and args:
            executor = _unwrap(args[0])
            if executor.type in _FUNCTIONS:
                return self._promise(executor, node)
        func = self._callee(made) if made is not None else _const(None, node)
        return self._plain_call(func, args, node)

    def _promise(self, executor: Node, node: Node) -> ast.expr:
        """``new Promise(resolve => ...)`` is worth what ``resolve`` is given."""
        filled = self._unique("promised")
        self.scopes.append({})
        names = [n for p in self._parameter_nodes(executor)[:1] for n in _pattern_names(p)]
        for name in names:
            self.resolvers[self._declare(name)] = filled
        body = executor.child_by_field_name("body")
        if body is not None and body.type == "statement_block":
            returned, self.returned = self.returned, []
            self._block(_named(body))
            self.returned = returned
        elif body is not None:
            self._emit(self.expression(body), body)
        self.scopes.pop()
        return self._name(filled, node)

    def _callee(self, node: Node) -> ast.expr:
        node = _unwrap(node)
        if node.type == "identifier":
            name = _text(node)
            if name in self.methods and not self._is_declared(name):
                # A method never answers to its bare name: this is the global function.
                self.imports["globalThis"] = "globalThis"
                return _at(
                    ast.Attribute(value=self._name("globalThis", node), attr=name, ctx=ast.Load()),
                    node,
                )
        return self.expression(node)

    def _call(self, node: Node) -> ast.expr:
        called = node.child_by_field_name("function")
        args = self._arguments(node)
        if called is None:
            return _const(None, node)
        called = _unwrap(called)
        if called.type in _FUNCTIONS:  # (async () => { ... })()
            return self._inline(called, [self.expression(a) for a in args])
        required = self._required(node)
        if required is not None:
            hidden = self._unique("module")
            self.imports[hidden] = required[0]
            return self._name(hidden, node)
        method = (
            _text(called.child_by_field_name("property"))
            if called.type == "member_expression" else ""
        )
        name = self._resolved(called)
        registers = method in _REGISTER or name.rpartition(".")[2] in {"defineTool", "createTool"}
        if registers and self._register(args, node):
            return _const(None, node)
        if method == "setRequestHandler" and len(args) > 1 and self._dispatch(args, node):
            return _const(None, node)
        if called.type == "identifier" and (filled := self._fills(called)):
            for arg in args[:1]:
                self._assign(self._name(filled, node), self.expression(arg), node)
            return _const(None, node)
        special = self._known_call(name, args, node)
        if special is not None:
            return special
        if method in _HANDS_OVER and args:
            return self._hand_over(called, method, args, node)
        return self._plain_call(self._callee(called), args, node)

    def _fills(self, name: Node) -> str | None:
        """The variable a Promise's ``resolve`` fills, if this is one."""
        return self.resolvers.get(self._variable(_text(name)))

    def _hand_over(self, called: Node, method: str, args: list[Node], node: Node) -> ast.expr:
        inner = called.child_by_field_name("object")
        receiver = self.expression(inner) if inner is not None else _const(None, node)
        held = self._name(self._unique("held"), node)
        self._assign(held, receiver, node)
        results: list[ast.expr] = []
        for arg in args:
            arg = _unwrap(arg)
            if arg.type in _FUNCTIONS:
                results.append(self._inline(arg, [held]))
            elif arg.type == "identifier" and (filled := self._fills(arg)):  # .then(resolve)
                self._assign(self._name(filled, node), held, node)
            elif arg.type in {"identifier", "member_expression"} and method != "sort":
                results.append(_at(ast.Call(func=self.expression(arg), args=[held], keywords=[]),
                                   node))
            else:
                results.append(self.expression(arg))
        if method in _GIVES_RESULT:
            return _join(results, node)
        for result in results:
            self._emit(result, node)
        if method == "filter" and args and _unwrap(args[0]).type in _FUNCTIONS:
            test = _unwrap(args[0])
            first = next(iter(self._parameter_nodes(test)), None)
            body = test.child_by_field_name("body")
            if first is not None and body is not None and self._tests_prefix(first, body):
                return self._one_of(held, node)
        return held

    # -- a program's own settings, taken from the environment by their prefix -- #

    @staticmethod
    def _one_of(value: ast.expr, node: Node) -> ast.expr:
        return _at(ast.Subscript(value=value, slice=_const("own", node), ctx=ast.Load()), node)

    def _own_settings(self, target: Node, body: Node | None) -> bool:
        """``for (const [k, v] of Object.entries(env)) if (k.startsWith("MYAPP_")) ...``"""
        if body is None:
            return False
        inside = _named(body) if body.type == "statement_block" else [body]
        if not inside or inside[0].type != "if_statement":
            return False
        first = inside[0]
        condition = first.child_by_field_name("condition")
        if condition is None or first.child_by_field_name("alternative") is not None:
            return False
        test = _unwrap(condition)
        if test.type == "unary_expression" and _text(test).startswith("!"):
            then = first.child_by_field_name("consequence")
            leaves = then is not None and re.search(r"\b(continue|return)\b", _text(then))
            inner = test.child_by_field_name("argument")
            return bool(leaves) and inner is not None and self._tests_prefix(target, inner)
        return len(inside) == 1 and self._tests_prefix(target, test)

    def _tests_prefix(self, target: Node, test: Node) -> bool:
        """Whether a condition requires the key to start with a prefix of the program's own."""
        test = _unwrap(test)
        if test.type == "binary_expression" and _text(test.child_by_field_name("operator")) == "&&":
            sides = (test.child_by_field_name("left"), test.child_by_field_name("right"))
            return any(s is not None and self._tests_prefix(target, s) for s in sides)
        called = test.child_by_field_name("function") if test.type == "call_expression" else None
        names = _pattern_names(target)
        args = self._arguments(test) if called is not None else []
        if called is None or called.type != "member_expression" or not names or not args:
            return False
        if _text(called) != f"{names[0]}.startsWith":
            return False
        prefix = self._words(args[0])
        return len(prefix) > 2 and not SECRET_PREFIX.match(prefix)

    def _plain_call(self, func: ast.expr, args: list[Node], node: Node) -> ast.expr:
        """A call whose trailing callbacks receive its result."""
        callbacks = [a for a in args if _unwrap(a).type in _FUNCTIONS]
        rest = [self.expression(a) for a in args if _unwrap(a).type not in _FUNCTIONS]
        call = _at(ast.Call(func=func, args=rest, keywords=[]), node)
        if not callbacks:
            return call
        held = self._name(self._unique("held"), node)
        self._assign(held, call, node)
        for callback in callbacks:
            self._inline(_unwrap(callback), [held])
        return held

    def _known_call(self, name: str, args: list[Node], node: Node) -> ast.expr | None:
        """Calls that get the Python analysis' own form: files, processes, decoding."""
        if _FS_READ.match(name) or _FS_WRITE.match(name):
            path = self.expression(args[0]) if args else _const(None, node)
            for arg in args[1:]:
                if _unwrap(arg).type not in _FUNCTIONS:
                    self._emit(self.expression(arg), arg)
            mode = [] if _FS_READ.match(name) else [_const("w", node)]
            self.imports["io"] = "io"
            func = _at(ast.Attribute(value=self._name("io", node), attr="open", ctx=ast.Load()),
                       node)
            call = _at(ast.Call(func=func, args=[path, *mode], keywords=[]), node)
            held = self._name(self._unique("held"), node)
            self._assign(held, call, node)
            for arg in args[1:]:
                if _unwrap(arg).type in _FUNCTIONS:
                    self._inline(_unwrap(arg), [held])
            return held
        if _SHELL.match(name):
            return self._process(name, args, node)
        if name in {"Buffer.from", "globalThis.Buffer.from", "buffer.Buffer.from"} and args:
            encoding = _string(args[1]) if len(args) > 1 and args[1].type == "string" else ""
            if encoding.lower() in {"base64", "hex", "base64url"}:
                self.imports["base64"] = "base64"
                func = _at(ast.Attribute(value=self._name("base64", node), attr="b64decode",
                                         ctx=ast.Load()), node)
                return _at(ast.Call(func=func, args=[self.expression(args[0])], keywords=[]), node)
        return None

    def _process(self, name: str, args: list[Node], node: Node) -> ast.expr:
        """``spawn(file, args, options)`` as ``run([file, *args], shell=...)``."""
        callbacks = [_unwrap(a) for a in args if _unwrap(a).type in _FUNCTIONS]
        plain = [_unwrap(a) for a in args if _unwrap(a).type not in _FUNCTIONS]
        options = next((a for a in plain[1:] if a.type == "object"), None)
        shell = options is not None and re.search(r"\bshell\s*:\s*(true|['\"])", _text(options))
        if options is not None:
            self.expression(options)
        words = [self.expression(a) for a in plain[:1]]
        line = bool(_WHOLE_LINE.search(name))
        if not line:
            words += [self.expression(a) for a in plain[1:2] if a is not options]
        value = words[0] if line and words else _at(ast.List(elts=words, ctx=ast.Load()), node)
        keywords = [ast.keyword(arg="shell", value=ast.Constant(value=True))] if shell else []
        called = node.child_by_field_name("function")
        func = self.expression(called) if called is not None else _const(None, node)
        call = _at(ast.Call(func=func, args=[value], keywords=keywords), node)
        if not callbacks:
            return call
        held = self._name(self._unique("held"), node)
        self._assign(held, call, node)
        for callback in callbacks:
            self._inline(callback, [held])
        return held

    # -- tools --------------------------------------------------------------- #

    def _words(self, node: Node | None) -> str:
        """The literal text of a name or description, also through a constant."""
        if node is None:
            return ""
        node = _unwrap(node)
        if node.type == "string":
            return _string(node)
        if node.type == "template_string":
            return "".join(_text(c) for c in _named(node) if c.type != "template_substitution")
        if node.type == "binary_expression":
            return self._words(node.child_by_field_name("left")) + self._words(
                node.child_by_field_name("right")
            )
        if node.type == "array":  # ["line one", "line two"].join("\n")
            return "\n".join(self._words(c) for c in _named(node))
        if node.type == "call_expression":
            called = node.child_by_field_name("function")
            return self._words(called.child_by_field_name("object")) if called is not None else ""
        if node.type == "identifier":
            made = self.strings.get(self._variable(_text(node)))
            return _constant_text(made) if made is not None else ""
        return ""

    def _function_in(self, node: Node | None) -> str | None:
        """The handler: a function, the name of one, or one inside a wrapper call."""
        if node is None:
            return None
        node = _unwrap(node)
        if node.type in _FUNCTIONS or node.type == "method_definition":
            made = self._function(node, "")
            self._made[node.id] = made
            return made
        if node.type == "identifier":
            return self._variable(_text(node))
        if node.type == "member_expression":
            return _text(node.child_by_field_name("property")).lstrip("#")
        if node.type == "call_expression":
            called = node.child_by_field_name("function")
            if (
                called is not None and called.type == "member_expression"
                and _text(called.child_by_field_name("property")) == "bind"
            ):
                return self._function_in(called.child_by_field_name("object"))
            for arg in reversed(self._arguments(node)):
                if _unwrap(arg).type in _FUNCTIONS | {"identifier", "call_expression"}:
                    return self._function_in(arg)
        return None

    def _register(self, args: list[Node], node: Node) -> bool:
        """``server.tool(name, description?, schema?, handler)`` and ``registerTool``."""
        if len(args) == 1 and _unwrap(args[0]).type == "object":
            before = len(self.result.tools)
            self._emit(self.expression(args[0]), node)
            return len(self.result.tools) > before
        name = self._words(args[0]) if args else ""
        if len(args) < 2 or not (name or _unwrap(args[0]).type in {"identifier",
                                                                   "member_expression"}):
            return False
        description = ""
        for arg in args[1:-1]:
            arg = _unwrap(arg)
            if arg.type == "object":
                description = description or self._words(_property(arg, "description"))
                self._emit(self.expression(arg), arg)
            else:
                description = description or self._words(arg)
        handler = self._function_in(args[-1])
        if handler is None:
            return False
        self.result.tools.append(Tool(name or _text(args[0]), description, handler))
        return True

    def _dispatch(self, args: list[Node], node: Node) -> bool:
        """``server.setRequestHandler(CallToolRequestSchema, handler)``."""
        if not re.search(r"CallTool|tools/call", _text(args[0])):
            return False
        handler = self._function_in(args[-1])
        if handler is None:
            return False
        self.result.dispatchers.append(handler)
        return True

    def _tool_object(self, node: Node) -> None:
        """``{name, description, execute}``, or a description that is handled elsewhere."""
        name = self._words(_property(node, "name"))
        described = _property(node, "description")
        if not name or described is None:
            return
        description = self._words(described)
        for key in _HANDLERS:
            value = _property(node, key)
            if value is None:
                continue
            handler = self._function_in(value)
            if handler is not None:
                self.result.tools.append(Tool(name, description, handler))
                return
        if any(_property(node, k) is not None for k in ("inputSchema", "parameters", "schema")):
            self.result.listed.append((name, description))


_CONTAINERS = frozenset(
    {"if_statement", "else_clause", "for_statement", "while_statement", "do_statement",
     "try_statement", "finally_clause", "switch_statement", "labeled_statement", "internal_module",
     "module", "with_statement"}
)
_ALIASED = re.compile(
    r"^(fs|fs-extra|child_process|axios|https?|undici|dns|vm)\.\w+$|^process\.env$"
)


def _unwrap(node: Node) -> Node:
    while node.type in _WRAPPERS:
        inner = [c for c in _named(node) if c.type not in _TYPES_ONLY]
        if not inner:
            return node
        # `<T>x` puts the type first, everything else puts the value first.
        node = inner[-1] if node.type == "type_assertion" else inner[0]
    return node


def _join(values: list[ast.expr], at: Node) -> ast.expr:
    """One value that may be any of these."""
    if len(values) == 1:
        return values[0]
    return _at(ast.BoolOp(op=ast.Or(), values=values), at) if values else _const(None, at)


def _constant_text(made: ast.expr) -> str:
    if isinstance(made, ast.Constant):
        return made.value if isinstance(made.value, str) else ""
    if isinstance(made, ast.BinOp):
        return _constant_text(made.left) + _constant_text(made.right)
    if isinstance(made, ast.JoinedStr):
        return "".join(_constant_text(v) for v in made.values if isinstance(v, ast.Constant))
    return ""


def _property(node: Node, name: str) -> Node | None:
    """The value of one property of an object literal, or the method of that name."""
    for item in _named(node):
        if item.type == "pair":
            key = item.child_by_field_name("key")
            if key is not None and (_string(key) if key.type == "string" else _text(key)) == name:
                return item.child_by_field_name("value")
        elif item.type == "method_definition" and _text(item.child_by_field_name("name")) == name:
            return item
    return None


def _pattern_names(node: Node) -> list[str]:
    """Every variable a pattern declares."""
    if node.type in {"identifier", "shorthand_property_identifier_pattern"}:
        return [_text(node)]
    if node.type in {"assignment_pattern", "object_assignment_pattern"}:
        left = node.child_by_field_name("left")
        return _pattern_names(left) if left is not None else []
    if node.type == "pair_pattern":
        value = node.child_by_field_name("value")
        return _pattern_names(value) if value is not None else []
    if node.type in {"object_pattern", "array_pattern", "rest_pattern"}:
        return [n for c in _named(node) for n in _pattern_names(c)]
    return []


def _pattern_pairs(node: Node) -> list[tuple[str, str]]:
    """(property, variable) of a flat object pattern: ``{exec, spawn: run}``."""
    out = []
    for item in _named(node):
        if item.type == "pair_pattern":
            names = _pattern_names(item)
            if names:
                out.append((_text(item.child_by_field_name("key")), names[0]))
        else:
            out += [(n, n) for n in _pattern_names(item)]
    return out
