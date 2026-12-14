"""Stage 4a: a demand-driven call graph over source code, built on ``ast``.

The graph is built while it is explored: starting from the project's own
modules, a function is parsed and resolved only once something reachable
calls or references it, and a dependency module is read only once reachable
code imports it. Large dependency trees therefore cost what the project
actually uses.

Nodes are qualified names:

* ``pkg.mod.func``, ``pkg.mod.Class.method``, ``pkg.mod.outer.inner``
* ``pkg.mod.Class`` for a class (its node leads to its constructors)
* ``pkg.mod.<module>`` for a module's top-level code, which runs on import

Edges are *strong* when the callee was resolved from the code (imports,
classes, ``self``, ``super()``, annotations, simple local type flow), and
*weak* when only the method name is known (``x.read()`` with ``x`` of
unknown type matches every loaded class that defines ``read``). Reachability
over strong edges alone gives ``reachable``; needing a weak edge gives
``possibly_reachable``.
"""

from __future__ import annotations

import ast
import builtins
import re
from collections import defaultdict, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .modules import Module, ModuleFinder

MODULE_BODY = "<module>"

# Decorators that wrap or describe a function without registering it
# anywhere. Any other decorator is assumed to keep a reference to the
# function (routes, CLI commands, signal handlers, fixtures, plugins), so the
# function becomes reachable when its module is imported.
NON_REGISTERING_DECORATORS = {
    "property",
    "staticmethod",
    "classmethod",
    "cached_property",
    "wraps",
    "cache",
    "lru_cache",
    "abstractmethod",
    "overload",
    "override",
    "final",
    "contextmanager",
    "asynccontextmanager",
    "dataclass",
    "total_ordering",
    "setter",
    "getter",
    "deleter",
    "singledispatch",
    "singledispatchmethod",
    "no_type_check",
    "deprecated",
    "runtime_checkable",
    "unique",
}
BUILTIN_NAMES = set(dir(builtins))
_DOTTED = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+")


# --------------------------------------------------------------------------
# Values: what an expression can evaluate to, as far as the analysis knows.


@dataclass(frozen=True)
class ModVal:
    name: str


@dataclass(frozen=True)
class FuncVal:
    qname: str


@dataclass(frozen=True)
class ClassVal:
    qname: str


@dataclass(frozen=True)
class InstVal:
    cls: str


@dataclass(frozen=True)
class SuperVal:
    """``super()`` inside a method of ``cls``: lookups start after ``cls``."""

    cls: str


Value = ModVal | FuncVal | ClassVal | InstVal | SuperVal


@dataclass(frozen=True)
class ImportRef:
    """``from module import name``, resolved when first needed."""

    module: str
    name: str


Binding = ast.expr | Value | ImportRef


# --------------------------------------------------------------------------
# Index entries built per module.


@dataclass
class FuncInfo:
    qname: str
    module: str
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Module
    cls: str | None = None  # owning class, for methods
    parent: str | None = None  # enclosing function, for nested functions

    @property
    def lineno(self) -> int:
        return getattr(self.node, "lineno", 1)


@dataclass
class ClassInfo:
    qname: str
    module: str
    node: ast.ClassDef
    scope: str  # function whose names the class body sees (module body or outer function)
    methods: dict[str, str] = field(default_factory=dict)
    attr_types: dict[str, set[Value]] | None = None
    _mro: list[str] | None = None
    open_bases: bool = False  # some base could not be resolved

    @property
    def has_getattr_hook(self) -> bool:
        return "__getattr__" in self.methods or "__getattribute__" in self.methods


@dataclass
class ModInfo:
    name: str
    path: Path | None
    is_package: bool
    names: dict[str, list[Binding]] = field(default_factory=dict)
    star_imports: list[str] = field(default_factory=list)
    error: str = ""


@dataclass(frozen=True)
class Edge:
    target: str
    kind: str  # "call", "ref", "import", "weak"
    line: int

    @property
    def strong(self) -> bool:
        return self.kind != "weak"


@dataclass(frozen=True)
class DynamicFeature:
    kind: str  # "getattr", "import", "eval", "getattr_hook"
    function: str
    line: int
    detail: str = ""


# --------------------------------------------------------------------------


class CallGraph:
    """Explore and record the call graph reachable from a set of modules."""

    def __init__(self, finder: ModuleFinder) -> None:
        self.finder = finder
        self.mods: dict[str, ModInfo | None] = {}
        self.funcs: dict[str, FuncInfo] = {}
        self.classes: dict[str, ClassInfo] = {}
        self.edges: dict[str, list[Edge]] = defaultdict(list)
        self.dynamic: list[DynamicFeature] = []
        self._methods_by_name: dict[str, set[str]] = defaultdict(set)
        self._pending_weak: dict[str, set[tuple[str, int]]] = defaultdict(set)
        self._analysed: set[str] = set()
        self._queue: deque[str] = deque()
        self._locals_cache: dict[str, dict[str, set[Value]]] = {}
        self.project_modules: set[str] = set()
        # Virtual dispatch: a call x.m() with x of class C also reaches m in
        # every subclass of C, including subclasses loaded later.
        self._pending_virtual: dict[str, set[tuple[str, str, int]]] = defaultdict(set)
        self._new_methods: list[tuple[str, str, str]] = []

    # ---- public API -------------------------------------------------------

    def explore(self, roots: Iterable[str]) -> None:
        """Build the graph from root nodes (function qnames or module names)."""
        for root in roots:
            node = self._root_node(root)
            if node:
                self._queue.append(node)
        while self._queue or self._new_methods:
            self._settle_virtual()
            if not self._queue:
                continue
            node = self._queue.popleft()
            if node not in self._analysed:
                self._analysed.add(node)
                self._analyse(node)

    def module_roots(self, modules: Iterable[str]) -> list[str]:
        """Every function, method and module body of the given modules."""
        roots = []
        for name in modules:
            mod = self.module(name)
            if mod is None:
                continue
            prefix = f"{name}."
            roots.append(f"{name}.{MODULE_BODY}")
            roots += [q for q, f in self.funcs.items() if f.module == name and q.startswith(prefix)]
        return roots

    def module(self, name: str) -> ModInfo | None:
        if name not in self.mods:
            self.mods[name] = None  # guard against cycles while indexing
            found = self.finder.find(name)
            self.mods[name] = self._index_module(found) if found else None
        return self.mods[name]

    def owner_module(self, qname: str) -> str:
        """The module that defines a node."""
        if qname in self.funcs:
            return self.funcs[qname].module
        if qname in self.classes:
            return self.classes[qname].module
        return qname.rpartition(".")[0]

    def package_visibility(self) -> dict[str, set[str]]:
        """For each top-level package, the top-level packages it can see.

        A package sees itself and everything it imports, transitively. Weak
        (name-matched) edges only count when the target's package is visible
        from the caller's: ``flask`` calling ``x.send()`` cannot mean
        ``requests.Session.send`` unless flask's import closure contains
        requests.
        """
        direct: dict[str, set[str]] = defaultdict(set)
        for src, edges in self.edges.items():
            src_top = self.owner_module(src).split(".")[0]
            for edge in edges:
                if edge.kind == "import":
                    direct[src_top].add(self.owner_module(edge.target).split(".")[0])
        project_tops = {m.split(".")[0] for m in self.project_modules}
        visible: dict[str, set[str]] = {}
        for top in list(direct):
            seen = {top}
            stack = [top]
            while stack:
                for nxt in direct.get(stack.pop(), ()):
                    if nxt not in seen:
                        seen.add(nxt)
                        stack.append(nxt)
            visible[top] = seen
        for top in project_tops:
            visible.setdefault(top, {top})
        return visible

    def location(self, qname: str) -> tuple[Path | None, int]:
        info = self.funcs.get(qname)
        if info is not None:
            mod = self.mods.get(info.module)
            return (mod.path if mod else None), info.lineno
        cls = self.classes.get(qname)
        if cls is not None:
            mod = self.mods.get(cls.module)
            return (mod.path if mod else None), cls.node.lineno
        return None, 0

    # ---- indexing ---------------------------------------------------------

    def _root_node(self, root: str) -> str | None:
        if root in self.funcs or root in self.classes:
            return root
        if root.endswith(f".{MODULE_BODY}"):
            return root if self.module(root[: -len(MODULE_BODY) - 1]) else None
        if self.module(root):
            return f"{root}.{MODULE_BODY}"
        return None

    def _index_module(self, found: Module) -> ModInfo:
        info = ModInfo(found.name, found.path, found.is_package, error=found.error)
        body_q = f"{found.name}.{MODULE_BODY}"
        tree = found.tree or ast.Module(body=[], type_ignores=[])
        self.funcs[body_q] = FuncInfo(body_q, found.name, tree)
        self._index_scope(tree.body, found.name, found.name, body_q, None, info.names, info)
        return info

    def _index_scope(
        self,
        body: list[ast.stmt],
        module: str,
        prefix: str,
        scope_func: str,
        cls: ClassInfo | None,
        names: dict[str, list[Binding]] | None,
        mod: ModInfo | None,
    ) -> None:
        """Record the functions and classes defined in a block of statements.

        ``names`` collects module-level bindings (module scope only).
        """
        for stmt in _flatten(body):
            if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
                qname = f"{prefix}.{stmt.name}"
                self.funcs[qname] = FuncInfo(
                    qname,
                    module,
                    stmt,
                    cls=cls.qname if cls else None,
                    parent=None
                    if cls
                    else (scope_func if not scope_func.endswith(MODULE_BODY) else None),
                )
                if cls is not None:
                    cls.methods.setdefault(stmt.name, qname)
                    self._add_method_name(stmt.name, qname)
                if names is not None:
                    names.setdefault(stmt.name, []).append(FuncVal(qname))
                self._index_scope(stmt.body, module, qname, qname, None, None, None)
            elif isinstance(stmt, ast.ClassDef):
                qname = f"{prefix}.{stmt.name}"
                info = ClassInfo(qname, module, stmt, scope=scope_func)
                self.classes[qname] = info
                if names is not None:
                    names.setdefault(stmt.name, []).append(ClassVal(qname))
                self._index_scope(stmt.body, module, qname, scope_func, info, None, None)
            elif names is not None and mod is not None:
                self._index_binding(stmt, mod, names)

    def _index_binding(self, stmt: ast.stmt, mod: ModInfo, names: dict[str, list[Binding]]) -> None:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.asname:
                    names.setdefault(alias.asname, []).append(ModVal(alias.name))
                else:
                    top = alias.name.split(".")[0]
                    names.setdefault(top, []).append(ModVal(top))
        elif isinstance(stmt, ast.ImportFrom):
            base = _resolve_relative(mod.name, mod.is_package, stmt.module, stmt.level)
            if base is None:
                return
            for alias in stmt.names:
                if alias.name == "*":
                    mod.star_imports.append(base)
                else:
                    names.setdefault(alias.asname or alias.name, []).append(
                        ImportRef(base, alias.name)
                    )
        elif isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    names.setdefault(target.id, []).append(stmt.value)
        elif (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.value is not None
        ):
            names.setdefault(stmt.target.id, []).append(stmt.value)

    def _add_method_name(self, name: str, qname: str) -> None:
        self._methods_by_name[name].add(qname)
        self._new_methods.append((qname.rpartition(".")[0], name, qname))
        for caller, line in self._pending_weak.get(name, ()):
            self._add_edge(caller, Edge(qname, "weak", line))

    # ---- resolution -------------------------------------------------------

    def module_attr(self, module: str, attr: str, _seen: set[str] | None = None) -> set[Value]:
        """What ``module.attr`` evaluates to (follows re-exports and submodules)."""
        seen = _seen if _seen is not None else set()
        key = f"{module}:{attr}"
        if key in seen:
            return set()
        seen.add(key)
        mod = self.module(module)
        if mod is None:
            return set()
        values: set[Value] = set()
        for binding in mod.names.get(attr, []):
            values |= self._binding_values(mod, binding, seen)
        if not values:
            for star in mod.star_imports:
                values |= self.module_attr(star, attr, seen)
        if not values and self.module(f"{module}.{attr}") is not None:
            values.add(ModVal(f"{module}.{attr}"))
        return values

    def _binding_values(self, mod: ModInfo, binding: Binding, seen: set[str]) -> set[Value]:
        if isinstance(binding, ModVal | FuncVal | ClassVal | InstVal | SuperVal):
            return {binding}
        if isinstance(binding, ImportRef):
            return self.module_attr(binding.module, binding.name, seen)
        if isinstance(binding, ast.expr):
            ctx = _Ctx(self, f"{mod.name}.{MODULE_BODY}", seen=seen)
            return ctx.eval(binding)
        return set()

    def mro(self, cls_q: str) -> list[str]:
        cls = self.classes.get(cls_q)
        if cls is None:
            return []
        if cls._mro is None:
            cls._mro = [cls_q]  # provisional, breaks inheritance cycles
            ctx = _Ctx(self, cls.scope)
            order = [cls_q]
            for base in cls.node.bases:
                base_vals = [v for v in ctx.eval(base) if isinstance(v, ClassVal)]
                if not base_vals and not _is_object(base):
                    cls.open_bases = True
                for val in base_vals:
                    for anc in self.mro(val.qname):
                        if anc not in order:
                            order.append(anc)
                    if self.classes.get(val.qname) and self.classes[val.qname].open_bases:
                        cls.open_bases = True
            cls._mro = order
        return cls._mro

    def lookup(self, cls_q: str, attr: str, after: str | None = None) -> str | None:
        """Find a method on a class through its MRO (optionally after one class)."""
        chain = self.mro(cls_q)
        if after is not None and after in chain:
            chain = chain[chain.index(after) + 1 :]
        for anc in chain:
            info = self.classes.get(anc)
            if info and attr in info.methods:
                return info.methods[attr]
        return None

    def class_attr_types(self, cls_q: str) -> dict[str, set[Value]]:
        """Types of ``self.x`` attributes, from ``self.x = Cls(...)`` and annotations."""
        info = self.classes.get(cls_q)
        if info is None:
            return {}
        if info.attr_types is None:
            info.attr_types = {}
            body_ctx = _Ctx(self, info.scope)
            for stmt in info.node.body:
                if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    info.attr_types.setdefault(stmt.target.id, set()).update(
                        _instances(body_ctx.eval(stmt.annotation))
                    )
            for method_q in info.methods.values():
                fn = self.funcs[method_q]
                ctx = _Ctx(self, method_q)
                for node in ast.walk(fn.node):
                    target, value = _self_assignment(node)
                    if target is None:
                        continue
                    vals = ctx.eval(value) if value is not None else set()
                    if isinstance(node, ast.AnnAssign):
                        vals |= _instances(ctx.eval(node.annotation))
                    info.attr_types.setdefault(target, set()).update(vals)
        return info.attr_types

    # ---- analysis ---------------------------------------------------------

    def _analyse(self, node: str) -> None:
        if node in self.classes:
            for ctor in ("__new__", "__init__", "__post_init__"):
                target = self.lookup(node, ctor)
                if target:
                    self._add_edge(node, Edge(target, "call", self.classes[node].node.lineno))
            return
        info = self.funcs.get(node)
        if info is None:
            return
        if info.node.__class__ is ast.Module:
            mod = info.module
            parent = mod.rpartition(".")[0]
            if parent and self.module(parent):
                self._add_edge(node, Edge(f"{parent}.{MODULE_BODY}", "import", 1))
        _Walker(self, info).run()

    def _local_types(self, info: FuncInfo) -> dict[str, set[Value]]:
        return _compute_local_types(self, info)

    def _add_edge(self, src: str, edge: Edge) -> None:
        if edge not in self.edges[src]:
            self.edges[src].append(edge)
        if src in self._analysed and edge.target not in self._analysed:
            self._queue.append(edge.target)

    def _virtual_call(self, src: str, cls_q: str, method: str, line: int) -> None:
        """Edges from ``x.method()`` (x of class ``cls_q``) to overrides in subclasses."""
        key = (src, cls_q, line)
        if key in self._pending_virtual[method]:
            return
        self._pending_virtual[method].add(key)
        for target in sorted(self._methods_by_name.get(method, ())):
            owner = target.rpartition(".")[0]
            if owner != cls_q and owner in self.classes and cls_q in self.mro(owner):
                self._add_edge(src, Edge(target, "virtual", line))

    def _settle_virtual(self) -> None:
        """Connect methods of newly indexed classes to pending virtual calls."""
        while self._new_methods:
            owner, name, qname = self._new_methods.pop()
            pending = self._pending_virtual.get(name)
            if not pending or owner not in self.classes:
                continue
            ancestors = set(self.mro(owner)[1:])
            for src, cls_q, line in list(pending):
                if cls_q in ancestors:
                    self._add_edge(src, Edge(qname, "virtual", line))

    def _weak_call(self, src: str, method: str, line: int) -> None:
        self._pending_weak[method].add((src, line))
        for target in sorted(self._methods_by_name.get(method, ())):
            self._add_edge(src, Edge(target, "weak", line))

    def _import_module(self, src: str, name: str, line: int) -> None:
        """Importing ``a.b.c`` runs a, a.b and a.b.c."""
        parts = name.split(".")
        for i in range(1, len(parts) + 1):
            sub = ".".join(parts[:i])
            if self.module(sub) is not None:
                self._add_edge(src, Edge(f"{sub}.{MODULE_BODY}", "import", line))


# --------------------------------------------------------------------------


class _Ctx:
    """Name resolution inside one function (or module body)."""

    def __init__(self, graph: CallGraph, func: str, seen: set[str] | None = None) -> None:
        self.g = graph
        self.func = graph.funcs.get(func)
        self.seen = seen if seen is not None else set()
        self.depth = 0

    @property
    def module(self) -> str:
        return self.func.module if self.func else ""

    def _scopes(self) -> Iterator[FuncInfo]:
        info = self.func
        while info is not None:
            yield info
            info = self.g.funcs.get(info.parent) if info.parent else None

    def lookup_name(self, name: str) -> set[Value]:
        for scope in self._scopes():
            if scope.node.__class__ is ast.Module:
                break
            local = self.g._local_types(scope).get(name)
            if local is not None:
                return local
        if self.module:
            return self.g.module_attr(self.module, name, self.seen)
        return set()

    def eval(self, expr: ast.expr) -> set[Value]:
        self.depth += 1
        try:
            if self.depth > 25:
                return set()
            return self._eval(expr)
        finally:
            self.depth -= 1

    def _eval(self, expr: ast.expr) -> set[Value]:
        if isinstance(expr, ast.Name):
            return self.lookup_name(expr.id)
        if isinstance(expr, ast.Attribute):
            return self.attribute(self.eval(expr.value), expr.attr)
        if isinstance(expr, ast.Call):
            if _is_name(expr.func, "super"):
                return {SuperVal(self.func.cls)} if self.func and self.func.cls else set()
            if (
                _is_name(expr.func, "getattr")
                and len(expr.args) >= 2
                and isinstance(expr.args[1], ast.Constant)
                and isinstance(expr.args[1].value, str)
            ):
                return self.attribute(self.eval(expr.args[0]), expr.args[1].value)
            result: set[Value] = set()
            for callee in self.eval(expr.func):
                result |= self.call_result(callee)
            return result
        if isinstance(expr, ast.Subscript):
            # Optional[X], list[X] annotations: take the inner type.
            return self.eval(expr.slice) if _looks_like_type(expr.value) else set()
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
            return self.eval(expr.left) | self.eval(expr.right)  # X | None
        if isinstance(expr, ast.Tuple):
            return set().union(*(self.eval(e) for e in expr.elts)) if expr.elts else set()
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return self._string_annotation(expr.value)
        if isinstance(expr, ast.IfExp):
            return self.eval(expr.body) | self.eval(expr.orelse)
        if isinstance(expr, ast.BoolOp):
            return set().union(*(self.eval(v) for v in expr.values))
        if isinstance(expr, ast.NamedExpr):
            return self.eval(expr.value)
        if isinstance(expr, ast.Await):
            return self.eval(expr.value)
        return set()

    def _string_annotation(self, text: str) -> set[Value]:
        try:
            parsed = ast.parse(text, mode="eval").body
        except SyntaxError:
            return set()
        return self.eval(parsed) if isinstance(parsed, ast.Name | ast.Attribute) else set()

    def attribute(self, bases: set[Value], attr: str) -> set[Value]:
        out: set[Value] = set()
        for base in bases:
            if isinstance(base, ModVal):
                out |= self.g.module_attr(base.name, attr, self.seen)
            elif isinstance(base, ClassVal):
                method = self.g.lookup(base.qname, attr)
                if method:
                    out.add(FuncVal(method))
                else:
                    out |= self._nested_class(base.qname, attr)
            elif isinstance(base, SuperVal):
                method = self.g.lookup(base.cls, attr, after=base.cls)
                if method:
                    out.add(FuncVal(method))
            elif isinstance(base, InstVal):
                method = self.g.lookup(base.cls, attr)
                if method:
                    out.add(FuncVal(method))
                else:
                    for anc in self.g.mro(base.cls):
                        out |= self.g.class_attr_types(anc).get(attr, set())
        return out

    def _nested_class(self, cls_q: str, attr: str) -> set[Value]:
        nested = f"{cls_q}.{attr}"
        return {ClassVal(nested)} if nested in self.g.classes else set()

    def call_result(self, callee: Value) -> set[Value]:
        if isinstance(callee, ClassVal):
            return {InstVal(callee.qname)}
        if isinstance(callee, FuncVal):
            fn = self.g.funcs.get(callee.qname)
            node = fn.node if fn else None
            if (
                isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
                and node.returns
                and callee.qname not in self.seen
            ):
                self.seen.add(callee.qname)
                try:
                    return _instances(_Ctx(self.g, callee.qname, self.seen).eval(node.returns))
                finally:
                    self.seen.discard(callee.qname)
        return set()


def _compute_local_types(self: CallGraph, info: FuncInfo) -> dict[str, set[Value]]:
    """Flow-insensitive types of a function's local names."""
    cached = self._locals_cache.get(info.qname)
    if cached is not None:
        return cached
    types: dict[str, set[Value]] = {}
    self._locals_cache[info.qname] = types  # recursion guard
    node = info.node
    if isinstance(node, ast.Module):
        return types
    ctx = _Ctx(self, info.qname)
    args = node.args
    params = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    if args.vararg:
        params.append(args.vararg)
    if args.kwarg:
        params.append(args.kwarg)
    decorators = {_decorator_name(d) for d in node.decorator_list}
    for i, param in enumerate(params):
        vals: set[Value] = set()
        if (
            i == 0
            and info.cls
            and "staticmethod" not in decorators
            and param in args.args + args.posonlyargs
        ):
            vals = {ClassVal(info.cls)} if "classmethod" in decorators else {InstVal(info.cls)}
        elif param.annotation is not None:
            vals = _instances(ctx.eval(param.annotation))
        types[param.arg] = vals
    # Local definitions shadow module names.
    for stmt in _flatten(node.body):
        if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
            types.setdefault(stmt.name, set()).add(FuncVal(f"{info.qname}.{stmt.name}"))
        elif isinstance(stmt, ast.ClassDef):
            types.setdefault(stmt.name, set()).add(ClassVal(f"{info.qname}.{stmt.name}"))
    assigned: list[tuple[str, ast.expr | None, ast.AST]] = []
    for sub in _walk_body(node.body):
        if isinstance(sub, ast.Assign):
            for target in sub.targets:
                for name in _target_names(target):
                    assigned.append(
                        (name, sub.value if isinstance(target, ast.Name) else None, sub)
                    )
        elif isinstance(sub, ast.AnnAssign) and isinstance(sub.target, ast.Name):
            assigned.append((sub.target.id, sub.value, sub))
        elif isinstance(sub, ast.withitem) and sub.optional_vars is not None:
            for name in _target_names(sub.optional_vars):
                expr = sub.context_expr if isinstance(sub.optional_vars, ast.Name) else None
                assigned.append((name, expr, sub))
        elif isinstance(sub, ast.Import):
            for alias in sub.names:
                local = alias.asname or alias.name.split(".")[0]
                imported = alias.name if alias.asname else alias.name.split(".")[0]
                types.setdefault(local, set()).add(ModVal(imported))
        elif isinstance(sub, ast.ImportFrom):
            mod = self.mods.get(info.module)
            base = _resolve_relative(
                info.module, bool(mod and mod.is_package), sub.module, sub.level
            )
            for alias in sub.names:
                if base and alias.name != "*":
                    types.setdefault(alias.asname or alias.name, set()).update(
                        self.module_attr(base, alias.name)
                    )
        elif isinstance(sub, ast.For | ast.AsyncFor | ast.comprehension):
            for name in _target_names(sub.target):
                assigned.append((name, None, sub))
        elif isinstance(sub, ast.ExceptHandler) and sub.name:
            assigned.append((sub.name, None, sub))
    for _ in range(2):  # two rounds let x = A(); y = x.make() settle
        for name, value, origin in assigned:
            vals = types.setdefault(name, set())
            if value is not None:
                vals |= ctx.eval(value)
            if isinstance(origin, ast.AnnAssign):
                vals |= _instances(ctx.eval(origin.annotation))
    return types


class _Walker:
    """Collect the edges and dynamic features of one function body."""

    def __init__(self, graph: CallGraph, info: FuncInfo) -> None:
        self.g = graph
        self.info = info
        self.ctx = _Ctx(graph, info.qname)
        self.src = info.qname

    def run(self) -> None:
        node = self.info.node
        if isinstance(node, ast.Module):
            body: list[ast.stmt] = node.body
        else:
            body = node.body
        for sub in _walk_body(body, into_class_bodies=True):
            self._visit(sub)
        # Defaults and decorators run in the enclosing scope, but a function
        # is only analysed once reached, so treat them as part of its body.
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            for default in [*node.args.defaults, *node.args.kw_defaults]:
                if default is not None:
                    for sub in ast.walk(default):
                        self._visit(sub)

    def _visit(self, node: ast.AST) -> None:
        line = getattr(node, "lineno", 0)
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and self.info.module in self.g.project_modules
        ):
            self._config_string(node.value, line)
        elif isinstance(node, ast.Call):
            self._call(node, line)
        elif isinstance(node, ast.Name | ast.Attribute) and isinstance(node.ctx, ast.Load):
            self._reference(node, line)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                self.g._import_module(self.src, alias.name, line)
        elif isinstance(node, ast.ImportFrom):
            mod = self.g.mods.get(self.info.module)
            base = _resolve_relative(
                self.info.module, bool(mod and mod.is_package), node.module, node.level
            )
            if base:
                self.g._import_module(self.src, base, line)
                for alias in node.names:
                    sub = f"{base}.{alias.name}"
                    # Importing a name does not call it; only submodules run.
                    if alias.name != "*" and self.g.module(sub) is not None:
                        self.g._import_module(self.src, sub, line)
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            self._definition(node, line)

    def _definition(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef, line: int
    ) -> None:
        prefix = self.src[: -len(MODULE_BODY) - 1] if self.src.endswith(MODULE_BODY) else self.src
        qname = self._qualified_child(prefix, node.name)
        for deco in node.decorator_list:
            if _decorator_name(deco) not in NON_REGISTERING_DECORATORS and qname:
                self.g._add_edge(self.src, Edge(qname, "ref", line))
        if isinstance(node, ast.ClassDef) and qname:
            # A class body's methods with registering decorators are reachable too.
            for stmt in node.body:
                if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
                    names = {_decorator_name(d) for d in stmt.decorator_list}
                    if names - NON_REGISTERING_DECORATORS:
                        self.g._add_edge(self.src, Edge(f"{qname}.{stmt.name}", "ref", stmt.lineno))

    def _config_string(self, text: str, line: int) -> None:
        """Dotted paths in project strings name code loaded by configuration.

        Django settings, Celery task routes, logging handlers and plugin
        lists name modules and classes as strings that a library imports
        later. A string in the project's own code that names an existing
        module, class or function becomes an edge.
        """
        if not _DOTTED.fullmatch(text) or len(text) > 200:
            return
        if self.g.module(text) is not None:
            self.g._import_module(self.src, text, line)
            return
        base, _, attr = text.rpartition(".")
        if self.g.finder.find(base.split(".")[0]) is None:
            return
        for val in self.g.module_attr(base, attr):
            self._edge_to(val, "ref", line)

    def _qualified_child(self, prefix: str, name: str) -> str | None:
        for candidate in (f"{prefix}.{name}",):
            if candidate in self.g.funcs or candidate in self.g.classes:
                return candidate
        # Classes nested in classes are indexed under the class name.
        for cls in self.g.classes.values():
            if cls.scope == self.src and cls.qname.endswith(f".{name}"):
                return cls.qname
        return None

    def _call(self, call: ast.Call, line: int) -> None:
        func = call.func
        self._dynamic(call, line)
        if _is_name(func, "super"):
            return
        targets = self.ctx.eval(func)
        if not targets and isinstance(func, ast.Attribute):
            receiver = self.ctx.eval(func.value)
            if any(isinstance(r, ModVal) for r in receiver):
                return  # attribute missing on a module: nothing to guess
            if not receiver or self._open_receiver(receiver):
                self.g._weak_call(self.src, func.attr, line)
            return
        if not targets and _is_name(func, "getattr"):
            return
        for target in targets:
            self._edge_to(target, "call", line)
        if isinstance(func, ast.Attribute):
            for recv in self.ctx.eval(func.value):
                if isinstance(recv, InstVal):
                    self.g._virtual_call(self.src, recv.cls, func.attr, line)

    def _open_receiver(self, receiver: set[Value]) -> bool:
        for val in receiver:
            cls = (
                val.cls
                if isinstance(val, InstVal)
                else val.qname
                if isinstance(val, ClassVal)
                else None
            )
            if cls is None:
                continue
            self.g.mro(cls)
            info = self.g.classes.get(cls)
            if info is None or info.open_bases or info.has_getattr_hook:
                return True
        return False

    def _reference(self, node: ast.Name | ast.Attribute, line: int) -> None:
        for val in self.ctx.eval(node):
            if isinstance(val, FuncVal):
                self.g._add_edge(self.src, Edge(val.qname, "ref", line))
            elif isinstance(val, ModVal):
                self.g._import_module(self.src, val.name, line)

    def _edge_to(self, val: Value, kind: str, line: int) -> None:
        if isinstance(val, (FuncVal, ClassVal)):
            self.g._add_edge(self.src, Edge(val.qname, kind, line))
        elif isinstance(val, ModVal):
            self.g._import_module(self.src, val.name, line)
        elif isinstance(val, InstVal):
            call = self.g.lookup(val.cls, "__call__")
            if call:
                self.g._add_edge(self.src, Edge(call, kind, line))

    def _dynamic(self, call: ast.Call, line: int) -> None:
        func = call.func
        name = (
            func.id
            if isinstance(func, ast.Name)
            else func.attr
            if isinstance(func, ast.Attribute)
            else ""
        )
        first = call.args[0] if call.args else None
        if name == "getattr" and len(call.args) >= 2:
            if not (isinstance(call.args[1], ast.Constant) and isinstance(call.args[1].value, str)):
                # Only dispatch on a known class or module (getattr(self, "visit_" + kind))
                # can reach code; getattr on data objects reads attributes.
                for val in self.ctx.eval(call.args[0]):
                    if isinstance(val, InstVal | SuperVal):
                        detail = f"class:{val.cls}"
                    elif isinstance(val, ClassVal):
                        detail = f"class:{val.qname}"
                    elif isinstance(val, ModVal):
                        detail = f"module:{val.name}"
                    else:
                        continue
                    self.g.dynamic.append(DynamicFeature("getattr", self.src, line, detail))
        elif name in ("import_module", "__import__") and first is not None:
            literal = _literal_prefix(first)
            if literal is not None and isinstance(first, ast.Constant):
                self.g._import_module(self.src, literal, line)
                for val in self.g.module_attr(
                    literal.rpartition(".")[0] or literal, literal.rpartition(".")[2]
                ):
                    self._edge_to(val, "import", line)
            else:
                self.g.dynamic.append(DynamicFeature("import", self.src, line, literal or ""))
        elif name in ("eval", "exec") and isinstance(func, ast.Name):
            self.g.dynamic.append(DynamicFeature("eval", self.src, line))


# --------------------------------------------------------------------------
# Helpers


def _flatten(body: list[ast.stmt]) -> Iterator[ast.stmt]:
    """Statements of a block, looking inside if/try/with but not into defs."""
    for stmt in body:
        yield stmt
        if isinstance(stmt, ast.If | ast.For | ast.AsyncFor | ast.While):
            yield from _flatten(stmt.body)
            yield from _flatten(stmt.orelse)
        elif isinstance(stmt, ast.Try | ast.TryStar):
            yield from _flatten(stmt.body)
            for handler in stmt.handlers:
                yield from _flatten(handler.body)
            yield from _flatten(stmt.orelse)
            yield from _flatten(stmt.finalbody)
        elif isinstance(stmt, ast.With | ast.AsyncWith):
            yield from _flatten(stmt.body)
        elif isinstance(stmt, ast.Match):
            for case in stmt.cases:
                yield from _flatten(case.body)


def _walk_body(body: list[ast.stmt], into_class_bodies: bool = False) -> Iterator[ast.AST]:
    """Every node of a body, not descending into nested function bodies.

    Nested ``def`` and ``class`` statements are yielded themselves; their
    decorators, bases and default values are walked (they run here). Class
    bodies are walked when ``into_class_bodies`` is set, since they run when
    the enclosing code runs.
    """
    stack: list[ast.AST] = list(reversed(body))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            stack.extend(reversed(node.decorator_list))
            stack.extend(d for d in node.args.defaults)
            stack.extend(d for d in node.args.kw_defaults if d is not None)
            continue
        if isinstance(node, ast.ClassDef):
            stack.extend(reversed(node.decorator_list))
            stack.extend(reversed(node.bases))
            stack.extend(reversed(node.keywords))
            if into_class_bodies:
                for stmt in reversed(node.body):
                    if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
                        # Methods run when called, not when the class is defined.
                        stack.extend(reversed(stmt.decorator_list))
                        stack.extend(stmt.args.defaults)
                        stack.extend(d for d in stmt.args.kw_defaults if d is not None)
                    else:
                        stack.append(stmt)
            continue
        if isinstance(node, ast.Lambda):
            stack.append(node.body)
            continue
        stack.extend(reversed(list(ast.iter_child_nodes(node))))


def _resolve_relative(module: str, is_package: bool, target: str | None, level: int) -> str | None:
    if level == 0:
        return target
    parts = module.split(".")
    if not is_package:
        parts = parts[:-1]
    if level > 1:
        if level - 1 > len(parts):
            return None
        parts = parts[: len(parts) - (level - 1)]
    base = ".".join(parts)
    if target:
        return f"{base}.{target}" if base else target
    return base or None


def _target_names(target: ast.expr) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, ast.Tuple | ast.List):
        return [n for elt in target.elts for n in _target_names(elt)]
    if isinstance(target, ast.Starred):
        return _target_names(target.value)
    return []


def _self_assignment(node: ast.AST) -> tuple[str | None, ast.expr | None]:
    targets: list[ast.expr] = []
    value: ast.expr | None = None
    if isinstance(node, ast.Assign):
        targets, value = node.targets, node.value
    elif isinstance(node, ast.AnnAssign):
        targets, value = [node.target], node.value
    for target in targets:
        if isinstance(target, ast.Attribute) and _is_name(target.value, "self"):
            return target.attr, value
    return None, None


def _instances(values: set[Value]) -> set[Value]:
    return {InstVal(v.qname) for v in values if isinstance(v, ClassVal)}


def _is_name(expr: ast.expr, name: str) -> bool:
    return isinstance(expr, ast.Name) and expr.id == name


def _is_object(expr: ast.expr) -> bool:
    return (
        _is_name(expr, "object")
        or (
            isinstance(expr, ast.Attribute)
            and expr.attr
            in (
                "Generic",
                "Protocol",
                "ABC",
                "NamedTuple",
                "TypedDict",
                "Enum",
                "IntEnum",
                "Exception",
            )
        )
        or (isinstance(expr, ast.Name) and expr.id in BUILTIN_NAMES)
        or isinstance(expr, ast.Subscript)
    )


def _looks_like_type(expr: ast.expr) -> bool:
    name = (
        expr.attr
        if isinstance(expr, ast.Attribute)
        else expr.id
        if isinstance(expr, ast.Name)
        else ""
    )
    return name in {"Optional", "Union", "Annotated", "Type", "type", "Final", "ClassVar"}


def _decorator_name(deco: ast.expr) -> str:
    if isinstance(deco, ast.Call):
        deco = deco.func
    if isinstance(deco, ast.Attribute):
        return deco.attr
    if isinstance(deco, ast.Name):
        return deco.id
    return ""


def _literal_prefix(expr: ast.expr) -> str | None:
    """The constant start of a string expression, if any."""
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    if isinstance(expr, ast.JoinedStr) and expr.values:
        first = expr.values[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            return first.value
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _literal_prefix(expr.left)
    return None
