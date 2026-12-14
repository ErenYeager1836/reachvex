"""Stage 4b: turn the call graph into one verdict per vulnerable symbol.

Verdicts, from most to least certain that the code runs:

``reachable``
    a path from an entry point to the symbol using only strong edges.
``possibly_reachable``
    a path exists only through weak (name-matched) edges, or a dynamic
    feature could reach the symbol's module and the analysis can't rule it
    out.
``unreachable``
    the symbol's module is loaded by reachable code, but no path reaches the
    symbol, even through weak edges.
``not_imported``
    no reachable code imports the symbol's module.
``unknown``
    the package's source was not found, so nothing could be analysed.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from .callgraph import MODULE_BODY, CallGraph, DynamicFeature, Edge


class Verdict(StrEnum):
    REACHABLE = "reachable"
    POSSIBLY_REACHABLE = "possibly_reachable"
    UNREACHABLE = "unreachable"
    NOT_IMPORTED = "not_imported"
    UNKNOWN = "unknown"

    @property
    def rank(self) -> int:
        """Higher means more likely to run; used to combine several symbols."""
        return {
            Verdict.REACHABLE: 4,
            Verdict.POSSIBLY_REACHABLE: 3,
            Verdict.UNKNOWN: 2,
            Verdict.UNREACHABLE: 1,
            Verdict.NOT_IMPORTED: 0,
        }[self]


@dataclass(frozen=True)
class Step:
    """One hop of a witness path: ``node`` is entered from the previous step."""

    node: str
    file: Path | None
    line: int  # definition line of node
    call_line: int  # line in the previous node that calls or imports this one
    kind: str  # edge kind used to get here ("" for the entry point)


@dataclass
class SymbolResult:
    symbol: str
    verdict: Verdict
    path: list[Step] = field(default_factory=list)
    blockers: list[DynamicFeature] = field(default_factory=list)
    note: str = ""


class Reachability:
    def __init__(self, graph: CallGraph, roots: list[str]) -> None:
        self.graph = graph
        self.roots = roots
        self.visible = graph.package_visibility()
        self.strong = self._bfs(strong_only=True)
        self.any = self._bfs(strong_only=False)

    def _bfs(self, strong_only: bool) -> dict[str, tuple[str, Edge] | None]:
        parents: dict[str, tuple[str, Edge] | None] = {}
        queue: deque[str] = deque()
        for root in self.roots:
            if root not in parents:
                parents[root] = None
                queue.append(root)
        while queue:
            node = queue.popleft()
            for edge in self.graph.edges.get(node, ()):
                if not edge.strong and (strong_only or not self._weak_allowed(node, edge)):
                    continue
                if edge.target not in parents:
                    parents[edge.target] = (node, edge)
                    queue.append(edge.target)
        return parents

    def _weak_allowed(self, src: str, edge: Edge) -> bool:
        src_top = self.graph.owner_module(src).split(".")[0]
        dst_top = self.graph.owner_module(edge.target).split(".")[0]
        return dst_top in self.visible.get(src_top, {src_top})

    def _path(self, parents: dict[str, tuple[str, Edge] | None], node: str) -> list[Step]:
        steps: list[Step] = []
        current: str | None = node
        while current is not None:
            link = parents[current]
            file, line = self.graph.location(current)
            steps.append(
                Step(current, file, line, link[1].line if link else 0, link[1].kind if link else "")
            )
            current = link[0] if link else None
        return list(reversed(steps))

    def _nodes_for(self, symbol: str) -> list[str]:
        """Graph nodes that stand for a symbol (a function, class or module)."""
        g = self.graph
        if symbol in g.funcs:
            return [symbol]
        if symbol in g.classes:
            prefix = f"{symbol}."
            return [symbol, *sorted(q for q in g.funcs if q.startswith(prefix))]
        body = f"{symbol}.{MODULE_BODY}"
        if body in g.funcs:
            return [body]
        return []

    def _module_of(self, symbol: str) -> str | None:
        parts = symbol.split(".")
        for i in range(len(parts), 0, -1):
            name = ".".join(parts[:i])
            if self.graph.module(name) is not None:
                return name
        return None

    def check(self, symbol: str) -> SymbolResult:
        module = self._module_of(symbol)
        if module is None:
            return SymbolResult(
                symbol, Verdict.UNKNOWN, note="module not found in the project or its environment"
            )
        nodes = self._nodes_for(symbol)
        if not nodes:
            # The symbol name does not exist in this version: fall back to its module.
            nodes = [f"{module}.{MODULE_BODY}"]
            note = f"{symbol} not found in installed source; judged at module level"
        else:
            note = ""
        for parents, verdict in (
            (self.strong, Verdict.REACHABLE),
            (self.any, Verdict.POSSIBLY_REACHABLE),
        ):
            hits = [n for n in nodes if n in parents]
            if hits:
                best = min(hits, key=lambda n: len(self._path(parents, n)))
                return SymbolResult(symbol, verdict, self._path(parents, best), note=note)
        blockers = self._blockers(module, symbol)
        imported = f"{module}.{MODULE_BODY}" in self.any
        if blockers:
            return SymbolResult(
                symbol,
                Verdict.POSSIBLY_REACHABLE,
                blockers=blockers,
                note=note or "a dynamic feature could reach this code",
            )
        return SymbolResult(
            symbol, Verdict.UNREACHABLE if imported else Verdict.NOT_IMPORTED, note=note
        )

    def _dispatch_could_reach(self, detail: str, symbol: str) -> bool:
        kind, _, target = detail.partition(":")
        if kind == "module":
            return symbol.rpartition(".")[0] == target
        owner = symbol.rpartition(".")[0]
        return owner in self.graph.classes and target in self.graph.mro(owner)

    def _blockers(self, module: str, symbol: str) -> list[DynamicFeature]:
        """Dynamic features in reachable code that could reach ``module``.

        * A dynamic import in the project's own code, or in the vulnerable
          package itself, whose constant prefix could name ``module``.
          Dynamic imports inside other libraries load what configuration
          names, and configuration strings in the project are already
          followed as edges.
        * A computed ``getattr`` inside the vulnerable package, which could
          dispatch to any of its functions.
        """
        top = module.split(".")[0]
        found = []
        for feat in self.graph.dynamic:
            if feat.function not in self.any:
                continue
            owner = (
                self.graph.funcs[feat.function].module if feat.function in self.graph.funcs else ""
            )
            in_project = owner in self.graph.project_modules
            in_package = owner.split(".")[0] == top
            if feat.kind == "import":
                could_name = module.startswith(feat.detail) or feat.detail.startswith(module)
                # Generic import helpers inside libraries (``import_string(path)``)
                # load what configuration names, and the project's configuration
                # strings are already edges; only a package-specific prefix counts.
                if (in_project or (in_package and feat.detail)) and could_name:
                    found.append(feat)
            elif feat.kind == "getattr" and self._dispatch_could_reach(feat.detail, symbol):
                found.append(feat)
        return found
