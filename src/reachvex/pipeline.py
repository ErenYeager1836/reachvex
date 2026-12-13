"""Run every stage for one project and combine the results per advisory."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from .callgraph import CallGraph
from .models import Advisory, Inventory
from .modules import ModuleFinder, Project, discover_project, site_packages_for, top_level_names
from .reach import Reachability, SymbolResult, Verdict
from .symbols import GitFetcher, SymbolDatabase, SymbolSet, derive, guess_top_names


class AdvisorySource(Protocol):
    def query(self, packages: list) -> list[Advisory]: ...  # type: ignore[type-arg]


@dataclass
class Finding:
    advisory: Advisory
    symbols: SymbolSet
    verdict: Verdict
    results: list[SymbolResult] = field(default_factory=list)
    note: str = ""

    @property
    def witness(self) -> SymbolResult | None:
        """The result that decided the verdict (shortest path among the best)."""
        best = [r for r in self.results if r.verdict is self.verdict]
        return min(best, key=lambda r: len(r.path)) if best else None


@dataclass
class ScanResult:
    project: Project
    inventory: Inventory
    findings: list[Finding]
    unpinned: list[str]
    stats: dict[str, float | int]


@dataclass
class Options:
    python: str | None = None
    entries: list[str] = field(default_factory=list)
    include_tests: bool = False
    offline: bool = False
    cache: Path | None = None
    curated: list[Path] = field(default_factory=list)
    site_dirs: list[Path] = field(default_factory=list)  # overrides --python discovery


def scan(
    project_dir: Path,
    inventory: Inventory,
    unpinned: list[str],
    source: AdvisorySource,
    options: Options,
) -> ScanResult:
    started = time.monotonic()
    advisories = source.query(inventory.packages)
    t_osv = time.monotonic()

    project = discover_project(project_dir, include_tests=options.include_tests)
    site_dirs = options.site_dirs or site_packages_for(options.python, project.root)
    tops = top_level_names(site_dirs)

    db = SymbolDatabase(options.curated, options.cache)
    fetcher = GitFetcher(options.cache or Path(".reachvex-cache"))
    symbol_sets: dict[str, SymbolSet] = {}
    for adv in advisories:
        found = db.get(adv)
        if found is None:
            if options.offline:
                found = SymbolSet(
                    adv.id, adv.package, [], "none", "derived", note="offline: symbols not derived"
                )
            else:
                found = derive(adv, tops.get(adv.package) or guess_top_names(adv.package), fetcher)
                db.put(found)
        symbol_sets[adv.id + adv.version] = found
    t_symbols = time.monotonic()

    graph = CallGraph(ModuleFinder([*project.import_roots, *site_dirs]))
    graph.project_modules = set(project.modules)
    roots = graph.module_roots(project.modules) if not options.entries else options.entries
    graph.explore(roots)
    reach = Reachability(graph, roots)
    t_graph = time.monotonic()

    findings = []
    for adv in advisories:
        syms = symbol_sets[adv.id + adv.version]
        findings.append(
            _judge(adv, syms, reach, tops.get(adv.package) or guess_top_names(adv.package))
        )
    stats: dict[str, float | int] = {
        "seconds_osv": round(t_osv - started, 2),
        "seconds_symbols": round(t_symbols - t_osv, 2),
        "seconds_callgraph": round(t_graph - t_symbols, 2),
        "modules_parsed": sum(1 for m in graph.mods.values() if m),
        "functions_analysed": len(graph._analysed),
        "edges": sum(len(v) for v in graph.edges.values()),
    }
    return ScanResult(project, inventory, findings, unpinned, stats)


def _judge(adv: Advisory, syms: SymbolSet, reach: Reachability, tops: set[str]) -> Finding:
    if syms.symbols:
        results = [reach.check(s) for s in syms.symbols]
        verdict = max((r.verdict for r in results), key=lambda v: v.rank)
        return Finding(adv, syms, verdict, results)
    # No function-level data: judge whether the package is used at all.
    results = [reach.check(top) for top in sorted(tops)]
    used = [r for r in results if r.verdict in (Verdict.REACHABLE, Verdict.POSSIBLY_REACHABLE)]
    note = "vulnerable functions unknown; judged at package level"
    if used:
        return Finding(adv, syms, Verdict.POSSIBLY_REACHABLE, used, note)
    if all(r.verdict is Verdict.UNKNOWN for r in results):
        return Finding(adv, syms, Verdict.UNKNOWN, results, "package source not found")
    return Finding(adv, syms, Verdict.NOT_IMPORTED, results, note)
