"""Find and parse Python modules without importing them.

A :class:`ModuleFinder` maps dotted module names to source files over an
ordered list of search roots (the project first, then site-packages), the way
the import system does for plain source files. It also maps distribution names
(``PyYAML``) to the top-level import names they install (``yaml``), which is
how an advisory about a distribution becomes a set of modules to look for.
"""

from __future__ import annotations

import ast
import csv
import json
import subprocess
import sys
import warnings
from dataclasses import dataclass, field
from pathlib import Path

from .models import normalize_name

# Directories inside a project that never hold the project's own code.
SKIP_DIRS = {
    ".git",
    ".hg",
    ".venv",
    "venv",
    "env",
    ".env",
    ".tox",
    ".nox",
    "node_modules",
    "build",
    "dist",
    "site-packages",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
}
TEST_DIRS = {"tests", "test", "testing"}


@dataclass
class Module:
    name: str
    path: Path | None  # None for namespace packages
    is_package: bool
    tree: ast.Module | None = None
    error: str = ""


@dataclass
class ModuleFinder:
    roots: list[Path]
    _cache: dict[str, Module | None] = field(default_factory=dict)

    def find(self, name: str) -> Module | None:
        """Locate and parse a module by dotted name; None if not found."""
        if name in self._cache:
            return self._cache[name]
        module = self._locate(name)
        if module is not None and module.path is not None:
            module.tree, module.error = parse_file(module.path)
        self._cache[name] = module
        return module

    def _locate(self, name: str) -> Module | None:
        parts = name.split(".")
        namespace: Module | None = None
        for root in self.roots:
            base = root.joinpath(*parts)
            init = base / "__init__.py"
            if init.is_file():
                return Module(name, init, True)
            file = base.with_suffix(".py")
            if file.is_file():
                return Module(name, file, False)
            if namespace is None and base.is_dir():
                namespace = Module(name, None, True)
        return namespace

    def loaded(self) -> list[Module]:
        return [m for m in self._cache.values() if m is not None]


def parse_file(path: Path) -> tuple[ast.Module | None, str]:
    try:
        source = path.read_bytes()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # SyntaxWarning for odd escapes in old code
            return ast.parse(source, filename=str(path)), ""
    except (SyntaxError, ValueError, OSError) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def module_name_for(path: Path, root: Path) -> str:
    rel = path.relative_to(root).with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


@dataclass
class Project:
    """The code under analysis: its import roots and its own module names."""

    root: Path
    import_roots: list[Path]
    modules: list[str]
    test_modules: list[str]


def discover_project(root: Path, include_tests: bool = False) -> Project:
    """Find the project's own modules.

    The project root is an import root; so is ``src/`` when it exists, for the
    src layout. Every ``.py`` file outside virtualenvs and build output is a
    project module.
    """
    root = root.resolve()
    import_roots = [root]
    if (root / "src").is_dir():
        import_roots.insert(0, root / "src")
    modules: list[str] = []
    tests: list[str] = []
    for path in sorted(root.rglob("*.py")):
        rel_parts = path.relative_to(root).parts
        if any(p in SKIP_DIRS or p.startswith(".") for p in rel_parts[:-1]):
            continue
        import_root = next(r for r in import_roots if path.is_relative_to(r))
        name = module_name_for(path, import_root)
        if not name or not all(part.isidentifier() for part in name.split(".")):
            continue
        is_test = (
            any(p in TEST_DIRS for p in rel_parts[:-1])
            or path.name.startswith("test_")
            or path.name.endswith("_test.py")
            or path.name == "conftest.py"
        )
        if is_test and not include_tests:
            tests.append(name)
            continue
        modules.append(name)
    return Project(root, import_roots, modules, tests)


def site_packages_for(python: str | None, project: Path) -> list[Path]:
    """The site-packages directories of the interpreter that runs the project.

    Uses ``--python`` when given, else the project's ``.venv``, else the
    interpreter running reachvex. The interpreter only prints its ``sys.path``;
    no project code is imported.
    """
    candidates = [python] if python else []
    for venv in (".venv", "venv"):
        for exe in ("bin/python", "Scripts/python.exe"):
            if (project / venv / exe).exists():
                candidates.append(str(project / venv / exe))
    candidates.append(sys.executable)
    exe = candidates[0]
    out = subprocess.run(
        [exe, "-I", "-c", "import sys, json; print(json.dumps(sys.path))"],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout
    paths = [Path(p) for p in json.loads(out) if p]
    return [p for p in paths if p.name in ("site-packages", "dist-packages") and p.is_dir()]


def top_level_names(site_dirs: list[Path]) -> dict[str, set[str]]:
    """Map each installed distribution to the top-level modules it installs."""
    mapping: dict[str, set[str]] = {}
    for site in site_dirs:
        for info in site.glob("*.dist-info"):
            meta = info / "METADATA"
            name = None
            if meta.is_file():
                for line in meta.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.lower().startswith("name:"):
                        name = line.split(":", 1)[1].strip()
                        break
            if not name:
                continue
            tops: set[str] = set()
            top_txt = info / "top_level.txt"
            if top_txt.is_file():
                tops |= {t.strip() for t in top_txt.read_text().splitlines() if t.strip()}
            record = info / "RECORD"
            if record.is_file():
                with record.open(encoding="utf-8", errors="replace", newline="") as fh:
                    for row in csv.reader(fh):
                        if not row:
                            continue
                        first = row[0].split("/")[0]
                        if first.endswith(".py"):
                            tops.add(first[:-3])
                        elif not first.endswith((".dist-info", ".data")) and first.isidentifier():
                            tops.add(first)
            tops.discard("__pycache__")
            mapping.setdefault(normalize_name(name), set()).update(tops)
    return mapping
