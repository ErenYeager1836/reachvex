"""Stage 3: work out which functions an advisory is about.

Python advisories don't list vulnerable functions (0 of 6,566 reviewed PyPI
advisories in the GitHub Advisory Database do), but most link the commit that
fixed them. The fix shows where the bug was: a function the fix had to change
is a function that was vulnerable.

For each fix commit or pull request:

1. fetch just that commit with git (shallow, blob-less);
2. for every changed ``.py`` file outside tests and docs, parse the version
   before and after the fix and find the innermost function or method around
   each changed line;
3. keep functions that exist in the vulnerable version and whose code really
   changed (comment and docstring edits are dropped). A change to a
   module-level constant (a regular expression, an allow-list) marks the
   functions that use it;
4. turn file paths into import paths using the package's top-level names.

Results are stored as small TOML files. A curated file (``source =
"curated"``) always wins over a derived one, so a wrong guess can be fixed by
hand and reviewed like code.
"""

from __future__ import annotations

import ast
import difflib
import hashlib
import re
import subprocess
import tempfile
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .models import Advisory, normalize_name

_COMMIT = re.compile(
    r"^https?://(?P<host>github\.com|gitlab\.com)/(?P<repo>[^/]+/[^/]+?)(?:\.git)?"
    r"(?:/-)?/commits?/(?P<sha>[0-9a-f]{7,40})"
)
_PULL = re.compile(
    r"^https?://(?P<host>github\.com|gitlab\.com)/(?P<repo>[^/]+/[^/]+?)"
    r"(?:/-)?/(?:pull|merge_requests)/(?P<num>\d+)"
)
NON_CODE_DIRS = {
    "tests",
    "test",
    "testing",
    "docs",
    "doc",
    "examples",
    "example",
    "benchmarks",
    "bench",
    "scripts",
    "tools",
    ".github",
    "ci",
}


@dataclass
class SymbolSet:
    advisory: str
    package: str
    symbols: list[str]
    confidence: str  # "high", "medium", "low", or "none" (package level only)
    source: str  # "curated" or "derived"
    fix_refs: list[str] = field(default_factory=list)
    note: str = ""

    def to_toml(self) -> str:
        def s(v: str) -> str:
            return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'

        def arr(vs: Iterable[str]) -> str:
            items = list(vs)
            if not items:
                return "[]"
            return "[\n" + "".join(f"  {s(v)},\n" for v in items) + "]"

        return (
            f"advisory = {s(self.advisory)}\n"
            f"package = {s(self.package)}\n"
            f"source = {s(self.source)}\n"
            f"confidence = {s(self.confidence)}\n"
            f"symbols = {arr(self.symbols)}\n"
            f"fix_refs = {arr(self.fix_refs)}\n"
            f"note = {s(self.note)}\n"
        )

    @classmethod
    def from_toml(cls, text: str) -> SymbolSet:
        data = tomllib.loads(text)
        return cls(
            advisory=data["advisory"],
            package=normalize_name(data["package"]),
            symbols=list(data.get("symbols", [])),
            confidence=data.get("confidence", "high"),
            source=data.get("source", "curated"),
            fix_refs=list(data.get("fix_refs", [])),
            note=data.get("note", ""),
        )


def confidence_for(count: int) -> str:
    if count == 0:
        return "none"
    if count <= 3:
        return "high"
    if count <= 10:
        return "medium"
    return "low"


# --------------------------------------------------------------------------
# Changed functions between two versions of a file


@dataclass(frozen=True)
class _Def:
    qname: str
    start: int
    end: int
    node: ast.AST


def _defs(tree: ast.Module) -> list[_Def]:
    out: list[_Def] = []

    def visit(body: list[ast.stmt], prefix: str) -> None:
        for stmt in body:
            if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                qname = f"{prefix}{stmt.name}"
                start = min([stmt.lineno, *(d.lineno for d in stmt.decorator_list)])
                out.append(_Def(qname, start, stmt.end_lineno or stmt.lineno, stmt))
                visit(stmt.body, f"{qname}.")
            elif isinstance(stmt, ast.If | ast.Try | ast.With):
                # Definitions under `if TYPE_CHECKING`, try/except imports, etc.
                for block in ("body", "orelse", "finalbody"):
                    visit(getattr(stmt, block, []) or [], prefix)
                for handler in getattr(stmt, "handlers", []):
                    visit(handler.body, prefix)

    visit(tree.body, "")
    return out


def _innermost(defs: list[_Def], line: int) -> _Def | None:
    best = None
    for d in defs:
        if d.start <= line <= d.end and (best is None or d.start >= best.start):
            best = d
    return best


def _normalised(node: ast.AST) -> str:
    """AST dump without docstrings, so doc-only edits compare equal."""
    clone = ast.parse(ast.unparse(node))
    for sub in ast.walk(clone):
        body = getattr(sub, "body", None)
        if (
            isinstance(sub, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Module)
            and body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            sub.body = body[1:] or [ast.Pass()]
    return ast.dump(clone, include_attributes=False)


def _changed_lines(old: str, new: str) -> tuple[set[int], set[int]]:
    old_lines, new_lines = old.splitlines(), new.splitlines()
    old_changed: set[int] = set()
    new_changed: set[int] = set()
    matcher = difflib.SequenceMatcher(a=old_lines, b=new_lines, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        old_changed.update(range(i1 + 1, i2 + 1))
        new_changed.update(range(j1 + 1, j2 + 1))
        if i1 == i2:  # pure insertion: attribute it to the old line it follows
            old_changed.add(max(i1, 1))
    return old_changed, new_changed


def changed_functions(old: str, new: str) -> list[str]:
    """Qualified names (within the file) of functions the change touched.

    Only functions present in the old version count. Methods are named
    ``Class.method``. A changed module-level assignment marks the functions
    that read the assigned names.
    """
    try:
        old_tree, new_tree = ast.parse(old), ast.parse(new)
    except SyntaxError:
        return []
    old_defs, new_defs = _defs(old_tree), _defs(new_tree)
    old_by_name = {d.qname: d for d in old_defs}
    new_by_name = {d.qname: d for d in new_defs}
    old_lines, new_lines = _changed_lines(old, new)

    touched: set[str] = set()
    module_level_old: set[int] = set()
    for line in old_lines:
        d = _innermost(old_defs, line)
        if d is None:
            module_level_old.add(line)
        else:
            touched.add(d.qname)
    for line in new_lines:
        d = _innermost(new_defs, line)
        if d is not None:
            # An added nested helper counts for the function it lives in.
            name = d.qname
            while name not in old_by_name and "." in name:
                name = name.rpartition(".")[0]
            if name in old_by_name:
                touched.add(name)

    result = set()
    for name in touched:
        old_def, new_def = old_by_name.get(name), new_by_name.get(name)
        if old_def is None:
            continue
        if isinstance(old_def.node, ast.ClassDef):
            continue  # class attributes are handled below
        if new_def is not None and _normalised(old_def.node) == _normalised(new_def.node):
            continue
        result.add(name)

    # Module-level constants the fix changed, and the functions that use them.
    changed_names: set[str] = set()
    new_assigns = {n: ast.dump(v) for n, v in _module_assignments(new_tree).items()}
    for name, value in _module_assignments(old_tree).items():
        if new_assigns.get(name) != ast.dump(value):
            stmt_lines = range(value.lineno, (value.end_lineno or value.lineno) + 1)
            if module_level_old.intersection(stmt_lines):
                changed_names.add(name)
    if changed_names:
        for d in old_defs:
            if isinstance(d.node, ast.FunctionDef | ast.AsyncFunctionDef) and any(
                isinstance(n, ast.Name) and n.id in changed_names for n in ast.walk(d.node)
            ):
                result.add(d.qname)

    # Class attributes the fix changed (an allow-list, a default), and the
    # functions that read them as ``self.NAME``, ``cls.NAME`` or ``Class.NAME``.
    changed_attrs: set[str] = set()
    for d in old_defs:
        if not isinstance(d.node, ast.ClassDef):
            continue
        new_cls = new_by_name.get(d.qname)
        new_attrs = (
            {n: ast.dump(v) for n, v in _body_assignments(new_cls.node.body).items()}
            if new_cls is not None and isinstance(new_cls.node, ast.ClassDef)
            else {}
        )
        for name, value in _body_assignments(d.node.body).items():
            if new_attrs.get(name) != ast.dump(value):
                stmt_lines = range(value.lineno, (value.end_lineno or value.lineno) + 1)
                if old_lines.intersection(stmt_lines):
                    changed_attrs.add(name)
    if changed_attrs:
        for d in old_defs:
            if isinstance(d.node, ast.FunctionDef | ast.AsyncFunctionDef) and any(
                isinstance(n, ast.Attribute) and n.attr in changed_attrs for n in ast.walk(d.node)
            ):
                result.add(d.qname)
    return sorted(result)


def _module_assignments(tree: ast.Module) -> dict[str, ast.expr]:
    return _body_assignments(tree.body)


def _body_assignments(body: list[ast.stmt]) -> dict[str, ast.expr]:
    out: dict[str, ast.expr] = {}
    for stmt in body:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    out[target.id] = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value:
            out[stmt.target.id] = stmt.value
    return out


# --------------------------------------------------------------------------
# Repository paths to import paths


def path_to_module(path: str, top_names: set[str]) -> str | None:
    """``src/jinja2/utils.py`` -> ``jinja2.utils`` given top-level name ``jinja2``."""
    parts = path.split("/")
    if not parts[-1].endswith(".py"):
        return None
    if (
        any(p in NON_CODE_DIRS for p in parts[:-1])
        or parts[-1].startswith("test_")
        or parts[-1] in ("conftest.py", "setup.py", "noxfile.py")
    ):
        return None
    parts[-1] = parts[-1][:-3]
    for i, part in enumerate(parts):
        if part in top_names:
            mod = parts[i:]
            if mod[-1] == "__init__":
                mod = mod[:-1]
            if all(p.isidentifier() for p in mod):
                return ".".join(mod)
    return None


def guess_top_names(package: str) -> set[str]:
    """Fallback when the package is not installed: ``PyYAML`` -> ``pyyaml``, ``yaml``."""
    name = normalize_name(package)
    guesses = {name.replace("-", "_")}
    for prefix in ("py", "python-", "django-"):
        if name.startswith(prefix) and len(name) > len(prefix) + 1:
            guesses.add(name[len(prefix) :].replace("-", "_"))
    return guesses


# --------------------------------------------------------------------------
# Fetching fixes with git


@dataclass
class FileChange:
    path: str
    old: str
    new: str


class GitFetcher:
    """Fetch the files a fix changed, using only git over HTTPS."""

    def __init__(self, cache: Path, timeout: float = 120.0) -> None:
        self.cache = cache
        self.timeout = timeout

    def changes(self, url: str) -> list[FileChange]:
        commit = _COMMIT.match(url)
        pull = _PULL.match(url)
        if commit:
            repo_url = f"https://{commit['host']}/{commit['repo']}"
            return self._commit_changes(repo_url, commit["sha"])
        if pull:
            repo_url = f"https://{pull['host']}/{pull['repo']}"
            ref = (
                f"refs/pull/{pull['num']}/head"
                if pull["host"] == "github.com"
                else f"refs/merge-requests/{pull['num']}/head"
            )
            return self._range_changes(repo_url, ref)
        return []

    def _repo(self, repo_url: str) -> Path:
        key = hashlib.sha256(repo_url.encode()).hexdigest()[:16]
        path = self.cache / "git" / key
        if not (path / ".git").exists() and not (path / "HEAD").exists():
            path.mkdir(parents=True, exist_ok=True)
            self._git(path, "init", "-q", "--bare")
        return path

    def _git(self, repo: Path, *args: str) -> str:
        proc = subprocess.run(
            ["git", "-C", str(repo), "-c", "protocol.version=2", *args],
            capture_output=True,
            text=True,
            timeout=self.timeout,
            check=False,
            env={"GIT_TERMINAL_PROMPT": "0", "PATH": _path_env()},
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git {' '.join(args[:2])} failed: {proc.stderr.strip()[:300]}")
        return proc.stdout

    def _commit_changes(self, repo_url: str, sha: str) -> list[FileChange]:
        repo = self._repo(repo_url)
        self._git(repo, "fetch", "-q", "--depth=2", "--filter=blob:none", repo_url, sha)
        full = self._git(repo, "rev-parse", "FETCH_HEAD").strip()
        parent = self._git(repo, "rev-parse", f"{full}~1").strip()
        return self._diff(repo, parent, full)

    def _range_changes(self, repo_url: str, ref: str) -> list[FileChange]:
        repo = self._repo(repo_url)
        head, base_ref = "refs/reachvex/head", "refs/reachvex/base"
        self._git(
            repo, "fetch", "-q", "--depth=50", "--filter=blob:none", repo_url, f"+{ref}:{head}"
        )
        # Fetch the default branch back to a little before the pull request's
        # oldest commit, so the two histories meet without a full clone.
        oldest = self._git(repo, "log", "--format=%ct", head).split()[-1]
        since = int(oldest) - 90 * 86400
        self._git(
            repo,
            "fetch",
            "-q",
            f"--shallow-since={since}",
            "--filter=blob:none",
            repo_url,
            f"+HEAD:{base_ref}",
        )
        try:
            base = self._git(repo, "merge-base", head, base_ref).strip()
        except RuntimeError:
            self._git(
                repo,
                "fetch",
                "-q",
                "--deepen=2000",
                "--filter=blob:none",
                repo_url,
                f"+{ref}:{head}",
                f"+HEAD:{base_ref}",
            )
            base = self._git(repo, "merge-base", head, base_ref).strip()
        return self._diff(repo, base, head)

    def _diff(self, repo: Path, old: str, new: str) -> list[FileChange]:
        names = self._git(repo, "diff", "--name-status", "--no-renames", old, new)
        changes = []
        for row in names.splitlines():
            status, _, path = row.partition("\t")
            if not path.endswith(".py") or status not in ("M", "D"):
                continue
            old_text = self._show(repo, old, path)
            new_text = self._show(repo, new, path) if status == "M" else ""
            changes.append(FileChange(path, old_text, new_text))
        return changes

    def _show(self, repo: Path, rev: str, path: str) -> str:
        return self._git(repo, "show", f"{rev}:{path}")


def _path_env() -> str:
    import os

    return os.environ.get("PATH", "/usr/bin:/bin")


# --------------------------------------------------------------------------
# Deriving and storing


def derive(advisory: Advisory, top_names: set[str], fetcher: GitFetcher) -> SymbolSet:
    symbols: set[str] = set()
    notes = []
    used = []
    for ref in advisory.fix_refs:
        try:
            changes = fetcher.changes(ref)
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            notes.append(f"{ref}: {exc}")
            continue
        used.append(ref)
        for change in changes:
            module = path_to_module(change.path, top_names)
            if module is None:
                continue
            for name in changed_functions(change.old, change.new):
                symbols.add(f"{module}.{name}")
    if not advisory.fix_refs:
        notes.append("no fix commit linked")
    elif not symbols and used:
        notes.append("fix changed no function in the package's code")
    return SymbolSet(
        advisory=advisory.id,
        package=advisory.package,
        symbols=sorted(symbols),
        confidence=confidence_for(len(symbols)),
        source="derived",
        fix_refs=used,
        note="; ".join(notes),
    )


class SymbolDatabase:
    """Curated symbol files plus a cache of derived ones."""

    def __init__(self, curated: list[Path], cache: Path | None) -> None:
        self.curated = curated
        self.cache = cache

    def _candidates(self, advisory: Advisory) -> list[Path]:
        ids = [advisory.id, *advisory.aliases]
        dirs = [*self.curated, *([self.cache / "symbols"] if self.cache else [])]
        return [d / f"{i}.toml" for d in dirs for i in ids]

    def get(self, advisory: Advisory) -> SymbolSet | None:
        for path in self._candidates(advisory):
            if path.is_file():
                found = SymbolSet.from_toml(path.read_text(encoding="utf-8"))
                found.advisory = advisory.id
                return found
        return None

    def put(self, symbols: SymbolSet) -> None:
        if self.cache is None:
            return
        target = self.cache / "symbols" / f"{symbols.advisory}.toml"
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            "w", dir=target.parent, delete=False, encoding="utf-8"
        ) as tmp:
            tmp.write(symbols.to_toml())
        Path(tmp.name).replace(target)


BUNDLED = Path(__file__).parent / "data" / "symbols"
