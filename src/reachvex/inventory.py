"""Stage 1: find the exact versions of every dependency.

Supported sources, in the order :func:`discover` tries them:

* ``pylock.toml`` (PEP 751)
* ``uv.lock``
* ``poetry.lock``
* ``requirements*.txt`` with exact ``==`` pins
* the running Python environment (``importlib.metadata``)

Only exact versions are useful: a range such as ``requests>=2`` says nothing
about which advisories apply, so unpinned lines are reported, not guessed.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path
from typing import Any

from .models import Inventory, Package

LOCKFILES = ("pylock.toml", "uv.lock", "poetry.lock")

_REQ_LINE = re.compile(
    r"""^\s*
    (?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)   # distribution name
    (?:\[[^\]]*\])?                        # optional extras
    \s*(?P<op>===|==)\s*
    (?P<version>[^\s;#,]+)                 # exact version
    """,
    re.VERBOSE,
)
_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


class InventoryError(Exception):
    pass


@dataclass
class ParseReport:
    inventory: Inventory
    unpinned: list[str] = field(default_factory=list)


def parse_requirements(path: Path, _seen: set[Path] | None = None) -> ParseReport:
    """Parse a pip requirements file, following ``-r``/``-c`` includes."""
    seen = _seen if _seen is not None else set()
    path = path.resolve()
    if path in seen:
        return ParseReport(Inventory(source=str(path)))
    seen.add(path)

    packages: list[Package] = []
    unpinned: list[str] = []
    for raw in _logical_lines(path.read_text(encoding="utf-8")):
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        include = re.match(r"^(-r|--requirement|-c|--constraint)\s*=?\s*(\S+)", line)
        if include:
            sub = parse_requirements(path.parent / include.group(2), seen)
            packages.extend(sub.inventory.packages)
            unpinned.extend(sub.unpinned)
            continue
        if line.startswith("-") or "://" in line:
            continue  # options, editable installs and direct URLs carry no index version
        match = _REQ_LINE.match(line)
        if match:
            packages.append(Package(match["name"], match["version"], path.name))
        else:
            name = _REQ_NAME.match(line)
            if name:
                unpinned.append(name.group(1))
    return ParseReport(Inventory(packages, str(path)), unpinned)


def _logical_lines(text: str) -> list[str]:
    """Join backslash continuations, as pip does."""
    return text.replace("\\\n", " ").splitlines()


def parse_uv_lock(path: Path) -> ParseReport:
    data = _load_toml(path)
    packages = []
    for entry in data.get("package", []):
        source = entry.get("source", {})
        # The project itself and path/editable packages are not from an index.
        if "editable" in source or "virtual" in source or "directory" in source:
            continue
        if "version" in entry:
            packages.append(Package(entry["name"], entry["version"], path.name))
    return ParseReport(Inventory(packages, str(path)))


def parse_poetry_lock(path: Path) -> ParseReport:
    data = _load_toml(path)
    packages = []
    for entry in data.get("package", []):
        source_type = entry.get("source", {}).get("type")
        if source_type in ("directory", "file", "git", "url"):
            continue
        packages.append(Package(entry["name"], entry["version"], path.name))
    return ParseReport(Inventory(packages, str(path)))


def parse_pylock(path: Path) -> ParseReport:
    data = _load_toml(path)
    packages = []
    for entry in data.get("packages", []):
        if "version" in entry and not any(k in entry for k in ("directory", "vcs")):
            packages.append(Package(entry["name"], entry["version"], path.name))
    return ParseReport(Inventory(packages, str(path)))


def from_environment() -> ParseReport:
    packages = []
    for dist in metadata.distributions():
        name = dist.metadata["Name"]
        if name:
            packages.append(Package(name, dist.version, "environment"))
    return ParseReport(Inventory(_dedupe(packages), "environment"))


def _load_toml(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as fh:
            return tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        raise InventoryError(f"{path}: not valid TOML: {exc}") from exc


def _dedupe(packages: list[Package]) -> list[Package]:
    return sorted(set(packages))


PARSERS = {
    "pylock.toml": parse_pylock,
    "uv.lock": parse_uv_lock,
    "poetry.lock": parse_poetry_lock,
}


def load(path: Path) -> ParseReport:
    """Parse one explicit dependency file."""
    if not path.is_file():
        raise InventoryError(f"{path}: no such file")
    parser = PARSERS.get(path.name)
    if parser is None and path.name.startswith("pylock.") and path.suffix == ".toml":
        parser = parse_pylock
    if parser is None:
        parser = parse_requirements
    report = parser(path)
    report.inventory.packages = _dedupe(report.inventory.packages)
    return report


def discover(project: Path) -> ParseReport:
    """Find the best dependency source in a project directory."""
    for name in LOCKFILES:
        candidate = project / name
        if candidate.is_file():
            return load(candidate)
    requirements = sorted(project.glob("requirements*.txt"))
    if requirements:
        merged = ParseReport(Inventory(source=", ".join(p.name for p in requirements)))
        for req in requirements:
            sub = parse_requirements(req)
            merged.inventory.packages.extend(sub.inventory.packages)
            merged.unpinned.extend(sub.unpinned)
        merged.inventory.packages = _dedupe(merged.inventory.packages)
        return merged
    raise InventoryError(
        f"{project}: no lockfile or requirements file found; pass one with --deps "
        "or use --deps env to read the running environment"
    )
