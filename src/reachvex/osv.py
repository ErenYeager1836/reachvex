"""Stage 2: find the OSV advisories that affect each package version.

Two sources give the same answer:

* :class:`OsvApi` asks https://api.osv.dev in batches (needs network);
* :class:`OsvDatabase` reads the PyPI export from
  https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip, a zip or
  directory of OSV JSON records. It works offline and makes runs reproducible,
  which the benchmark relies on.

The same vulnerability is often published twice (a PYSEC record and a GHSA
record that alias each other). :func:`merge_aliases` folds those into one
advisory so a project is not told about the same bug twice.
"""

from __future__ import annotations

import json
import re
import urllib.request
import zipfile
from collections import defaultdict
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any, cast

from .models import Advisory, Package, normalize_name
from .version import parse as parse_version

OSV_API = "https://api.osv.dev/v1"
PYPI_EXPORT = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"

Json = dict[str, Any]

_FIX_URL = re.compile(
    r"^https?://(?:github\.com|gitlab\.com)/[^/]+/[^/]+(?:/-)?/(?:commit|commits|pull|merge_requests)/"
)


def affects(record: Json, package: Package) -> bool:
    """Does an OSV record affect this exact package version?"""
    if record.get("withdrawn"):
        return False
    for affected in record.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("ecosystem") != "PyPI" or normalize_name(pkg.get("name", "")) != package.name:
            continue
        if package.version in affected.get("versions", []):
            return True
        if any(_in_range(r, package.version) for r in affected.get("ranges", [])):
            return True
    return False


def _in_range(rng: Json, version: str) -> bool:
    """Evaluate an ECOSYSTEM range's events, as the OSV schema defines them."""
    if rng.get("type") != "ECOSYSTEM":
        return False
    target = parse_version(version)
    if target is None:
        return False
    affected = False
    # Events are evaluated in version order; "0" means "from the beginning".
    events = []
    for event in rng.get("events", []):
        ((kind, value),) = event.items()
        v = parse_version("0" if value == "0" else value)
        if v is not None:
            events.append((v, kind))
    events.sort(key=lambda e: e[0])
    for v, kind in events:
        if kind == "introduced" and target >= v:
            affected = True
        elif (
            (kind == "fixed" and target >= v)
            or (kind == "last_affected" and target > v)
            or (kind == "limit" and target >= v)
        ):
            affected = False
    return affected


def to_advisory(record: Json, package: Package) -> Advisory:
    fix_refs = []
    for ref in record.get("references", []):
        # Only commit and pull-request links can be diffed; other FIX
        # references (release notes, tags) cannot name a function.
        url = ref.get("url", "")
        if _FIX_URL.match(url):
            fix_refs.append(url.split("#")[0])
    fixed = []
    for affected in record.get("affected", []):
        if normalize_name(affected.get("package", {}).get("name", "")) != package.name:
            continue
        for rng in affected.get("ranges", []):
            fixed += [e["fixed"] for e in rng.get("events", []) if "fixed" in e]
    severity = (record.get("database_specific") or {}).get("severity", "")
    return Advisory(
        id=record["id"],
        package=package.name,
        version=package.version,
        aliases=tuple(sorted(record.get("aliases", []))),
        summary=record.get("summary") or (record.get("details") or "").split("\n")[0][:200],
        fix_refs=tuple(dict.fromkeys(fix_refs)),
        fixed_versions=tuple(dict.fromkeys(fixed)),
        severity=str(severity),
    )


def merge_aliases(advisories: Iterable[Advisory]) -> list[Advisory]:
    """Fold advisories for the same package that alias each other into one.

    The GHSA id is kept as the primary id when there is one, since it is what
    GitHub's alerts show; the other ids become aliases and fix references are
    combined.
    """
    groups: list[list[Advisory]] = []
    index: dict[tuple[str, str, str], int] = {}
    for adv in advisories:
        keys = [(adv.package, adv.version, i) for i in (adv.id, *adv.aliases)]
        hit = next((index[k] for k in keys if k in index), None)
        if hit is None:
            hit = len(groups)
            groups.append([])
        groups[hit].append(adv)
        for k in keys:
            index.setdefault(k, hit)

    merged = []
    for group in groups:
        group.sort(key=lambda a: (not a.id.startswith("GHSA-"), a.id))
        primary = group[0]
        ids = {i for a in group for i in (a.id, *a.aliases)} - {primary.id}
        merged.append(
            Advisory(
                id=primary.id,
                package=primary.package,
                version=primary.version,
                aliases=tuple(sorted(ids)),
                summary=next((a.summary for a in group if a.summary), ""),
                fix_refs=tuple(dict.fromkeys(r for a in group for r in a.fix_refs)),
                fixed_versions=tuple(dict.fromkeys(v for a in group for v in a.fixed_versions)),
                severity=next((a.severity for a in group if a.severity), ""),
            )
        )
    return sorted(merged, key=lambda a: (a.package, a.version, a.id))


class OsvDatabase:
    """OSV records for PyPI read from a local zip or directory export."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._by_package: dict[str, list[Json]] | None = None

    def _records(self) -> Iterator[Json]:
        if self.path.is_dir():
            for file in sorted(self.path.rglob("*.json")):
                yield json.loads(file.read_text(encoding="utf-8"))
        else:
            with zipfile.ZipFile(self.path) as zf:
                for name in zf.namelist():
                    if name.endswith(".json"):
                        yield json.loads(zf.read(name))

    def _index(self) -> dict[str, list[Json]]:
        if self._by_package is None:
            index: dict[str, list[Json]] = defaultdict(list)
            for record in self._records():
                names = {
                    normalize_name(a.get("package", {}).get("name", ""))
                    for a in record.get("affected", [])
                    if a.get("package", {}).get("ecosystem") == "PyPI"
                }
                for name in names:
                    index[name].append(record)
            self._by_package = dict(index)
        return self._by_package

    def query(self, packages: Iterable[Package]) -> list[Advisory]:
        index = self._index()
        found = [
            to_advisory(record, pkg)
            for pkg in packages
            for record in index.get(pkg.name, [])
            if affects(record, pkg)
        ]
        return merge_aliases(found)


class OsvApi:
    """OSV records fetched from api.osv.dev."""

    def __init__(self, base: str = OSV_API, timeout: float = 30.0, opener: Any = None) -> None:
        self.base = base
        self.timeout = timeout
        self._open = opener or urllib.request.urlopen

    def _post(self, path: str, body: Json) -> Json:
        req = urllib.request.Request(
            f"{self.base}{path}",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "User-Agent": "reachvex"},
        )
        with self._open(req, timeout=self.timeout) as resp:
            return cast(Json, json.loads(resp.read()))

    def _get(self, path: str) -> Json:
        req = urllib.request.Request(f"{self.base}{path}", headers={"User-Agent": "reachvex"})
        with self._open(req, timeout=self.timeout) as resp:
            return cast(Json, json.loads(resp.read()))

    def query(self, packages: Iterable[Package], batch: int = 500) -> list[Advisory]:
        pkgs = list(packages)
        found: list[Advisory] = []
        cache: dict[str, Json] = {}
        for start in range(0, len(pkgs), batch):
            chunk = pkgs[start : start + batch]
            body = {
                "queries": [
                    {"package": {"name": p.name, "ecosystem": "PyPI"}, "version": p.version}
                    for p in chunk
                ]
            }
            results = self._post("/querybatch", body).get("results", [])
            for pkg, result in zip(chunk, results, strict=True):
                # querybatch returns ids only; fetch each full record once.
                for vuln in result.get("vulns", []):
                    vid = vuln["id"]
                    if vid not in cache:
                        cache[vid] = self._get(f"/vulns/{vid}")
                    if affects(cache[vid], pkg):
                        found.append(to_advisory(cache[vid], pkg))
        return merge_aliases(found)
