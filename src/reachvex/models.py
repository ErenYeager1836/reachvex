"""Core data types shared by every stage of the pipeline."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_NAME_SEP = re.compile(r"[-_.]+")


def normalize_name(name: str) -> str:
    """Normalise a distribution name as PEP 503 does (``Foo_Bar`` -> ``foo-bar``)."""
    return _NAME_SEP.sub("-", name).lower()


@dataclass(frozen=True, order=True)
class Package:
    """One installed or locked distribution at an exact version."""

    name: str
    version: str
    source: str = field(default="", compare=False)  # where the pin came from, e.g. "uv.lock"

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", normalize_name(self.name))


@dataclass(frozen=True)
class Advisory:
    """An OSV advisory that affects one package version."""

    id: str
    package: str
    version: str
    aliases: tuple[str, ...] = ()
    summary: str = ""
    fix_refs: tuple[str, ...] = ()  # URLs of fix commits or pull requests
    fixed_versions: tuple[str, ...] = ()
    severity: str = ""

    @property
    def cves(self) -> tuple[str, ...]:
        return tuple(a for a in (self.id, *self.aliases) if a.startswith("CVE-"))


@dataclass
class Inventory:
    packages: list[Package] = field(default_factory=list)
    source: str = ""

    def by_name(self) -> dict[str, Package]:
        return {p.name: p for p in self.packages}
