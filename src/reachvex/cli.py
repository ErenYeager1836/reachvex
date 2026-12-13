"""Command-line entry point.

At this milestone ``reachvex scan`` lists the advisories that affect a
project's pinned dependencies. Reachability verdicts arrive with the call
graph; until then every advisory is reported as ``unanalysed``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, inventory
from .models import Advisory
from .osv import OsvApi, OsvDatabase

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reachvex",
        description="Decide whether vulnerable functions in Python dependencies are reachable.",
    )
    parser.add_argument("--version", action="version", version=f"reachvex {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a project")
    scan.add_argument("project", nargs="?", default=".", type=Path)
    scan.add_argument(
        "--deps",
        help="dependency file (lockfile or requirements), or 'env' for the running "
        "environment; default: discover in the project",
    )
    scan.add_argument(
        "--osv-db",
        type=Path,
        help="offline OSV PyPI export (zip or directory); default: query api.osv.dev",
    )
    scan.add_argument("--format", choices=("table", "json"), default="table")
    scan.add_argument("-o", "--output", type=Path, help="write the report here instead of stdout")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _scan(args)
    except inventory.InventoryError as exc:
        print(f"reachvex: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _scan(args: argparse.Namespace) -> int:
    if args.deps == "env":
        report = inventory.from_environment()
    elif args.deps:
        report = inventory.load(Path(args.deps))
    else:
        report = inventory.discover(args.project)
    for name in report.unpinned:
        print(f"reachvex: warning: {name} is not pinned to one version; skipped", file=sys.stderr)

    source = OsvDatabase(args.osv_db) if args.osv_db else OsvApi()
    advisories = source.query(report.inventory.packages)

    text = (
        render_json(advisories, report.inventory.source)
        if args.format == "json"
        else render_table(advisories)
    )
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return EXIT_FINDINGS if advisories else EXIT_OK


def render_table(advisories: list[Advisory]) -> str:
    if not advisories:
        return "No known advisories affect the pinned dependencies.\n"
    rows = [("PACKAGE", "VERSION", "ADVISORY", "FIX COMMITS", "SUMMARY")]
    for a in advisories:
        rows.append((a.package, a.version, a.id, str(len(a.fix_refs)), a.summary[:60]))
    widths = [max(len(r[i]) for r in rows) for i in range(4)]
    lines = [
        "  ".join(c.ljust(w) for c, w in zip(r[:4], widths, strict=True)) + "  " + r[4]
        for r in rows
    ]
    return "\n".join(lines) + "\n"


def render_json(advisories: list[Advisory], source: str) -> str:
    doc = {
        "schema": "reachvex/report/v0",
        "tool": {"name": "reachvex", "version": __version__},
        "dependencies": source,
        "advisories": [
            {
                "id": a.id,
                "aliases": list(a.aliases),
                "package": a.package,
                "version": a.version,
                "summary": a.summary,
                "fixed_versions": list(a.fixed_versions),
                "fix_refs": list(a.fix_refs),
                "verdict": "unanalysed",
            }
            for a in advisories
        ],
    }
    return json.dumps(doc, indent=2) + "\n"


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
