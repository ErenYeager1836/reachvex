"""Command-line entry point: ``reachvex scan``."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__, inventory, output
from .osv import OsvApi, OsvDatabase
from .pipeline import Options, scan
from .reach import Verdict
from .symbols import BUNDLED

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2
FORMATS = ("table", "json", "openvex", "cyclonedx", "sarif")
FAIL_ON = {
    "reachable": {Verdict.REACHABLE},
    "possibly_reachable": {Verdict.REACHABLE, Verdict.POSSIBLY_REACHABLE},
    "any": set(Verdict),
    "never": set(),
}


def default_cache() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "reachvex"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reachvex",
        description="Decide whether vulnerable functions in Python dependencies are reachable.",
    )
    parser.add_argument("--version", action="version", version=f"reachvex {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="scan a project")
    scan_p.add_argument("project", nargs="?", default=".", type=Path)
    scan_p.add_argument(
        "--deps",
        help="dependency file (lockfile or requirements), or 'env' for the environment that "
        "--python names; default: discover in the project",
    )
    scan_p.add_argument(
        "--python",
        help="interpreter whose site-packages hold the dependencies; default: the project's "
        ".venv, else the interpreter running reachvex",
    )
    scan_p.add_argument(
        "--site-packages",
        type=Path,
        action="append",
        default=[],
        help="directory holding the installed dependencies; repeatable; overrides --python",
    )
    scan_p.add_argument(
        "--osv-db",
        type=Path,
        help="offline OSV PyPI export (zip or directory); default: api.osv.dev",
    )
    scan_p.add_argument(
        "--entry",
        action="append",
        default=[],
        help="entry point (module or function name); repeatable; default: "
        "every module and function of the project",
    )
    scan_p.add_argument(
        "--include-tests", action="store_true", help="treat test code as entry points too"
    )
    scan_p.add_argument(
        "--offline",
        action="store_true",
        help="never fetch fix commits; use only stored symbol data",
    )
    scan_p.add_argument(
        "--symbols",
        type=Path,
        action="append",
        default=[],
        help="extra directory of curated symbol files; repeatable",
    )
    scan_p.add_argument("--cache-dir", type=Path, default=default_cache())
    scan_p.add_argument("--product", help="product id for VEX output (default: pkg:generic/<dir>)")
    scan_p.add_argument("--format", choices=FORMATS, default="table")
    scan_p.add_argument("-o", "--output", type=Path, help="write the report here, not stdout")
    scan_p.add_argument(
        "--fail-on",
        choices=tuple(FAIL_ON),
        default="reachable",
        help="exit 1 when a finding has this verdict or worse (default: reachable)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _scan(args)
    except inventory.InventoryError as exc:
        print(f"reachvex: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _scan(args: argparse.Namespace) -> int:
    project = args.project.resolve()
    if args.deps == "env":
        report = inventory.from_environment()
    elif args.deps:
        report = inventory.load(Path(args.deps))
    else:
        report = inventory.discover(project)
    for name in report.unpinned:
        print(f"reachvex: warning: {name} is not pinned to one version; skipped", file=sys.stderr)

    source = OsvDatabase(args.osv_db) if args.osv_db else OsvApi()
    options = Options(
        python=args.python,
        entries=args.entry,
        include_tests=args.include_tests,
        offline=args.offline,
        cache=args.cache_dir,
        curated=[*args.symbols, BUNDLED],
        site_dirs=args.site_packages,
    )
    result = scan(project, report.inventory, report.unpinned, source, options)

    product = args.product or f"pkg:generic/{project.name}"
    text = {
        "table": lambda: output.render_table(result),
        "json": lambda: output.render_json(result),
        "openvex": lambda: output.render_openvex(result, product),
        "cyclonedx": lambda: output.render_cyclonedx(result, product),
        "sarif": lambda: output.render_sarif(result),
    }[args.format]()
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    failing = FAIL_ON[args.fail_on]
    return EXIT_FINDINGS if any(f.verdict in failing for f in result.findings) else EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
