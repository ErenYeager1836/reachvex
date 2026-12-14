"""End-to-end benchmark on real projects.

For each project in projects.toml:

1. clone it at the pinned release and install it into a fresh virtualenv with
   dependencies no newer than ``exclude_newer`` (uv's --exclude-newer), so it
   has the vulnerable versions it really shipped with;
2. run ``reachvex scan`` on it (JSON);
3. run its own test suite with a tracer that records every function of the
   affected packages that actually executes;
4. compare. A vulnerable symbol that ran during the tests is reachable for
   certain. If reachvex called that advisory ``unreachable`` or
   ``not_imported``, that is an unsafe suppression: the one error the tool
   must not make.

Usage: python bench/run.py [--only NAME] [--osv-db PATH] [--work DIR]
Results go to bench/results/<name>.json and bench/results/SUMMARY.md.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
RESULTS = HERE / "results"
SUPPRESSING = {"unreachable", "not_imported"}


def sh(
    cmd: list[str],
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
    timeout: int = 1800,
) -> subprocess.CompletedProcess[str]:
    print("+", " ".join(cmd), flush=True)
    return subprocess.run(
        cmd, cwd=cwd, env=env, check=check, text=True, capture_output=True, timeout=timeout
    )


def prepare(project: dict, work: Path) -> tuple[Path, Path]:
    src = work / project["name"]
    if not src.exists():
        sh(
            [
                "git",
                "clone",
                "-q",
                "--depth=1",
                "--branch",
                project["ref"],
                project["repo"],
                str(src),
            ]
        )
    venv = src / ".venv"
    python = venv / "bin" / "python"
    if not python.exists():
        sh(["uv", "venv", "-q", "-p", project["python"], str(venv)])
        # The project and its dependencies as of its release; then the test
        # tools, whose own pins are newer but don't touch runtime packages.
        sh(
            [
                "uv",
                "pip",
                "install",
                "-q",
                "-p",
                str(python),
                "--exclude-newer",
                project["exclude_newer"],
                str(src),
            ]
        )
        # Pin the runtime dependencies before test tools are added: the scan
        # is about what the project ships with, not its test harness.
        freeze = sh(["uv", "pip", "freeze", "-p", str(python)]).stdout
        name = project["name"].lower()
        reqs = [
            line
            for line in freeze.splitlines()
            if "==" in line and not line.lower().startswith(f"{name}==")
        ]
        (src / "reachvex-requirements.txt").write_text("\n".join(reqs) + "\n")
        if project.get("extras"):
            sh(["uv", "pip", "install", "-q", "-p", str(python), *project["extras"]])
    return src, python


def scan(src: Path, python: Path, osv_db: Path | None, cache: Path) -> dict:
    cmd = [
        sys.executable,
        "-m",
        "reachvex",
        "scan",
        str(src),
        "--python",
        str(python),
        "--deps",
        str(src / "reachvex-requirements.txt"),
        "--format",
        "json",
        "--fail-on",
        "never",
        "--cache-dir",
        str(cache),
    ]
    if osv_db:
        cmd += ["--osv-db", str(osv_db)]
    started = time.monotonic()
    out = sh(cmd, env={**os.environ, "PYTHONPATH": str(ROOT / "src")}, timeout=7200).stdout
    report = json.loads(out)
    report["stats"]["seconds_total"] = round(time.monotonic() - started, 1)
    return report


def trace(project: dict, src: Path, python: Path, tops: set[str]) -> tuple[set[str], str]:
    out = src / ".reachvex-trace"
    for old in src.glob(".reachvex-trace.*"):
        old.unlink()
    env = {
        **os.environ,
        "PYTHONPATH": str(HERE / "tracer"),
        "REACHVEX_TRACE_OUT": str(out),
        "REACHVEX_TRACE_TOPS": ",".join(sorted(tops)),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    result = sh([str(python), *project["test"]], cwd=src, env=env, check=False, timeout=3600)
    executed: set[str] = set()
    for file in src.glob(".reachvex-trace.*"):
        executed |= set(file.read_text().split())
    tail = (result.stdout + result.stderr).strip().splitlines()[-3:]
    return executed, f"exit {result.returncode}: " + " | ".join(tail)


def top_names(python: Path) -> dict[str, set[str]]:
    src_dir, py = str(ROOT / "src"), str(python)
    code = (
        f"import json, sys; sys.path.insert(0, {src_dir!r}); "
        "from reachvex.modules import top_level_names, site_packages_for; "
        "print(json.dumps({k: sorted(v) for k, v in "
        f"top_level_names(site_packages_for({py!r}, __import__('pathlib').Path('.'))).items()}}))"
    )
    out = sh([sys.executable, "-c", code]).stdout
    return {k: set(v) for k, v in json.loads(out).items()}


def evaluate(project: dict, work: Path, osv_db: Path | None, cache: Path) -> dict:
    src, python = prepare(project, work)
    report = scan(src, python, osv_db, cache)
    tops_by_pkg = top_names(python)
    affected_tops = set().union(
        *(tops_by_pkg.get(f["package"], set()) for f in report["findings"])
    ) or {"_none_"}
    executed, test_status = trace(project, src, python, affected_tops)

    rows = []
    for f in report["findings"]:
        syms = f["symbols"]["names"]
        ran = sorted(s for s in syms if s in executed)
        if not syms:
            pkg_tops = tops_by_pkg.get(f["package"], set())
            ran = sorted(t for t in pkg_tops if any(e.split(".")[0] == t for e in executed))
        rows.append(
            {
                "id": f["id"],
                "package": f["package"],
                "version": f["version"],
                "verdict": f["verdict"],
                "symbol_confidence": f["symbols"]["confidence"],
                "symbols": syms,
                "executed_in_tests": ran,
                "unsafe_suppression": bool(ran) and f["verdict"] in SUPPRESSING,
            }
        )
    return {
        "project": project["name"],
        "ref": project["ref"],
        "tests": test_status,
        "stats": report["stats"],
        "findings": rows,
    }


def summarise(results: list[dict]) -> str:
    lines = [
        "| Project | Advisories | Reachable | Possibly | Unreachable | Not imported | Unknown "
        "| Alert reduction | Confirmed by tests | Unsafe suppressions | Scan time |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    totals = {"n": 0, "r": 0, "p": 0, "u": 0, "ni": 0, "unk": 0, "conf": 0, "unsafe": 0}
    for res in results:
        f = res["findings"]
        count = {
            v: sum(1 for x in f if x["verdict"] == v)
            for v in ("reachable", "possibly_reachable", "unreachable", "not_imported", "unknown")
        }
        confirmed = sum(1 for x in f if x["executed_in_tests"])
        unsafe = sum(1 for x in f if x["unsafe_suppression"])
        n = len(f)
        reduced = count["unreachable"] + count["not_imported"]
        lines.append(
            f"| {res['project']} {res['ref']} | {n} | {count['reachable']} "
            f"| {count['possibly_reachable']} | {count['unreachable']} | {count['not_imported']} "
            f"| {count['unknown']} | {reduced / n:.0%} | {confirmed} | {unsafe} "
            f"| {res['stats'].get('seconds_total', 0)} s |"
            if n
            else f"| {res['project']} {res['ref']} | 0 | | | | | | | | | |"
        )
        for key, val in (
            ("n", n),
            ("r", count["reachable"]),
            ("p", count["possibly_reachable"]),
            ("u", count["unreachable"]),
            ("ni", count["not_imported"]),
            ("unk", count["unknown"]),
            ("conf", confirmed),
            ("unsafe", unsafe),
        ):
            totals[key] += val
    t = totals
    if t["n"]:
        lines.append(
            f"| **All** | {t['n']} | {t['r']} | {t['p']} | {t['u']} | {t['ni']} | {t['unk']} "
            f"| {(t['u'] + t['ni']) / t['n']:.0%} | {t['conf']} | {t['unsafe']} | |"
        )
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", action="append")
    parser.add_argument("--osv-db", type=Path)
    parser.add_argument("--work", type=Path, default=HERE / "work")
    parser.add_argument("--cache", type=Path, default=HERE / "cache")
    args = parser.parse_args()
    projects = tomllib.loads((HERE / "projects.toml").read_text())["project"]
    RESULTS.mkdir(exist_ok=True)
    args.work.mkdir(parents=True, exist_ok=True)
    for project in projects:
        if args.only and project["name"] not in args.only:
            continue
        try:
            result = evaluate(project, args.work, args.osv_db, args.cache)
        except subprocess.CalledProcessError as exc:
            print(f"!! {project['name']} failed: {exc.stderr[-2000:]}", flush=True)
            continue
        (RESULTS / f"{project['name']}.json").write_text(json.dumps(result, indent=2) + "\n")
    done = [json.loads(p.read_text()) for p in sorted(RESULTS.glob("*.json"))]
    (RESULTS / "SUMMARY.md").write_text(summarise(done))
    print(summarise(done))


if __name__ == "__main__":
    if shutil.which("uv") is None:
        sys.exit("bench needs uv on PATH")
    main()
