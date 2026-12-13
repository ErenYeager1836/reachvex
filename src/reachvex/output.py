"""Stage 5: write results as JSON, a table, OpenVEX, CycloneDX VEX or SARIF."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__
from .pipeline import Finding, ScanResult
from .reach import Step, Verdict

TOOL_URL = "https://github.com/ErenYeager1836/reachvex"

VEX_STATUS = {
    Verdict.REACHABLE: "affected",
    Verdict.POSSIBLY_REACHABLE: "under_investigation",
    Verdict.UNKNOWN: "under_investigation",
    Verdict.UNREACHABLE: "not_affected",
    Verdict.NOT_IMPORTED: "not_affected",
}
CDX_STATE = {
    Verdict.REACHABLE: "exploitable",
    Verdict.POSSIBLY_REACHABLE: "in_triage",
    Verdict.UNKNOWN: "in_triage",
    Verdict.UNREACHABLE: "not_affected",
    Verdict.NOT_IMPORTED: "not_affected",
}


def purl(package: str, version: str) -> str:
    return f"pkg:pypi/{package}@{version}"


def _rel(path: Path | None, root: Path) -> str:
    if path is None:
        return ""
    try:
        return path.resolve().relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def explain(finding: Finding, root: Path) -> str:
    """One paragraph a reviewer can check: the path, or why there is none."""
    witness = finding.witness
    parts = []
    if witness is not None and witness.path:
        hops = " -> ".join(s.node for s in witness.path)
        parts.append(f"Call path: {hops}.")
    if witness is not None and witness.blockers:
        feats = ", ".join(f"{b.kind} in {b.function} (line {b.line})" for b in witness.blockers[:3])
        parts.append(f"Dynamic code could reach it: {feats}.")
    if finding.verdict is Verdict.UNREACHABLE:
        parts.append(
            "The vulnerable module is loaded, but no call path reaches "
            f"{', '.join(finding.symbols.symbols)}."
        )
    if finding.verdict is Verdict.NOT_IMPORTED:
        parts.append("No reachable code imports the vulnerable module.")
    if finding.note:
        parts.append(finding.note[0].upper() + finding.note[1:] + ".")
    syms = finding.symbols
    if syms.symbols:
        parts.append(
            f"Vulnerable symbols ({syms.source}, {syms.confidence} confidence): "
            f"{', '.join(syms.symbols)}."
        )
    return " ".join(parts)


# ---- JSON and table --------------------------------------------------------


def _step(step: Step, root: Path) -> dict[str, Any]:
    return {
        "function": step.node,
        "file": _rel(step.file, root),
        "line": step.line,
        "called_at_line": step.call_line,
        "edge": step.kind or "entry",
    }


def render_json(result: ScanResult) -> str:
    root = result.project.root
    findings = []
    for f in result.findings:
        w = f.witness
        findings.append(
            {
                "id": f.advisory.id,
                "aliases": list(f.advisory.aliases),
                "package": f.advisory.package,
                "version": f.advisory.version,
                "summary": f.advisory.summary,
                "fixed_versions": list(f.advisory.fixed_versions),
                "verdict": f.verdict.value,
                "vex_status": VEX_STATUS[f.verdict],
                "symbols": {
                    "names": f.symbols.symbols,
                    "confidence": f.symbols.confidence,
                    "source": f.symbols.source,
                    "fix_refs": f.symbols.fix_refs,
                    "note": f.symbols.note,
                },
                "path": [_step(s, root) for s in w.path] if w else [],
                "dynamic_features": [
                    {"kind": b.kind, "function": b.function, "line": b.line, "detail": b.detail}
                    for b in (w.blockers if w else [])
                ],
                "explanation": explain(f, root),
            }
        )
    doc = {
        "schema": "reachvex/report/v1",
        "tool": {"name": "reachvex", "version": __version__},
        "project": str(root),
        "dependencies": result.inventory.source,
        "stats": result.stats,
        "findings": findings,
    }
    return json.dumps(doc, indent=2) + "\n"


def render_table(result: ScanResult) -> str:
    if not result.findings:
        return "No known advisories affect the pinned dependencies.\n"
    order = sorted(result.findings, key=lambda f: (-f.verdict.rank, f.advisory.package))
    rows = [("VERDICT", "PACKAGE", "ADVISORY", "SYMBOL / REASON")]
    for f in order:
        w = f.witness
        reason = (
            w.symbol if w and w.path else (f.symbols.symbols[0] if f.symbols.symbols else f.note)
        )
        rows.append(
            (f.verdict.value, f"{f.advisory.package} {f.advisory.version}", f.advisory.id, reason)
        )
    widths = [max(len(r[i]) for r in rows) for i in range(3)]
    lines = [
        "  ".join(c.ljust(w) for c, w in zip(r[:3], widths, strict=True)) + "  " + r[3]
        for r in rows
    ]
    counts: dict[str, int] = {}
    for f in result.findings:
        counts[f.verdict.value] = counts.get(f.verdict.value, 0) + 1
    summary = ", ".join(f"{n} {k}" for k, n in sorted(counts.items()))
    return "\n".join(lines) + f"\n\n{len(result.findings)} advisories: {summary}\n"


# ---- OpenVEX 0.2.0 ---------------------------------------------------------


def render_openvex(result: ScanResult, product: str, now: datetime | None = None) -> str:
    stamp = (now or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%SZ")
    statements = []
    for f in result.findings:
        status = VEX_STATUS[f.verdict]
        stmt: dict[str, Any] = {
            "vulnerability": {"name": f.advisory.id, "aliases": list(f.advisory.aliases)},
            "products": [
                {
                    "@id": product,
                    "subcomponents": [{"@id": purl(f.advisory.package, f.advisory.version)}],
                }
            ],
            "status": status,
        }
        detail = explain(f, result.project.root)
        if status == "not_affected":
            stmt["justification"] = "vulnerable_code_not_in_execute_path"
            stmt["impact_statement"] = detail
        elif status == "affected":
            fixed = ", ".join(f.advisory.fixed_versions) or "a fixed version"
            stmt["action_statement"] = f"Upgrade {f.advisory.package} to {fixed}. {detail}"
        else:
            stmt["status_notes"] = detail
        statements.append(stmt)
    body = json.dumps(statements, sort_keys=True).encode()
    doc = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://openvex.dev/docs/public/reachvex-{hashlib.sha256(body).hexdigest()[:16]}",
        "author": "reachvex",
        "role": "Automated reachability analysis",
        "timestamp": stamp,
        "version": 1,
        "tooling": f"reachvex {__version__}",
        "statements": statements,
    }
    return json.dumps(doc, indent=2) + "\n"


# ---- CycloneDX 1.6 ---------------------------------------------------------


def render_cyclonedx(result: ScanResult, product: str, now: datetime | None = None) -> str:
    stamp = (now or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%SZ")
    components = {}
    vulns = []
    for f in result.findings:
        ref = purl(f.advisory.package, f.advisory.version)
        components[ref] = {
            "bom-ref": ref,
            "type": "library",
            "name": f.advisory.package,
            "version": f.advisory.version,
            "purl": ref,
        }
        analysis: dict[str, Any] = {
            "state": CDX_STATE[f.verdict],
            "detail": explain(f, result.project.root),
        }
        if analysis["state"] == "not_affected":
            analysis["justification"] = "code_not_reachable"
        vulns.append(
            {
                "id": f.advisory.id,
                "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{f.advisory.id}"},
                "references": [
                    {
                        "id": a,
                        "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{a}"},
                    }
                    for a in f.advisory.aliases
                ],
                "description": f.advisory.summary,
                "analysis": analysis,
                "affects": [{"ref": ref}],
            }
        )
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": stamp,
            "tools": {
                "components": [{"type": "application", "name": "reachvex", "version": __version__}]
            },
            "component": {"bom-ref": product, "type": "application", "name": product},
        },
        "components": sorted(components.values(), key=lambda c: c["bom-ref"]),
        "vulnerabilities": vulns,
    }
    return json.dumps(doc, indent=2) + "\n"


# ---- SARIF 2.1.0 -----------------------------------------------------------


def _location(step: Step, root: Path, line: int) -> dict[str, Any]:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": _rel(step.file, root)},
            "region": {"startLine": max(line, 1)},
        },
        "message": {"text": step.node},
    }


def render_sarif(result: ScanResult) -> str:
    root = result.project.root
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in result.findings:
        if f.verdict not in (Verdict.REACHABLE, Verdict.POSSIBLY_REACHABLE):
            continue
        w = f.witness
        rule_id = f.advisory.id
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": f"{f.advisory.package}:{rule_id}",
                "shortDescription": {"text": f.advisory.summary or rule_id},
                "helpUri": f"https://osv.dev/vulnerability/{rule_id}",
                "properties": {"tags": ["security", "dependency", "reachability"]},
            },
        )
        path = w.path if w else []
        # Report at the project's own call into the dependency: the last step
        # still inside the project, at the line where it makes the next call.
        anchor_idx = 0
        for i, step in enumerate(path):
            if step.file is not None and step.file.resolve().is_relative_to(root):
                anchor_idx = i
        if path:
            anchor = path[anchor_idx]
            line = path[anchor_idx + 1].call_line if anchor_idx + 1 < len(path) else anchor.line
            location = _location(anchor, root, line)
        else:
            location = {"physicalLocation": {"artifactLocation": {"uri": "requirements"}}}
        entry: dict[str, Any] = {
            "ruleId": rule_id,
            "level": "error" if f.verdict is Verdict.REACHABLE else "warning",
            "message": {
                "text": f"{f.advisory.package} {f.advisory.version} is "
                f"{f.verdict.value.replace('_', ' ')}: {explain(f, root)}"
            },
            "locations": [location],
            "partialFingerprints": {
                "reachvex/v1": hashlib.sha256(
                    f"{rule_id}:{f.advisory.package}".encode()
                ).hexdigest()[:32],
            },
            "properties": {
                "verdict": f.verdict.value,
                "package": f.advisory.package,
                "version": f.advisory.version,
            },
        }
        if path:
            entry["codeFlows"] = [
                {
                    "threadFlows": [
                        {"locations": [{"location": _location(s, root, s.line)} for s in path]}
                    ]
                }
            ]
        results.append(entry)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "reachvex",
                        "version": __version__,
                        "informationUri": TOOL_URL,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2) + "\n"
