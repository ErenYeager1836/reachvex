import json
import textwrap
from pathlib import Path

import pytest

from reachvex.cli import main

OSV = Path(__file__).parent / "data" / "osv"


@pytest.fixture
def project(tmp_path: Path) -> dict[str, Path]:
    """A project using jinja2 2.10 against a fake installed jinja2 package."""
    site = tmp_path / "site"
    (site / "jinja2").mkdir(parents=True)
    (site / "jinja2" / "__init__.py").write_text("from .utils import urlize, escape\n")
    (site / "jinja2" / "utils.py").write_text(
        textwrap.dedent("""
        def urlize(text):
            return text

        def escape(text):
            return text
    """)
    )
    (site / "jinja2" / "filters.py").write_text("def do_xmlattr(d):\n    return d\n")
    info = site / "Jinja2-2.10.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: Jinja2\nVersion: 2.10\n")
    (info / "RECORD").write_text("jinja2/__init__.py,,\njinja2/utils.py,,\n")

    symbols = tmp_path / "symbols"
    symbols.mkdir()
    (symbols / "GHSA-g3rq-g295-4j3m.toml").write_text(
        'advisory = "GHSA-g3rq-g295-4j3m"\npackage = "jinja2"\nsource = "curated"\n'
        'confidence = "high"\nsymbols = ["jinja2.utils.urlize"]\n'
    )
    (symbols / "GHSA-h5c8-rqwp-cp95.toml").write_text(
        'advisory = "GHSA-h5c8-rqwp-cp95"\npackage = "jinja2"\nsource = "curated"\n'
        'confidence = "high"\nsymbols = ["jinja2.filters.do_xmlattr"]\n'
    )

    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "requirements.txt").write_text("jinja2==2.10\nsix==1.16.0\n")
    (proj / "app.py").write_text(
        "from jinja2 import urlize\n\ndef show(t):\n    return urlize(t)\n"
    )
    return {"proj": proj, "site": site, "symbols": symbols, "cache": tmp_path / "cache"}


def run(project: dict[str, Path], *extra: str) -> int:
    return main(
        [
            "scan",
            str(project["proj"]),
            "--osv-db",
            str(OSV),
            "--offline",
            "--site-packages",
            str(project["site"]),
            "--symbols",
            str(project["symbols"]),
            "--cache-dir",
            str(project["cache"]),
            *extra,
        ]
    )


def test_json_verdicts_and_path(project, capsys):
    assert run(project, "--format", "json") == 1
    report = json.loads(capsys.readouterr().out)
    by_id = {f["id"]: f for f in report["findings"]}
    redos = by_id["GHSA-g3rq-g295-4j3m"]
    assert redos["verdict"] == "reachable"
    assert [s["function"] for s in redos["path"]] == ["app.show", "jinja2.utils.urlize"]
    assert redos["path"][1]["called_at_line"] == 4
    assert by_id["GHSA-h5c8-rqwp-cp95"]["verdict"] == "not_imported"
    assert by_id["GHSA-h5c8-rqwp-cp95"]["vex_status"] == "not_affected"


def test_openvex(project, capsys):
    run(project, "--format", "openvex", "--product", "pkg:pypi/demo@1.0")
    doc = json.loads(capsys.readouterr().out)
    assert doc["@context"] == "https://openvex.dev/ns/v0.2.0"
    stmts = {s["vulnerability"]["name"]: s for s in doc["statements"]}
    assert stmts["GHSA-g3rq-g295-4j3m"]["status"] == "affected"
    assert "2.11.3" in stmts["GHSA-g3rq-g295-4j3m"]["action_statement"]
    na = stmts["GHSA-h5c8-rqwp-cp95"]
    assert na["status"] == "not_affected"
    assert na["justification"] == "vulnerable_code_not_in_execute_path"
    assert na["products"][0]["subcomponents"][0]["@id"] == "pkg:pypi/jinja2@2.10"


def test_cyclonedx(project, capsys):
    run(project, "--format", "cyclonedx")
    doc = json.loads(capsys.readouterr().out)
    assert doc["specVersion"] == "1.6"
    states = {v["id"]: v["analysis"] for v in doc["vulnerabilities"]}
    assert states["GHSA-g3rq-g295-4j3m"]["state"] == "exploitable"
    assert states["GHSA-h5c8-rqwp-cp95"] == {
        "state": "not_affected",
        "justification": "code_not_reachable",
        "detail": states["GHSA-h5c8-rqwp-cp95"]["detail"],
    }


def test_sarif_points_at_project_call(project, capsys):
    run(project, "--format", "sarif")
    doc = json.loads(capsys.readouterr().out)
    results = doc["runs"][0]["results"]
    assert [r["ruleId"] for r in results] == ["GHSA-g3rq-g295-4j3m"]
    loc = results[0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "app.py"
    assert loc["region"]["startLine"] == 4
    assert len(results[0]["codeFlows"][0]["threadFlows"][0]["locations"]) == 2


def test_table_and_fail_on(project, capsys, tmp_path):
    out = tmp_path / "report.txt"
    assert run(project, "--fail-on", "never", "-o", str(out)) == 0
    text = out.read_text()
    assert "reachable" in text and "2 advisories" in text
    assert "six" not in text


def test_offline_without_symbols_falls_back_to_package(project, capsys):
    for f in project["symbols"].glob("*.toml"):
        f.unlink()
    run(project, "--format", "json")
    report = json.loads(capsys.readouterr().out)
    assert {f["verdict"] for f in report["findings"]} == {"possibly_reachable"}


def test_missing_deps_is_an_error(tmp_path, capsys):
    assert main(["scan", str(tmp_path), "--osv-db", str(OSV)]) == 2
    assert "no lockfile" in capsys.readouterr().err
