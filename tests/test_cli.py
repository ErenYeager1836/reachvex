import json
from pathlib import Path

from reachvex.cli import main

DATA = Path(__file__).parent / "data" / "osv"


def test_scan_json_offline(tmp_path, capsys):
    (tmp_path / "requirements.txt").write_text("jinja2==2.10\nsix==1.16.0\n")
    code = main(["scan", str(tmp_path), "--osv-db", str(DATA), "--format", "json"])
    assert code == 1
    report = json.loads(capsys.readouterr().out)
    assert [a["id"] for a in report["advisories"]] == ["GHSA-g3rq-g295-4j3m", "GHSA-h5c8-rqwp-cp95"]
    assert report["advisories"][0]["verdict"] == "unanalysed"


def test_scan_clean_table(tmp_path, capsys):
    (tmp_path / "requirements.txt").write_text("jinja2==3.1.6\nflask>=2\n")
    code = main(["scan", str(tmp_path), "--osv-db", str(DATA)])
    out = capsys.readouterr()
    assert code == 0
    assert "No known advisories" in out.out
    assert "flask is not pinned" in out.err


def test_missing_deps_is_an_error(tmp_path, capsys):
    assert main(["scan", str(tmp_path), "--osv-db", str(DATA)]) == 2
    assert "no lockfile" in capsys.readouterr().err
