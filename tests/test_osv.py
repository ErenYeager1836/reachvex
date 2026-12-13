import io
import json
import zipfile
from pathlib import Path

from reachvex.models import Advisory, Package
from reachvex.osv import OsvApi, OsvDatabase, affects, merge_aliases

DATA = Path(__file__).parent / "data" / "osv"


def record(events, versions=(), name="demo", withdrawn=None):
    rec = {
        "id": "TEST-1",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": name},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
                "versions": list(versions),
            }
        ],
    }
    if withdrawn:
        rec["withdrawn"] = withdrawn
    return rec


def test_range_introduced_fixed():
    rec = record([{"introduced": "1.0"}, {"fixed": "1.5"}])
    assert not affects(rec, Package("demo", "0.9"))
    assert affects(rec, Package("demo", "1.0"))
    assert affects(rec, Package("demo", "1.4.9"))
    assert affects(rec, Package("demo", "1.5rc1"))  # pre-release of the fix is still affected
    assert not affects(rec, Package("demo", "1.5"))


def test_range_last_affected_and_reintroduced():
    rec = record([{"introduced": "0"}, {"last_affected": "1.2"}, {"introduced": "2.0"}])
    assert affects(rec, Package("demo", "1.2"))
    assert not affects(rec, Package("demo", "1.3"))
    assert affects(rec, Package("demo", "2.1"))


def test_versions_list_wins_without_ranges():
    rec = record([], versions=["0.5.1"])
    assert affects(rec, Package("demo", "0.5.1"))


def test_name_normalisation_and_withdrawn():
    rec = record([{"introduced": "0"}], name="Demo_Pkg")
    assert affects(rec, Package("demo.pkg", "1"))
    assert not affects(
        record([{"introduced": "0"}], withdrawn="2024-01-01T00:00:00Z"), Package("demo", "1")
    )


def test_merge_aliases_prefers_ghsa_and_unions_refs():
    a = Advisory("PYSEC-1", "x", "1", aliases=("CVE-1", "GHSA-a"), fix_refs=("u1",))
    b = Advisory("GHSA-a", "x", "1", aliases=("CVE-1", "PYSEC-1"), fix_refs=("u1", "u2"))
    c = Advisory("GHSA-b", "x", "1")
    merged = merge_aliases([a, b, c])
    assert [m.id for m in merged] == ["GHSA-a", "GHSA-b"]
    assert merged[0].aliases == ("CVE-1", "PYSEC-1")
    assert merged[0].fix_refs == ("u1", "u2")


def test_database_directory_real_records():
    db = OsvDatabase(DATA)
    advs = db.query([Package("Jinja2", "2.10")])
    assert [a.id for a in advs] == ["GHSA-g3rq-g295-4j3m", "GHSA-h5c8-rqwp-cp95"]
    redos = advs[0]
    assert "PYSEC-2021-66" in redos.aliases and redos.cves == ("CVE-2020-28493",)
    assert (
        "https://github.com/pallets/jinja/commit/15ef8f09b659f9100610583938005a7a10472d4d"
        in redos.fix_refs
    )
    assert redos.fixed_versions == ("2.11.3",)
    assert db.query([Package("jinja2", "3.1.3")]) == []


def test_database_zip(tmp_path):
    zpath = tmp_path / "all.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        for f in DATA.glob("*.json"):
            zf.write(f, f.name)
    assert len(OsvDatabase(zpath).query([Package("jinja2", "3.1.2")])) == 1


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_api_batches_and_fetches_each_record_once():
    records = {p.stem: json.loads(p.read_text()) for p in DATA.glob("*.json")}
    calls = []

    def opener(req, timeout):
        calls.append(req.full_url)
        if req.full_url.endswith("/querybatch"):
            body = json.loads(req.data)
            results = [
                {"vulns": [{"id": "GHSA-g3rq-g295-4j3m"}, {"id": "PYSEC-2021-66"}]}
                for _ in body["queries"]
            ]
            return FakeResponse(json.dumps({"results": results}).encode())
        vid = req.full_url.rsplit("/", 1)[1]
        return FakeResponse(json.dumps(records[vid]).encode())

    api = OsvApi(opener=opener)
    advs = api.query([Package("jinja2", "2.10"), Package("jinja2", "2.11.2")], batch=1)
    assert [(a.id, a.version) for a in advs] == [
        ("GHSA-g3rq-g295-4j3m", "2.10"),
        ("GHSA-g3rq-g295-4j3m", "2.11.2"),
    ]
    assert sum(c.endswith("/vulns/PYSEC-2021-66") for c in calls) == 1
