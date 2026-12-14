import textwrap
from pathlib import Path

from reachvex.models import Advisory
from reachvex.symbols import (
    FileChange,
    SymbolDatabase,
    SymbolSet,
    changed_functions,
    confidence_for,
    derive,
    guess_top_names,
    path_to_module,
)


def d(text: str) -> str:
    return textwrap.dedent(text).lstrip()


OLD = d('''
    import re

    _url_re = re.compile(r"(\\w+)+$")

    def urlize(text):
        """Turn URLs into links."""
        return _url_re.sub("", text)

    def untouched():
        return 1

    class Parser:
        def parse(self, data):
            return data.split(",")

        def other(self):
            return 2
''')


def test_body_change_marks_method():
    new = OLD.replace('data.split(",")', 'data.split(",", 100)')
    assert changed_functions(OLD, new) == ["Parser.parse"]


def test_docstring_and_comment_only_changes_are_ignored():
    new = OLD.replace("Turn URLs into links.", "Turn URLs into HTML links.")
    new = new.replace("    def untouched():\n", "    def untouched():\n        # note\n")
    assert changed_functions(OLD, new) == []


def test_module_constant_marks_users():
    new = OLD.replace('r"(\\w+)+$"', 'r"\\w+$"')
    assert changed_functions(OLD, new) == ["urlize"]


def test_new_helper_marks_existing_caller_only():
    new = OLD.replace(
        "    def untouched():",
        "    def _check(x):\n        return x\n\n    def untouched():",
    ).replace('return data.split(",")', 'return _check(data).split(",")')
    assert changed_functions(OLD, new) == ["Parser.parse"]


def test_nested_function_change():
    old = d("""
        def outer():
            def inner():
                return 1
            return inner
    """)
    new = old.replace("return 1", "return 2")
    assert changed_functions(old, new) == ["outer.inner"]


def test_deleted_file_marks_everything_changed():
    assert changed_functions(OLD, "") == ["Parser.other", "Parser.parse", "untouched", "urlize"]


def test_syntax_error_returns_nothing():
    assert changed_functions("def (", "x = 1") == []


def test_path_to_module():
    assert path_to_module("src/jinja2/utils.py", {"jinja2"}) == "jinja2.utils"
    assert path_to_module("jinja2/__init__.py", {"jinja2"}) == "jinja2"
    assert path_to_module("lib/yaml/constructor.py", {"yaml"}) == "yaml.constructor"
    assert path_to_module("tests/test_utils.py", {"jinja2"}) is None
    assert path_to_module("src/jinja2/tests/x.py", {"jinja2"}) is None
    assert path_to_module("docs/conf.py", {"docs"}) is None
    assert path_to_module("README.rst", {"jinja2"}) is None


def test_guess_top_names():
    assert "yaml" in guess_top_names("PyYAML")
    assert guess_top_names("Jinja2") == {"jinja2"}


def test_confidence():
    assert [confidence_for(n) for n in (0, 1, 3, 4, 11)] == [
        "none",
        "high",
        "high",
        "medium",
        "low",
    ]


def test_toml_round_trip():
    s = SymbolSet(
        "GHSA-x", "Jinja2", ["a.b"], "high", "derived", ["https://x/commit/1"], 'quote " here'
    )
    back = SymbolSet.from_toml(s.to_toml())
    assert back == SymbolSet(
        "GHSA-x", "jinja2", ["a.b"], "high", "derived", ["https://x/commit/1"], 'quote " here'
    )


class FakeFetcher:
    def __init__(self, changes):
        self.calls = []
        self._changes = changes

    def changes(self, url):
        self.calls.append(url)
        if url.endswith("broken"):
            raise RuntimeError("network down")
        return self._changes


def test_derive_maps_paths_and_records_failures():
    new = OLD.replace('data.split(",")', 'data.split(",", 100)')
    fetcher = FakeFetcher(
        [
            FileChange("src/lib/parse.py", OLD, new),
            FileChange("tests/test_parse.py", OLD, new),
        ]
    )
    adv = Advisory(
        "GHSA-1",
        "lib",
        "1.0",
        fix_refs=("https://github.com/o/r/commit/abc", "https://github.com/o/r/broken"),
    )
    result = derive(adv, {"lib"}, fetcher)  # type: ignore[arg-type]
    assert result.symbols == ["lib.parse.Parser.parse"]
    assert result.confidence == "high"
    assert result.fix_refs == ["https://github.com/o/r/commit/abc"]
    assert "network down" in result.note


def test_derive_without_fix_refs():
    result = derive(Advisory("GHSA-2", "lib", "1.0"), {"lib"}, FakeFetcher([]))  # type: ignore[arg-type]
    assert result.symbols == [] and result.confidence == "none"
    assert result.note == "no fix commit linked"


def test_database_prefers_curated_and_matches_aliases(tmp_path: Path):
    curated = tmp_path / "curated"
    cache = tmp_path / "cache"
    curated.mkdir()
    db = SymbolDatabase([curated], cache)
    adv = Advisory("GHSA-1", "lib", "1.0", aliases=("PYSEC-9",))
    assert db.get(adv) is None
    db.put(SymbolSet("GHSA-1", "lib", ["lib.a"], "high", "derived"))
    assert db.get(adv).symbols == ["lib.a"]
    (curated / "PYSEC-9.toml").write_text(
        SymbolSet("PYSEC-9", "lib", ["lib.b"], "high", "curated").to_toml()
    )
    got = db.get(adv)
    assert got.symbols == ["lib.b"] and got.advisory == "GHSA-1"


def test_class_attribute_change_marks_readers():
    old = d("""
        class Retry:
            REMOVE = frozenset(["Authorization"])

            def remove_headers(self, headers):
                return [h for h in headers if h not in self.REMOVE]

            def other(self):
                return 1
    """)
    new = old.replace('["Authorization"]', '["Authorization", "Cookie"]')
    assert changed_functions(old, new) == ["Retry.remove_headers"]
