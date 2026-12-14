"""Call-graph micro-suite: one Python feature per case.

Each case writes a tiny project (``app/``) and a fake installed library
(``site/lib/``), explores from every project function, and checks the verdict
for symbols in the library. ``lib.vuln.bad`` is the "vulnerable" function
unless a case says otherwise.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from reachvex.callgraph import CallGraph
from reachvex.modules import ModuleFinder, discover_project
from reachvex.reach import Reachability, Verdict

LIB = {
    "lib/__init__.py": "from .api import load, Client\n",
    "lib/api.py": """
        from . import vuln
        from .vuln import Parser

        def load(data):
            return vuln.bad(data)

        def safe(data):
            return data

        class Client:
            def __init__(self):
                self.parser = Parser()

            def fetch(self, x):
                return self.parser.parse(x)

            def ping(self):
                return 1
    """,
    "lib/vuln.py": """
        def bad(data):
            return data

        def other():
            return 0

        class Parser:
            def parse(self, x):
                return bad(x)

            def tokens(self):
                return []
    """,
    "lib/unused.py": """
        from .vuln import bad
        def f():
            bad(1)
    """,
}


def analyse(tmp_path: Path, app: dict[str, str], lib: dict[str, str] | None = None) -> Reachability:
    for rel, text in {**(LIB if lib is None else lib)}.items():
        path = tmp_path / "site" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text))
    for rel, text in app.items():
        path = tmp_path / "proj" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text))
    project = discover_project(tmp_path / "proj")
    graph = CallGraph(ModuleFinder([*project.import_roots, tmp_path / "site"]))
    graph.project_modules = set(project.modules)
    roots = graph.module_roots(project.modules)
    graph.explore(roots)
    return Reachability(graph, roots)


def verdict(tmp_path: Path, app: str, symbol: str = "lib.vuln.bad", **kw: dict[str, str]) -> str:
    r = analyse(tmp_path, {"main.py": app}, **kw)
    return r.check(symbol).verdict.value


CASES = [
    # (id, app code, symbol, expected)
    ("direct-call", "import lib.vuln\nlib.vuln.bad(1)\n", "lib.vuln.bad", "reachable"),
    (
        "from-import",
        "from lib.vuln import bad\ndef f():\n    bad(1)\n",
        "lib.vuln.bad",
        "reachable",
    ),
    ("alias-import", "import lib.vuln as v\ndef f():\n    v.bad(1)\n", "lib.vuln.bad", "reachable"),
    ("re-export", "import lib\ndef f():\n    lib.load(1)\n", "lib.vuln.bad", "reachable"),
    ("through-library", "from lib import load\nload(1)\n", "lib.vuln.bad", "reachable"),
    ("not-called", "from lib.api import safe\nsafe(1)\n", "lib.vuln.bad", "unreachable"),
    ("never-imported", "x = 1\n", "lib.vuln.bad", "not_imported"),
    (
        "constructor-and-self-attr",
        "from lib import Client\ndef f():\n    Client().fetch(1)\n",
        "lib.vuln.bad",
        "reachable",
    ),
    (
        "constructor-only",
        "from lib import Client\ndef f():\n    Client().ping()\n",
        "lib.vuln.Parser.parse",
        "unreachable",
    ),
    (
        "method-on-local",
        "from lib.vuln import Parser\ndef f():\n    p = Parser()\n    p.parse(1)\n",
        "lib.vuln.Parser.parse",
        "reachable",
    ),
    (
        "other-method-not-reached",
        "from lib.vuln import Parser\ndef f():\n    p = Parser()\n    p.tokens()\n",
        "lib.vuln.Parser.parse",
        "unreachable",
    ),
    (
        "annotation",
        "from lib.vuln import Parser\ndef f(p: Parser):\n    p.parse(1)\n",
        "lib.vuln.Parser.parse",
        "reachable",
    ),
    (
        "string-annotation",
        "from lib.vuln import Parser\ndef f(p: 'Parser'):\n    p.parse(1)\n",
        "lib.vuln.Parser.parse",
        "reachable",
    ),
    (
        "optional-annotation",
        "from typing import Optional\nfrom lib.vuln import Parser\n"
        "def f(p: Optional[Parser]):\n    p.parse(1)\n",
        "lib.vuln.Parser.parse",
        "reachable",
    ),
    (
        "unknown-receiver-is-weak",
        "import lib.vuln\ndef f(x):\n    x.parse(1)\n",
        "lib.vuln.Parser.parse",
        "possibly_reachable",
    ),
    (
        "callback-reference",
        "from lib.vuln import bad\nhandlers = [bad]\n",
        "lib.vuln.bad",
        "reachable",
    ),
    (
        "getattr-literal",
        "import lib.vuln\ndef f():\n    getattr(lib.vuln, 'bad')(1)\n",
        "lib.vuln.bad",
        "reachable",
    ),
    (
        "function-local-import",
        "def f():\n    from lib.vuln import bad\n    bad(1)\n",
        "lib.vuln.bad",
        "reachable",
    ),
    (
        "import-module-literal",
        "import importlib\ndef f():\n    importlib.import_module('lib.vuln').bad(1)\n",
        "lib.vuln.other",
        "unreachable",
    ),
    (
        "dynamic-import-blocks",
        "import importlib\nimport lib.vuln\ndef f(n):\n    importlib.import_module('lib.' + n)\n",
        "lib.vuln.bad",
        "possibly_reachable",
    ),
    ("config-string", "SETTINGS = {'handler': 'lib.vuln.bad'}\n", "lib.vuln.bad", "reachable"),
    ("class-symbol", "from lib.vuln import Parser\nParser()\n", "lib.vuln.Parser", "reachable"),
    ("module-symbol", "import lib.vuln\n", "lib.vuln", "reachable"),
    ("missing-symbol-falls-back", "import lib.vuln\n", "lib.vuln.gone", "reachable"),
    ("unknown-package", "x = 1\n", "otherlib.mod.f", "unknown"),
]


@pytest.mark.parametrize(
    ("app", "symbol", "expected"), [c[1:] for c in CASES], ids=[c[0] for c in CASES]
)
def test_case(tmp_path: Path, app: str, symbol: str, expected: str) -> None:
    assert verdict(tmp_path, app, symbol) == expected


def test_inheritance_and_super(tmp_path: Path) -> None:
    app = """
        from lib.vuln import Parser

        class Mine(Parser):
            def parse(self, x):
                return super().parse(x)

        def f():
            Mine().parse(1)
    """
    assert verdict(tmp_path, app, "lib.vuln.Parser.parse") == "reachable"


def test_inherited_method(tmp_path: Path) -> None:
    app = """
        from lib.vuln import Parser
        class Mine(Parser):
            pass
        def f():
            m = Mine()
            m.parse(1)
    """
    assert verdict(tmp_path, app, "lib.vuln.Parser.parse") == "reachable"


def test_registering_decorator_makes_function_live(tmp_path: Path) -> None:
    lib = {
        **LIB,
        "lib/web.py": """
        from .vuln import bad
        class App:
            def route(self, path):
                def deco(fn):
                    return fn
                return deco
        app = App()

        @app.route("/x")
        def view():
            return bad(1)

        @property
        def not_registered():
            return bad(2)
    """,
    }
    r = analyse(tmp_path, {"main.py": "import lib.web\n"}, lib=lib)
    assert r.check("lib.web.view").verdict is Verdict.REACHABLE
    assert r.check("lib.web.not_registered").verdict is Verdict.UNREACHABLE


def test_witness_path_has_locations(tmp_path: Path) -> None:
    r = analyse(tmp_path, {"main.py": "from lib import load\n\ndef go():\n    load(1)\n"})
    result = r.check("lib.vuln.bad")
    assert [s.node for s in result.path] == ["main.go", "lib.api.load", "lib.vuln.bad"]
    assert result.path[1].call_line == 4
    assert result.path[2].file is not None and result.path[2].file.name == "vuln.py"


def test_weak_edge_added_when_class_loads_later(tmp_path: Path) -> None:
    # x.parse() is seen before lib.vuln (which defines Parser.parse) is imported.
    app = """
        def f(x):
            x.parse(1)

        def g():
            import lib.vuln
    """
    assert verdict(tmp_path, app, "lib.vuln.Parser.parse") == "possibly_reachable"


def test_tests_are_not_entry_points(tmp_path: Path) -> None:
    r = analyse(
        tmp_path, {"main.py": "x = 1\n", "tests/test_x.py": "from lib.vuln import bad\nbad(1)\n"}
    )
    assert r.check("lib.vuln.bad").verdict is Verdict.NOT_IMPORTED


def test_syntax_error_in_library_is_tolerated(tmp_path: Path) -> None:
    lib = {**LIB, "lib/broken.py": "def (:\n"}
    r = analyse(
        tmp_path, {"main.py": "import lib.broken\nfrom lib import load\nload(1)\n"}, lib=lib
    )
    assert r.check("lib.vuln.bad").verdict is Verdict.REACHABLE


def test_relative_imports_in_project(tmp_path: Path) -> None:
    r = analyse(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "pkg/a.py": "from .b import helper\ndef run():\n    helper()\n",
            "pkg/b.py": "from lib.vuln import bad\ndef helper():\n    bad(1)\n",
        },
    )
    result = r.check("lib.vuln.bad")
    assert result.verdict is Verdict.REACHABLE


def test_src_layout(tmp_path: Path) -> None:
    r = analyse(
        tmp_path,
        {
            "src/pkg/__init__.py": "",
            "src/pkg/cli.py": "from pkg.core import go\ngo()\n",
            "src/pkg/core.py": "from lib import load\ndef go():\n    load(1)\n",
        },
    )
    assert r.check("lib.vuln.bad").verdict is Verdict.REACHABLE


def test_virtual_dispatch_reaches_subclass_override(tmp_path: Path) -> None:
    lib = {
        **LIB,
        "lib/server.py": """
        class Delegate:
            def finish(self):
                pass

        class Connection:
            def read(self, delegate: Delegate):
                delegate.finish()
    """,
        "lib/web.py": """
        from .server import Delegate
        from .vuln import bad

        class Handler(Delegate):
            def finish(self):
                bad(1)
    """,
    }
    app = (
        "from lib.server import Connection\nimport lib.web\n"
        "def f(c: Connection):\n    c.read(None)\n"
    )
    r = analyse(tmp_path, {"main.py": app}, lib=lib)
    result = r.check("lib.web.Handler.finish")
    assert result.verdict is Verdict.REACHABLE
    assert result.path[-1].kind == "virtual"
