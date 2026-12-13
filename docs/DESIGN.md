# reachvex design

reachvex answers one question per advisory: can the vulnerable function in
this dependency be called from this project? It answers with evidence (a call
path, or the reason it can't be sure) and writes the answer in formats other
tools already read: OpenVEX, CycloneDX VEX and SARIF.

## The two hard parts

**Which functions are vulnerable.** Python advisories don't say. In the
GitHub Advisory Database (snapshot of 15 Oct 2026), 0 of 6,566 reviewed PyPI
advisories carry function-level data, while 4,405 (67%) link a fix commit or
pull request. reachvex derives the functions from those fixes and stores the
result as reviewable data (see [Vulnerable symbols](#vulnerable-symbols)).

**Whether they are called.** Python is dynamic, so no static call graph is
both complete and precise. reachvex is built to make one error rare and to
report the other honestly (see [Error budget](#error-budget)).

## Pipeline

| Stage | Module | In | Out |
| --- | --- | --- | --- |
| 1. Inventory | `inventory.py` | pylock.toml, uv.lock, poetry.lock, requirements, or an environment | exact `name==version` pins |
| 2. Advisories | `osv.py` | pins | OSV advisories, GHSA/PYSEC duplicates merged |
| 3. Symbols | `symbols.py` | advisory fix commits | qualified function names with a confidence |
| 4. Reachability | `callgraph.py`, `reach.py` | project source + installed dependency source | a verdict and a witness path per symbol |
| 5. Report | `output.py` | findings | table, JSON, OpenVEX 0.2.0, CycloneDX 1.6, SARIF 2.1.0 |

reachvex has no runtime dependencies. It never imports or runs the code it
analyses; the only subprocesses are `git` (to fetch fixes) and the target
interpreter printing its `sys.path`.

## Vulnerable symbols

For each fix commit or pull request:

1. Fetch only that commit (`git fetch --depth=2 --filter=blob:none`). Pull
   requests fetch the PR head and the default branch back to shortly before
   the PR's first commit, then diff from the merge base.
2. For each changed `.py` file outside tests, docs and examples, parse the
   file before and after the fix and map every changed line to the innermost
   enclosing function or method.
3. Keep functions that exist in the vulnerable version and whose AST changed
   (docstring and comment edits compare equal). A new helper added by the fix
   doesn't count; the existing function that now calls it does.
4. A changed module-level assignment (a regex, an allow-list) marks every
   function that reads that name. A changed class attribute marks every
   function that reads `x.NAME`.
5. Map repository paths to import paths with the installed distribution's
   top-level names (from `RECORD` / `top_level.txt`), which handles `src/`
   layouts and renamed packages.

Confidence: `high` for 1 to 3 functions, `medium` for 4 to 10, `low` above.
With no usable fix, the advisory is judged at package level: if the package is
imported, the verdict is `possibly_reachable`, never `unreachable`.

Curated files (`src/reachvex/data/symbols/<ID>.toml`, or `--symbols DIR`)
override derived ones, so a wrong guess is fixed by a reviewed pull request.

## Call graph

The graph is demand-driven: exploration starts at the project's modules and
functions, and a dependency module is parsed only when reachable code imports
it. Nodes are qualified names (`pkg.mod.Class.method`, `pkg.mod.<module>` for
top-level code).

Resolved precisely (strong edges):

- imports of every form, re-exports through `__init__`, star imports;
- module attributes, classes and their MRO, `self`, `super()`, constructors;
- parameter and return annotations, including `Optional[X]`, `X | None` and
  string annotations;
- simple local type flow (`p = Parser(); p.parse()`), `with X() as x`,
  `self.attr = X()` in any method;
- references that aren't calls (callbacks, handler lists), `getattr` with a
  literal name, `importlib.import_module` with a literal;
- importing a module runs its top-level code and its parent packages'.

Resolved by name only (weak edges): a method call on a value of unknown type
matches every loaded class that defines that method name, but only classes in
packages the calling package can see through its own imports. `flask` calling
`x.send()` can't mean `requests.Session.send`, because flask doesn't import
requests.

Two rules recover entry points that frameworks hide:

- **Registering decorators.** A function under any decorator other than known
  wrappers (`property`, `staticmethod`, `functools.wraps`, `lru_cache`, ...) is
  assumed to be registered somewhere (`@app.route`, `@click.command`,
  `@receiver`), so it becomes reachable when its module is imported.
- **Configuration strings.** A string in the project's own code that names an
  existing module, class or function (`"myapp.tasks.cleanup"`,
  `"django.contrib.sessions.backends.db"`) is an edge. This is how Django
  settings, Celery routes and logging config reach code.

## Verdicts

| Verdict | Meaning | OpenVEX | CycloneDX |
| --- | --- | --- | --- |
| `reachable` | path from an entry point using strong edges only | `affected` | `exploitable` |
| `possibly_reachable` | path needs a weak edge, or dynamic code could reach the module, or symbols unknown and the package is imported | `under_investigation` | `in_triage` |
| `unreachable` | module loaded by reachable code, but no path to the symbol | `not_affected`, `vulnerable_code_not_in_execute_path` | `not_affected`, `code_not_reachable` |
| `not_imported` | no reachable code imports the module | `not_affected`, `vulnerable_code_not_in_execute_path` | `not_affected`, `code_not_reachable` |
| `unknown` | the package source was not found | `under_investigation` | `in_triage` |

An advisory with several symbols takes the most-reachable verdict among them.

## Dynamic Python

Every case is detected and listed in the evidence; what it does to a verdict:

| Feature | Handling | Effect |
| --- | --- | --- |
| `getattr(obj, name)` with computed name | if `obj` is a known class, instance or module, it can dispatch to any of its members | blocks `unreachable` for that class's methods or that module's functions |
| `importlib.import_module(expr)` / `__import__` | literal prefix kept (`"pkg.plugins." + n`) | in project code, or with a matching prefix in the vulnerable package, blocks `unreachable` |
| generic import helpers in other libraries (`import_string(path)`) | the path comes from configuration, already followed as config strings | no effect |
| `eval` / `exec` | recorded | no effect on verdicts; listed |
| `__getattr__` on a class | method calls on its instances become weak | `possibly_reachable` |
| unresolved base class (C extension, missing source) | method calls on its instances become weak | `possibly_reachable` |
| C extensions | no source, path ends there | vulnerabilities inside C code are judged at package level |
| `pickle` / `yaml.load` constructors, operator dunders, `__iter__` | not modelled | documented limitation |

## Error budget

Calling reachable code `unreachable` hides a real risk and produces a
`not_affected` statement that other tools trust. Calling unreachable code
`reachable` costs a developer a look. So:

- **Unsafe suppression rate** (an advisory marked `unreachable`/`not_imported`
  whose vulnerable function demonstrably runs): target zero, measured by the
  benchmark against each project's own test suite.
- **Alert reduction** (share of advisories marked `unreachable` or
  `not_imported`): reported as measured.

Choices that trade precision for recall: every project function is an entry
point by default (`--entry` narrows it); unknown receivers become weak edges
instead of being dropped; any branch is assumed live; low-confidence symbols
fall back to package level. Choices that trade recall for precision: test code
is not an entry point (`--include-tests`); weak edges are limited by package
visibility; library-internal generic import helpers don't block verdicts.

## Benchmark

`bench/run.py` installs real projects at a pinned release with dependencies
no newer than that release (`uv --exclude-newer`), scans them, then runs their
own test suites under a tracer that records every executed function of the
affected packages. A vulnerable function that ran is reachable for certain;
if reachvex suppressed that advisory, it counts as an unsafe suppression.
Tests not running a function proves nothing, so the benchmark can't count
false `reachable` verdicts automatically; those need manual review of the
witness paths.

`tests/test_callgraph.py` is the micro-suite: one Python feature per case.
