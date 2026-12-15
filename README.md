# reachvex

[![CI](https://github.com/ErenYeager1836/reachvex/actions/workflows/ci.yml/badge.svg)](https://github.com/ErenYeager1836/reachvex/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/reachvex)](https://pypi.org/project/reachvex/)
[![Downloads](https://img.shields.io/pypi/dm/reachvex)](https://pypistats.org/packages/reachvex)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![Runtime dependencies: 0](https://img.shields.io/badge/runtime%20deps-0-brightgreen.svg)](pyproject.toml)

**Is the vulnerable function in your Python dependency actually called by your
code?** reachvex answers that for every OSV advisory on your pinned
dependencies, shows the call path as evidence, and writes the answer as
OpenVEX, CycloneDX VEX or SARIF so your existing scanner can act on it.

![Demo: a real run, recorded from docs/demo/demo.sh](docs/demo.gif)

```console
$ reachvex scan .
VERDICT             PACKAGE          ADVISORY             SYMBOL / REASON
reachable           jinja2 2.11.2    GHSA-g3rq-g295-4j3m  jinja2.utils.urlize
reachable           requests 2.20.0  GHSA-9hjg-9r4m-mvj7  requests.utils.get_netrc_auth
possibly_reachable  urllib3 1.24.1   GHSA-g4mx-q9vg-27p4  urllib3.connectionpool.HTTPConnectionPool.urlopen
unreachable         flask 1.1.4      GHSA-m2qf-hxjv-5gpq  flask.sessions.SecureCookieSessionInterface.save_session
not_imported        jinja2 2.11.2    GHSA-q2x7-8rv6-6q7h  jinja2.sandbox.SandboxedEnvironment.call
...
```

Every verdict comes with its reasoning, for example:

```text
GHSA-g3rq-g295-4j3m (jinja2 2.11.2): reachable
  app.index            app.py:9
  -> flask.templating.render_template_string
  -> ...
  -> jinja2.utils.urlize     ReDoS in the URL regex; fixed in 2.11.3
```

## Why

Dependency scanners report every advisory that matches a version, whether or
not the vulnerable code can run. Go has had an answer for years
(`govulncheck`): its advisories name the vulnerable symbols and a call graph
checks them. Python has neither half. In the GitHub Advisory Database
(snapshot of 15 Oct 2026), **0 of 6,566** reviewed PyPI advisories name the
vulnerable functions, while **4,405 (67%)** link the commit that fixed them.

reachvex closes both gaps:

1. **It derives the vulnerable functions from the fix.** It fetches the fix
   commit with git, parses both versions of each changed file, and keeps the
   functions that existed in the vulnerable version and really changed. A
   changed regex or allow-list marks the functions that use it. For
   CVE-2020-28493 it finds `jinja2.utils.urlize`; for CVE-2023-32681 it finds
   `requests.sessions.SessionRedirectMixin.rebuild_proxies`.
2. **It checks them against a call graph** of your code and the installed
   source of your dependencies, and it measures how often it is wrong on real
   projects (see [Results](#results)).

## Install and run

```console
$ pipx install reachvex
$ cd your-project
$ reachvex scan .                      # discovers uv.lock, poetry.lock, pylock.toml or requirements*.txt
$ reachvex scan . --format openvex -o vex.json
$ reachvex scan . --format sarif -o reachvex.sarif
```

reachvex reads your dependencies' source from the project's `.venv` (or
`--python path/to/python`, or `--site-packages DIR`), so install the project
first. It needs `git` on `PATH` to fetch fixes; results are cached in
`~/.cache/reachvex`. `--offline` uses only cached and curated data, and
`--osv-db PyPI-all.zip` reads the [OSV PyPI export](https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip)
instead of calling api.osv.dev.

| Option | Purpose |
| --- | --- |
| `--entry NAME` | Restrict entry points to a module or function (repeatable). Default: every module and function in the project. |
| `--include-tests` | Count test code as entry points. |
| `--fail-on` | Exit 1 when a finding is `reachable` (default), `possibly_reachable`, `any`, or `never`. |
| `--symbols DIR` | Extra curated symbol files that override derived ones. |
| `--format` | `table`, `json`, `openvex`, `cyclonedx`, `sarif`. |

## Verdicts

| Verdict | Meaning | OpenVEX status |
| --- | --- | --- |
| `reachable` | A call path from your code to a vulnerable function, every hop resolved from the code. | `affected` |
| `possibly_reachable` | A path exists only through a call on a value of unknown type, or dynamic code could reach the module, or the vulnerable functions are unknown and the package is imported. | `under_investigation` |
| `unreachable` | The vulnerable module is loaded, but nothing calls the vulnerable functions. | `not_affected` (`vulnerable_code_not_in_execute_path`) |
| `not_imported` | No reachable code imports the vulnerable module. | `not_affected` (`vulnerable_code_not_in_execute_path`) |
| `unknown` | The package's source wasn't found. | `under_investigation` |

The tool is tuned so that `not_affected` is trustworthy: when it can't rule a
path out, it says `possibly_reachable`, not `unreachable`.

## Results

`bench/run.py` installs each project at a past release with
`uv --exclude-newer` set to the release date, so its dependencies carry the
advisories that were open at the time. It then scans the project and runs the
project's own test suite under a profiler, recording every function the tests
execute. A finding the tool marks `unreachable` or `not_imported` whose
vulnerable function ran during the tests is an *unsafe suppression*.

| Project | Advisories | Reachable | Possibly | Unreachable | Not imported | Unknown | Alert reduction | Confirmed by tests | Unsafe suppressions | Scan time |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cookiecutter 1.7.2 | 24 | 11 | 12 | 0 | 1 | 0 | 4% | 8 | 0 | 3.9 s |
| httpie 2.2.0 | 23 | 7 | 15 | 0 | 1 | 0 | 4% | 18 | 0 | 7.2 s |
| mkdocs 1.1.2 | 101 | 65 | 28 | 2 | 6 | 0 | 8% | 1 | 0 | 10.4 s |
| pelican 4.5.0 | 9 | 4 | 5 | 0 | 0 | 0 | 0% | 3 | 0 | 4.6 s |
| **All** | 157 | 87 | 60 | 2 | 8 | 0 | 6% | 30 | 0 | |

Across 157 advisories in four projects, reachvex suppressed 10 (6%) and none of
them was an unsafe suppression. 30 `reachable` or `possibly_reachable` verdicts
were confirmed by the tests actually running the vulnerable function. The
suppressions are the cases you would expect: sandbox code in Jinja2 that the
project never imports, a Pygments lexer nothing loads, and NLTK and `future`
modules pulled in by mkdocs' search plugin but never called.

The alert reduction is modest on purpose. The tool only says `not_affected`
when no path exists, and these projects call most of what they depend on.
The test-suite check is only as strong as the suite: mkdocs 1.1.2's tests
mostly fail to import against its dependencies of the day (15 of 16 errored),
so its "confirmed by tests" count is low. Reproduce with
`python bench/run.py` (see `bench/projects.toml`).

## Use it in CI

```yaml
- uses: actions/setup-python@v5
  with: { python-version: "3.12" }
- run: pip install -r requirements.txt
- uses: ErenYeager1836/reachvex@main
  with: { fail-on: reachable }
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: reachvex.sarif }
```

The OpenVEX file can be passed to Trivy (`trivy fs --vex vex.json .`) or Grype
(`grype --vex vex.json`) so they stop reporting the advisories reachvex shows
are not in the execute path. The SARIF report uploads to GitHub code scanning,
with the full call path as a code flow, and can be imported into Jira with
[sarif-triage](https://github.com/ErenYeager1836/sarif-triage).

## How it works

```text
lockfile ─▶ inventory ─▶ OSV advisories ─▶ vulnerable symbols ─▶ call graph ─▶ verdicts ─▶ VEX / SARIF
                                            (from fix commits)    (project + installed deps)
```

- **Call graph.** Built on `ast`, demand-driven: a dependency module is parsed
  only when reachable code imports it, so a Flask app with 196 dependency
  modules takes about 2 seconds. Calls resolve through imports and
  re-exports, class hierarchies, `self` and `super()`, annotations and simple
  local type flow. Calls on values of unknown type become *weak* edges
  matched by method name, limited to packages the caller can see through its
  imports.
- **Framework entry points.** Functions under registering decorators
  (`@app.route`, `@click.command`, `@receiver`) are live once their module is
  imported, and strings in your code that name modules or functions (Django
  settings, Celery routes) are followed.
- **Dynamic Python.** Computed `getattr` on a known class, dynamic imports in
  your code, `__getattr__` and unresolved base classes are detected and turn a
  would-be `unreachable` into `possibly_reachable`, with the reason listed.

The full reasoning, including what is not modelled, is in
[docs/DESIGN.md](docs/DESIGN.md).

## Limitations

- Static analysis of Python can't see everything: `eval`, pickled objects,
  operator dunders and C extensions are not followed. These are listed in
  [the design](docs/DESIGN.md#dynamic-python).
- Derived symbols are only as good as the fix commit. A fix that refactors a
  whole module produces a long, low-confidence symbol list; a fix with no
  linked commit falls back to package-level judgement. Curated files fix both.
- Branches are not evaluated: code behind a feature flag counts as live.

## Correcting symbols

A wrong or missing symbol list is fixed with a file in
`src/reachvex/data/symbols/<ADVISORY-ID>.toml`:

```toml
advisory = "GHSA-g3rq-g295-4j3m"
package = "jinja2"
source = "curated"
confidence = "high"
symbols = ["jinja2.utils.urlize"]
fix_refs = ["https://github.com/pallets/jinja/commit/15ef8f09b659f9100610583938005a7a10472d4d"]
note = "ReDoS in the URL regex used by urlize."
```

## Development

```console
$ uv sync --group dev
$ uv run pytest            # unit tests and the call-graph micro-suite
$ uv run ruff check . && uv run mypy
$ uv run python bench/run.py --osv-db PyPI-all.zip   # real-project benchmark (slow)
```

## Licence

Apache-2.0. OSV data is CC-BY 4.0 from the GitHub Advisory Database and the
PyPA Advisory Database.
