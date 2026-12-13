# reachvex

Decide whether the vulnerable function named in a Python security advisory can
actually be called from your code, and report the answer as OpenVEX and SARIF.

**Status: early development.** The dependency inventory and OSV lookup work;
the call graph, vulnerable-symbol extraction and VEX output are in progress.

```console
$ reachvex scan path/to/project                 # queries api.osv.dev
$ reachvex scan . --osv-db PyPI-all.zip --format json   # offline OSV export
```

Licensed under Apache-2.0.
