# Changelog

## [Unreleased]

## [0.1.0]

First release.

- `reachvex scan` finds OSV advisories for the pinned dependencies in `uv.lock`, `poetry.lock`, `pylock.toml` or `requirements*.txt`, and decides for each one whether the vulnerable function is reachable from your code.
- Vulnerable symbols come from curated data and from the advisory's fix commit.
- Every verdict carries its reasoning, including the call path for reachable findings.
- Output as a table, JSON, OpenVEX, CycloneDX VEX or SARIF; `--offline` and `--osv-db` for air-gapped runs.
- Benchmark harness in `bench/` with results for real projects.
