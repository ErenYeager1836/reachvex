# a small app pinned to jinja2 2.11.2 (installed in .venv)
cat app.py
reachvex scan . --osv-db PyPI-all.zip
# why is the urlize ReDoS (CVE-2020-28493) reachable?
reachvex scan . --osv-db PyPI-all.zip --format json | jq -r '.findings[1].explanation'
