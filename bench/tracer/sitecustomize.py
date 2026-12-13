"""Record which functions of watched packages run, for the benchmark.

Loaded through PYTHONPATH when REACHVEX_TRACE_OUT is set. Every Python
function call whose module belongs to a top-level package listed in
REACHVEX_TRACE_TOPS is recorded as ``module.qualname`` (``<locals>``
removed) and written, one per line, to REACHVEX_TRACE_OUT.<pid> at exit.
"""

import atexit
import os
import sys
import threading

_out = os.environ.get("REACHVEX_TRACE_OUT")
_tops = set(filter(None, os.environ.get("REACHVEX_TRACE_TOPS", "").split(",")))

if _out and _tops:
    _seen_codes = set()
    _names = set()

    def _profile(frame, event, arg):
        if event != "call":
            return
        code = frame.f_code
        if code in _seen_codes:
            return
        _seen_codes.add(code)
        module = frame.f_globals.get("__name__", "")
        if module.split(".")[0] in _tops:
            qual = getattr(code, "co_qualname", code.co_name).replace(".<locals>", "")
            _names.add(f"{module}.{qual}")

    sys.setprofile(_profile)
    threading.setprofile(_profile)

    @atexit.register
    def _dump():
        sys.setprofile(None)
        with open(f"{_out}.{os.getpid()}", "w") as fh:
            fh.write("\n".join(sorted(_names)))
