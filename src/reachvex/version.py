"""A small PEP 440 version parser, enough to order versions for OSV ranges.

reachvex has no runtime dependencies, so it does not use ``packaging``. The
ordering here follows PEP 440: epoch, release, then dev < pre < final < post,
with local labels sorting after the public version they extend. The tests
check it against ``packaging`` on a list of tricky versions.
"""

from __future__ import annotations

import functools
import re

_VERSION = re.compile(
    r"""^\s*v?
    (?:(?P<epoch>\d+)!)?
    (?P<release>\d+(?:\.\d+)*)
    (?:[-_.]?(?P<pre_l>a|b|c|rc|alpha|beta|pre|preview)[-_.]?(?P<pre_n>\d+)?)?
    (?:(?:-(?P<post_n1>\d+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d+)?))?
    (?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>\d+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$""",
    re.VERBOSE | re.IGNORECASE,
)

_PRE_NORMAL = {
    "a": "a",
    "alpha": "a",
    "b": "b",
    "beta": "b",
    "c": "rc",
    "rc": "rc",
    "pre": "rc",
    "preview": "rc",
}
_PRE_ORDER = {"a": 0, "b": 1, "rc": 2}

# Sentinels that sort below or above any integer component.
_NEG = (-1,)
_POS = (10**9,)


class InvalidVersion(ValueError):
    pass


@functools.total_ordering
class Version:
    __slots__ = ("_key", "text")

    def __init__(self, text: str) -> None:
        match = _VERSION.match(text)
        if not match:
            raise InvalidVersion(text)
        self.text = text
        release = tuple(int(x) for x in match["release"].split("."))
        while len(release) > 1 and release[-1] == 0:
            release = release[:-1]  # 1.0 == 1.0.0
        pre = None
        if match["pre_l"]:
            pre = (_PRE_ORDER[_PRE_NORMAL[match["pre_l"].lower()]], int(match["pre_n"] or 0))
        post = None
        if match["post_n1"] is not None:
            post = int(match["post_n1"])
        elif match["post_l"]:
            post = int(match["post_n2"] or 0)
        dev = int(match["dev_n"] or 0) if match["dev_l"] else None

        # dev-only releases sort before pre-releases of the same version.
        if pre is None and post is None and dev is not None:
            pre_key: tuple[int, ...] = _NEG
        elif pre is None:
            pre_key = _POS
        else:
            pre_key = pre
        post_key = _NEG if post is None else (post,)
        dev_key = _POS if dev is None else (dev,)
        local_key: tuple[tuple[int, int, str], ...] = ()
        if match["local"]:
            local_key = tuple(
                (1, int(p), "") if p.isdigit() else (0, 0, p.lower())
                for p in re.split(r"[-_.]", match["local"])
            )
        self._key = (int(match["epoch"] or 0), release, pre_key, post_key, dev_key, local_key)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Version) and self._key == other._key

    def __lt__(self, other: Version) -> bool:
        return self._key < other._key

    def __hash__(self) -> int:
        return hash(self._key)

    def __repr__(self) -> str:
        return f"Version({self.text!r})"


def parse(text: str) -> Version | None:
    """Parse a version, or return None if it is not PEP 440."""
    try:
        return Version(text)
    except InvalidVersion:
        return None
