import pytest
from packaging.version import Version as Ref

from reachvex.version import InvalidVersion, Version, parse

ORDERED = [
    "1.0.dev0",
    "1.0a1.dev1",
    "1.0a1",
    "1.0a2",
    "1.0b1",
    "1.0rc1",
    "1.0",
    "1.0+local",
    "1.0.post1.dev0",
    "1.0.post1",
    "1.0.1",
    "1.1",
    "2.0.0",
    "1!0.1",
]
TRICKY = [
    *ORDERED,
    "1.0.0",
    "1.0-1",
    "1.0c1",
    "1.0preview2",
    "v2.3",
    "2.0.0.0",
    "1.0_post2",
    "1.0+abc.5",
    "1.0+abc.10",
    "0",
    "2024.10.1",
]


def test_order_matches_packaging():
    for a in TRICKY:
        for b in TRICKY:
            assert (Version(a) < Version(b)) == (Ref(a) < Ref(b)), (a, b)
            assert (Version(a) == Version(b)) == (Ref(a) == Ref(b)), (a, b)


def test_sorted_list():
    assert sorted(ORDERED, key=Version) == ORDERED


def test_invalid():
    with pytest.raises(InvalidVersion):
        Version("not a version")
    assert parse("1.0-foo-bar") is None
