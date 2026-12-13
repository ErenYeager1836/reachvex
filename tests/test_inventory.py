from pathlib import Path

import pytest

from reachvex import inventory
from reachvex.models import Package


def write(tmp_path: Path, name: str, text: str) -> Path:
    p = tmp_path / name
    p.write_text(text)
    return p


def test_requirements_pins_includes_and_unpinned(tmp_path):
    write(tmp_path, "base.txt", "Jinja2==2.10  # templating\n")
    req = write(
        tmp_path,
        "requirements.txt",
        "-r base.txt\n"
        "requests[socks] == 2.19.1 ; python_version >= '3'\n"
        "urllib3==1.24.1 \\\n    --hash=sha256:abc\n"
        "flask>=2\n"
        "-e .\n"
        "git+https://github.com/x/y.git#egg=y\n"
        "# comment\n",
    )
    report = inventory.load(req)
    assert report.inventory.packages == [
        Package("jinja2", "2.10"),
        Package("requests", "2.19.1"),
        Package("urllib3", "1.24.1"),
    ]
    assert report.unpinned == ["flask"]


def test_include_cycle_terminates(tmp_path):
    write(tmp_path, "a.txt", "-r b.txt\nsix==1.0\n")
    write(tmp_path, "b.txt", "-r a.txt\n")
    assert [p.name for p in inventory.load(tmp_path / "a.txt").inventory.packages] == ["six"]


def test_uv_lock_skips_project_and_paths(tmp_path):
    lock = write(
        tmp_path,
        "uv.lock",
        """
version = 1
[[package]]
name = "myapp"
version = "0.1.0"
source = { editable = "." }
[[package]]
name = "PyYAML"
version = "5.3"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "local-lib"
version = "1.0"
source = { directory = "../lib" }
""",
    )
    assert inventory.load(lock).inventory.packages == [Package("pyyaml", "5.3")]


def test_poetry_lock(tmp_path):
    lock = write(
        tmp_path,
        "poetry.lock",
        """
[[package]]
name = "Django"
version = "3.2.0"
[[package]]
name = "vendored"
version = "1.0"
[package.source]
type = "git"
url = "https://example.com/x.git"
""",
    )
    assert inventory.load(lock).inventory.packages == [Package("django", "3.2.0")]


def test_pylock(tmp_path):
    lock = write(
        tmp_path,
        "pylock.toml",
        """
lock-version = "1.0"
[[packages]]
name = "idna"
version = "3.6"
[[packages]]
name = "mylib"
directory = { path = "." }
""",
    )
    assert inventory.load(lock).inventory.packages == [Package("idna", "3.6")]


def test_discover_prefers_lockfile(tmp_path):
    write(tmp_path, "requirements.txt", "six==1.0\n")
    write(tmp_path, "uv.lock", '[[package]]\nname = "idna"\nversion = "3.6"\n')
    assert inventory.discover(tmp_path).inventory.packages == [Package("idna", "3.6")]


def test_discover_merges_requirements(tmp_path):
    write(tmp_path, "requirements.txt", "six==1.0\n")
    write(tmp_path, "requirements-dev.txt", "pytest==7.0\nsix==1.0\n")
    pkgs = inventory.discover(tmp_path).inventory.packages
    assert pkgs == [Package("pytest", "7.0"), Package("six", "1.0")]


def test_discover_nothing(tmp_path):
    with pytest.raises(inventory.InventoryError, match="no lockfile"):
        inventory.discover(tmp_path)


def test_bad_toml(tmp_path):
    with pytest.raises(inventory.InventoryError, match="not valid TOML"):
        inventory.load(write(tmp_path, "uv.lock", "[[package"))


def test_environment_has_pytest():
    names = {p.name for p in inventory.from_environment().inventory.packages}
    assert "pytest" in names
