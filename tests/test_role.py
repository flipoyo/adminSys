"""Role: discovery by module, no registry."""

from __future__ import annotations

import importlib
import textwrap

import pytest

import adminsys.roles as roles_pkg
from adminsys.roles.role import Role, available_roles, load_role


def write_role(directory, module, body):
    (directory / f"{module}.py").write_text(textwrap.dedent(body))
    importlib.invalidate_caches()


@pytest.fixture
def roles_dir(tmp_path, monkeypatch):
    """A temporary folder searched in addition to the real roles/ folder.

    Each test uses its own module names (zz_*), so no import cache needs cleaning.
    """
    monkeypatch.setattr(roles_pkg, "__path__", [*list(roles_pkg.__path__), str(tmp_path)])
    return tmp_path


GOOD = """
    from adminsys.roles.role import Role

    class Zz(Role):
        name = "zz-demo"
        description = "demo"
        def __init__(self, level="x", extra=()):
            self.level = level
            self.extra = tuple(extra)
        def resources(self, host):
            return []

    ROLE = Zz
"""


def test_load_role_builds_with_options(roles_dir):
    write_role(roles_dir, "zz_demo", GOOD)
    role = load_role("zz-demo", level="y", extra=["a"])
    assert isinstance(role, Role)
    assert role.name == "zz-demo" and role.level == "y" and role.extra == ("a",)
    assert role.resources(None) == []


def test_unknown_role_is_value_error(roles_dir):
    with pytest.raises(ValueError, match="unknown role"):
        load_role("zz-nothing-here")


def test_module_without_role_is_value_error(roles_dir):
    write_role(roles_dir, "zz_norole", "X = 1\n")
    with pytest.raises(ValueError, match="unknown role"):
        load_role("zz-norole")


def test_role_that_is_not_a_role_subclass_is_refused(roles_dir):
    write_role(roles_dir, "zz_wrong", "ROLE = int\n")
    with pytest.raises(ValueError, match="unknown role"):
        load_role("zz-wrong")


@pytest.mark.parametrize("bad", ["", "../x", "a.b", "Base", "role", "-a", "a--b"])
def test_bad_names_are_refused_without_import(bad):
    with pytest.raises(ValueError, match="unknown role"):
        load_role(bad)


def test_error_inside_role_module_is_not_hidden(roles_dir):
    write_role(roles_dir, "zz_broken", "import adminsys_no_such_dependency\n")
    with pytest.raises(ModuleNotFoundError):
        load_role("zz-broken")


def test_available_roles_restores_dashes_and_skips_role_module(roles_dir):
    write_role(roles_dir, "zz_listed", GOOD)
    names = available_roles()
    assert "zz-listed" in names
    assert "role" not in names
    assert names == sorted(names)
    assert all("_" not in n for n in names)
