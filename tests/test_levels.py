"""Tests of adminsys.levels, against the real resources and the shared fakes."""

from __future__ import annotations

import pytest

from adminsys.levels import DEV, ORX, USR, Level, get_level
from adminsys.resources.account import Group
from adminsys.resources.directory import Directory
from fakes import FakeOsFamily


def test_groups_and_directories() -> None:
    assert ORX.groups[0] == "as-orx"
    assert DEV.groups[0] == "as-dev"
    assert USR.groups[0] == "as-usr"
    assert [d.path for d in ORX.directories] == ["/var", "/dat", "/home"]
    assert [d.path for d in DEV.directories] == ["/data", "/home"]
    assert [d.path for d in USR.directories] == ["/home"]


@pytest.mark.parametrize(
    ("level", "path", "group"), [(ORX, "/dat", "as-orx"), (DEV, "/data", "as-dev")]
)
def test_shared_dirs_are_2770(level: Level, path: str, group: str) -> None:
    d = next(d for d in level.directories if d.path == path)
    assert (d.mode, d.group) == ("2770", group)


def test_get_level() -> None:
    assert get_level("ORX") is ORX
    assert get_level("DEV") is DEV
    assert get_level("USR") is USR
    for bad in ("orx", "OPX", ""):
        with pytest.raises(ValueError):
            get_level(bad)


def test_orx_resources_add_sudo_group() -> None:
    fake = FakeOsFamily()
    res = ORX.resources(fake)
    assert [r.name for r in res if isinstance(r, Group)] == ["as-orx", fake.sudo_group()]
    assert [r.path for r in res if isinstance(r, Directory)] == ["/var", "/dat", "/home"]
    assert [type(r) for r in res][:2] == [Group, Group]  # groups before directories


def test_dev_usr_resources_no_sudo() -> None:
    assert [r.name for r in DEV.resources(FakeOsFamily()) if isinstance(r, Group)] == ["as-dev"]
    assert [r.name for r in USR.resources(FakeOsFamily()) if isinstance(r, Group)] == ["as-usr"]


def test_levels_are_frozen() -> None:
    with pytest.raises(AttributeError):
        ORX.name = "DEV"  # type: ignore[misc]
