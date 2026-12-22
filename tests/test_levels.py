"""Tests of adminsys.levels, against the real resources and the shared fakes."""

from __future__ import annotations

import pytest

from adminsys.levels import DEVX, GROUP_MAX, ORX, USRX, Level, get_level, profile_group, twin_group
from adminsys.resources.account import Group
from adminsys.resources.directory import Directory
from fakes import FakeOsFamily


def test_orx_groups_and_directories() -> None:
    assert ORX.groups == ("as-orx",)
    assert [(d.path, d.owner, d.group, d.mode) for d in ORX.directories] == [
        ("/var", "root", "root", "0755"),
        ("/home", "root", "root", "0755"),
    ]
    assert not ORX.per_twin


@pytest.mark.parametrize("level", [DEVX, USRX])
def test_per_twin_levels_hold_nothing(level: Level) -> None:
    assert level.per_twin
    assert level.groups == ()
    assert level.directories == ()
    assert level.resources(FakeOsFamily()) == []


def test_twin_group_both_levels() -> None:
    assert twin_group("DEVX", "htbs") == "devx-htbs"
    assert twin_group("USRX", "htbs") == "usrx-htbs"


@pytest.mark.parametrize(
    ("level", "account"), [("ORX", "htbs"), ("DEV", "htbs"), ("", "htbs"), ("DEVX", "")]
)
def test_twin_group_errors(level: str, account: str) -> None:
    with pytest.raises(ValueError):
        twin_group(level, account)


def test_twin_group_length_limit() -> None:
    assert GROUP_MAX == 32
    assert len(twin_group("DEVX", "a" * 27)) == 32
    assert len(twin_group("USRX", "a" * 27)) == 32
    with pytest.raises(ValueError):
        twin_group("DEVX", "a" * 28)
    with pytest.raises(ValueError):
        twin_group("USRX", "a" * 28)


def test_get_level() -> None:
    assert get_level("ORX") is ORX
    assert get_level("DEVX") is DEVX
    assert get_level("USRX") is USRX
    for bad in ("orx", "OPX", ""):
        with pytest.raises(ValueError):
            get_level(bad)


def test_old_spellings_name_the_new_one() -> None:
    with pytest.raises(ValueError, match="DEVX"):
        get_level("DEV")
    with pytest.raises(ValueError, match="USRX"):
        get_level("USR")


def test_orx_resources() -> None:
    fake = FakeOsFamily()
    res = ORX.resources(fake)
    assert [r.name for r in res if isinstance(r, Group)] == ["as-orx", fake.sudo_group()]
    paths = [r.path for r in res if isinstance(r, Directory)]
    assert paths == ["/var", "/home"]
    assert "/dat" not in paths
    assert [type(r) for r in res][:2] == [Group, Group]  # groups before directories


def test_levels_are_frozen() -> None:
    with pytest.raises(AttributeError):
        ORX.name = "DEVX"  # type: ignore[misc]


def test_profile_group() -> None:
    from adminsys.gate.schema import PROFILE_NAMES

    assert [profile_group(n) for n in ("ORX", "DEVX", "USRX")] == list(PROFILE_NAMES)
    for bad in ("DEV", "", "orx", None):
        with pytest.raises(ValueError):
            profile_group(bad)  # type: ignore[arg-type]
