"""The three levels of a host: ORX, DEVX and USRX (ticket HostLevels, spec 8.13.3).

ORX is held for the whole host. DEVX and USRX are held for one twin: their groups are named
per twin account by twin_group, so the levels themselves carry no group and no directory.
adminSys never decides a person's level; it only turns a level it was given into resources.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

GROUP_MAX = 32  # longest Unix group name

if TYPE_CHECKING:
    from adminsys.core.resource import Resource
    from adminsys.os.base import OsFamily
    from adminsys.resources.directory import AclEntry


@dataclass(frozen=True)
class LevelDir:
    path: str
    owner: str
    group: str
    mode: str
    acl: tuple[AclEntry, ...] = ()


@dataclass(frozen=True)
class Level:
    name: Literal["ORX", "DEVX", "USRX"]
    groups: tuple[str, ...]  # Unix groups; first is the level group
    directories: tuple[LevelDir, ...]
    per_twin: bool = False  # True for DEVX and USRX: their groups come from twin_group

    def resources(self, os: OsFamily) -> list[Resource]:
        """Group resources, then Directory resources, in declaration order.

        ORX also gets the family's administrative group. A per-twin level makes nothing here.
        """
        if self.per_twin:
            return []
        # Imported here: the resource modules are other lanes' files.
        from adminsys.resources.account import Group
        from adminsys.resources.directory import Directory

        groups = list(self.groups)
        if self.name == "ORX" and os.sudo_group() not in groups:
            groups.append(os.sudo_group())
        out: list[Resource] = [Group(name=g) for g in groups]
        out.extend(
            Directory(path=d.path, owner=d.owner, group=d.group, mode=d.mode, acl=d.acl)
            for d in self.directories
        )
        return out


ORX = Level(
    name="ORX",
    groups=("as-orx",),
    directories=(
        LevelDir("/var", "root", "root", "0755"),
        LevelDir("/home", "root", "root", "0755"),
    ),
)

DEVX = Level(name="DEVX", groups=(), directories=(), per_twin=True)

USRX = Level(name="USRX", groups=(), directories=(), per_twin=True)

_LEVELS = {"ORX": ORX, "DEVX": DEVX, "USRX": USRX}
_REFUSED = {"DEV": "DEVX", "USR": "USRX"}
_PREFIX = {"DEVX": "devx", "USRX": "usrx"}


def twin_group(level: str, account: str) -> str:
    """Return the group of a per-twin level for one account: devx-<account> or usrx-<account>.

    ValueError for ORX (its group is not per twin), any other level, an empty account, or a
    name longer than GROUP_MAX characters.
    """
    if level not in _PREFIX:
        raise ValueError(f"no per-twin group for level {level!r}: expected DEVX or USRX")
    if not isinstance(account, str) or not account:
        raise ValueError("twin account is empty")
    name = f"{_PREFIX[level]}-{account}"
    if len(name) > GROUP_MAX:
        raise ValueError(
            f"group {name!r} has {len(name)} characters, more than {GROUP_MAX}: "
            f"an account is at most {GROUP_MAX - len(_PREFIX[level]) - 1} characters"
        )
    return name


_PROFILE = {"ORX": "as-orx", "DEVX": "as-devx", "USRX": "as-usrx"}


def profile_group(level: str) -> str:
    """Return the host-wide profile group of a level: as-orx, as-devx or as-usrx.

    ValueError for any other value.
    """
    try:
        return _PROFILE[level]
    except (KeyError, TypeError):
        raise ValueError(f"no profile for level {level!r}: expected ORX, DEVX or USRX") from None


def get_level(name: str) -> Level:
    """Return the level called name ("ORX", "DEVX" or "USRX"); ValueError otherwise."""
    try:
        return _LEVELS[name]
    except (KeyError, TypeError):
        pass
    if name in _REFUSED:
        raise ValueError(f"level {name!r} is now spelled {_REFUSED[name]}")
    raise ValueError(f"unknown level {name!r}: expected ORX, DEVX or USRX")
