"""The three levels of a GATE: hardware mirror of the atCGS profiles (ticket AsPackage, 3.3).

A level is data: the Unix groups and the directories (with owner, group, mode) it implies.
adminSys never decides a person's level; it only turns a level it was given into resources.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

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
    name: Literal["ORX", "DEV", "USR"]
    groups: tuple[str, ...]  # Unix groups; first is the level group
    directories: tuple[LevelDir, ...]

    def resources(self, os: OsFamily) -> list[Resource]:
        """Group resources, then Directory resources, in declaration order.

        ORX also gets the family's administrative group (wheel / sudo).
        """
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
        LevelDir("/dat", "root", "as-orx", "2770"),
        LevelDir("/home", "root", "root", "0755"),
    ),
)

DEV = Level(
    name="DEV",
    groups=("as-dev",),
    directories=(
        LevelDir("/data", "root", "as-dev", "2770"),
        LevelDir("/home", "root", "root", "0755"),
    ),
)

USR = Level(
    name="USR",
    groups=("as-usr",),
    directories=(LevelDir("/home", "root", "root", "0755"),),
)

_LEVELS = {"ORX": ORX, "DEV": DEV, "USR": USR}


def get_level(name: str) -> Level:
    """Return the level called name ("ORX", "DEV" or "USR"); ValueError otherwise."""
    try:
        return _LEVELS[name]
    except (KeyError, TypeError):
        raise ValueError(f"unknown level {name!r}: expected ORX, DEV or USR") from None
