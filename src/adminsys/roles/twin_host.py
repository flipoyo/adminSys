"""The role "twin-host": what a GATE prepares so that a TWIN and its people can live on it.

The places and the groups are AdditionalSpecs.md section 8.13.2 and 8.13.5. In this order:

1. the ORX structure for the logins of `orx` (group as-orx, the administrative group, the
   accounts);
2. /data and /data/twin (root, 0755) and the one-level parent of each private area;
3. per TWIN (<a> is its account): the groups devx-<a> and usrx-<a>, the account, the private
   area (a:a, 0750), the public area /data/twin/<a> (a:devx-<a>, 2770, no access for usrx),
   the account's .cgs folder (its mode left as found) and the empty .cgs/.ukey folder in it;
4. per person who holds a level and is not in `orx`: a locked account with no key, no secret
   and no sudo;
5. per TWIN, the members of devx-<a> and of usrx-<a>, always listed so that a person removed
   from the declaration is dropped (their account is kept);
6. per person, the traverse-only path of their home and the place of the TWIN's answer.

Only places and memberships are made. A login removed from `orx` stays in as-orx until it is
removed by hand: the plan only adds there. Nothing is created in /run.
"""

from __future__ import annotations

import posixpath
from collections.abc import Sequence

from adminsys.core.resource import Resource
from adminsys.core.types import HostProtocol
from adminsys.gate.schema import PUBLIC_ROOT, Person, Twin
from adminsys.levels import ORX, twin_group
from adminsys.resources.account import Group, User
from adminsys.resources.directory import AclEntry, Directory
from adminsys.resources.group_members import GroupMembers
from adminsys.roles.role import Role

# The login shell of a TWIN account. User applies `shell` on an existing account too, so it
# is stated here instead of left to User's default.
TWIN_SHELL = "/bin/bash"

PUBLIC_MODE = "2770"
AREA_MODE = "0750"
PRIVATE_MODE = "0700"
HOME_MODE = "0710"
HOME_PLACE_MODE = "2770"
DATA_ROOT_MODE = "0755"

# Directories a level already owns: never made again here with other attributes.
_LEVEL_PATHS = frozenset(d.path for d in ORX.directories)

# The account's own .cgs folder and, in it, the empty hidden folder (AdditionalSpecs.md section
# 8.6). .cgs is made with the account as owner and its mode left alone (D7); only .ukey is 0700.
CGS_DIR = ".cgs"
HIDDEN_DIR = ".ukey"


class TwinHostRole(Role):
    name = "twin-host"
    description = "TWIN accounts, per-twin groups, data places, people and their home places"

    def __init__(
        self,
        twins: Sequence[Twin],
        persons: Sequence[Person] = (),
        orx: Sequence[str] = (),
    ) -> None:
        self.twins = tuple(twins)
        self.persons = tuple(persons)
        self.orx = tuple(orx)
        accounts = [t.account for t in self.twins]
        for account in accounts:
            if accounts.count(account) > 1:
                raise ValueError(f"twin account {account!r} declared twice")
        for person in self.persons:
            if person.twin not in accounts:
                raise ValueError(f"person {person.login!r}: unknown twin {person.twin!r}")

    def resources(self, host: HostProtocol) -> list[Resource]:
        out: list[Resource] = []
        if not self.twins and not self.orx:
            return out
        if self.orx:
            sudo = host.os.sudo_group()
            out.append(Group(name="as-orx"))
            out.append(Group(name=sudo))
            for login in self.orx:
                out.append(User(name=login, groups=("as-orx", sudo), shell=""))
        if self.twins:
            out.append(Directory("/data", owner="root", group="root", mode=DATA_ROOT_MODE))
            out.append(Directory(PUBLIC_ROOT, owner="root", group="root", mode=DATA_ROOT_MODE))
            for parent in dict.fromkeys(posixpath.dirname(t.area) for t in self.twins):
                if parent not in ("/", "/data", PUBLIC_ROOT) and parent not in _LEVEL_PATHS:
                    out.append(Directory(parent, owner="root", group="root", mode="0755"))
        for twin in self.twins:
            a = twin.account
            devx = twin_group("DEVX", a)
            out.append(Group(name=devx))
            out.append(Group(name=twin_group("USRX", a)))
            out.append(User(name=a, shell=TWIN_SHELL))
            out.append(Directory(twin.area, owner=a, group=a, mode=AREA_MODE))
            out.append(Directory(f"{PUBLIC_ROOT}/{a}", owner=a, group=devx, mode=PUBLIC_MODE))
            out.append(Directory(f"/home/{a}/{CGS_DIR}", owner=a, group=a, mode=""))
            out.append(
                Directory(f"/home/{a}/{CGS_DIR}/{HIDDEN_DIR}", owner=a, group=a, mode=PRIVATE_MODE)
            )

        logins = list(dict.fromkeys(p.login for p in self.persons))
        for login in logins:
            if login not in self.orx:
                out.append(User(name=login, shell=""))
        for twin in self.twins:
            a = twin.account
            for level in ("DEVX", "USRX"):
                members = tuple(
                    dict.fromkeys(p.login for p in self.persons if p.twin == a and p.level == level)
                )
                out.append(GroupMembers(group=twin_group(level, a), members=members))
        for login in logins:
            held = list(dict.fromkeys(p.twin for p in self.persons if p.login == login))
            acl = tuple(AclEntry("user", account, "--x") for account in held)
            for path in (f"/home/{login}", f"/home/{login}/twin"):
                out.append(Directory(path, owner=login, group=login, mode=HOME_MODE, acl=acl))
            for account in held:
                out.append(
                    Directory(
                        f"/home/{login}/twin/{account}",
                        owner=login,
                        group=account,
                        mode=HOME_PLACE_MODE,
                    )
                )
        return out


ROLE = TwinHostRole
