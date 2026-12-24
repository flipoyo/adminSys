"""The role "twin-host": what a GATE prepares so that a TWIN and its people can live on it.

The model is AdditionalSpecs.md section 8.16 (it amends 8.13.5). In this order:

1. the three profiles as-orx, as-devx, as-usrx (locked users, home 0700), the administrative
   group when there are ORX logins;
2. the logins of the host, locked and with no key, no secret and no password;
3. /data and /data/twin (root, 0755) and the one-level parent of each private area;
4. per TWIN (<a> is its account): the groups devx-<a> and usrx-<a>, the account, the private
   area, the public area /data/twin/<a> (never any access for as-usrx), the home /home/<a>
   with its ACL, the account's .cgs folder and the empty .cgs/.ukey folder in it, and the ACL
   of the home content (the secret folders are left out);
5. per login and per TWIN, the traverse-only path of the login's home and the answer place;
6. last, the members of every group, always listed so that a login removed from the
   declaration is dropped (its account is kept). Every resource that sets an ACL or a mode
   comes before every member list.

Only places and memberships are made. A login removed from `orx` stays in the administrative
group until it is removed by hand. The account's own group has no member list: no human
login is ever in it. Nothing is created in /run.

On a serving GATE (`serve`, AdditionalSpecs.md section 8.17.3) the profiles are listed even with
no login and no TWIN, /data is listed even with no TWIN, and /var/.cgs and /var/.cgs/.tempkeys
(as-orx only) follow the data roots.
"""

from __future__ import annotations

import posixpath
from collections.abc import Sequence

from adminsys.core.resource import Resource
from adminsys.core.types import HostProtocol
from adminsys.gate.schema import PUBLIC_ROOT, Profiles, Twin
from adminsys.levels import ORX, twin_group
from adminsys.resources.account import Group, User
from adminsys.resources.directory import AclEntry, Directory
from adminsys.resources.group_members import GroupMembers
from adminsys.resources.tree_acl import TreeAcl
from adminsys.roles.role import Role

# The login shell of a TWIN account. User applies `shell` on an existing account too, so it
# is stated here instead of left to User's default.
TWIN_SHELL = "/bin/bash"
# A profile is never logged into.
PROFILE_SHELL = "/usr/sbin/nologin"

PUBLIC_MODE = "2770"
AREA_MODE = "0750"
PRIVATE_MODE = "0700"
HOME_MODE = "0710"
HOME_PLACE_MODE = "2770"
TWIN_HOME_MODE = "0750"
PROFILE_HOME_MODE = "0700"
KEYS_MODE = "2750"
DATA_ROOT_MODE = "0755"

# The back end of a serving GATE and genkey's temporary keys: as-orx only (section 8.17.3).
CGS_ROOT = "/var/.cgs"
TEMPKEYS_DIR = "/var/.cgs/.tempkeys"
CGS_ROOT_MODE = "0700"

# First-level entries of a twin's home that never carry an ACL (rule 4 of section 8.16.1).
HOME_ACL_EXCLUDE = (".ssh", ".gnupg", ".cgs", ".bash_history", ".lesshst", ".viminfo")

NO_PROFILES = Profiles()
PROFILE_ORX = "as-orx"
PROFILE_DEVX = "as-devx"
PROFILE_USRX = "as-usrx"
PROFILES = (PROFILE_ORX, PROFILE_DEVX, PROFILE_USRX)

# Directories a level already owns: never made again here with other attributes.
_LEVEL_PATHS = frozenset(d.path for d in ORX.directories)

# The account's own .cgs folder and, in it, the empty hidden folder (AdditionalSpecs.md section
# 8.6). .cgs is made with the account as owner and its mode left alone (D7); only .ukey is 0700.
CGS_DIR = ".cgs"
HIDDEN_DIR = ".ukey"


def _group_acl(group: str, perms: str, default: bool = False) -> AclEntry:
    return AclEntry("group", group, perms, default)


class TwinHostRole(Role):
    name = "twin-host"
    description = "profiles, logins, TWIN accounts and groups, data places, ACLs and answer places"

    def __init__(
        self,
        twins: Sequence[Twin],
        profiles: Profiles = NO_PROFILES,
        orx: Sequence[str] = (),
        serve: bool = False,
    ) -> None:
        self.serve = serve
        self.twins = tuple(twins)
        self.profiles = profiles
        self._orx_profile: tuple[str, ...] = tuple(profiles.orx)
        self._devx: tuple[str, ...] = tuple(profiles.devx)
        self._usrx: tuple[str, ...] = tuple(profiles.usrx)
        self.orx = tuple(orx) if orx else self._orx_profile
        accounts = [t.account for t in self.twins]
        for account in accounts:
            if accounts.count(account) > 1:
                raise ValueError(f"twin account {account!r} declared twice")
        self.logins = tuple(
            dict.fromkeys((*self._usrx, *self._devx, *self._orx_profile, *self.orx))
        )
        for login in self.logins:
            if login in accounts:
                raise ValueError(f"login {login!r} is also the account of a twin")

    def resources(self, host: HostProtocol) -> list[Resource]:
        out: list[Resource] = []
        if not self.twins and not self.logins and not self.serve:
            return out
        sudo = host.os.sudo_group()

        # 1. profiles
        for p in PROFILES:
            out.append(Group(name=p))
        if self.orx:
            out.append(Group(name=sudo))
        for p in PROFILES:
            out.append(User(name=p, group=p, shell=PROFILE_SHELL))
            out.append(Directory(f"/home/{p}", owner=p, group=p, mode=PROFILE_HOME_MODE))

        # 2. logins
        for login in self.logins:
            if login in self.orx:
                out.append(User(name=login, groups=(sudo,), shell=""))
            else:
                out.append(User(name=login, shell=""))

        # 3. data roots
        # a served DEVX's place is made inside /data, with or without a [[twin]] (8.17.3)
        if self.twins or self.serve:
            out.append(Directory("/data", owner="root", group="root", mode=DATA_ROOT_MODE))
        if self.twins:
            out.append(Directory(PUBLIC_ROOT, owner="root", group="root", mode=DATA_ROOT_MODE))
            for parent in dict.fromkeys(posixpath.dirname(t.area) for t in self.twins):
                if parent not in ("/", "/data", PUBLIC_ROOT) and parent not in _LEVEL_PATHS:
                    out.append(Directory(parent, owner="root", group="root", mode="0755"))

        if self.serve:
            for path in (CGS_ROOT, TEMPKEYS_DIR):
                out.append(
                    Directory(
                        path, owner=PROFILE_ORX, group=PROFILE_ORX, mode=CGS_ROOT_MODE, private=True
                    )
                )

        # 4. per twin
        for twin in self.twins:
            a = twin.account
            devx = twin_group("DEVX", a)
            out.append(Group(name=devx))
            out.append(Group(name=twin_group("USRX", a)))
            out.append(User(name=a, shell=TWIN_SHELL))
            out.append(
                Directory(
                    twin.area,
                    owner=a,
                    group=a,
                    mode=AREA_MODE,
                    acl=(_group_acl(PROFILE_ORX, "r-x"),),
                )
            )
            out.append(
                Directory(
                    f"{PUBLIC_ROOT}/{a}",
                    owner=a,
                    group=devx,
                    mode=PUBLIC_MODE,
                    acl=(
                        _group_acl(PROFILE_ORX, "rwx"),
                        _group_acl(PROFILE_DEVX, "rwx"),
                        _group_acl(PROFILE_ORX, "rwx", True),
                        _group_acl(PROFILE_DEVX, "rwx", True),
                    ),
                )
            )
            out.append(
                Directory(
                    f"/home/{a}",
                    owner=a,
                    group=a,
                    mode=TWIN_HOME_MODE,
                    acl=(
                        _group_acl(PROFILE_DEVX, "r-x"),
                        _group_acl(PROFILE_USRX, "r-x"),
                        _group_acl(PROFILE_DEVX, "rwx", True),
                        _group_acl(PROFILE_USRX, "r-x", True),
                    ),
                )
            )
            out.append(Directory(f"/home/{a}/{CGS_DIR}", owner=a, group=a, mode="", private=True))
            out.append(
                Directory(f"/home/{a}/{CGS_DIR}/{HIDDEN_DIR}", owner=a, group=a, mode=PRIVATE_MODE)
            )
            out.append(
                TreeAcl(
                    f"/home/{a}",
                    entries=(_group_acl(PROFILE_DEVX, "rwx"), _group_acl(PROFILE_USRX, "r-x")),
                    default_entries=(
                        _group_acl(PROFILE_DEVX, "rwx", True),
                        _group_acl(PROFILE_USRX, "r-x", True),
                    ),
                    exclude=HOME_ACL_EXCLUDE,
                    depth=1,
                )
            )

        # 5. the answer places (D3): every login, every twin
        if self.twins:
            acl = tuple(AclEntry("user", t.account, "--x") for t in self.twins)
            for login in self.logins:
                for path in (f"/home/{login}", f"/home/{login}/twin"):
                    out.append(Directory(path, owner=login, group=login, mode=HOME_MODE, acl=acl))
                for t in self.twins:
                    out.append(
                        Directory(
                            f"/home/{login}/twin/{t.account}",
                            owner=login,
                            group=t.account,
                            mode=HOME_PLACE_MODE,
                        )
                    )

        # 6. members, last. The twin's own group is never listed.
        out.append(GroupMembers(group=PROFILE_ORX, members=self._orx_profile))
        out.append(
            GroupMembers(
                group=PROFILE_DEVX, members=tuple(dict.fromkeys((PROFILE_ORX, *self._devx)))
            )
        )
        out.append(
            GroupMembers(
                group=PROFILE_USRX,
                members=tuple(dict.fromkeys((PROFILE_ORX, PROFILE_DEVX, *self._usrx))),
            )
        )
        for twin in self.twins:
            a = twin.account
            out.append(
                GroupMembers(
                    group=twin_group("DEVX", a), members=tuple(dict.fromkeys((a, *self._devx)))
                )
            )
            out.append(GroupMembers(group=twin_group("USRX", a), members=self._usrx))
        return out


ROLE = TwinHostRole
