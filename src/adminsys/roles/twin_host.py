"""The role "twin-host": what a GATE prepares so that a TWIN can live on it.

For each TWIN of the declaration (<name> is its account name):

- the Unix account that holds the Operating Space (its own private group comes with it);
- the private area, `Twin.area` (default /var/twin/<name>), held by the account: account
  group, mode 0750. It is for everything that must stay hidden;
- the public area /data/twin/<name>, derived and not in the declaration: public data of the
  TWIN, input and output. Owner the account, group of the DEV level (as-dev), mode 2770;
- the private place the UniversalKey will use, /home/<name>/.ukey, mode 0700.

Parents are explicit and made once, before the TWIN entries, and only when there is at
least one TWIN: the group of the DEV level, /data/twin (root, as-dev, 2775) and, for each
private area, its own parent directory only (dirname of the area, one level, root, 0755).
With the default area that is /var/twin; an area elsewhere (say /srv/x/y) gets /srv/x and
no /var/twin. A parent that is already a directory of a level (/dat, /var, /home, /data)
or the root is left to the level, and an area that is itself directly below one is not
given a parent.

Only the places are made. No key is created, read or written, the TWIN itself is installed
by atCGS as its account, and nothing is created in /run. Users (USR) receive the answers
of a TWIN in their own space: adminSys creates nothing in a user's home, because it does
not know their logins (levels are read, never decided).
"""

from __future__ import annotations

import posixpath
from collections.abc import Sequence

from adminsys.core.resource import Resource
from adminsys.core.types import HostProtocol
from adminsys.gate.schema import PUBLIC_ROOT, Twin
from adminsys.levels import DEV, ORX, USR
from adminsys.resources.account import Group, User
from adminsys.resources.directory import Directory
from adminsys.roles.role import Role

# The login shell of a TWIN account. User applies `shell` on an existing account too, so it
# is stated here instead of left to User's default: an account already using another shell
# is moved to this one.
TWIN_SHELL = "/bin/bash"

# The area belongs to the account and its own group; nobody else reads it.
AREA_MODE = "0750"

# The public area of a TWIN (PUBLIC_ROOT comes from gate.schema): derived, never declared.
# Group and mode follow the DEV level.
PUBLIC_GROUP = DEV.groups[0]
PUBLIC_MODE = "2770"
PUBLIC_ROOT_MODE = "2775"

# Directories a level already owns: never made again here with other attributes.
_LEVEL_PATHS = frozenset(d.path for lv in (ORX, DEV, USR) for d in lv.directories)

# The private place of the UniversalKey, a hidden directory of the account's home
# (AdditionalSpecs.md section 8.6). Nothing is created in /run.
HIDDEN_DIR = ".ukey"
PRIVATE_MODE = "0700"


class TwinHostRole(Role):
    name = "twin-host"
    description = "TWIN accounts, private and public areas, empty folder of the UniversalKey"

    def __init__(self, twins: Sequence[Twin]) -> None:
        self.twins = tuple(twins)
        accounts = [t.account for t in self.twins]
        for account in accounts:
            if accounts.count(account) > 1:
                raise ValueError(f"twin account {account!r} declared twice")

    def resources(self, host: HostProtocol) -> list[Resource]:
        out: list[Resource] = []
        if not self.twins:
            return out
        out.append(Group(name=PUBLIC_GROUP))
        out.append(Directory(PUBLIC_ROOT, owner="root", group=PUBLIC_GROUP, mode=PUBLIC_ROOT_MODE))
        for parent in dict.fromkeys(posixpath.dirname(t.area) for t in self.twins):
            if parent not in ("/", PUBLIC_ROOT) and parent not in _LEVEL_PATHS:
                out.append(Directory(parent, owner="root", group="root", mode="0755"))
        for twin in self.twins:
            account = twin.account
            out.append(User(name=account, shell=TWIN_SHELL))
            out.append(Directory(twin.area, owner=account, group=account, mode=AREA_MODE))
            out.append(
                Directory(
                    f"{PUBLIC_ROOT}/{account}",
                    owner=account,
                    group=PUBLIC_GROUP,
                    mode=PUBLIC_MODE,
                )
            )
            out.append(
                Directory(
                    f"/home/{account}/{HIDDEN_DIR}",
                    owner=account,
                    group=account,
                    mode=PRIVATE_MODE,
                )
            )
        return out


ROLE = TwinHostRole
