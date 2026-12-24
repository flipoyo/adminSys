"""Role "host-entry": who may enter the GATE (AdditionalSpecs.md section 8.17.8).

In this order: per login with public keys, the account unexpired (a login registered again)
then one AuthorizedKey per key; on a serving GATE, asys-profile and, **last**, sshd's
AllowGroups. Public keys only. Needs the accounts, groups and members before it (role
twin-host); GateRole lists it last.
"""

from __future__ import annotations

import os
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar

from adminsys.core.change import Change
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.types import HostProtocol
from adminsys.gate.schema import Profiles
from adminsys.resources.allow_groups import AllowGroups, is_expired
from adminsys.resources.authorized_key import AuthorizedKey
from adminsys.resources.file import File
from adminsys.roles.role import Role

PROFILE_PATH = "/usr/local/bin/asys-profile"
ENTRY_GROUP = "as-usrx"
NO_PROFILES = Profiles()


@dataclass(frozen=True)
class Unexpired(Resource):
    """An account that unregister had expired is opened again; any other one is left alone."""

    user: str
    kind: ClassVar[str] = "unexpired"

    def describe(self) -> str:
        return f"unexpired {self.user}"

    def check(self, host: HostProtocol) -> ResourceState:
        return ResourceState(present=not is_expired(host, self.user))

    def plan(self, host: HostProtocol) -> list[Change]:
        label = self.describe()
        if self.check(host).present:
            return [Change("=", label, "")]
        command = f"usermod -e '' {shlex.quote(self.user)}"
        return [Change("~", label, command, "the account had expired")]


def _root() -> Path:
    env = os.environ.get("ADMINSYS_ROOT")
    return Path(env) if env else Path(__file__).resolve().parents[3]


class HostEntryRole(Role):
    name = "host-entry"
    description = "public keys of the registered logins, asys-profile and sshd AllowGroups"

    def __init__(
        self,
        serve: bool,
        profiles: Profiles = NO_PROFILES,
        keys: Sequence[tuple[str, Sequence[str]]] = (),
    ) -> None:
        self.serve = serve
        self.profiles = profiles
        self.keys = tuple((login, tuple(lines)) for login, lines in keys if lines)

    def resources(self, host: HostProtocol) -> list[Resource]:
        out: list[Resource] = []
        for login, lines in self.keys:
            out.append(Unexpired(login))
            out.extend(AuthorizedKey(login, line) for line in lines)
        if self.serve:
            script = (_root() / "share" / "host" / "asys-profile").read_text()
            out.append(File(PROFILE_PATH, script, "root", "root", "0755"))
            out.append(
                AllowGroups(
                    groups=(ENTRY_GROUP, host.os.sudo_group()),
                    keyed=tuple(login for login, _ in self.keys),
                    orx=self.profiles.orx,
                    usrx=self.profiles.logins,
                )
            )
        return out


ROLE = HostEntryRole
