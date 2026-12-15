"""GroupMembers: the logins that must be in a Unix group, and only these.

It adds and removes memberships with gpasswd and never touches an account.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from typing import ClassVar

from adminsys.core.change import Change
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.types import HostProtocol


def _q(value: object) -> str:
    return shlex.quote(str(value))


@dataclass(frozen=True)
class GroupMembers(Resource):
    group: str
    members: tuple[str, ...]  # the logins that must be in the group, and only these

    kind: ClassVar[str] = "group-members"

    def describe(self) -> str:
        return f"members of {self.group}"

    def _present(self, host: HostProtocol) -> list[str]:
        res = host.runner.query(f"getent group {_q(self.group)}")
        if res.returncode != 0:
            return []
        for line in res.stdout.splitlines():
            if line.strip():
                fields = line.strip().split(":")
                names = fields[3] if len(fields) > 3 else ""
                return [m for m in names.split(",") if m]
        return []

    def _diff(self, host: HostProtocol) -> tuple[list[str], list[str]]:
        have = self._present(host)
        want = list(dict.fromkeys(self.members))
        add = [m for m in want if m not in have]
        drop = [m for m in dict.fromkeys(have) if m not in want]
        return add, drop

    def check(self, host: HostProtocol) -> ResourceState:
        add, drop = self._diff(host)
        return ResourceState(present=not add and not drop)

    def plan(self, host: HostProtocol) -> list[Change]:
        label = self.describe()
        add, drop = self._diff(host)
        if not add and not drop:
            return [Change("=", label, "")]
        cmds = [f"gpasswd -a {_q(m)} {_q(self.group)}" for m in add]
        cmds += [f"gpasswd -d {_q(m)} {_q(self.group)}" for m in drop]
        parts = []
        if add:
            parts.append("+" + ",".join(add))
        if drop:
            parts.append("-" + ",".join(drop))
        return [Change("~", label, " ; ".join(cmds), " ".join(parts))]
