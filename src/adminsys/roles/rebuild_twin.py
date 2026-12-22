"""Role "rebuild-twin": the environment of one twin, rebuilt through tw-serve (D4).

asys calls the twin's own tasks, through the sudoers rule of tw-connect, and never writes them.
"""

from __future__ import annotations

import re
import shlex
from typing import ClassVar

from adminsys.core.resource import Resource
from adminsys.core.types import HostProtocol
from adminsys.gate.schema import Twin
from adminsys.resources.run import Run
from adminsys.roles.role import Role

TW_SERVE = "/usr/local/lib/tw/tw-serve"
_DEV_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")


def recipe_name(account: str) -> str:
    """The account without its `ht-` prefix; an account without it is its own recipe."""
    return account[3:] if account.startswith("ht-") and len(account) > 3 else account


class RebuildTwin(Role):
    name: ClassVar[str] = "rebuild-twin"
    description: ClassVar[str] = "The environment of one twin, through tw-serve"

    def __init__(self, twin: Twin, dev: str = "") -> None:
        if dev and not _DEV_RE.match(dev):
            raise ValueError(f"invalid dev string {dev!r}")
        self.twin = twin
        self.dev = dev

    def resources(self, host: HostProtocol) -> list[Resource]:
        a = self.twin.account
        recipe = recipe_name(a)
        if self.dev:
            tail = f"{shlex.quote(a)} {shlex.quote(recipe)} dev {shlex.quote(self.dev)}"
            group = f"devx-{a}"
        else:
            tail = f"{shlex.quote(a)} {shlex.quote(recipe)} usr"
            group = f"usrx-{a}"
        command = f"sudo -u {shlex.quote(a)} -g {shlex.quote(group)} -H {TW_SERVE} {tail}"
        return [Run(f"twin {a}", command, requires=(TW_SERVE,))]


ROLE = RebuildTwin
