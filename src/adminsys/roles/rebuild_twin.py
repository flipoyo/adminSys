"""Role "rebuild-twin": the environment of one twin, rebuilt as its account (D4).

asys bootstraps the twin's recipe of $HOME/.config with sudo, as the account, and never writes
the twin's own files or tasks.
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

HOME_ROOT = "/home"
_DEV_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")


def recipe_name(account: str) -> str:
    """The account without its `ht-` prefix; an account without it is its own recipe."""
    return account[3:] if account.startswith("ht-") and len(account) > 3 else account


class RebuildTwin(Role):
    name: ClassVar[str] = "rebuild-twin"
    description: ClassVar[str] = "The environment of one twin, as its account"

    def __init__(self, twin: Twin, dev: str = "") -> None:
        if dev and not _DEV_RE.match(dev):
            raise ValueError(f"invalid dev string {dev!r}")
        self.twin = twin
        self.dev = dev

    def resources(self, host: HostProtocol) -> list[Resource]:
        a = self.twin.account
        recipe = recipe_name(a)
        group = f"usrx-{a}"
        if self.dev:
            group = f"devx-{a}"
            recipe = f"{recipe}-dev-{self.dev}"
        cgs = f".config/{recipe}.cgs"
        # pixi is one file in /usr/local/bin, which the secure_path of the RHEL family leaves out.
        script = (
            'cd "$HOME" && PATH="/usr/local/bin:$PATH" exec pixi run cgitsync bootstrap '
            f"{shlex.quote(cgs)} {shlex.quote(recipe)}"
        )
        command = f"sudo -u {shlex.quote(a)} -g {shlex.quote(group)} -H sh -c {shlex.quote(script)}"
        return [Run(f"twin {a}", command, requires=(f"{HOME_ROOT}/{a}/{cgs}",))]


ROLE = RebuildTwin
