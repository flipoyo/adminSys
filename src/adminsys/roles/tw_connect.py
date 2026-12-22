"""The role "tw-connect": the scripts, the sudoers rule and the key places of the twins.

AdditionalSpecs.md section 8.16.5 and 8.16.6. In this order: /usr/local/lib/tw, tw-serve,
tw-connect, /var/lib/twin-keys, one key place per account, then the sudoers rule, checked by
visudo before it is installed. Needs the role twin-host before it (the accounts and as-orx).
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

from adminsys.core.resource import Resource
from adminsys.core.types import HostProtocol
from adminsys.gate.schema import Twin
from adminsys.resources.directory import Directory
from adminsys.roles.role import Role

LIB_DIR = "/usr/local/lib/tw"
SERVE_PATH = f"{LIB_DIR}/tw-serve"
CONNECT_PATH = "/usr/local/bin/tw-connect"
KEYS_ROOT = "/var/lib/twin-keys"
KEYS_MODE = "2750"
KEYS_GROUP = "as-orx"
SUDOERS_PATH = "/etc/sudoers.d/tw-connect"


def recipe_of(account: str) -> str:
    """The recipe name: the account without its ht- prefix (the account itself otherwise)."""
    return account[3:] if account.startswith("ht-") else account


def sudoers_text(twins: Sequence[Twin]) -> str:
    """The rule of section 8.16.6: a header comment, then one pair of lines per account."""
    lines = ["# Managed by adminSys (role tw-connect): do not edit."]
    for t in twins:
        a, r = t.account, recipe_of(t.account)
        serve = f"{SERVE_PATH} {a} {r}"
        lines.append(f"%as-devx            ALL=({a} : devx-{a}) NOPASSWD: {serve} dev *")
        lines.append(f"%as-usrx, %as-devx  ALL=({a} : usrx-{a}) NOPASSWD: {serve} usr")
    return "\n".join(lines) + "\n"


def _root() -> Path:
    env = os.environ.get("ADMINSYS_ROOT")
    return Path(env) if env else Path(__file__).resolve().parents[3]


class TwConnectRole(Role):
    name = "tw-connect"
    description = "tw-connect, tw-serve, the sudoers rule and the key places of the twins"

    def __init__(self, twins: Sequence[Twin]) -> None:
        self.twins = tuple(twins)

    def resources(self, host: HostProtocol) -> list[Resource]:
        if not self.twins:
            return []
        from adminsys.resources.file import File  # lane RS; imported at plan time

        share = _root() / "share" / "tw"
        serve = (share / "tw-serve").read_text()
        connect = (share / "tw-connect").read_text()
        out: list[Resource] = [
            Directory(LIB_DIR, "root", "root", "0755"),
            File(SERVE_PATH, serve, "root", "root", "0755"),
            File(CONNECT_PATH, connect, "root", "root", "0755"),
            Directory(KEYS_ROOT, "root", "root", "0755"),
        ]
        for t in self.twins:
            out.append(Directory(f"{KEYS_ROOT}/{t.account}", t.account, KEYS_GROUP, KEYS_MODE))
        out.append(
            File(
                SUDOERS_PATH,
                sudoers_text(self.twins),
                "root",
                "root",
                "0440",
                check_cmd="visudo -cf {path}",
            )
        )
        return out


ROLE = TwConnectRole
