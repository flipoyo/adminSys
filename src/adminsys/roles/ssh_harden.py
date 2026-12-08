"""Role "ssh-harden": `sys ssh-harden`, key-only SSH and no root login.

One SshdSetting per keyword in the drop-in 01-adminsys-hardening.conf (the 01- prefix keeps
it first: sshd keeps the first value it reads). With ``guard`` (the default) each
setting refuses, in the plan, when an account has no authorized key or sshd_config does not
include the drop-in directory: the keep-a-session-open rule of docs/02, now checked for
every login account instead of only the invoking sudo user. The plan detail repeats
"keep this session open, test from a new terminal".

Not reproduced: the interactive confirmation (the plan is the confirmation) and ``--undo``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import ClassVar

from adminsys.core.resource import Resource
from adminsys.core.types import HostProtocol
from adminsys.resources.sshd import SshdSetting
from adminsys.roles.role import Role

DEFAULT_SETTINGS: dict[str, str] = {
    "PasswordAuthentication": "no",
    "KbdInteractiveAuthentication": "no",
    "PermitRootLogin": "no",
    "PubkeyAuthentication": "yes",
}


class SshHarden(Role):
    name: ClassVar[str] = "ssh-harden"
    description: ClassVar[str] = "Key-only SSH, no root login, as sys ssh-harden"

    def __init__(self, settings: Mapping[str, str] | None = None, guard: bool = True) -> None:
        self.settings = dict(DEFAULT_SETTINGS if settings is None else settings)
        self.guard = guard

    def resources(self, host: HostProtocol) -> list[Resource]:
        return [SshdSetting(k, v, guard=self.guard) for k, v in self.settings.items()]


ROLE = SshHarden
