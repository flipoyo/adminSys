"""Role "rebuild-host": the adminSys checkout of the host, at a reference (D4).

Three Run resources: check out the reference, build the `py` pixi environment, and give the
tree back to root without group or other write rights.
"""

from __future__ import annotations

import re
import shlex
from typing import ClassVar

from adminsys.core.resource import Resource
from adminsys.core.types import HostProtocol
from adminsys.resources.run import Run
from adminsys.roles.role import Role

_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")


class RebuildHost(Role):
    name: ClassVar[str] = "rebuild-host"
    description: ClassVar[str] = "The adminSys checkout of the host at a reference, rebuilt"

    def __init__(self, ref: str, path: str = "/opt/adminSys") -> None:
        if not _REF_RE.match(ref):
            raise ValueError(f"invalid reference {ref!r}")
        if not path.startswith("/"):
            raise ValueError(f"checkout path must be absolute: {path!r}")
        self.ref = ref
        self.path = path

    def resources(self, host: HostProtocol) -> list[Resource]:
        p = shlex.quote(self.path)
        return [
            Run(
                "host checkout",
                f"git -C {p} fetch --quiet && git -C {p} checkout --detach {shlex.quote(self.ref)}",
                requires=(f"{self.path.rstrip('/')}/.git",),
            ),
            Run("host environment", f"cd {p} && pixi install -e py"),
            Run("host rights", f"chown -R root:root {p} && chmod -R go-w {p}"),
        ]


ROLE = RebuildHost
