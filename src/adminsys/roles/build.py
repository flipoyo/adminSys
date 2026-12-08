"""Role "build": the compilers of `sys base --with build` (and autotools on request).

Packages only: the groups "build" and, with ``with_autotools``, "autotools" of
packages.ini. No service, nothing else.
"""

from __future__ import annotations

from typing import ClassVar

from adminsys.core.resource import Resource
from adminsys.core.types import HostProtocol
from adminsys.roles.base import group_packages
from adminsys.roles.role import Role


class Build(Role):
    name: ClassVar[str] = "build"
    description: ClassVar[str] = "Compilers and build tools, as sys base --with build"

    def __init__(self, with_autotools: bool = False) -> None:
        self.with_autotools = with_autotools

    def resources(self, host: HostProtocol) -> list[Resource]:
        groups = ["build", "autotools"] if self.with_autotools else ["build"]
        return list(group_packages(host, groups))


ROLE = Build
