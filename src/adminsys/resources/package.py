from __future__ import annotations

from dataclasses import dataclass
from typing import ClassVar

from adminsys.core.change import Change
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.types import HostProtocol


@dataclass(frozen=True)
class Package(Resource):
    """A software package that must be installed."""

    name: str
    kind: ClassVar[str] = "package"

    def check(self, host: HostProtocol) -> ResourceState:
        result = host.runner.query(host.os.pkg_installed_cmd(self.name))
        return ResourceState(present=result.ok())

    def plan(self, host: HostProtocol) -> list[Change]:
        label = f"{self.kind} {self.name}"
        if self.check(host).present:
            return [Change("=", label, "")]
        return [Change("+", label, host.os.pkg_install_cmd(self.name))]
