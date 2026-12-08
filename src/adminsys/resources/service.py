from __future__ import annotations

from dataclasses import dataclass
from typing import ClassVar

from adminsys.core.change import Change
from adminsys.core.errors import AdminSysError
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.types import HostProtocol


@dataclass(frozen=True)
class Service(Resource):
    """A logical service (an id of OsFamily.SERVICE_IDS) enabled and running."""

    service_id: str
    enabled: bool = True
    kind: ClassVar[str] = "service"

    def _label(self) -> str:
        return f"{self.kind} {self.service_id}"

    def check(self, host: HostProtocol) -> ResourceState:
        try:
            cmd = host.os.service_enabled_cmd(self.service_id)
        except KeyError as exc:
            raise AdminSysError(f"unknown service id {self.service_id!r}") from exc
        active = host.runner.query(cmd).ok()
        return ResourceState(
            present=(active == self.enabled),
            current={"active": "yes" if active else "no"},
        )

    def plan(self, host: HostProtocol) -> list[Change]:
        state = self.check(host)
        label = self._label()
        if state.present:
            return [Change("=", label, "")]
        if not self.enabled:
            return [
                Change("~", label, host.os.service_disable_cmd(self.service_id), "disable and stop")
            ]
        return [Change("+", label, host.os.service_enable_cmd(self.service_id), "enable and start")]
