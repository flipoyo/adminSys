"""FirewallRule: one opening of the host firewall (AdditionalSpecs section 8.5)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import ClassVar, Literal

from adminsys.core.change import Change
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.types import HostProtocol

_SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_PORT_RE = re.compile(r"^[0-9]{1,5}(-[0-9]{1,5})?$")
_PROTOS = ("tcp", "udp")


@dataclass(frozen=True)
class FirewallRule(Resource):
    """An open service or port; the OS family turns it into commands."""

    kind: ClassVar[str] = "firewall"

    rule_kind: Literal["service", "port"]
    value: str
    proto: str = "tcp"

    def __post_init__(self) -> None:
        if self.rule_kind not in ("service", "port"):
            raise ValueError(f"unknown firewall rule kind: {self.rule_kind!r}")
        if self.proto not in _PROTOS:
            raise ValueError(f"unknown protocol: {self.proto!r}")
        pattern = _SERVICE_RE if self.rule_kind == "service" else _PORT_RE
        if not pattern.match(self.value):
            raise ValueError(f"invalid firewall {self.rule_kind}: {self.value!r}")

    def describe(self) -> str:
        if self.rule_kind == "port":
            return f"{self.kind} port {self.value}/{self.proto}"
        return f"{self.kind} service {self.value}"

    def check(self, host: HostProtocol) -> ResourceState:
        result = host.runner.query(host.os.firewall_rule_present_cmd(self))
        return ResourceState(present=result.ok(), current={"rule": self.describe()})

    def plan(self, host: HostProtocol) -> list[Change]:
        label = self.describe()
        if self.check(host).present:
            return [Change("=", label, "")]
        return [Change("+", label, host.os.firewall_rule_add_cmd(self))]
