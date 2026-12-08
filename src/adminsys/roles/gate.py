"""The role "gate": the hardware level of one GATE, from its declaration.

The Level of the declaration (ORX, DEV or USR, read from the GATE file, never decided here)
becomes its Unix groups and its directories with owner, group, mode and ACL. Nothing here
concerns a person's identity or a key.

The role also lists, after the level, what the TWINs of the declaration need (the "twin-host"
resources), so a GATE that names only "gate" gets its accounts and areas too. "twin-host"
stays usable alone; a resource listed twice is planned once by the engine.
"""

from __future__ import annotations

from adminsys.core.resource import Resource
from adminsys.core.types import HostProtocol
from adminsys.gate.schema import Gate
from adminsys.roles.role import Role
from adminsys.roles.twin_host import TwinHostRole


class GateRole(Role):
    name = "gate"
    description = "Groups and directories of the GATE's level, then its TWIN accounts and areas"

    def __init__(self, gate: Gate) -> None:
        self.gate = gate

    def resources(self, host: HostProtocol) -> list[Resource]:
        out = list(self.gate.level.resources(host.os))
        out.extend(TwinHostRole(self.gate.twins).resources(host))
        return out


ROLE = GateRole
