"""The role "gate": the hardware level of one GATE, from its declaration.

It lists the ORX structure (group as-orx, the administrative group, /var and /home), then
what the TWINs, the persons and the ORX logins of the declaration need (the "twin-host"
resources). Levels are read from the declaration, never decided here. Nothing here
concerns a person's identity or a key. "twin-host" stays usable alone; a resource listed
twice is planned once by the engine.
"""

from __future__ import annotations

from adminsys.core.resource import Resource
from adminsys.core.types import HostProtocol
from adminsys.gate.schema import Gate
from adminsys.levels import ORX
from adminsys.roles.role import Role
from adminsys.roles.twin_host import TwinHostRole


class GateRole(Role):
    name = "gate"
    description = "ORX structure of the GATE, then its TWIN groups, accounts, areas and people"

    def __init__(self, gate: Gate) -> None:
        self.gate = gate

    def resources(self, host: HostProtocol) -> list[Resource]:
        out = list(ORX.resources(host.os))
        out.extend(TwinHostRole(self.gate.twins, self.gate.persons, self.gate.orx).resources(host))
        return out


ROLE = GateRole
