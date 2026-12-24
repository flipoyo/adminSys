"""The role "gate": the hardware level of one GATE, from its declaration.

It lists the ORX structure (group as-orx, the administrative group, /var and /home), then
what the TWINs, the host profiles and the logins of the declaration need (the "twin-host"
resources), then the tw-connect files, then, on a serving GATE or when the declaration holds
public keys, the "host-entry" resources (keys, asys-profile and, last of all, AllowGroups).
Profiles are read from the declaration, never decided here. "twin-host" stays usable alone; a
resource listed twice is planned once by the engine.
"""

from __future__ import annotations

from adminsys.core.resource import Resource
from adminsys.core.types import HostProtocol
from adminsys.gate.schema import Gate
from adminsys.levels import ORX
from adminsys.roles.host_entry import HostEntryRole
from adminsys.roles.role import Role
from adminsys.roles.tw_connect import TwConnectRole
from adminsys.roles.twin_host import TwinHostRole


class GateRole(Role):
    name = "gate"
    description = (
        "ORX structure, profiles, TWIN accounts, areas, logins, tw-connect and who may enter"
    )

    def __init__(self, gate: Gate) -> None:
        self.gate = gate

    def resources(self, host: HostProtocol) -> list[Resource]:
        gate = self.gate
        serving = gate.serve is not None
        out = list(ORX.resources(host.os))
        twin_host = TwinHostRole(gate.twins, gate.profiles, gate.orx, serve=serving)
        out.extend(twin_host.resources(host))
        # tw-connect needs twin-host before it (the account and as-orx exist).
        out.extend(TwConnectRole(gate.twins, gate.serve).resources(host))
        # last: AllowGroups must see every group, member and key in place.
        if serving or gate.keys:
            out.extend(HostEntryRole(serving, gate.profiles, gate.keys).resources(host))
        return out


ROLE = GateRole
