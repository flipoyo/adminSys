"""The role "gate": the hardware level of one GATE, from its declaration.

It lists the ORX structure (group as-orx, the administrative group, /var and /home), then
what the TWINs, the host profiles and the logins of the declaration need (the "twin-host"
resources), then the tw-connect files. Profiles are read from the declaration, never decided
here. Nothing here concerns a login's identity or a key. "twin-host" stays usable alone; a
resource listed twice is planned once by the engine.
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
    description = (
        "ORX structure of the GATE, then profiles, TWIN accounts, areas, logins and tw-connect"
    )

    def __init__(self, gate: Gate) -> None:
        self.gate = gate

    def resources(self, host: HostProtocol) -> list[Resource]:
        out = list(ORX.resources(host.os))
        out.extend(TwinHostRole(self.gate.twins, self.gate.profiles, self.gate.orx).resources(host))
        # Imported here so that this module loads before the tw-connect lane is merged; the
        # role needs twin-host before it (the account and as-orx exist).
        from adminsys.roles.tw_connect import TwConnectRole

        out.extend(TwConnectRole(self.gate.twins).resources(host))
        return out


ROLE = GateRole
