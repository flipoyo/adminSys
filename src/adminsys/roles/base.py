"""Role "base": what `sys base` (common/base.sh) installs and enables.

Reproduced: the packages of the default groups of packages.ini (plus ``with_groups``),
pixi, and, unless ``services`` is False, the firewall (with the ssh opening), time sync,
the intrusion guard and the automatic security updates, each service after the package
that provides it, the firewall service before its rule.

NOT reproduced (no resource exists for them, reported as freeze gaps):

- the system upgrade, the package index refresh and the extra repositories (``os_upgrade``,
  ``os_extra_repos``): on a fresh machine the index may be empty, and a
  package of a group that lives in an extra repository fails to install on a family that
  needs it (EPEL for git-crypt and the intrusion guard on RHEL) until the repositories are
  enabled;
- the intrusion guard jail file (``write_fail2ban_jail``): there is no file resource yet;
- ``--undo`` and the interactive confirmation do not exist in this role family (the plan is
  the confirmation);
- the "a missing package is skipped and reported, never fatal" behaviour of install_group:
  here a package that cannot be installed fails the apply.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import ClassVar

from adminsys.core.resource import Resource
from adminsys.core.types import HostProtocol
from adminsys.resources.firewall import FirewallRule
from adminsys.resources.package import Package
from adminsys.resources.pixi import PixiInstall
from adminsys.resources.service import Service
from adminsys.roles.role import Role

# service ids of OsFamily.SERVICE_IDS, in the order of os_services; never "ssh"
_SERVICES = ("firewall", "time-sync", "intrusion-guard", "auto-update")


def group_packages(host: HostProtocol, groups: Sequence[str]) -> list[Package]:
    """The packages of the groups, in order, each once; ValueError for an unknown group."""
    names: list[str] = []
    for group in groups:
        try:
            members = host.os.packages(group)
        except KeyError:
            raise ValueError(f"unknown or empty package group {group!r}") from None
        if not members:
            raise ValueError(f"unknown or empty package group {group!r}")
        names.extend(n for n in members if n not in names)
    return [Package(n) for n in names]


class Base(Role):
    name: ClassVar[str] = "base"
    description: ClassVar[str] = "Base administration tooling, as sys base"

    def __init__(
        self,
        groups: Sequence[str] | None = None,
        with_groups: Sequence[str] = (),
        services: bool = True,
    ) -> None:
        self.groups = None if groups is None else tuple(groups)
        self.with_groups = tuple(with_groups)
        self.services = services

    def resources(self, host: HostProtocol) -> list[Resource]:
        base = self.groups if self.groups is not None else tuple(host.os.default_groups())
        found: list[Resource] = list(group_packages(host, [*base, *self.with_groups]))
        found.append(PixiInstall())
        if self.services:
            found.append(Service("firewall"))
            found.append(FirewallRule("service", "ssh"))
            found.extend(Service(s) for s in _SERVICES[1:])
        return found


ROLE = Base
