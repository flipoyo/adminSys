"""OsFamily: everything that depends on the distribution, as commands never run here."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from typing import TYPE_CHECKING, ClassVar

if TYPE_CHECKING:
    from adminsys.resources.firewall import FirewallRule


class OsFamily(ABC):
    family: ClassVar[str]  # "rhel" | "debian"
    label: ClassVar[str]  # OS_LABEL
    pkg_manager: ClassVar[str]  # OS_PKG_MANAGER
    mac: ClassVar[str]  # OS_MAC
    admin_group: ClassVar[str]  # OS_ADMIN_GROUP: "wheel" | "sudo"
    ssh_unit: ClassVar[str]  # OS_SSH_SERVICE: "sshd" | "ssh"

    # packages: commands are returned, never run
    @abstractmethod
    def pkg_installed_cmd(self, pkg: str) -> str:
        """Exit 0 iff installed (os_pkg_installed)."""

    @abstractmethod
    def pkg_install_cmd(self, pkg: str) -> str:
        """Non-interactive install (os_pkg_install)."""

    @abstractmethod
    def pkg_refresh_cmd(self) -> str:
        """os_pkg_refresh."""

    @abstractmethod
    def upgrade_cmd(self) -> str:
        """os_upgrade."""

    @abstractmethod
    def autoremove_cmd(self) -> str:
        """os_autoremove."""

    @abstractmethod
    def list_updates_cmd(self) -> str:
        """os_list_updates."""

    @abstractmethod
    def needs_reboot_cmd(self) -> str:
        """os_needs_reboot, exit 0 iff a reboot is needed."""

    @abstractmethod
    def extra_repos_cmds(self) -> list[str]:
        """os_extra_repos ([] on debian)."""

    @abstractmethod
    def fix_context_cmd(self, path: str) -> str | None:
        """os_fix_context (None on debian)."""

    # package data (packages.ini), read through os/packages.py (lane L1)
    def _read_groups(self) -> dict[str, list[str]]:
        from adminsys.os.packages import packages_ini_path, read_packages_ini

        return read_packages_ini(packages_ini_path(self.family))

    def groups(self) -> list[str]:
        """Every [section]."""
        return list(self._read_groups())

    def default_groups(self) -> list[str]:
        """The groups `sys base` installs by default."""
        from adminsys.os.packages import DEFAULT_GROUPS

        known = self.groups()
        return [g for g in DEFAULT_GROUPS if g in known]

    def packages(self, group: str) -> list[str]:
        """Names of one group; KeyError if unknown."""
        data = self._read_groups()
        if group not in data:
            raise KeyError(group)
        return list(data[group])

    # services (systemd on both families); a resource gives a LOGICAL id, never a unit
    SERVICE_IDS: ClassVar[tuple[str, ...]] = (
        "ssh",
        "firewall",
        "intrusion-guard",
        "time-sync",
        "auto-update",
    )
    # EVERY id of SERVICE_IDS -> unit, set by each family (no default, no special case)
    SERVICE_UNITS: ClassVar[Mapping[str, str]]

    def service_unit(self, service_id: str) -> str:
        """Logical id -> unit; KeyError if unknown."""
        return self.SERVICE_UNITS[service_id]

    @abstractmethod
    def service_enabled_cmd(self, service_id: str) -> str:
        """Exit 0 iff enabled and active; a query with no side effect."""

    @abstractmethod
    def service_enable_cmd(self, service_id: str) -> str:
        """Enable and start; must never cut the session."""

    @abstractmethod
    def service_disable_cmd(self, service_id: str) -> str:
        """Stop and disable (idempotent)."""

    @abstractmethod
    def service_reload_cmd(self, service_id: str) -> str:
        """Reload, restart when it cannot reload."""

    # firewall
    @abstractmethod
    def firewall_rule_present_cmd(self, rule: FirewallRule) -> str:
        """Exit 0 iff the rule is open."""

    @abstractmethod
    def firewall_rule_add_cmd(self, rule: FirewallRule) -> str:
        """Permanent, then reload."""

    # accounts and sshd
    def sudo_group(self) -> str:
        return self.admin_group

    def sshd_validate_cmd(self) -> str:
        return "sshd -t"

    def sshd_dropin_dir(self) -> str:
        return "/etc/ssh/sshd_config.d"
