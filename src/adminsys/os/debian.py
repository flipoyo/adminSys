"""Debian family: Debian 12/13, Ubuntu LTS (apt, ufw, AppArmor).

Lane L1. Mirrors os/debian/os.sh, which is untested on a live system. Package-manager,
firewall and service names of this family live here and nowhere else. Commands are
returned, never run.
"""

from __future__ import annotations

import re
import shlex
from typing import TYPE_CHECKING, ClassVar

from adminsys.os.base import OsFamily

if TYPE_CHECKING:
    from adminsys.resources.firewall import FirewallRule

_APT_ENV = "DEBIAN_FRONTEND=noninteractive"
_PROTO = re.compile(r"^(tcp|udp)$")
# sets $port to the configured sshd port, 22 when sshd -T says nothing
_SSH_PORT = 'port="$(sshd -T 2>/dev/null | awk \'$1=="port"{print $2; exit}\')"; port="${port:-22}"'


class Debian(OsFamily):
    family: ClassVar[str] = "debian"
    label: ClassVar[str] = "Debian family (Debian, Ubuntu)"
    pkg_manager: ClassVar[str] = "apt"
    mac: ClassVar[str] = "AppArmor"
    admin_group: ClassVar[str] = "sudo"
    ssh_unit: ClassVar[str] = "ssh"
    SERVICE_UNITS: ClassVar[dict[str, str]] = {
        "ssh": "ssh",
        "firewall": "ufw",
        "intrusion-guard": "fail2ban",
        "time-sync": "chrony",
        "auto-update": "unattended-upgrades",
    }

    # --- packages
    def pkg_installed_cmd(self, pkg: str) -> str:
        return f"dpkg -s {shlex.quote(pkg)} >/dev/null 2>&1"

    def pkg_install_cmd(self, pkg: str) -> str:
        return f"{_APT_ENV} apt-get install -y {shlex.quote(pkg)} >/dev/null 2>&1"

    def pkg_refresh_cmd(self) -> str:
        return "apt-get update"

    def upgrade_cmd(self) -> str:
        return f"apt-get update && {_APT_ENV} apt-get -y upgrade"

    def autoremove_cmd(self) -> str:
        return f"{_APT_ENV} apt-get -y autoremove"

    def list_updates_cmd(self) -> str:
        return "apt-get update -qq && apt list --upgradable 2>/dev/null | tail -n +2"

    def needs_reboot_cmd(self) -> str:
        return "[ -f /var/run/reboot-required ]"

    def extra_repos_cmds(self) -> list[str]:
        """Debian ships what is needed in the main archive."""
        return []

    def fix_context_cmd(self, path: str) -> str | None:
        """AppArmor has no per-file labels to repair."""
        return None

    # --- services (systemd; ufw is also switched on in its own config)
    def service_enabled_cmd(self, service_id: str) -> str:
        unit = self.service_unit(service_id)
        if service_id == "firewall":
            return f"systemctl is-enabled --quiet {unit} && ufw status | grep -q '^Status: active'"
        return f"systemctl is-enabled --quiet {unit} && systemctl is-active --quiet {unit}"

    def service_enable_cmd(self, service_id: str) -> str:
        unit = self.service_unit(service_id)
        base = f"systemctl enable --now {unit}"
        if service_id == "firewall":
            # Open the sshd port BEFORE enabling ufw, whatever the order of the rules, so
            # the session is never cut (os/debian/os.sh).
            return f'{_SSH_PORT}; ufw allow "${{port}}/tcp" && ufw --force enable && {base}'
        if service_id == "auto-update":
            return f"{_APT_ENV} dpkg-reconfigure -f noninteractive unattended-upgrades && {base}"
        return base

    def service_disable_cmd(self, service_id: str) -> str:
        unit = self.service_unit(service_id)
        if service_id == "firewall":
            return f"ufw --force disable; systemctl disable --now {unit}"
        return f"systemctl disable --now {unit}"

    def service_reload_cmd(self, service_id: str) -> str:
        if service_id == "firewall":
            return "ufw reload"
        return f"systemctl reload-or-restart {self.service_unit(service_id)}"

    # --- firewall (ufw)
    @staticmethod
    def _proto(rule: FirewallRule) -> str:
        if not _PROTO.match(rule.proto):
            raise ValueError(f"unsupported protocol {rule.proto!r}")
        return rule.proto

    @staticmethod
    def _port_assign(rule: FirewallRule) -> str:
        """Shell that sets $port. ssh follows the configured sshd port, as os/debian/os.sh."""
        if rule.rule_kind == "port":
            return f"port={shlex.quote(rule.value)}"
        if rule.value == "ssh":
            return _SSH_PORT
        svc = shlex.quote(f"{rule.value}/{rule.proto}")
        return f'port="$(getent services {svc} | awk \'{{split($2,a,"/"); print a[1]}}\')"'

    def firewall_rule_present_cmd(self, rule: FirewallRule) -> str:
        proto = self._proto(rule)
        return (
            f"{self._port_assign(rule)}; "
            f'[ -n "$port" ] && ufw status | grep -Eq "^${{port}}/{proto}[[:space:]]+ALLOW"'
        )

    def firewall_rule_add_cmd(self, rule: FirewallRule) -> str:
        proto = self._proto(rule)
        return (
            f"{self._port_assign(rule)}; "
            f'[ -n "$port" ] && ufw allow "${{port}}/{proto}" && ufw reload'
        )
