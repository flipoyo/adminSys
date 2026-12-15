"""RHEL family: AlmaLinux, Rocky, RHEL, CentOS Stream, Fedora (dnf, firewalld, SELinux).

Lane L1. Mirrors os/rhel/os.sh. Package-manager, firewall and service names of this family
live here and nowhere else. Commands are returned, never run.
"""

from __future__ import annotations

import re
import shlex
from typing import TYPE_CHECKING, ClassVar

from adminsys.os.base import OsFamily

if TYPE_CHECKING:
    from adminsys.resources.firewall import FirewallRule

_PROTO = re.compile(r"^(tcp|udp)$")


class Rhel(OsFamily):
    family: ClassVar[str] = "rhel"
    label: ClassVar[str] = "RHEL family (AlmaLinux, Rocky, RHEL, CentOS Stream, Fedora)"
    pkg_manager: ClassVar[str] = "dnf"
    mac: ClassVar[str] = "SELinux"
    admin_group: ClassVar[str] = "wheel"
    ssh_unit: ClassVar[str] = "sshd"
    SERVICE_UNITS: ClassVar[dict[str, str]] = {
        "ssh": "sshd",
        "firewall": "firewalld",
        "intrusion-guard": "fail2ban",
        "time-sync": "chronyd",
        "auto-update": "dnf-automatic.timer",
    }

    # --- packages
    def pkg_installed_cmd(self, pkg: str) -> str:
        return f"rpm -q {shlex.quote(pkg)} >/dev/null 2>&1"

    def pkg_install_cmd(self, pkg: str) -> str:
        return f"dnf -y install {shlex.quote(pkg)} >/dev/null 2>&1"

    def pkg_refresh_cmd(self) -> str:
        return "dnf -y makecache"

    def upgrade_cmd(self) -> str:
        return "dnf -y upgrade --refresh"

    def autoremove_cmd(self) -> str:
        return "dnf -y autoremove"

    def list_updates_cmd(self) -> str:
        # dnf check-update exits 100 when updates are pending: that is not a failure.
        return (
            "rc=0; dnf check-update --refresh || rc=$?; "
            '[ "$rc" -eq 0 ] || [ "$rc" -eq 100 ] '
            '|| echo "dnf check-update returned $rc" >&2'
        )

    def needs_reboot_cmd(self) -> str:
        return (
            "if command -v needs-restarting >/dev/null 2>&1; then "
            "! needs-restarting -r >/dev/null 2>&1; "
            "else "
            'running="$(uname -r)"; '
            "latest=\"$(rpm -q --last kernel-core 2>/dev/null | head -1 | awk '{print $1}' "
            "| sed 's/^kernel-core-//')\"; "
            '[ -n "$latest" ] && [ "$latest" != "$running" ]; '
            "fi"
        )

    def extra_repos_cmds(self) -> list[str]:
        """EPEL and CRB on EL clones; nothing on Fedora."""
        skip = '[ "$(. /etc/os-release && echo "${ID:-}")" = fedora ] || '
        epel_warn = "epel-release unavailable (plain RHEL needs the EPEL release RPM by URL)"
        return [
            skip + "dnf -y install dnf-plugins-core",
            skip + f'{{ dnf -y install epel-release || echo "{epel_warn}" >&2; }}',
            skip + '{ dnf config-manager --set-enabled crb || echo "could not enable CRB" >&2; }',
            skip + "dnf -y makecache",
        ]

    def fix_context_cmd(self, path: str) -> str | None:
        """Give hand-made files the SELinux context the service expects."""
        return f"command -v restorecon >/dev/null 2>&1 && restorecon -R {shlex.quote(path)} || true"

    # --- services (systemd)
    def service_enabled_cmd(self, service_id: str) -> str:
        unit = self.service_unit(service_id)
        return f"systemctl is-enabled --quiet {unit} && systemctl is-active --quiet {unit}"

    def service_enable_cmd(self, service_id: str) -> str:
        unit = self.service_unit(service_id)
        base = f"systemctl enable --now {unit}"
        if service_id == "auto-update":
            conf = "/etc/dnf/automatic.conf"
            return (
                f"if [ -f {conf} ]; then "
                "sed -i 's/^upgrade_type.*/upgrade_type = security/; "
                f"s/^apply_updates.*/apply_updates = yes/' {conf}; fi; {base}"
            )
        return base

    def service_disable_cmd(self, service_id: str) -> str:
        return f"systemctl disable --now {self.service_unit(service_id)}"

    def service_reload_cmd(self, service_id: str) -> str:
        return f"systemctl reload-or-restart {self.service_unit(service_id)}"

    # --- firewall (firewalld)
    @staticmethod
    def _fw_arg(rule: FirewallRule) -> str:
        if rule.rule_kind == "service":
            return f"service={shlex.quote(rule.value)}"
        if not _PROTO.match(rule.proto):
            raise ValueError(f"unsupported protocol {rule.proto!r}")
        return f"port={shlex.quote(f'{rule.value}/{rule.proto}')}"

    def firewall_rule_present_cmd(self, rule: FirewallRule) -> str:
        return f"firewall-cmd --permanent --query-{self._fw_arg(rule)} >/dev/null 2>&1"

    def firewall_rule_add_cmd(self, rule: FirewallRule) -> str:
        return f"firewall-cmd --permanent --add-{self._fw_arg(rule)} && firewall-cmd --reload"
