"""os/debian.py (lane L1)."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass

import pytest

from adminsys.os.debian import Debian


@dataclass(frozen=True)
class Rule:
    rule_kind: str
    value: str
    proto: str = "tcp"


D = Debian()


def test_constants():
    assert D.family == "debian"
    assert D.pkg_manager == "apt"
    assert D.mac == "AppArmor"
    assert D.admin_group == "sudo"
    assert D.ssh_unit == "ssh"
    assert D.label == "Debian family (Debian, Ubuntu)"
    assert D.sudo_group() == "sudo"


def test_package_commands():
    assert D.pkg_installed_cmd("git") == "dpkg -s git >/dev/null 2>&1"
    assert D.pkg_install_cmd("git") == (
        "DEBIAN_FRONTEND=noninteractive apt-get install -y git >/dev/null 2>&1"
    )
    assert D.pkg_refresh_cmd() == "apt-get update"
    assert D.upgrade_cmd().startswith("apt-get update && ")
    assert "apt-get -y autoremove" in D.autoremove_cmd()
    assert D.needs_reboot_cmd() == "[ -f /var/run/reboot-required ]"
    assert D.extra_repos_cmds() == []
    assert D.fix_context_cmd("/x") is None


def test_firewall_commands():
    ssh, port = Rule("service", "ssh"), Rule("port", "8443", "udp")
    assert "sshd -T" in D.firewall_rule_add_cmd(ssh)
    assert 'ufw allow "${port}/tcp" && ufw reload' in D.firewall_rule_add_cmd(ssh)
    assert D.firewall_rule_add_cmd(port).startswith("port=8443; ")
    assert "/udp" in D.firewall_rule_present_cmd(port)
    assert "getent services http/tcp" in D.firewall_rule_add_cmd(Rule("service", "http"))
    with pytest.raises(ValueError):
        D.firewall_rule_present_cmd(Rule("port", "1", 'tcp"; reboot'))


def test_services():
    assert set(D.SERVICE_UNITS) == set(D.SERVICE_IDS)
    units = [D.service_unit(s) for s in D.SERVICE_IDS]
    assert units == ["ssh", "ufw", "fail2ban", "chrony", "unattended-upgrades"]
    assert D.service_unit("ssh") == D.ssh_unit
    enable = D.service_enable_cmd("firewall")
    assert enable.index("ufw allow") < enable.index("ufw --force enable")
    assert "sshd -T" in enable
    assert D.service_disable_cmd("firewall") == "ufw --force disable; systemctl disable --now ufw"
    assert D.service_disable_cmd("time-sync") == "systemctl disable --now chrony"
    assert D.service_enable_cmd("time-sync") == "systemctl enable --now chrony"
    assert "dpkg-reconfigure" in D.service_enable_cmd("auto-update")
    assert "Status: active" in D.service_enabled_cmd("firewall")
    assert D.service_reload_cmd("firewall") == "ufw reload"
    assert D.service_reload_cmd("ssh") == "systemctl reload-or-restart ssh"
    with pytest.raises(KeyError):
        D.service_unit("nope")


def test_sshd():
    assert D.sshd_validate_cmd() == "sshd -t"
    assert D.sshd_dropin_dir() == "/etc/ssh/sshd_config.d"


def _all_commands():
    cmds = [
        D.pkg_installed_cmd("git"),
        D.pkg_install_cmd("git"),
        D.pkg_refresh_cmd(),
        D.upgrade_cmd(),
        D.autoremove_cmd(),
        D.list_updates_cmd(),
        D.needs_reboot_cmd(),
    ]
    for r in (Rule("service", "ssh"), Rule("service", "http"), Rule("port", "8443", "udp")):
        cmds += [D.firewall_rule_present_cmd(r), D.firewall_rule_add_cmd(r)]
    for s in D.SERVICE_IDS:
        cmds += [
            D.service_enabled_cmd(s),
            D.service_enable_cmd(s),
            D.service_disable_cmd(s),
            D.service_reload_cmd(s),
        ]
    return cmds


@pytest.mark.parametrize("cmd", _all_commands())
def test_every_command_is_valid_bash(cmd):
    subprocess.run(["bash", "-n", "-c", cmd], check=True)


def test_present_matches_ufw_status_output(tmp_path):
    ufw = tmp_path / "ufw"
    ufw.write_text("#!/bin/sh\necho 'Status: active'\necho '22/tcp   ALLOW   Anywhere'\n")
    ufw.chmod(0o755)
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin"}
    yes = D.firewall_rule_present_cmd(Rule("port", "22"))
    no = D.firewall_rule_present_cmd(Rule("port", "2222"))
    assert subprocess.run(["bash", "-c", yes], env=env, check=False).returncode == 0
    assert subprocess.run(["bash", "-c", no], env=env, check=False).returncode != 0
