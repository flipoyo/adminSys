"""os/rhel.py (lane L1)."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass

import pytest

from adminsys.os.rhel import Rhel


@dataclass(frozen=True)
class Rule:
    rule_kind: str
    value: str
    proto: str = "tcp"


R = Rhel()


def test_constants():
    assert R.family == "rhel"
    assert R.pkg_manager == "dnf"
    assert R.mac == "SELinux"
    assert R.admin_group == "wheel"
    assert R.ssh_unit == "sshd"
    assert R.label.startswith("RHEL family")
    assert R.sudo_group() == "wheel"


def test_package_commands():
    assert R.pkg_installed_cmd("git") == "rpm -q git >/dev/null 2>&1"
    assert R.pkg_install_cmd("git") == "dnf -y install git >/dev/null 2>&1"
    assert R.pkg_refresh_cmd() == "dnf -y makecache"
    assert R.upgrade_cmd() == "dnf -y upgrade --refresh"
    assert R.autoremove_cmd() == "dnf -y autoremove"
    assert "'a b; rm'" in R.pkg_install_cmd("a b; rm")


def test_extra_repos_skip_fedora():
    cmds = R.extra_repos_cmds()
    assert any("epel-release" in c for c in cmds)
    assert any("crb" in c for c in cmds)
    assert all("= fedora ] ||" in c for c in cmds)


def test_fix_context_quotes_path():
    assert R.fix_context_cmd("/dat a") == (
        "command -v restorecon >/dev/null 2>&1 && restorecon -R '/dat a' || true"
    )


def test_firewall_commands():
    ssh, port = Rule("service", "ssh"), Rule("port", "8443")
    assert R.firewall_rule_present_cmd(ssh) == (
        "firewall-cmd --permanent --query-service=ssh >/dev/null 2>&1"
    )
    assert R.firewall_rule_add_cmd(ssh) == (
        "firewall-cmd --permanent --add-service=ssh && firewall-cmd --reload"
    )
    assert "--query-port=8443/tcp" in R.firewall_rule_present_cmd(port)
    assert "--add-port=8443/udp" in R.firewall_rule_add_cmd(Rule("port", "8443", "udp"))
    with pytest.raises(ValueError):
        R.firewall_rule_add_cmd(Rule("port", "1", "tcp; reboot"))


def test_services():
    assert set(R.SERVICE_UNITS) == set(R.SERVICE_IDS)
    units = [R.service_unit(s) for s in R.SERVICE_IDS]
    assert units == ["sshd", "firewalld", "fail2ban", "chronyd", "dnf-automatic.timer"]
    assert R.service_unit("ssh") == R.ssh_unit
    assert R.service_enable_cmd("firewall") == "systemctl enable --now firewalld"
    assert R.service_disable_cmd("firewall") == "systemctl disable --now firewalld"
    assert "dnf-automatic.timer" in R.service_enable_cmd("auto-update")
    assert "apply_updates = yes" in R.service_enable_cmd("auto-update")
    assert R.service_enabled_cmd("time-sync") == (
        "systemctl is-enabled --quiet chronyd && systemctl is-active --quiet chronyd"
    )
    assert R.service_reload_cmd("ssh") == "systemctl reload-or-restart sshd"
    with pytest.raises(KeyError):
        R.service_unit("nope")


def test_sshd():
    assert R.sshd_validate_cmd() == "sshd -t"
    assert R.sshd_dropin_dir() == "/etc/ssh/sshd_config.d"


def _all_commands():
    cmds = [
        R.pkg_installed_cmd("git"),
        R.pkg_install_cmd("git"),
        R.pkg_refresh_cmd(),
        R.upgrade_cmd(),
        R.autoremove_cmd(),
        R.list_updates_cmd(),
        R.needs_reboot_cmd(),
        R.fix_context_cmd("/x"),
        *R.extra_repos_cmds(),
    ]
    for r in (Rule("service", "ssh"), Rule("port", "8443", "udp")):
        cmds += [R.firewall_rule_present_cmd(r), R.firewall_rule_add_cmd(r)]
    for s in R.SERVICE_IDS:
        cmds += [
            R.service_enabled_cmd(s),
            R.service_enable_cmd(s),
            R.service_disable_cmd(s),
            R.service_reload_cmd(s),
        ]
    return cmds


@pytest.mark.parametrize("cmd", _all_commands())
def test_every_command_is_valid_bash(cmd):
    subprocess.run(["bash", "-n", "-c", cmd], check=True)


def _run_with_fake_dnf(tmp_path, code):
    dnf = tmp_path / "dnf"
    dnf.write_text(f"#!/bin/sh\nexit {code}\n")
    dnf.chmod(0o755)
    return subprocess.run(
        ["bash", "-c", R.list_updates_cmd()],
        env={"PATH": f"{tmp_path}:/usr/bin:/bin"},
        check=False,
        capture_output=True,
        text=True,
    )


def test_list_updates_accepts_exit_100(tmp_path):
    r = _run_with_fake_dnf(tmp_path, 100)
    assert r.returncode == 0
    assert r.stderr == ""


def test_list_updates_warns_on_other_failure(tmp_path):
    assert "returned 1" in _run_with_fake_dnf(tmp_path, 1).stderr
