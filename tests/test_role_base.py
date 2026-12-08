"""roles/base.py (lane J1): what common/base.sh would do, as a plan."""

from __future__ import annotations

import pytest

from adminsys.engine.apply import apply_plan
from adminsys.engine.plan import build_plan, render_plan
from adminsys.os.debian import Debian
from adminsys.os.rhel import Rhel
from adminsys.resources.firewall import FirewallRule
from adminsys.resources.package import Package
from adminsys.resources.pixi import PixiInstall
from adminsys.resources.service import Service
from adminsys.roles.base import ROLE, Base
from adminsys.roles.role import Role, available_roles, load_role
from fakes import FakeOsFamily, FakeRunner, make_host

GROUPS = {
    "core": ["curl", "git"],
    "ssh": ["curl", "sshd-pkg"],
    "security": ["guard"],
    "build": ["gcc"],
}


def host_of(family, tmp_path, query=1):
    host = make_host(family=family, fs_root=tmp_path)
    host.runner = FakeRunner(default_query_returncode=query)
    return host


def test_discovery_and_options():
    assert ROLE is Base and issubclass(Base, Role) and Base.name == "base"
    assert "base" in available_roles()
    role = load_role("base", with_groups=["build"], services=False)
    assert role.with_groups == ("build",) and role.services is False


def test_fake_family_order(tmp_path):
    os_ = FakeOsFamily(GROUPS)
    host = host_of(os_, tmp_path)
    res = Base(groups=["core", "ssh", "security"]).resources(host)
    assert res == [
        Package("curl"),
        Package("git"),
        Package("sshd-pkg"),
        Package("guard"),
        PixiInstall(),
        Service("firewall"),
        FirewallRule("service", "ssh"),
        Service("time-sync"),
        Service("intrusion-guard"),
        Service("auto-update"),
    ]


def test_no_services_and_with_groups(tmp_path):
    host = host_of(FakeOsFamily(GROUPS), tmp_path)
    res = Base(groups=["core"], with_groups=["build"], services=False).resources(host)
    assert res == [Package("curl"), Package("git"), Package("gcc"), PixiInstall()]


def test_unknown_group_is_value_error(tmp_path):
    host = host_of(FakeOsFamily(GROUPS), tmp_path)
    with pytest.raises(ValueError, match="nope"):
        Base(groups=["nope"]).resources(host)
    with pytest.raises(ValueError, match="empty"):
        Base(groups=["core"], with_groups=["e"]).resources(
            host_of(FakeOsFamily({"core": ["a"], "e": []}), tmp_path)
        )


def test_never_disables_ssh(tmp_path):
    for fam in (Rhel(), Debian()):
        res = Base().resources(host_of(fam, tmp_path))
        assert Service("ssh", enabled=False) not in res
        assert not any(isinstance(r, Service) and r.service_id == "ssh" for r in res)


@pytest.mark.parametrize("family", [Rhel, Debian])
def test_order_rules_real_families(family, tmp_path):
    host = host_of(family(), tmp_path)
    res = Base().resources(host)
    # defaults of common/base.sh GROUPS_DEFAULT, every package once
    expected = []
    for g in host.os.default_groups():
        expected += [p for p in host.os.packages(g) if p not in expected]
    assert [r.name for r in res if isinstance(r, Package)] == expected
    idx = {r: i for i, r in enumerate(res)}
    assert max(idx[Package(n)] for n in expected) < idx[Service("firewall")]
    assert idx[Service("firewall")] < idx[FirewallRule("service", "ssh")]
    assert idx[PixiInstall()] < idx[Service("firewall")]


def test_plan_lists_commands_rhel(tmp_path):
    host = host_of(Rhel(), tmp_path)
    plan = build_plan(host, [Base()])
    cmds = {c.label: c.command for c in plan.changes()}
    assert cmds["package git"] == "dnf -y install git >/dev/null 2>&1"
    assert cmds["service firewall"] == "systemctl enable --now firewalld"
    assert cmds["service time-sync"] == "systemctl enable --now chronyd"
    assert cmds["service intrusion-guard"] == "systemctl enable --now fail2ban"
    assert "dnf-automatic.timer" in cmds["service auto-update"]
    assert cmds["firewall service ssh"].startswith("firewall-cmd --permanent --add-service=ssh")
    assert plan.refusals() == []
    assert "to add" in render_plan(plan)


def test_plan_lists_commands_debian(tmp_path):
    host = host_of(Debian(), tmp_path)
    cmds = {c.label: c.command for c in build_plan(host, [Base()]).changes()}
    assert cmds["package git"].endswith("apt-get install -y git >/dev/null 2>&1")
    assert "chrony" in cmds["service time-sync"]
    assert "ufw" in cmds["service firewall"]
    assert "unattended-upgrades" in cmds["service auto-update"]


def _converge(host, role):
    """Apply the plan, then make the fake machine show every applied resource as present."""
    plan = build_plan(host, [role])
    result = apply_plan(plan)
    assert result.failed is None
    for entry in plan.entries:
        r = entry.resource
        for ch in entry.changes:
            if not ch.runs():
                continue
            if isinstance(r, Package):
                q = host.os.pkg_installed_cmd(r.name)
            elif isinstance(r, Service):
                q = host.os.service_enabled_cmd(r.service_id)
            elif isinstance(r, FirewallRule):
                q = host.os.firewall_rule_present_cmd(r)
            elif isinstance(r, PixiInstall):
                host.fs.put("/etc/profile.d/pixi.sh", "x")
                q = f"test -x {r.binary}"
            else:  # pragma: no cover
                raise AssertionError(r)
            host.runner.set_state(q, 0)
    return plan


@pytest.mark.parametrize("family", [FakeOsFamily, Rhel, Debian])
def test_apply_twice_leaves_nothing(family, tmp_path):
    fam = family(GROUPS) if family is FakeOsFamily else family()
    host = host_of(fam, tmp_path)
    first = _converge(host, Base())
    assert first.totals().add > 0
    host.runner.calls.clear()
    second = build_plan(host, [Base()])
    totals = second.totals()
    assert (totals.add, totals.change) == (0, 0) and totals.unchanged > 0
    assert apply_plan(second).applied == ()
    assert host.runner.calls == []
