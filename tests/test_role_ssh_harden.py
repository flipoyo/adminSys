"""roles/ssh_harden.py (lane J1): sys ssh-harden as a plan, with the guard."""

from __future__ import annotations

import pytest

from adminsys.engine.apply import apply_plan
from adminsys.engine.plan import build_plan
from adminsys.os.debian import Debian
from adminsys.os.rhel import Rhel
from adminsys.resources.sshd import SshdSetting
from adminsys.roles.role import available_roles, load_role
from adminsys.roles.ssh_harden import DEFAULT_SETTINGS, ROLE, SshHarden
from fakes import FakeOsFamily, FakeRunner, make_host

PASSWD = "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"
INCLUDE = "Include /etc/ssh/sshd_config.d/*.conf\n"
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA alice\n"


def host_of(family, tmp_path, key=True, include=True):
    host = make_host(family=family, fs_root=tmp_path)
    host.runner = FakeRunner(default_query_returncode=1)
    host.fs.put("/etc/passwd", PASSWD)
    host.fs.put("/etc/ssh/sshd_config", INCLUDE if include else "Port 22\n")
    if key:
        host.fs.put("/home/alice/.ssh/authorized_keys", KEY)
    return host


def test_discovery_and_defaults():
    assert ROLE is SshHarden and SshHarden.name == "ssh-harden"
    assert "ssh-harden" in available_roles()
    role = load_role("ssh-harden", guard=False)
    assert role.guard is False
    assert DEFAULT_SETTINGS == {
        "PasswordAuthentication": "no",
        "KbdInteractiveAuthentication": "no",
        "PermitRootLogin": "no",
        "PubkeyAuthentication": "yes",
    }


def test_resources_are_the_four_settings(tmp_path):
    host = host_of(FakeOsFamily(), tmp_path)
    res = SshHarden().resources(host)
    assert res == [SshdSetting(k, v) for k, v in DEFAULT_SETTINGS.items()]
    assert all(r.guard for r in res)
    custom = SshHarden({"X11Forwarding": "no"}, guard=False).resources(host)
    assert custom == [SshdSetting("X11Forwarding", "no", guard=False)]


@pytest.mark.parametrize("family", [Rhel, Debian])
def test_plan_with_key(family, tmp_path):
    host = host_of(family(), tmp_path)
    plan = build_plan(host, [SshHarden()])
    assert plan.refusals() == []
    changes = plan.changes()
    assert [c.label for c in changes] == [
        "sshd PasswordAuthentication no",
        "sshd KbdInteractiveAuthentication no",
        "sshd PermitRootLogin no",
        "sshd PubkeyAuthentication yes",
    ]
    assert all("01-adminsys-hardening.conf" in c.command for c in changes)
    assert all("keep this session open" in c.detail for c in changes)
    assert all(host.os.sshd_validate_cmd() in c.command for c in changes)
    assert all(host.os.service_reload_cmd("ssh") in c.command for c in changes)


def test_guard_refuses_without_key(tmp_path):
    host = host_of(Rhel(), tmp_path, key=False)
    plan = build_plan(host, [SshHarden()])
    refused = [e.resource.key for e in plan.refusals()]
    assert "PasswordAuthentication" in refused and "PermitRootLogin" in refused
    assert "lock out" in plan.refusals()[0].refusal
    from adminsys.core.errors import SafetyRefusal

    with pytest.raises(SafetyRefusal):
        apply_plan(plan)
    assert host.runner.calls == []


def test_guard_refuses_without_include(tmp_path):
    host = host_of(Debian(), tmp_path, include=False)
    assert build_plan(host, [SshHarden()]).refusals()


def test_guard_off_plans_without_key(tmp_path):
    host = host_of(Rhel(), tmp_path, key=False)
    assert build_plan(host, [SshHarden(guard=False)]).refusals() == []


def test_apply_twice_leaves_nothing(tmp_path):
    host = host_of(Debian(), tmp_path)
    plan = build_plan(host, [SshHarden()])
    assert apply_plan(plan).failed is None
    assert len(host.runner.calls) == 4
    # the commands write the drop-in; the fake runs nothing, so write what they would
    host.fs.put(
        "/etc/ssh/sshd_config.d/01-adminsys-hardening.conf",
        "".join(f"{k} {v}\n" for k, v in DEFAULT_SETTINGS.items()),
    )
    totals = build_plan(host, [SshHarden()]).totals()
    assert (totals.add, totals.change, totals.unchanged) == (0, 0, 4)
