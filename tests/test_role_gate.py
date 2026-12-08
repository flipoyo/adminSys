"""roles/gate.py (lane J2): the hardware level of a GATE, on fakes only."""

from __future__ import annotations

import pytest

from adminsys.engine.apply import apply_plan
from adminsys.engine.plan import build_plan
from adminsys.gate.load import load_gate
from adminsys.levels import DEV, ORX, USR
from adminsys.os.debian import Debian
from adminsys.os.rhel import Rhel
from adminsys.resources.account import Group, User
from adminsys.resources.directory import Directory
from adminsys.roles.gate import ROLE, GateRole
from adminsys.roles.role import load_role
from fakes import FakeOsFamily, FakeRootFs, FakeRunner, make_host

TOML = """
[gate]
name = "gate-example"
level = "{level}"
roles = ["gate", "twin-host"]

[[twin]]
cgs = "github:example-org/ExampleTwin:exampletwin.cgs"
account = "exampletwin"
area = "/dat/twins/exampletwin"
"""


def gate_of(tmp_path, level="ORX"):
    path = tmp_path / "gate-example.toml"
    path.write_text(TOML.format(level=level))
    return load_gate(path)


def host_with(family, tmp_path):
    host = make_host(family=family, fs_root=tmp_path / "root")
    host.fs = FakeRootFs(tmp_path / "root")
    host.runner = FakeRunner(default_query_returncode=1)
    return host


def make_dir(host, r):
    """The directory as the applied command leaves it: a real folder, owner recorded."""
    target = host.fs.path(r.path)
    target.mkdir(parents=True, exist_ok=True)
    target.chmod(int(r.mode, 8))
    host.fs._owners[target.as_posix()] = (r.owner, r.group)


FAMILIES = [FakeOsFamily, Rhel, Debian]


def test_role_surface():
    assert ROLE is GateRole
    assert GateRole.name == "gate"
    assert GateRole.description


def test_loaded_by_name(tmp_path):
    role = load_role("gate", gate=gate_of(tmp_path))
    assert isinstance(role, GateRole)


@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize("level", [ORX, DEV, USR])
def test_resources_are_the_level_resources(tmp_path, family, level):
    from adminsys.gate.schema import Gate

    host = host_with(family(), tmp_path)
    resources = GateRole(Gate(name="gate-example", level=level)).resources(host)
    assert resources == level.resources(host.os)
    assert all(isinstance(r, (Group, Directory)) for r in resources)


@pytest.mark.parametrize("family", FAMILIES)
def test_orx_plan_makes_groups_and_directories(tmp_path, family):
    host = host_with(family(), tmp_path)
    gate = gate_of(tmp_path, "ORX")
    plan = build_plan(host, [GateRole(gate)])
    labels = [c.label for c in plan.changes()]
    assert "group as-orx" in labels
    assert f"group {host.os.sudo_group()}" in labels
    assert "directory /dat" in labels
    (dat,) = [c for c in plan.changes() if c.label == "directory /dat"]
    assert "install -d -o root -g as-orx -m 2770 /dat" in dat.command


def test_no_identity_in_the_resources(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    resources = GateRole(gate_of(tmp_path)).resources(host)
    assert {r.kind for r in resources} == {"group", "directory", "user"}


@pytest.mark.parametrize("family", FAMILIES)
def test_second_apply_changes_nothing(tmp_path, family):
    host = host_with(family(), tmp_path)
    gate = gate_of(tmp_path, "ORX")
    role = GateRole(gate)
    first = build_plan(host, [role])
    assert first.totals().add > 0
    assert apply_plan(first).failed is None
    # Converge the fake machine as the applied commands would have left it.
    for r in role.resources(host):
        if isinstance(r, User):
            host.runner.set_state(
                f"getent passwd {r.name}", 0, f"{r.name}:x:1000:1000::/home/{r.name}:{r.shell}"
            )
        elif isinstance(r, Group):
            host.runner.set_state(f"getent group {r.name}", 0, f"{r.name}:x:1000:")
        else:
            make_dir(host, r)
    second = build_plan(host, [role])
    assert second.changes() == []
    assert second.totals().add == 0 and second.totals().change == 0


def test_gate_role_also_lists_the_twin_accounts_and_areas(tmp_path):
    from adminsys.roles.twin_host import TwinHostRole

    host = host_with(FakeOsFamily(), tmp_path)
    gate = gate_of(tmp_path)
    resources = GateRole(gate).resources(host)
    assert resources == gate.level.resources(host.os) + TwinHostRole(gate.twins).resources(host)
    plan = build_plan(host, [GateRole(gate), TwinHostRole(gate.twins)])
    labels = [e.resource.describe() for e in plan.entries]
    assert labels.count("user exampletwin") == 1
    assert "directory /dat/twins/exampletwin" in labels


def test_never_runs_a_command_when_planning(tmp_path):
    host = host_with(Rhel(), tmp_path)
    build_plan(host, [GateRole(gate_of(tmp_path))])
    assert host.runner.calls == []
