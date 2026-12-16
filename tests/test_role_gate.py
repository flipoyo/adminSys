"""roles/gate.py: the ORX structure of a GATE and its twin-host resources, on fakes only."""

from __future__ import annotations

import pytest

from adminsys.engine.apply import apply_plan
from adminsys.engine.plan import build_plan
from adminsys.gate.schema import Gate, Person, Twin
from adminsys.levels import ORX
from adminsys.os.debian import Debian
from adminsys.os.rhel import Rhel
from adminsys.resources.account import Group, User
from adminsys.resources.directory import Directory
from adminsys.resources.group_members import GroupMembers
from adminsys.roles.gate import ROLE, GateRole
from adminsys.roles.role import load_role
from adminsys.roles.twin_host import TwinHostRole
from fakes import FakeOsFamily, FakeRootFs, FakeRunner, make_host

FAMILIES = [FakeOsFamily, Rhel, Debian]


def gate_of(**kw):
    twins = (Twin("x", "aa", "/var/twin/aa"), Twin("y", "bb", "/var/twin/bb"))
    persons = (Person("bob", "aa", "DEVX"), Person("cat", "bb", "USRX"))
    return Gate(name="gate-example", orx=("alice",), twins=twins, persons=persons, **kw)


def host_with(family, tmp_path):
    host = make_host(family=family, fs_root=tmp_path / "root")
    host.fs = FakeRootFs(tmp_path / "root")
    host.runner = FakeRunner(default_query_returncode=1)
    return host


def make_dir(host, r):
    target = host.fs.path(r.path)
    target.mkdir(parents=True, exist_ok=True)
    target.chmod(int(r.mode or "0755", 8))
    host.fs._owners[target.as_posix()] = (r.owner, r.group)


def test_role_surface():
    assert ROLE is GateRole
    assert GateRole.name == "gate"
    assert GateRole.description


def test_loaded_by_name():
    assert isinstance(load_role("gate", gate=gate_of()), GateRole)


@pytest.mark.parametrize("family", FAMILIES)
def test_resources_are_orx_then_twin_host(tmp_path, family):
    host = host_with(family(), tmp_path)
    gate = gate_of()
    assert GateRole(gate).resources(host) == (
        ORX.resources(host.os) + TwinHostRole(gate.twins, gate.persons, gate.orx).resources(host)
    )


@pytest.mark.parametrize("family", FAMILIES)
def test_empty_gate_is_the_orx_structure_only(tmp_path, family):
    host = host_with(family(), tmp_path)
    res = GateRole(Gate(name="g")).resources(host)
    assert res == ORX.resources(host.os)
    assert all(isinstance(r, (Group, Directory)) for r in res)
    assert "/dat" not in {getattr(r, "path", "") for r in res}


@pytest.mark.parametrize("family", FAMILIES)
def test_plan_makes_orx_groups_once(tmp_path, family):
    host = host_with(family(), tmp_path)
    plan = build_plan(host, [GateRole(gate_of()), TwinHostRole(gate_of().twins)])
    labels = [e.resource.describe() for e in plan.entries]
    assert labels.count("group as-orx") == 1
    assert labels.count(f"group {host.os.sudo_group()}") == 1
    assert labels.count("directory /data/twin") == 1
    assert "members of devx-aa" in labels and "user alice" in labels


def test_no_identity_in_the_resources(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    kinds = {r.kind for r in GateRole(gate_of()).resources(host)}
    assert kinds == {"group", "directory", "user", "group-members"}
    users = {r.name: r for r in GateRole(gate_of()).resources(host) if isinstance(r, User)}
    assert users["bob"].groups == () and "as-orx" in users["alice"].groups


@pytest.mark.parametrize("family", FAMILIES)
def test_second_apply_changes_nothing(tmp_path, family):
    host = host_with(family(), tmp_path)
    role = GateRole(gate_of())
    first = build_plan(host, [role])
    assert first.totals().add > 0
    assert apply_plan(first).failed is None
    for r in role.resources(host):
        if isinstance(r, User):
            host.runner.set_state(
                f"getent passwd {r.name}", 0, f"{r.name}:x:1000:1000::/home/{r.name}:/bin/bash"
            )
            host.runner.set_state(f"id -nG {r.name}", 0, " ".join(r.groups))
        elif isinstance(r, Group):
            host.runner.set_state(f"getent group {r.name}", 0, f"{r.name}:x:1000:")
        elif isinstance(r, GroupMembers):
            host.runner.set_state(
                f"getent group {r.group}", 0, f"{r.group}:x:1000:{','.join(r.members)}"
            )
        else:
            make_dir(host, r)
            if r.acl:
                facl = "".join(f"user:{e.principal}:{e.perms}\n" for e in r.acl)
                host.runner.set_state(f"getfacl -p -c {r.path}", 0, facl)
    second = build_plan(host, [role])
    assert second.totals().add == 0 and second.totals().change == 0


def test_never_runs_a_command_when_planning(tmp_path):
    host = host_with(Rhel(), tmp_path)
    build_plan(host, [GateRole(gate_of())])
    assert host.runner.calls == []
