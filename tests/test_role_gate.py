"""roles/gate.py: the ORX structure of a GATE and its twin-host resources, on fakes only."""

from __future__ import annotations

from dataclasses import replace

import pytest

from adminsys.engine.apply import apply_plan
from adminsys.engine.plan import build_plan
from adminsys.gate.schema import Gate, Profiles, ServeConfig, Twin
from adminsys.levels import ORX
from adminsys.os.debian import Debian
from adminsys.os.rhel import Rhel
from adminsys.resources.account import Group, User
from adminsys.resources.directory import Directory
from adminsys.resources.file import File
from adminsys.resources.group_members import GroupMembers
from adminsys.resources.tree_acl import TreeAcl
from adminsys.roles.gate import ROLE, GateRole
from adminsys.roles.role import load_role
from adminsys.roles.tw_connect import TwConnectRole
from adminsys.roles.twin_host import TwinHostRole
from fakes import FakeOsFamily, FakeRootFs, FakeRunner, make_host

FAMILIES = [FakeOsFamily, Rhel, Debian]


def gate_of():
    twins = (Twin("x", "aa", "/var/twin/aa"), Twin("y", "bb", "/var/twin/bb"))
    profiles = Profiles.from_declared(("alice",), ("bob",), ("carol",))
    return Gate(name="gate-example", orx=profiles.orx, twins=twins, profiles=profiles)


def empty_gate():
    return Gate(name="g")


def host_with(family, tmp_path):
    host = make_host(family=family, fs_root=tmp_path / "root")
    host.fs = FakeRootFs(tmp_path / "root")
    host.runner = FakeRunner(default_query_returncode=1)
    return host


def make_dir(host, r):
    target = host.fs.path(r.path)
    target.mkdir(parents=True, exist_ok=True)
    target.chmod(int(r.mode or ("0700" if r.private else "0755"), 8))
    host.fs._owners[target.as_posix()] = (r.owner, r.group)


def test_role_surface():
    assert ROLE is GateRole
    assert GateRole.name == "gate"
    assert GateRole.description


def test_loaded_by_name():
    assert isinstance(load_role("gate", gate=gate_of()), GateRole)


@pytest.mark.parametrize("family", FAMILIES)
def test_resources_are_orx_then_twin_host_then_tw_connect(tmp_path, family):
    host = host_with(family(), tmp_path)
    gate = gate_of()
    assert GateRole(gate).resources(host) == (
        ORX.resources(host.os)
        + TwinHostRole(gate.twins, gate.profiles, gate.orx).resources(host)
        + TwConnectRole(gate.twins).resources(host)
    )


@pytest.mark.parametrize("family", FAMILIES)
def test_empty_gate_is_the_orx_structure_only(tmp_path, family):
    host = host_with(family(), tmp_path)
    res = GateRole(empty_gate()).resources(host)
    assert res == ORX.resources(host.os)
    assert all(isinstance(r, (Group, Directory)) for r in res)
    assert "/dat" not in {getattr(r, "path", "") for r in res}


@pytest.mark.parametrize("family", FAMILIES)
def test_plan_makes_orx_groups_once(tmp_path, family):
    host = host_with(family(), tmp_path)
    plan = build_plan(
        host, [GateRole(gate_of()), TwinHostRole(gate_of().twins, gate_of().profiles)]
    )
    labels = [e.resource.describe() for e in plan.entries]
    assert labels.count("group as-orx") == 1
    assert labels.count(f"group {host.os.sudo_group()}") == 1
    assert labels.count("directory /data/twin") == 1
    assert "members of devx-aa" in labels and "user alice" in labels
    assert "members of as-usrx" in labels


def test_no_identity_in_the_resources(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    kinds = {r.kind for r in GateRole(gate_of()).resources(host)}
    # "file" only on a serving GATE once tw-connect is the one of lane WAY
    places = {"group", "directory", "user", "group-members", "tree-acl"}
    assert places <= kinds <= places | {"file"}
    users = {r.name: r for r in GateRole(gate_of()).resources(host) if isinstance(r, User)}
    assert users["bob"].groups == () and users["alice"].groups == (host.os.sudo_group(),)


def test_every_acl_and_mode_precedes_every_member_list(tmp_path):
    """GateRole with the real TwConnectRole and TreeAcl (AdditionalSpecs.md 8.16.1 rule 5)."""
    host = host_with(FakeOsFamily(), tmp_path)
    res = GateRole(gate_of()).resources(host)
    members = [i for i, r in enumerate(res) if isinstance(r, GroupMembers)]
    setters = [i for i, r in enumerate(res) if isinstance(r, (Directory, TreeAcl))]
    assert members and setters
    assert any(isinstance(r, TreeAcl) for r in res)
    first_member = members[0]
    twin_host_end = max(members)
    assert all(i < first_member for i in setters if i < twin_host_end)
    assert all(isinstance(r, GroupMembers) for r in res[first_member : twin_host_end + 1])


def test_tw_connect_comes_after_twin_host(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    res = GateRole(gate_of()).resources(host)
    names = [r.describe() for r in res]
    assert names.index("directory /var/lib/twin-keys") > names.index("members of usrx-bb")
    tw = TwConnectRole(gate_of().twins).resources(host)
    assert tw and res[-len(tw) :] == tw


@pytest.mark.parametrize("family", FAMILIES)
def test_second_apply_changes_nothing(tmp_path, family):
    host = host_with(family(), tmp_path)
    role = GateRole(gate_of())
    first = build_plan(host, [role])
    assert first.totals().add > 0
    assert apply_plan(first).failed is None
    for r in role.resources(host):
        if isinstance(r, File):
            host.fs.put(r.path, r.content, int(r.mode, 8), (r.owner, r.group))
        elif isinstance(r, TreeAcl):
            pass  # the homes are empty: nothing to carry an ACL
        elif isinstance(r, User):
            host.runner.set_state(
                f"getent passwd {r.name}",
                0,
                f"{r.name}:x:1000:1000::/home/{r.name}:{r.shell or '/bin/bash'}",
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
                facl = "".join(
                    f"{'default:' if e.default else ''}{e.principal_kind}:{e.principal}:{e.perms}\n"
                    for e in r.acl
                )
                host.runner.set_state(f"getfacl -p -c {r.path}", 0, facl)
    second = build_plan(host, [role])
    assert second.totals().add == 0 and second.totals().change == 0


def test_never_runs_a_command_when_planning(tmp_path):
    host = host_with(Rhel(), tmp_path)
    build_plan(host, [GateRole(gate_of())])
    assert host.runner.calls == []


KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA a@x"


SERVE = ServeConfig("SANDBOX", "ht", "gitlab:htas1", "HT-BETA", "main", ("synthcase",))


@pytest.fixture
def tw_calls(monkeypatch):
    """TwConnectRole patched: what GateRole gives it (lane WAY owns the role)."""
    calls = []

    class Stub:
        def __init__(self, *args):
            calls.append(args)

        def resources(self, host):
            return [Group("stub-tw-connect")]

    monkeypatch.setattr("adminsys.roles.gate.TwConnectRole", Stub)
    return calls


def test_serving_gate_ends_with_allow_groups(tmp_path, tw_calls):
    host = host_with(FakeOsFamily(), tmp_path)
    gate = replace(gate_of(), serve=SERVE, keys=(("alice", (KEY,)),))
    res = GateRole(gate).resources(host)
    assert tw_calls == [(gate.twins, SERVE)]
    assert res[-1].describe() == "sshd AllowGroups as-usrx fakeadmin"
    assert res[-1].keyed == ("alice",) and res[-1].orx == ("alice",)
    assert res[-1].usrx == ("alice", "bob", "carol")
    names = [r.describe() for r in res]
    assert names.index("group stub-tw-connect") < names.index("unexpired alice")
    assert names.index("members of usrx-bb") < names.index("group stub-tw-connect")
    assert "directory /var/.cgs" in names and "file /usr/local/bin/asys-profile" in names


def test_keys_alone_give_keys_and_no_allow_groups(tmp_path, tw_calls):
    host = host_with(FakeOsFamily(), tmp_path)
    res = GateRole(replace(gate_of(), keys=(("bob", (KEY,)),))).resources(host)
    kinds = [r.kind for r in res]
    assert "authorized_key" in kinds and "allow-groups" not in kinds
    assert "directory /var/.cgs" not in [r.describe() for r in res]
    assert tw_calls == [(gate_of().twins, None)]


def test_neither_serve_nor_keys_gives_no_host_entry(tmp_path, tw_calls):
    host = host_with(FakeOsFamily(), tmp_path)
    res = GateRole(gate_of()).resources(host)
    assert {r.kind for r in res}.isdisjoint({"allow-groups", "authorized_key", "unexpired"})
