"""roles/twin_host.py (lane J2): TWIN accounts, areas and the UniversalKey places, on fakes."""

from __future__ import annotations

import pytest

from adminsys.engine.apply import apply_plan
from adminsys.engine.plan import build_plan
from adminsys.gate.load import load_gate
from adminsys.gate.schema import Twin
from adminsys.os.debian import Debian
from adminsys.os.rhel import Rhel
from adminsys.resources.account import Group, User
from adminsys.resources.directory import Directory
from adminsys.roles.role import load_role
from adminsys.roles.twin_host import ROLE, TwinHostRole
from fakes import FakeOsFamily, FakeRootFs, FakeRunner, make_host

TOML = """
[gate]
name = "gate-example"
level = "ORX"
roles = ["twin-host"]

[[twin]]
cgs = "github:example-org/ExampleTwin:exampletwin.cgs"
account = "exampletwin"
area = "/dat/twins/exampletwin"

[[twin]]
cgs = "github:example-org/OtherTwin:othertwin.cgs"
account = "othertwin"
area = "/dat/twins/othertwin"
"""


def make_dir(host, r):
    """The directory as the applied command leaves it: a real folder, owner recorded."""
    target = host.fs.path(r.path)
    target.mkdir(parents=True, exist_ok=True)
    target.chmod(int(r.mode, 8))
    host.fs._owners[target.as_posix()] = (r.owner, r.group)


FAMILIES = [FakeOsFamily, Rhel, Debian]


@pytest.fixture
def gate(tmp_path):
    path = tmp_path / "gate-example.toml"
    path.write_text(TOML)
    return load_gate(path)


def host_with(family, tmp_path):
    host = make_host(family=family, fs_root=tmp_path / "root")
    host.fs = FakeRootFs(tmp_path / "root")
    host.runner = FakeRunner(default_query_returncode=1)
    return host


def places(resources):
    return {r.path: r for r in resources if isinstance(r, Directory)}


def test_role_surface():
    assert ROLE is TwinHostRole
    assert TwinHostRole.name == "twin-host"
    assert TwinHostRole.description


def test_loaded_by_name_with_the_gate_twins(gate):
    role = load_role("twin-host", twins=gate.twins)
    assert isinstance(role, TwinHostRole) and len(role.twins) == 2


def test_account_area_and_places(gate, tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    resources = TwinHostRole(gate.twins).resources(host)
    users = [r for r in resources if isinstance(r, User)]
    assert [u.name for u in users] == ["exampletwin", "othertwin"]
    # The shell is stated, never left to User's default by accident.
    assert all(u.shell == "/bin/bash" for u in users)
    dirs = places(resources)
    area = dirs["/dat/twins/exampletwin"]
    assert (area.owner, area.group, area.mode) == ("exampletwin", "exampletwin", "0750")
    for account in ("exampletwin", "othertwin"):
        d = dirs[f"/home/{account}/.ukey"]
        assert (d.owner, d.group, d.mode) == (account, account, "0700")
    assert not [p for p in dirs if p.startswith("/run")]
    for account in ("exampletwin", "othertwin"):
        pub = dirs[f"/data/twin/{account}"]
        assert (pub.owner, pub.group, pub.mode) == (account, "as-dev", "2770")
    assert (dirs["/data/twin"].owner, dirs["/data/twin"].group) == ("root", "as-dev")
    assert dirs["/data/twin"].mode == "2775"
    assert dirs["/dat/twins"].mode == "0755" and dirs["/dat/twins"].group == "root"
    assert Group(name="as-dev") in resources
    assert resources[0] == Group(name="as-dev")


def test_default_private_area_gets_var_twin(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    twins = [
        Twin(cgs="x", account="exampletwin", area="/var/twin/exampletwin"),
        Twin(cgs="y", account="othertwin", area="/var/twin/othertwin"),
    ]
    resources = TwinHostRole(twins).resources(host)
    dirs = places(resources)
    assert (dirs["/var/twin"].owner, dirs["/var/twin"].mode) == ("root", "0755")
    assert [r.path for r in resources if getattr(r, "path", "") == "/var/twin"] == ["/var/twin"]


def test_area_elsewhere_gets_its_own_parent_not_var_twin(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    twins = [Twin(cgs="x", account="exampletwin", area="/srv/example/exampletwin")]
    dirs = places(TwinHostRole(twins).resources(host))
    assert "/srv/example" in dirs and "/var/twin" not in dirs
    assert "/srv/example/exampletwin" in dirs


def test_area_directly_below_a_level_directory_has_no_extra_parent(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    twins = [Twin(cgs="x", account="exampletwin", area="/dat/exampletwin")]
    dirs = places(TwinHostRole(twins).resources(host))
    assert "/dat" not in dirs and "/var" not in dirs


def test_public_and_private_plan_on_each_family(gate, tmp_path):
    for family in FAMILIES:
        host = host_with(family(), tmp_path / family.__name__)
        by_label = {c.label: c for c in build_plan(host, [TwinHostRole(gate.twins)]).changes()}
        assert "install -d -o exampletwin -g as-dev -m 2770 /data/twin/exampletwin" in (
            by_label["directory /data/twin/exampletwin"].command
        )
        assert "-o root -g as-dev -m 2775 /data/twin" in by_label["directory /data/twin"].command
        assert "install -d -o exampletwin -g exampletwin -m 0750 /dat/twins/exampletwin" in (
            by_label["directory /dat/twins/exampletwin"].command
        )
        assert by_label["group as-dev"].kind == "+"


def test_group_is_planned_once_with_the_gate_role(gate, tmp_path):
    from adminsys.roles.gate import GateRole

    host = host_with(FakeOsFamily(), tmp_path)
    plan = build_plan(host, [GateRole(gate), TwinHostRole(gate.twins)])
    labels = [e.resource.describe() for e in plan.entries]
    assert labels.count("group as-dev") == 1 and labels.count("directory /data/twin") == 1


def test_account_is_planned_before_what_it_owns(gate, tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    resources = TwinHostRole(gate.twins).resources(host)
    first_user = next(i for i, r in enumerate(resources) if isinstance(r, User))
    owned = next(
        i for i, r in enumerate(resources) if isinstance(r, Directory) and r.owner != "root"
    )
    assert first_user < owned


def test_no_twin_no_resource(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    assert TwinHostRole(()).resources(host) == []


def test_duplicate_account_is_refused():
    t = Twin(cgs="x", account="exampletwin", area="/dat/a")
    u = Twin(cgs="y", account="exampletwin", area="/dat/b")
    with pytest.raises(ValueError):
        TwinHostRole([t, u])


@pytest.mark.parametrize("family", FAMILIES)
def test_plan_commands(gate, tmp_path, family):
    host = host_with(family(), tmp_path)
    plan = build_plan(host, [TwinHostRole(gate.twins)])
    by_label = {c.label: c for c in plan.changes()}
    assert by_label["user exampletwin"].command.startswith("useradd -m -s /bin/bash")
    assert "install -d -o exampletwin -g exampletwin -m 0700 /home/exampletwin/.ukey" in (
        by_label["directory /home/exampletwin/.ukey"].command
    )
    assert not [label for label in by_label if "/run" in label]


@pytest.mark.parametrize("family", FAMILIES)
def test_second_apply_changes_nothing(gate, tmp_path, family):
    host = host_with(family(), tmp_path)
    role = TwinHostRole(gate.twins)
    first = build_plan(host, [role])
    assert first.totals().add > 0
    assert apply_plan(first).failed is None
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


def test_existing_account_keeps_its_shell_unless_it_differs(gate, tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    host.runner.set_state(
        "getent passwd exampletwin", 0, "exampletwin:x:1000:1000::/home/exampletwin:/sbin/nologin"
    )
    plan = build_plan(host, [TwinHostRole(gate.twins)])
    (c,) = [c for c in plan.changes() if c.label == "user exampletwin"]
    assert c.command.startswith("usermod") and "-s /bin/bash" in c.command


def test_wrong_owner_or_mode_is_repaired(gate, tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    host.fs.put("/home/exampletwin/.ukey", mode=0o755, owner=("root", "root"))
    plan = build_plan(host, [TwinHostRole(gate.twins)])
    (c,) = [c for c in plan.changes() if c.label == "directory /home/exampletwin/.ukey"]
    assert c.kind == "~"
    assert "chown exampletwin:exampletwin" in c.command and "chmod 0700" in c.command


def test_planning_runs_nothing_and_touches_no_key(gate, tmp_path):
    host = host_with(Rhel(), tmp_path)
    build_plan(host, [TwinHostRole(gate.twins)])
    assert host.runner.calls == []
    # Every query is an account or group lookup; none names a key file.
    assert all(q.startswith(("getent", "id ")) for q in host.runner.queries)


def test_role_resources_are_only_accounts_and_directories(gate, tmp_path):
    host = host_with(Debian(), tmp_path)
    kinds = {r.kind for r in TwinHostRole(gate.twins).resources(host)}
    assert kinds == {"user", "directory", "group"}


def test_never_bootstraps_a_twin(gate, tmp_path):
    host = host_with(Rhel(), tmp_path)
    plan = build_plan(host, [TwinHostRole(gate.twins)])
    text = " ".join(c.command for c in plan.changes())
    assert "cgitsync" not in text and "bootstrap" not in text


def test_public_root_is_the_one_of_the_schema():
    from adminsys.gate import schema
    from adminsys.roles import twin_host

    assert twin_host.PUBLIC_ROOT is schema.PUBLIC_ROOT
    assert twin_host.PUBLIC_ROOT == "/data/twin"
