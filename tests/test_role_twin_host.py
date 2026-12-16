"""roles/twin_host.py (lane J2): TWIN accounts, areas and the UniversalKey places, on fakes."""

from __future__ import annotations

import pytest

from adminsys.engine.apply import apply_plan
from adminsys.engine.plan import build_plan
from adminsys.gate.schema import Person, Twin
from adminsys.os.debian import Debian
from adminsys.os.rhel import Rhel
from adminsys.resources.account import Group, User
from adminsys.resources.directory import Directory
from adminsys.resources.group_members import GroupMembers
from adminsys.roles.role import load_role
from adminsys.roles.twin_host import ROLE, TwinHostRole
from fakes import FakeOsFamily, FakeRootFs, FakeRunner, make_host


def make_dir(host, r):
    """The directory as the applied command leaves it: a real folder, owner recorded."""
    target = host.fs.path(r.path)
    target.mkdir(parents=True, exist_ok=True)
    target.chmod(int(r.mode or "0755", 8))
    host.fs._owners[target.as_posix()] = (r.owner, r.group)


FAMILIES = [FakeOsFamily, Rhel, Debian]


TWINS = (
    Twin(cgs="x", account="aa", area="/var/twin/aa"),
    Twin(cgs="y", account="bb", area="/var/twin/bb"),
)
PERSONS = (
    Person("bob", "aa", "DEVX"),
    Person("cat", "aa", "USRX"),
    Person("dan", "bb", "DEVX"),
    Person("bob", "bb", "USRX"),
)


def host_with(family, tmp_path):
    host = make_host(family=family, fs_root=tmp_path / "root")
    host.fs = FakeRootFs(tmp_path / "root")
    host.runner = FakeRunner(default_query_returncode=1)
    return host


def places(resources):
    return {r.path: r for r in resources if isinstance(r, Directory)}


def acl_of(d):
    return {(e.principal, e.perms) for e in d.acl}


def test_role_surface():
    assert ROLE is TwinHostRole
    assert TwinHostRole.name == "twin-host"
    assert TwinHostRole.description


def test_loaded_by_name():
    role = load_role("twin-host", twins=TWINS)
    assert isinstance(role, TwinHostRole) and len(role.twins) == 2


def test_no_twin_no_orx_no_resource(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    assert TwinHostRole(()).resources(host) == []
    assert TwinHostRole((), PERSONS[:0]).resources(host) == []


def test_orx_only(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    res = TwinHostRole((), orx=("alice",)).resources(host)
    sudo = host.os.sudo_group()
    assert res == [
        Group("as-orx"),
        Group(sudo),
        User("alice", groups=("as-orx", sudo), shell=""),
    ]


def test_orx_only_from_orx(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    res = TwinHostRole(TWINS, PERSONS, orx=("alice",)).resources(host)
    users = {r.name: r for r in res if isinstance(r, User)}
    assert "as-orx" in users["alice"].groups
    for login in ("bob", "cat", "dan"):
        assert users[login].groups == () and users[login].shell == ""
    assert Group("as-orx") in res


def test_order_and_accounts(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    res = TwinHostRole(TWINS, PERSONS, orx=("alice",)).resources(host)
    names = [r.describe() for r in res]
    assert names.index("directory /data") < names.index("directory /data/twin")
    assert names.index("directory /data/twin") < names.index("group devx-aa")
    assert names.index("group devx-aa") < names.index("user aa")
    assert names.index("user aa") < names.index("directory /data/twin/aa")
    assert names.index("user bob") < names.index("members of devx-aa")
    assert names.index("members of usrx-bb") < names.index("directory /home/bob")
    users = {r.name: r for r in res if isinstance(r, User)}
    assert users["aa"].shell == "/bin/bash"
    dirs = places(res)
    assert (dirs["/data"].owner, dirs["/data"].group, dirs["/data"].mode) == (
        "root",
        "root",
        "0755",
    )
    assert (dirs["/data/twin"].group, dirs["/data/twin"].mode) == ("root", "0755")
    assert dirs["/var/twin"].mode == "0755"
    area = dirs["/var/twin/aa"]
    assert (area.owner, area.group, area.mode) == ("aa", "aa", "0750")
    pub = dirs["/data/twin/aa"]
    assert (pub.owner, pub.group, pub.mode) == ("aa", "devx-aa", "2770")
    cgs = dirs["/home/aa/.cgs"]
    assert (cgs.owner, cgs.group) == ("aa", "aa")
    assert cgs.mode == ""  # D7: the mode of .cgs is left alone
    uk = dirs["/home/aa/.cgs/.ukey"]
    assert (uk.owner, uk.group, uk.mode) == ("aa", "aa", "0700")
    assert "/home/aa/.ukey" not in dirs
    assert not [p for p in dirs if p.startswith("/run")]


def test_devx_on_one_twin_is_in_that_group_only(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    res = TwinHostRole(TWINS, PERSONS).resources(host)
    members = {r.group: r.members for r in res if isinstance(r, GroupMembers)}
    assert members == {
        "devx-aa": ("bob",),
        "usrx-aa": ("cat",),
        "devx-bb": ("dan",),
        "usrx-bb": ("bob",),
    }
    only_a = TwinHostRole(TWINS, [Person("zed", "aa", "DEVX")]).resources(host)
    members = {r.group: r.members for r in only_a if isinstance(r, GroupMembers)}
    assert members["devx-aa"] == ("zed",)
    assert members["devx-bb"] == () and members["usrx-bb"] == ()


def test_members_listed_even_when_empty(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    res = TwinHostRole(TWINS).resources(host)
    groups = [r.group for r in res if isinstance(r, GroupMembers)]
    assert groups == ["devx-aa", "usrx-aa", "devx-bb", "usrx-bb"]


def test_twins_do_not_name_each_others_groups(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    res = TwinHostRole(TWINS, [Person("dan", "bb", "DEVX")]).resources(host)
    dirs = places(res)
    assert dirs["/data/twin/bb"].group == "devx-bb"
    assert all("aa" not in {e.principal for e in d.acl} for p, d in dirs.items() if "dan" in p)
    assert not any(
        isinstance(r, Directory) and r.group == "devx-aa" and "bb" in r.path for r in res
    )


def test_usrx_reads_nothing_of_data(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    res = TwinHostRole(TWINS, PERSONS).resources(host)
    for r in res:
        if isinstance(r, Directory) and r.path.startswith("/data"):
            assert not r.group.startswith("usrx-")
            assert not any(e.principal.startswith("usrx-") for e in r.acl)


def test_person_home_places(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    res = TwinHostRole(TWINS, PERSONS).resources(host)
    dirs = places(res)
    for path in ("/home/bob", "/home/bob/twin"):
        d = dirs[path]
        assert (d.owner, d.group, d.mode) == ("bob", "bob", "0710")
        assert acl_of(d) == {("aa", "--x"), ("bb", "--x")}
    for account in ("aa", "bb"):
        d = dirs[f"/home/bob/twin/{account}"]
        assert (d.owner, d.group, d.mode) == ("bob", account, "2770")
    assert acl_of(dirs["/home/cat"]) == {("aa", "--x")}
    assert "/home/cat/twin/bb" not in dirs and "/home/dan/twin/aa" not in dirs
    assert "/home/dan/twin/bb" in dirs


def test_person_account_is_locked_and_plain(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    plan = build_plan(host, [TwinHostRole(TWINS, PERSONS)])
    (c,) = [c for c in plan.changes() if c.label == "user bob"]
    assert c.command == "useradd -m bob"
    text = " ".join(x.command for x in plan.changes())
    assert "sudo" not in text and "wheel" not in text and "authorized" not in text


def test_existing_person_keeps_shell(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    host.runner.set_state("getent passwd bob", 0, "bob:x:1000:1000::/home/bob:/bin/zsh")
    plan = build_plan(host, [TwinHostRole(TWINS, PERSONS)])
    assert not [c for c in plan.changes() if c.label == "user bob"]


def test_removed_member_is_a_change_and_account_kept(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    host.runner.set_state("getent group devx-aa", 0, "devx-aa:x:1001:bob,gone")
    plan = build_plan(host, [TwinHostRole(TWINS, PERSONS)])
    (c,) = [c for c in plan.changes() if c.label == "members of devx-aa"]
    assert c.kind == "~" and c.command == "gpasswd -d gone devx-aa" and c.detail == "-gone"
    assert not any("userdel" in x.command for x in plan.changes())
    res = TwinHostRole(TWINS, PERSONS).resources(host)
    assert "gone" not in {r.name for r in res if isinstance(r, User)}


def test_removed_orx_login_is_not_removed(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    host.runner.set_state("getent group as-orx", 0, "as-orx:x:1002:oldadmin")
    plan = build_plan(host, [TwinHostRole(TWINS, PERSONS, orx=("alice",))])
    assert not any("gpasswd -d" in c.command and "as-orx" in c.command for c in plan.changes())


def test_default_private_area_gets_var_twin(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    dirs = places(TwinHostRole(TWINS).resources(host))
    assert (dirs["/var/twin"].owner, dirs["/var/twin"].mode) == ("root", "0755")


def test_area_elsewhere_gets_its_own_parent_not_var_twin(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    twins = [Twin(cgs="x", account="aa", area="/srv/example/aa")]
    dirs = places(TwinHostRole(twins).resources(host))
    assert "/srv/example" in dirs and "/var/twin" not in dirs
    assert "/srv/example/aa" in dirs


def test_area_directly_below_a_level_directory_has_no_extra_parent(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    twins = [Twin(cgs="x", account="aa", area="/var/aa")]
    dirs = places(TwinHostRole(twins).resources(host))
    assert "/var" not in dirs and "/data" in dirs


def test_duplicate_account_is_refused():
    with pytest.raises(ValueError):
        TwinHostRole([Twin("x", "aa", "/v/a"), Twin("y", "aa", "/v/b")])


def test_person_on_unknown_twin_is_refused():
    with pytest.raises(ValueError):
        TwinHostRole(TWINS, [Person("bob", "zz", "DEVX")])


@pytest.mark.parametrize("family", FAMILIES)
def test_plan_commands(tmp_path, family):
    host = host_with(family(), tmp_path)
    by_label = {c.label: c for c in build_plan(host, [TwinHostRole(TWINS, PERSONS)]).changes()}
    assert by_label["user aa"].command.startswith("useradd -m -s /bin/bash")
    assert "install -d -o aa -g devx-aa -m 2770 /data/twin/aa" in (
        by_label["directory /data/twin/aa"].command
    )
    assert "install -d -o root -g root -m 0755 /data/twin" in (
        by_label["directory /data/twin"].command
    )
    assert "install -d -o aa -g aa -m 0750 /var/twin/aa" in (
        by_label["directory /var/twin/aa"].command
    )
    assert "install -d -o aa -g aa -m 0700 /home/aa/.cgs/.ukey" in (
        by_label["directory /home/aa/.cgs/.ukey"].command
    )
    assert "directory /home/aa/.ukey" not in by_label
    assert by_label["directory /home/aa/.cgs"].command == "install -d -o aa -g aa /home/aa/.cgs"
    labels = list(by_label)
    assert labels.index("directory /home/aa/.cgs") < labels.index("directory /home/aa/.cgs/.ukey")
    assert by_label["group devx-aa"].kind == "+"
    assert by_label["members of devx-aa"].command == "gpasswd -a bob devx-aa"
    assert not [label for label in by_label if "/run" in label]


@pytest.mark.parametrize("family", FAMILIES)
def test_second_apply_changes_nothing(tmp_path, family):
    host = host_with(family(), tmp_path)
    role = TwinHostRole(TWINS, PERSONS, orx=("alice",))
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


def test_planning_runs_nothing_and_touches_no_key(tmp_path):
    host = host_with(Rhel(), tmp_path)
    build_plan(host, [TwinHostRole(TWINS, PERSONS)])
    assert host.runner.calls == []
    assert all(q.startswith(("getent", "id ")) for q in host.runner.queries)


def test_role_resources_kinds(tmp_path):
    host = host_with(Debian(), tmp_path)
    kinds = {r.kind for r in TwinHostRole(TWINS, PERSONS).resources(host)}
    assert kinds == {"user", "directory", "group", "group-members"}


def test_never_bootstraps_a_twin(tmp_path):
    host = host_with(Rhel(), tmp_path)
    plan = build_plan(host, [TwinHostRole(TWINS, PERSONS)])
    text = " ".join(c.command for c in plan.changes())
    assert "cgitsync" not in text and "bootstrap" not in text


def test_public_root_is_the_one_of_the_schema():
    from adminsys.gate import schema
    from adminsys.roles import twin_host

    assert twin_host.PUBLIC_ROOT is schema.PUBLIC_ROOT
    assert twin_host.PUBLIC_ROOT == "/data/twin"
