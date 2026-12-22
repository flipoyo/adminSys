"""roles/twin_host.py (lanes J2, TH): profiles, logins, TWIN accounts, areas, ACLs, on fakes.

`Profiles` (lane PF) and `TreeAcl` (lane RS) are stubbed here until they merge
(AdditionalSpecs.md section 8.16.9): the real class is used when it exists.
"""

from __future__ import annotations

import shlex
import sys
import types
from dataclasses import dataclass
from typing import ClassVar

import pytest

from adminsys.core.change import Change
from adminsys.core.resource import Resource, ResourceState
from adminsys.engine.plan import build_plan
from adminsys.gate.schema import Twin
from adminsys.os.debian import Debian
from adminsys.os.rhel import Rhel
from adminsys.resources.account import Group, User
from adminsys.resources.directory import AclEntry, Directory
from adminsys.resources.group_members import GroupMembers
from adminsys.roles.role import load_role
from adminsys.roles.twin_host import (
    HOME_ACL_EXCLUDE,
    ROLE,
    TwinHostRole,
)
from fakes import FakeOsFamily, FakeRootFs, FakeRunner, make_host

try:
    from adminsys.gate.schema import Profiles
except ImportError:  # lane PF not merged

    @dataclass(frozen=True)
    class Profiles:  # type: ignore[no-redef]
        orx: tuple[str, ...] = ()
        devx: tuple[str, ...] = ()
        usrx: tuple[str, ...] = ()

        @classmethod
        def from_declared(cls, orx, devx, usrx):
            o = tuple(dict.fromkeys(orx))
            d = tuple(dict.fromkeys((*o, *devx)))
            u = tuple(dict.fromkeys((*d, *usrx)))
            return cls(o, d, u)

        @property
        def logins(self):
            return self.usrx


try:
    from adminsys.resources.tree_acl import TreeAcl
except ImportError:  # lane RS not merged: the frozen shape of AdditionalSpecs.md 8.16.4

    @dataclass(frozen=True)
    class TreeAcl(Resource):  # type: ignore[no-redef]
        path: str
        entries: tuple[AclEntry, ...] = ()
        default_entries: tuple[AclEntry, ...] = ()
        exclude: tuple[str, ...] = ()
        depth: int | None = 1
        kind: ClassVar[str] = "tree-acl"

        def describe(self) -> str:
            return f"tree-acl {self.path}"

        def check(self, host) -> ResourceState:
            return ResourceState(present=True)

        def plan(self, host) -> list[Change]:
            return [Change("=", self.describe(), "")]

    _mod = types.ModuleType("adminsys.resources.tree_acl")
    _mod.TreeAcl = TreeAcl  # type: ignore[attr-defined]
    sys.modules["adminsys.resources.tree_acl"] = _mod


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
PROFILES = Profiles.from_declared(("alice",), ("bob",), ("carol",))
LOGINS = ("alice", "bob", "carol")


def host_with(family, tmp_path):
    host = make_host(family=family, fs_root=tmp_path / "root")
    host.fs = FakeRootFs(tmp_path / "root")
    host.runner = FakeRunner(default_query_returncode=1)
    return host


def role(profiles=PROFILES, twins=TWINS, **kw):
    return TwinHostRole(twins, profiles, **kw)


def resources(tmp_path, **kw):
    return role(**kw).resources(host_with(FakeOsFamily(), tmp_path))


def places(res):
    return {r.path: r for r in res if isinstance(r, Directory)}


def acl_of(d):
    return {(e.principal_kind, e.principal, e.perms, e.default) for e in d.acl}


def labels(res):
    return [r.describe() for r in res]


def test_role_surface():
    assert ROLE is TwinHostRole
    assert TwinHostRole.name == "twin-host"
    assert TwinHostRole.description


def test_loaded_by_name():
    r = load_role("twin-host", twins=TWINS, profiles=PROFILES, orx=("alice",))
    assert isinstance(r, TwinHostRole) and len(r.twins) == 2


def test_nothing_declared_nothing_listed(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    assert TwinHostRole(()).resources(host) == []
    assert TwinHostRole((), Profiles()).resources(host) == []


def test_profiles_are_locked_users_with_their_own_group(tmp_path):
    res = resources(tmp_path)
    users = {r.name: r for r in res if isinstance(r, User)}
    for p in ("as-orx", "as-devx", "as-usrx"):
        assert users[p].group == p
        assert users[p].shell == "/usr/sbin/nologin"
        assert users[p].groups == () and users[p].home is None
        assert Group(p) in res
        d = places(res)[f"/home/{p}"]
        assert (d.owner, d.group, d.mode, d.acl) == (p, p, "0700", ())


def test_profile_cascade_members(tmp_path):
    res = resources(tmp_path)
    members = {r.group: r.members for r in res if isinstance(r, GroupMembers)}
    assert members["as-orx"] == ("alice",)
    assert members["as-devx"] == ("as-orx", "alice", "bob")
    assert members["as-usrx"] == ("as-orx", "as-devx", "alice", "bob", "carol")
    assert members["devx-aa"] == ("aa", "alice", "bob")
    assert members["usrx-aa"] == ("alice", "bob", "carol")
    assert members["devx-bb"] == ("bb", "alice", "bob")
    assert members["usrx-bb"] == ("alice", "bob", "carol")


def test_members_listed_even_when_empty(tmp_path):
    res = TwinHostRole(TWINS, Profiles()).resources(host_with(FakeOsFamily(), tmp_path))
    members = {r.group: r.members for r in res if isinstance(r, GroupMembers)}
    assert members["as-orx"] == () and members["usrx-aa"] == () and members["devx-bb"] == ("bb",)
    assert set(members) == {
        "as-orx",
        "as-devx",
        "as-usrx",
        "devx-aa",
        "usrx-aa",
        "devx-bb",
        "usrx-bb",
    }


def test_logins_orx_gets_sudo_others_plain(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    res = role().resources(host)
    users = {r.name: r for r in res if isinstance(r, User)}
    sudo = host.os.sudo_group()
    assert users["alice"].groups == (sudo,) and users["alice"].shell == ""
    for login in ("bob", "carol"):
        assert users[login].groups == () and users[login].shell == "" and users[login].group is None
    assert Group(sudo) in res
    # a twin's account has no profile group of its own
    assert users["aa"].shell == "/bin/bash" and users["aa"].group is None


def test_no_orx_no_sudo_group(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    res = TwinHostRole(TWINS, Profiles.from_declared((), ("bob",), ())).resources(host)
    assert Group(host.os.sudo_group()) not in res


def test_orx_argument_overrides_profiles_orx(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    res = role(orx=("carol",)).resources(host)
    users = {r.name: r for r in res if isinstance(r, User)}
    assert users["carol"].groups == (host.os.sudo_group(),)
    assert users["alice"].groups == ()


def test_places_and_acls_of_a_twin(tmp_path):
    dirs = places(resources(tmp_path))
    assert (dirs["/data"].owner, dirs["/data"].mode) == ("root", "0755")
    assert (dirs["/data/twin"].group, dirs["/data/twin"].mode) == ("root", "0755")
    assert dirs["/var/twin"].mode == "0755"
    area = dirs["/var/twin/aa"]
    assert (area.owner, area.group, area.mode) == ("aa", "aa", "0750")
    assert acl_of(area) == {("group", "as-orx", "r-x", False)}
    pub = dirs["/data/twin/aa"]
    assert (pub.owner, pub.group, pub.mode) == ("aa", "devx-aa", "2770")
    assert acl_of(pub) == {
        ("group", g, "rwx", d) for g in ("as-orx", "as-devx") for d in (False, True)
    }
    home = dirs["/home/aa"]
    assert (home.owner, home.group, home.mode) == ("aa", "aa", "0750")
    assert acl_of(home) == {
        ("group", "as-devx", "r-x", False),
        ("group", "as-usrx", "r-x", False),
        ("group", "as-devx", "rwx", True),
        ("group", "as-usrx", "r-x", True),
    }
    cgs = dirs["/home/aa/.cgs"]
    assert (cgs.owner, cgs.group, cgs.mode, cgs.acl) == ("aa", "aa", "", ())
    uk = dirs["/home/aa/.cgs/.ukey"]
    assert (uk.owner, uk.group, uk.mode, uk.acl) == ("aa", "aa", "0700", ())
    assert "/home/aa/.ssh" not in dirs
    assert not [p for p in dirs if p.startswith("/run")]


def test_tree_acl_of_the_home(tmp_path):
    res = resources(tmp_path)
    trees = {r.path: r for r in res if isinstance(r, TreeAcl)}
    assert set(trees) == {"/home/aa", "/home/bb"}
    t = trees["/home/aa"]
    assert t.exclude == HOME_ACL_EXCLUDE and t.depth == 1
    assert {(e.principal, e.perms, e.default) for e in t.entries} == {
        ("as-devx", "rwx", False),
        ("as-usrx", "r-x", False),
    }
    assert {(e.principal, e.perms, e.default) for e in t.default_entries} == {
        ("as-devx", "rwx", True),
        ("as-usrx", "r-x", True),
    }


def test_home_acl_exclude_value():
    assert HOME_ACL_EXCLUDE == (".ssh", ".gnupg", ".cgs", ".bash_history", ".lesshst", ".viminfo")


def test_order_acls_and_modes_before_every_member_list(tmp_path):
    res = resources(tmp_path)
    first_members = min(i for i, r in enumerate(res) if isinstance(r, GroupMembers))
    last_acl = max(i for i, r in enumerate(res) if isinstance(r, (Directory, TreeAcl, User, Group)))
    assert last_acl < first_members
    assert all(isinstance(r, GroupMembers) for r in res[first_members:])


def test_order_of_the_frozen_sequence(tmp_path):
    n = labels(resources(tmp_path))
    assert n.index("group as-usrx") < n.index("user as-orx") < n.index("directory /home/as-orx")
    assert n.index("directory /home/as-usrx") < n.index("user alice")
    assert n.index("user carol") < n.index("directory /data")
    assert n.index("directory /data") < n.index("directory /data/twin")
    assert n.index("directory /data/twin") < n.index("group devx-aa")
    assert n.index("group usrx-aa") < n.index("user aa")
    assert n.index("user aa") < n.index("directory /var/twin/aa")
    assert n.index("directory /var/twin/aa") < n.index("directory /data/twin/aa")
    assert n.index("directory /data/twin/aa") < n.index("directory /home/aa")
    assert n.index("directory /home/aa") < n.index("directory /home/aa/.cgs")
    assert n.index("directory /home/aa/.cgs") < n.index("directory /home/aa/.cgs/.ukey")
    assert n.index("directory /home/aa/.cgs/.ukey") < n.index("tree-acl /home/aa")
    assert n.index("tree-acl /home/bb") < n.index("directory /home/alice")
    assert n.index("directory /home/carol/twin/bb") < n.index("members of as-orx")


def test_rule_1_profiles_are_locked(tmp_path):
    for r in resources(tmp_path):
        if isinstance(r, User) and r.name.startswith("as-"):
            assert r.shell == "/usr/sbin/nologin" and r.groups == ()


def test_rule_2_no_human_login_in_a_twin_own_group(tmp_path):
    res = resources(tmp_path)
    listed = {r.group for r in res if isinstance(r, GroupMembers)}
    assert "aa" not in listed and "bb" not in listed
    for r in res:
        if isinstance(r, User) and r.name in LOGINS:
            assert "aa" not in r.groups and "bb" not in r.groups


def test_rule_3_no_group_write_on_a_home(tmp_path):
    res = resources(tmp_path)
    homes = [
        r
        for r in res
        if isinstance(r, Directory) and r.path.count("/") == 2 and r.path.startswith("/home/")
    ]
    assert {d.path for d in homes} >= {"/home/aa", "/home/alice", "/home/as-orx"}
    for d in homes:
        assert not int(d.mode, 8) & 0o020, d.path
        for e in d.acl:
            if not e.default:
                assert "w" not in e.perms, (d.path, e)


def test_rule_4_no_acl_on_secret_folders(tmp_path):
    res = resources(tmp_path)
    for r in res:
        if isinstance(r, Directory) and any(f"/{x}" in r.path for x in (".ssh", ".gnupg", ".cgs")):
            assert r.acl == ()
    for r in res:
        if isinstance(r, TreeAcl):
            assert {".ssh", ".gnupg", ".cgs"} <= set(r.exclude)


def test_rule_9_usrx_reads_nothing_of_data(tmp_path):
    res = resources(tmp_path)
    for r in res:
        if isinstance(r, Directory) and r.path.startswith("/data"):
            assert not r.group.startswith("usrx-")
            assert not any(
                e.principal == "as-usrx" or e.principal.startswith("usrx-") for e in r.acl
            )


def test_rule_10_answer_places_for_every_login_and_twin(tmp_path):
    dirs = places(resources(tmp_path))
    for login in LOGINS:
        for path in (f"/home/{login}", f"/home/{login}/twin"):
            d = dirs[path]
            assert (d.owner, d.group, d.mode) == (login, login, "0710")
            assert acl_of(d) == {("user", "aa", "--x", False), ("user", "bb", "--x", False)}
        for account in ("aa", "bb"):
            d = dirs[f"/home/{login}/twin/{account}"]
            assert (d.owner, d.group, d.mode, d.acl) == (login, account, "2770", ())


def test_twins_do_not_name_each_others_groups(tmp_path):
    res = resources(tmp_path)
    assert places(res)["/data/twin/bb"].group == "devx-bb"
    assert not any(
        isinstance(r, Directory) and r.path.endswith("/bb") and r.group == "devx-aa" for r in res
    )


def test_removed_member_is_a_change_and_account_kept(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    host.runner.set_state("getent group devx-aa", 0, "devx-aa:x:1001:aa,alice,bob,gone")
    plan = build_plan(host, [role()])
    (c,) = [c for c in plan.changes() if c.label == "members of devx-aa"]
    assert c.kind == "~" and c.command == "gpasswd -d gone devx-aa" and c.detail == "-gone"
    assert not any("userdel" in x.command for x in plan.changes())


def test_removed_orx_login_stays_in_the_administrative_group(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    plan = build_plan(host, [role()])
    users = [c for c in plan.changes() if c.label == "user alice"]
    assert users and "-G" in users[0].command
    assert not any(
        c.command.startswith("gpasswd -d") and "sudo" in c.command for c in plan.changes()
    )


def test_default_private_area_gets_var_twin(tmp_path):
    dirs = places(resources(tmp_path))
    assert (dirs["/var/twin"].owner, dirs["/var/twin"].mode) == ("root", "0755")


def test_area_elsewhere_gets_its_own_parent_not_var_twin(tmp_path):
    twins = [Twin(cgs="x", account="aa", area="/srv/example/aa")]
    dirs = places(resources(tmp_path, twins=twins))
    assert "/srv/example" in dirs and "/var/twin" not in dirs
    assert "/srv/example/aa" in dirs


def test_area_directly_below_a_level_directory_has_no_extra_parent(tmp_path):
    twins = [Twin(cgs="x", account="aa", area="/var/aa")]
    dirs = places(resources(tmp_path, twins=twins))
    assert "/var" not in dirs and "/data" in dirs


def test_logins_without_twins_have_no_answer_places(tmp_path):
    host = host_with(FakeOsFamily(), tmp_path)
    res = TwinHostRole((), PROFILES).resources(host)
    dirs = places(res)
    assert "/home/bob" not in dirs and "/data" not in dirs and "/home/as-orx" in dirs
    assert {r.group for r in res if isinstance(r, GroupMembers)} == {
        "as-orx",
        "as-devx",
        "as-usrx",
    }


def test_duplicate_account_is_refused():
    with pytest.raises(ValueError):
        TwinHostRole([Twin("x", "aa", "/v/a"), Twin("y", "aa", "/v/b")])


def test_a_login_that_is_a_twin_account_is_refused():
    with pytest.raises(ValueError):
        TwinHostRole(TWINS, Profiles.from_declared((), (), ("aa",)))
    with pytest.raises(ValueError):
        TwinHostRole(TWINS, orx=("bb",))


@pytest.mark.parametrize("family", FAMILIES)
def test_plan_commands(tmp_path, family):
    host = host_with(family(), tmp_path)
    by_label = {c.label: c for c in build_plan(host, [role()]).changes()}
    assert by_label["user aa"].command.startswith("useradd -m -s /bin/bash")
    assert by_label["user as-orx"].command == ("useradd -m -s /usr/sbin/nologin -g as-orx as-orx")
    assert by_label["user bob"].command == "useradd -m bob"
    assert "install -d -o aa -g devx-aa -m 2770 /data/twin/aa" in (
        by_label["directory /data/twin/aa"].command
    )
    assert (
        "setfacl -m g:as-orx:rwx,g:as-devx:rwx /data/twin/aa"
        in (by_label["directory /data/twin/aa"].command)
        or "g:as-devx:rwx" in by_label["directory /data/twin/aa"].command
    )
    assert "install -d -o as-usrx -g as-usrx -m 0700 /home/as-usrx" in (
        by_label["directory /home/as-usrx"].command
    )
    assert by_label["directory /home/aa/.cgs"].command == "install -d -o aa -g aa /home/aa/.cgs"
    assert by_label["members of as-devx"].command == (
        "gpasswd -a as-orx as-devx ; gpasswd -a alice as-devx ; gpasswd -a bob as-devx"
    )
    assert not [label for label in by_label if "/run" in label]


@pytest.mark.parametrize("family", FAMILIES)
def test_second_apply_changes_nothing(tmp_path, family):
    host = host_with(family(), tmp_path)
    r = role()
    for res in r.resources(host):
        if isinstance(res, TreeAcl):
            continue
        if isinstance(res, User):
            host.runner.set_state(
                f"getent passwd {res.name}",
                0,
                f"{res.name}:x:1000:1000::/home/{res.name}:{res.shell or '/bin/bash'}",
            )
            host.runner.set_state(f"id -nG {res.name}", 0, " ".join(res.groups))
        elif isinstance(res, Group):
            host.runner.set_state(f"getent group {res.name}", 0, f"{res.name}:x:1000:")
        elif isinstance(res, GroupMembers):
            host.runner.set_state(
                f"getent group {res.group}", 0, f"{res.group}:x:1000:{','.join(res.members)}"
            )
        else:
            make_dir(host, res)
            if res.acl:
                facl = "".join(
                    f"{'default:' if e.default else ''}{e.principal_kind}:{e.principal}:{e.perms}\n"
                    for e in res.acl
                )
                host.runner.set_state(f"getfacl -p -c {shlex.quote(res.path)}", 0, facl)
    second = build_plan(host, [r])
    assert second.totals().add == 0 and second.totals().change == 0


def test_planning_runs_nothing(tmp_path):
    host = host_with(Rhel(), tmp_path)
    build_plan(host, [role()])
    assert host.runner.calls == []


def test_role_resources_kinds(tmp_path):
    host = host_with(Debian(), tmp_path)
    kinds = {r.kind for r in role().resources(host)}
    assert kinds == {"user", "directory", "group", "group-members", "tree-acl"}


def test_never_bootstraps_a_twin(tmp_path):
    host = host_with(Rhel(), tmp_path)
    text = " ".join(c.command for c in build_plan(host, [role()]).changes())
    assert "cgitsync" not in text and "bootstrap" not in text


def test_public_root_is_the_one_of_the_schema():
    from adminsys.gate import schema
    from adminsys.roles import twin_host

    assert twin_host.PUBLIC_ROOT is schema.PUBLIC_ROOT
    assert twin_host.PUBLIC_ROOT == "/data/twin"


def test_constants():
    from adminsys.roles import twin_host as t

    assert (t.PROFILE_SHELL, t.AREA_MODE, t.PUBLIC_MODE, t.HOME_MODE) == (
        "/usr/sbin/nologin",
        "0750",
        "2770",
        "0710",
    )
    assert (t.HOME_PLACE_MODE, t.TWIN_HOME_MODE, t.PROFILE_HOME_MODE, t.KEYS_MODE) == (
        "2770",
        "0750",
        "0700",
        "2750",
    )
