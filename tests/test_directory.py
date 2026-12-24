"""Tests of resources/directory.py (lane L3b), on fakes only."""

from __future__ import annotations

import pytest

from adminsys.resources.directory import AclEntry, Directory, Quota, size_to_kib


def put_dir(host, path, mode=0o755, owner=("root", "root")):
    host.fs.put(path, mode=mode, owner=owner)


@pytest.fixture
def host(fake_host):
    return fake_host


def answer(host, command, stdout):
    host.runner.set_state(command, 0, stdout)


def test_absent_is_created(host):
    d = Directory("/dat", owner="root", group="as-orx", mode="2770")
    assert not d.check(host).present
    (c,) = d.plan(host)
    assert c.kind == "+" and c.label == "directory /dat"
    assert c.command == "install -d -o root -g as-orx -m 2770 /dat"


def test_absent_with_acl_and_quota(host):
    d = Directory(
        "/dat",
        group="g",
        mode="2770",
        acl=(AclEntry("user", "alice", "rwx"), AclEntry("group", "g", "r-x", default=True)),
        quota=Quota("10G", "12G"),
    )
    (c,) = d.plan(host)
    assert c.command.split(" ; ") == [
        "install -d -o root -g g -m 2770 /dat",
        "setfacl -m u:alice:rwx,d:g:g:r-x /dat",
        f"setquota -g g {10 * 1024**2} {12 * 1024**2} 0 0 -a",
    ]


def test_satisfied_is_equal(host):
    put_dir(host, "/dat", 0o2770, ("root", "as-orx"))
    d = Directory("/dat", group="as-orx", mode="2770")
    assert d.check(host).present
    (c,) = d.plan(host)
    assert c.kind == "=" and c.command == "" and not c.runs()


def test_group_and_mode_change_joined(host):
    put_dir(host, "/dat", 0o755, ("root", "root"))
    (c,) = Directory("/dat", group="as-orx", mode="2770").plan(host)
    assert c.kind == "~"
    assert c.command == "chgrp as-orx /dat ; chmod 2770 /dat"


def test_owner_change_uses_chown(host):
    put_dir(host, "/dat", 0o755, ("bob", "root"))
    (c,) = Directory("/dat").plan(host)
    assert c.command == "chown root:root /dat ; chmod 0755 /dat"


def test_mode_only(host):
    put_dir(host, "/dat", 0o700)
    (c,) = Directory("/dat").plan(host)
    assert c.command == "chmod 0755 /dat"


def test_acl_missing_only(host):
    put_dir(host, "/dat")
    facl = "user::rwx\nuser:alice:rwx\ngroup::r-x\ndefault:group:g:r-x\nother::r-x\n"
    answer(host, "getfacl -p -c /dat", facl)
    d = Directory("/dat", acl=(AclEntry("user", "alice", "rwx"), AclEntry("user", "bob", "r--")))
    (c,) = d.plan(host)
    assert c.kind == "~" and c.command == "setfacl -m u:bob:r-- /dat"


def test_acl_wrong_perms_and_default_distinct(host):
    put_dir(host, "/dat")
    answer(host, "getfacl -p -c /dat", "user:alice:r--\n")
    d = Directory(
        "/dat",
        acl=(AclEntry("user", "alice", "rwx"), AclEntry("user", "alice", "rwx", default=True)),
    )
    assert d.check(host).current["acl"] == "u:alice:rwx,d:u:alice:rwx"


def test_quota_present_and_missing(host):
    put_dir(host, "/dat")
    d = Directory("/dat", quota=Quota("10G", "12G"))
    assert d.plan(host)[0].kind == "~"
    rows = f"root -- 5 0 0 1 0 0\nroot -- 7 {10 * 1024**2} {12 * 1024**2} 3 0 0\n"
    answer(host, "repquota -g -a", rows)
    assert d.plan(host)[0].kind == "="


def test_check_and_plan_never_run(host):
    put_dir(host, "/dat", 0o700)
    d = Directory("/dat", acl=(AclEntry("user", "a", "rwx"),), quota=Quota("1G", "2G"))
    d.check(host)
    d.plan(host)
    assert host.runner.calls == []


def test_apply_runs_command_and_is_idempotent(host):
    d = Directory("/dat", group="as-orx", mode="2770")
    ran = d.apply(host)
    assert [c.command for c in ran] == host.runner.calls
    assert host.runner.calls == ["install -d -o root -g as-orx -m 2770 /dat"]
    put_dir(host, "/dat", 0o2770, ("root", "as-orx"))  # the machine now matches
    assert d.apply(host) == []
    assert all(not c.runs() for c in d.plan(host))
    assert len(host.runner.calls) == 1


def test_quoting(host):
    (c,) = Directory("/dat/my dir").plan(host)
    assert "'/dat/my dir'" in c.command


@pytest.mark.parametrize(
    "build",
    [
        lambda: Directory("rel"),
        lambda: Directory("/x", mode="9999"),
        lambda: Directory("/x", mode="rwx"),
        lambda: AclEntry("user", "a", "rwz"),
        lambda: AclEntry("other", "a", "rwx"),
        lambda: Quota("12G", "10G"),
        lambda: Quota("lots", "10G"),
    ],
)
def test_invalid_values_refused(build):
    with pytest.raises(ValueError):
        build()


def test_size_to_kib():
    assert size_to_kib("512") == 512
    assert size_to_kib("1M") == 1024
    assert size_to_kib("1g") == 1024**2


def test_frozen_and_hashable():
    d = Directory("/dat", acl=(AclEntry("user", "a", "rwx"),))
    assert d == Directory("/dat", acl=(AclEntry("user", "a", "rwx"),))
    assert len({d, d}) == 1
    assert d.kind == "directory" and d.describe() == "directory /dat"


def test_empty_mode_is_not_set_nor_checked(host):
    d = Directory("/home/aa/.cgs", owner="aa", group="aa", mode="")
    (c,) = d.plan(host)
    assert c.command == "install -d -o aa -g aa /home/aa/.cgs"
    put_dir(host, "/home/aa/.cgs", mode=0o700, owner=("aa", "aa"))
    assert d.check(host).present
    (c,) = d.plan(host)
    assert c.kind == "="


def test_private_refuses_an_acl_and_an_open_mode():
    with pytest.raises(ValueError):
        Directory("/x", mode="0750", private=True)
    with pytest.raises(ValueError):
        Directory("/x", mode="", acl=(AclEntry("group", "g", "r-x"),), private=True)


def test_private_closes_a_folder_found_open(fake_host):
    fake_host.fs.put("/x/keep", "")
    fake_host.fs.path("/x").chmod(0o755)
    (change,) = Directory("/x", mode="", private=True).plan(fake_host)
    assert change.command == "setfacl -b /x ; chmod go= /x"
