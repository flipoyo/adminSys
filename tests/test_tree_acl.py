"""Tests of resources/tree_acl.py (lane RS), on fakes only."""

from __future__ import annotations

import pytest

from adminsys.resources.directory import AclEntry
from adminsys.resources.tree_acl import TreeAcl

ACC = (AclEntry("user", "alice", "rwx"), AclEntry("group", "bob", "r-x"))
DEF = (AclEntry("user", "alice", "rwx", default=True),)


def facl(host, path, *lines):
    host.runner.set_state(f"getfacl -p -c {path}", 0, "\n".join(lines) + "\n")


def good_dir(host, path):
    facl(host, path, "user:alice:rwx", "group:bob:r-x", "default:user:alice:rwx")


def test_validation():
    with pytest.raises(ValueError):
        TreeAcl("rel")
    with pytest.raises(ValueError):
        TreeAcl("/h", entries=DEF)
    with pytest.raises(ValueError):
        TreeAcl("/h", default_entries=ACC)
    with pytest.raises(ValueError):
        TreeAcl("/h", depth=0)
    assert TreeAcl("/h", depth=None).describe() == "tree-acl /h"


def test_absent_path_is_equal(fake_host):
    (c,) = TreeAcl("/h/x", entries=ACC).plan(fake_host)
    assert c.kind == "=" and c.detail == "absent" and not c.runs()


def test_satisfied_is_equal(fake_host):
    fake_host.fs.put("/h/a/f")
    good_dir(fake_host, "/h/a")
    fake_host.runner.set_state("getfacl -p -c /h/a/f", 0, "user:alice:rw-\ngroup:bob:r--\n")
    t = TreeAcl("/h", entries=ACC, default_entries=DEF)
    # only the first level is read: /h/a/f is not looked at
    assert t.check(fake_host).present
    (c,) = t.plan(fake_host)
    assert c.kind == "=" and not c.runs()
    assert "getfacl -p -c /h/a/f" not in fake_host.runner.queries


def test_out_of_order_one_change_per_entry(fake_host):
    fake_host.fs.put("/h/a/f")
    fake_host.fs.put("/h/b/g")
    good_dir(fake_host, "/h/a")
    t = TreeAcl("/h", entries=ACC, default_entries=DEF)
    (c,) = t.plan(fake_host)  # /h/b has no ACL
    assert c.kind == "~" and c.label == "tree-acl /h/b"
    assert c.command == (
        "setfacl -R -m u:alice:rwX,g:bob:r-X /h/b ; setfacl -R -d -m u:alice:rwX /h/b"
    )


def test_two_entries_two_changes(fake_host):
    fake_host.fs.put("/h/a/f")
    fake_host.fs.put("/h/b/g")
    cs = TreeAcl("/h", entries=ACC).plan(fake_host)
    assert [c.label for c in cs] == ["tree-acl /h/a", "tree-acl /h/b"]


def test_file_entry_x_not_compared_and_no_default(fake_host):
    fake_host.fs.put("/h/f")
    facl(fake_host, "/h/f", "user:alice:rw-", "group:bob:r--")
    t = TreeAcl("/h", entries=ACC, default_entries=DEF)
    assert t.check(fake_host).present
    facl(fake_host, "/h/f", "user:alice:r--", "group:bob:r--")
    (c,) = t.plan(fake_host)
    assert c.command == "setfacl -R -m u:alice:rwX,g:bob:r-X /h/f"


def test_depth_one_ignores_deeper_and_none_reads_them(fake_host):
    fake_host.fs.put("/h/a/f")
    good_dir(fake_host, "/h/a")
    assert TreeAcl("/h", entries=ACC, default_entries=DEF).check(fake_host).present
    deep = TreeAcl("/h", entries=ACC, default_entries=DEF, depth=None)
    assert not deep.check(fake_host).present  # /h/a/f has no ACL
    (c,) = deep.plan(fake_host)
    assert c.command.startswith("setfacl -R -m")  # recursive whatever the depth read


def test_exclude_is_cleared_not_granted(fake_host):
    fake_host.fs.put("/h/.ssh/k")
    fake_host.fs.put("/h/a/f")
    good_dir(fake_host, "/h/a")
    facl(fake_host, "/h/.ssh", "user:alice:rwx")
    t = TreeAcl("/h", entries=ACC, default_entries=DEF, exclude=(".ssh",))
    (c,) = t.plan(fake_host)
    assert c.kind == "~" and c.command == "setfacl -R -b /h/.ssh"
    facl(fake_host, "/h/.ssh", "user::rwx", "group::---", "other::---")
    assert t.check(fake_host).present


def test_path_itself_never_touched(fake_host):
    fake_host.fs.put("/h/a/f")
    for c in TreeAcl("/h", entries=ACC).plan(fake_host):
        assert " /h " not in c.command + " " and not c.command.endswith(" /h")


def test_names_are_quoted(fake_host):
    fake_host.fs.put("/h/a b/f")
    (c,) = TreeAcl("/h", entries=ACC).plan(fake_host)
    assert "'/h/a b'" in c.command


def test_apply_runs_commands(fake_host):
    fake_host.fs.put("/h/a/f")
    done = TreeAcl("/h", entries=ACC).apply(fake_host)
    assert len(done) == 1 and fake_host.runner.calls == [done[0].command]
