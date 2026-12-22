"""Tests of resources/tree_acl.py (lane RS), on fakes only."""

from __future__ import annotations

import pytest

from adminsys.resources.directory import AclEntry
from adminsys.resources.tree_acl import TreeAcl

ACC = (AclEntry("user", "alice", "rwx"), AclEntry("group", "bob", "r-x"))
DEF = (AclEntry("user", "alice", "rwx", default=True),)


def facl(host, path, *lines):
    host.runner.set_state(f"getfacl -P -p -c {path}", 0, "\n".join(lines) + "\n")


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
    fake_host.runner.set_state("getfacl -P -p -c /h/a/f", 0, "user:alice:rw-\ngroup:bob:r--\n")
    t = TreeAcl("/h", entries=ACC, default_entries=DEF)
    # only the first level is read: /h/a/f is not looked at
    assert t.check(fake_host).present
    (c,) = t.plan(fake_host)
    assert c.kind == "=" and not c.runs()
    assert "getfacl -P -p -c /h/a/f" not in fake_host.runner.queries


def test_out_of_order_one_change_per_entry(fake_host):
    fake_host.fs.put("/h/a/f")
    fake_host.fs.put("/h/b/g")
    good_dir(fake_host, "/h/a")
    t = TreeAcl("/h", entries=ACC, default_entries=DEF)
    (c,) = t.plan(fake_host)  # /h/b has no ACL
    assert c.kind == "~" and c.label == "tree-acl /h/b"
    assert c.command == (
        "setfacl -R -P -m u:alice:rwX,g:bob:r-X /h/b ; setfacl -R -P -d -m u:alice:rwX /h/b"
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
    assert c.command == "setfacl -R -P -m u:alice:rwX,g:bob:r-X /h/f"


def test_depth_one_ignores_deeper_and_none_reads_them(fake_host):
    fake_host.fs.put("/h/a/f")
    good_dir(fake_host, "/h/a")
    assert TreeAcl("/h", entries=ACC, default_entries=DEF).check(fake_host).present
    deep = TreeAcl("/h", entries=ACC, default_entries=DEF, depth=None)
    assert not deep.check(fake_host).present  # /h/a/f has no ACL
    (c,) = deep.plan(fake_host)
    assert c.command.startswith("setfacl -R -P -m")  # recursive whatever the depth read


def test_exclude_is_cleared_not_granted(fake_host):
    fake_host.fs.put("/h/.ssh/k")
    fake_host.fs.put("/h/a/f")
    good_dir(fake_host, "/h/a")
    facl(fake_host, "/h/.ssh", "user:alice:rwx")
    t = TreeAcl("/h", entries=ACC, default_entries=DEF, exclude=(".ssh",))
    (c,) = t.plan(fake_host)
    assert c.kind == "~" and c.command == "setfacl -R -P -b /h/.ssh"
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


def test_first_level_link_is_no_change(fake_host):
    fake_host.fs.put("/etc/secret")
    (fake_host.fs.path("/h")).mkdir(parents=True)
    fake_host.fs.path("/h/x").symlink_to(fake_host.fs.path("/etc/secret"))
    t = TreeAcl("/h", entries=ACC, default_entries=DEF)
    assert t.check(fake_host).present
    (c,) = t.plan(fake_host)
    assert c.kind == "=" and not c.runs()
    assert not any("/x" in q or "secret" in q for q in fake_host.runner.queries)


def test_link_in_subtree_is_no_change(fake_host):
    fake_host.fs.put("/etc/secret")
    fake_host.fs.put("/h/a/f")
    fake_host.fs.path("/h/a/l").symlink_to(fake_host.fs.path("/etc/secret"))
    good_dir(fake_host, "/h/a")
    fake_host.runner.set_state("getfacl -P -p -c /h/a/f", 0, "user:alice:rw-\ngroup:bob:r--\n")
    t = TreeAcl("/h", entries=ACC, default_entries=DEF, depth=None)
    assert t.check(fake_host).present
    assert not any("/h/a/l" in q for q in fake_host.runner.queries)


def test_no_command_names_a_link_target(fake_host):
    fake_host.fs.put("/etc/secret")
    fake_host.fs.put("/h/a/f")
    fake_host.fs.path("/h/l").symlink_to(fake_host.fs.path("/etc/secret"))
    for c in TreeAcl("/h", entries=ACC, depth=None).plan(fake_host):
        assert "secret" not in c.command and "/h/l" not in c.command


def test_excluded_link_is_not_cleared(fake_host):
    fake_host.fs.put("/etc/secret")
    fake_host.fs.put("/h/a/f")
    good_dir(fake_host, "/h/a")
    fake_host.fs.path("/h/.ssh").symlink_to(fake_host.fs.path("/etc/secret"))
    facl(fake_host, "/h/.ssh", "user:alice:rwx")
    t = TreeAcl("/h", entries=ACC, default_entries=DEF, exclude=(".ssh",))
    (c,) = t.plan(fake_host)
    assert c.kind == "=" and not c.runs()


def test_every_command_carries_P(fake_host):
    fake_host.fs.put("/h/a/f")
    fake_host.fs.put("/h/.ssh/k")
    facl(fake_host, "/h/.ssh", "user:alice:rwx")
    for c in TreeAcl("/h", entries=ACC, default_entries=DEF, exclude=(".ssh",)).plan(fake_host):
        assert all("-R -P" in part for part in c.command.split(" ; "))
    assert all(q.startswith("getfacl -P ") for q in fake_host.runner.queries)
