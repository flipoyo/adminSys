"""resources/group_members.py: the members of a group, added and removed with gpasswd."""

from __future__ import annotations

from adminsys.resources.group_members import GroupMembers
from fakes import FakeOsFamily, FakeRunner, make_host


def host_with(group_line=None):
    host = make_host(family=FakeOsFamily())
    host.runner = FakeRunner(default_query_returncode=1)
    if group_line is not None:
        host.runner.set_state("getent group devx-a", 0, group_line)
    return host


def test_surface():
    r = GroupMembers("devx-a", ("bob",))
    assert r.kind == "group-members"
    assert r.describe() == "members of devx-a"


def test_missing_group_adds_every_login():
    (c,) = GroupMembers("devx-a", ("bob", "eve")).plan(host_with())
    assert c.kind == "~" and c.detail == "+bob,eve"
    assert c.command == "gpasswd -a bob devx-a ; gpasswd -a eve devx-a"


def test_add_and_remove_in_one_change():
    host = host_with("devx-a:x:1001:bob,old")
    (c,) = GroupMembers("devx-a", ("bob", "eve")).plan(host)
    assert c.kind == "~" and c.detail == "+eve -old"
    assert c.command == "gpasswd -a eve devx-a ; gpasswd -d old devx-a"


def test_nothing_to_do():
    host = host_with("devx-a:x:1001:bob")
    (c,) = GroupMembers("devx-a", ("bob",)).plan(host)
    assert c.kind == "=" and c.command == ""
    assert GroupMembers("devx-a", ("bob",)).check(host).present


def test_empty_group_and_no_member_is_satisfied():
    (c,) = GroupMembers("devx-a", ()).plan(host_with("devx-a:x:1001:"))
    assert c.kind == "="


def test_removal_only():
    (c,) = GroupMembers("devx-a", ()).plan(host_with("devx-a:x:1001:old"))
    assert c.kind == "~" and c.detail == "-old"


def test_planning_runs_nothing_and_touches_no_account():
    host = host_with("devx-a:x:1001:bob")
    changes = GroupMembers("devx-a", ("eve",)).plan(host)
    assert host.runner.calls == []
    assert not any("usermod" in c.command or "useradd" in c.command for c in changes)
