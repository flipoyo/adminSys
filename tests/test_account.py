"""Tests of resources/account.py (lane L3a): Group and User."""

from __future__ import annotations

import shlex
from typing import Any

import pytest

from adminsys.core.runner import RunResult
from adminsys.resources.account import Group, User
from fakes import FakeRunner

_VALUE_FLAGS = {"-u", "-d", "-s", "-G"}


class AccountRunner(FakeRunner):
    """A FakeRunner that also keeps a tiny account database.

    FakeRunner alone cannot change the stdout of a query after a run(); this
    subclass answers getent/id from dicts and updates them on useradd & co.
    """

    def __init__(self) -> None:
        super().__init__()
        self.groups: dict[str, int] = {}
        self.users: dict[str, dict] = {}

    def query(self, command: str) -> RunResult:
        super().query(command)
        argv = shlex.split(command)
        if argv[:2] == ["getent", "group"]:
            if argv[2] in self.groups:
                return RunResult(command, 0, f"{argv[2]}:x:{self.groups[argv[2]]}:\n", "")
            return RunResult(command, 2, "", "")
        if argv[:2] == ["getent", "passwd"]:
            u = self.users.get(argv[2])
            if u is None:
                return RunResult(command, 2, "", "")
            line = f"{argv[2]}:x:{u['uid']}:{u['uid']}::{u['home']}:{u['shell']}\n"
            return RunResult(command, 0, line, "")
        if argv[:2] == ["id", "-nG"]:
            u = self.users.get(argv[2])
            if u is None:
                return RunResult(command, 1, "", "")
            return RunResult(command, 0, " ".join([argv[2], *u["groups"]]) + "\n", "")
        raise AssertionError(f"unexpected query {command}")

    def run(self, command: str, *, check: bool = True, input: str | None = None) -> RunResult:
        result = super().run(command, check=check, input=input)
        argv = shlex.split(command)
        if argv[0] == "groupadd":
            gid = int(argv[argv.index("-g") + 1]) if "-g" in argv else 500 + len(self.groups)
            self.groups[argv[-1]] = gid
        elif argv[0] == "groupmod":
            self.groups[argv[-1]] = int(argv[argv.index("-g") + 1])
        elif argv[0] == "useradd":
            name = argv[-1]
            opt = {f: argv[i + 2] for i, f in enumerate(argv[1:-1]) if f in _VALUE_FLAGS}
            self.users[name] = {
                "uid": int(opt.get("-u", 1000 + len(self.users))),
                "home": opt.get("-d", f"/home/{name}"),
                "shell": opt.get("-s", "/bin/sh"),
                "groups": opt.get("-G", "").split(",") if "-G" in opt else [],
            }
        elif argv[0] == "usermod":
            u = self.users[argv[-1]]
            rest = argv[1:-1]
            for i, a in enumerate(rest):
                if a == "-u":
                    u["uid"] = int(rest[i + 1])
                elif a == "-d":
                    u["home"] = rest[i + 1]
                elif a == "-s":
                    u["shell"] = rest[i + 1]
                elif a == "-G":
                    u["groups"] = sorted({*u["groups"], *rest[i + 1].split(",")})
        else:
            raise AssertionError(f"unexpected run {command}")
        return result


@pytest.fixture
def runner() -> AccountRunner:
    return AccountRunner()


@pytest.fixture
def host(runner: AccountRunner, fake_host) -> Any:
    fake_host.runner = runner
    return fake_host


def test_kinds_and_describe() -> None:
    assert Group.kind == "group" and User.kind == "user"
    assert Group("g").describe() == "group g"
    assert User("u").describe() == "user u"


def test_frozen() -> None:
    with pytest.raises(AttributeError):
        Group("g").name = "x"  # type: ignore[misc]


def test_group_add(host: Any) -> None:
    (c,) = Group("as-orx").plan(host)
    assert (c.kind, c.label, c.command) == ("+", "group as-orx", "groupadd as-orx")
    assert c.runs()


def test_group_add_options(host: Any) -> None:
    (c,) = Group("svc", gid=900, system=True).plan(host)
    assert c.command == "groupadd --system -g 900 svc"


def test_group_present(host: Any, runner: FakeRunner) -> None:
    runner.groups["g"] = 10
    (c,) = Group("g").plan(host)
    assert c.kind == "=" and c.command == "" and not c.runs()
    assert Group("g").check(host).present
    assert Group("g", gid=10).check(host).present


def test_group_gid_mismatch(host: Any, runner: FakeRunner) -> None:
    runner.groups["g"] = 10
    (c,) = Group("g", gid=20).plan(host)
    assert c.kind == "~" and c.command == "groupmod -g 20 g"
    assert not Group("g", gid=20).check(host).present


def test_group_absent_check(host: Any) -> None:
    assert not Group("g").check(host).present


def test_group_quotes_name(host: Any) -> None:
    (c,) = Group("a b").plan(host)
    assert c.command == "groupadd 'a b'"


def test_user_add_defaults(host: Any) -> None:
    (c,) = User("alice").plan(host)
    assert c.kind == "+" and c.label == "user alice"
    assert c.command == "useradd -m -s /bin/bash alice"


def test_user_primary_group_at_creation_only(host: Any, runner: FakeRunner) -> None:
    (c,) = User("as-orx", group="as-orx", shell="/usr/sbin/nologin").plan(host)
    assert c.command == "useradd -m -s /usr/sbin/nologin -g as-orx as-orx"
    (c,) = User("x", group="g", groups=("s",)).plan(host)
    assert c.command == "useradd -m -s /bin/bash -g g -G s x"
    User("kept", group="g").apply(host)
    assert User("kept", group="other").plan(host)[0].kind == "="
    assert User("kept", group="other").check(host).present


def test_user_add_full(host: Any) -> None:
    u = User(
        "svc",
        groups=("wheel", "as-dev"),
        shell="/sbin/nologin",
        home="/srv/svc",
        uid=900,
        system=True,
        create_home=False,
    )
    (c,) = u.plan(host)
    assert c.command == (
        "useradd --system -M -u 900 -d /srv/svc -s /sbin/nologin -G wheel,as-dev svc"
    )
    assert "wheel,as-dev" in c.detail


def test_user_present(host: Any, runner: FakeRunner) -> None:
    runner.users["alice"] = {"uid": 1000, "home": "/home/alice", "shell": "/bin/bash", "groups": []}
    (c,) = User("alice").plan(host)
    assert c.kind == "=" and c.command == ""
    assert User("alice").check(host).present
    assert User("alice").check(host).current["shell"] == "/bin/bash"


def test_user_changes(host: Any, runner: FakeRunner) -> None:
    runner.users["alice"] = {
        "uid": 1000,
        "home": "/home/alice",
        "shell": "/bin/sh",
        "groups": ["a"],
    }
    u = User("alice", groups=("a", "b"), home="/x", uid=1001)
    (c,) = u.plan(host)
    assert c.kind == "~"
    assert c.command == "usermod -u 1001 -d /x -s /bin/bash -a -G b alice"
    assert not u.check(host).present


def test_user_never_removes_groups(host: Any, runner: FakeRunner) -> None:
    runner.users["alice"] = {
        "uid": 1,
        "home": "/home/alice",
        "shell": "/bin/bash",
        "groups": ["extra"],
    }
    (c,) = User("alice", groups=()).plan(host)
    assert c.kind == "="


def test_plan_and_check_never_run(host: Any, runner: FakeRunner) -> None:
    for r in (Group("g"), User("u", groups=("g",))):
        r.check(host)
        r.plan(host)
    assert runner.calls == [] and runner.queries


def test_apply_idempotent(host: Any, runner: FakeRunner) -> None:
    g = Group("as-dev", gid=800)
    u = User("alice", groups=("as-dev",), uid=1500)
    for r in (g, u):
        done = r.apply(host)
        assert [c.kind for c in done] == ["+"]
        second = r.plan(host)
        assert [c.kind for c in second] == ["="]
        assert r.apply(host) == []
    assert len(runner.calls) == 2


def test_apply_fixes_drift_then_stable(host: Any, runner: FakeRunner) -> None:
    runner.users["alice"] = {"uid": 1, "home": "/home/alice", "shell": "/bin/sh", "groups": []}
    u = User("alice", groups=("g",))
    assert [c.kind for c in u.apply(host)] == ["~"]
    assert [c.kind for c in u.plan(host)] == ["="]
