from __future__ import annotations

import sys
import types
from dataclasses import dataclass
from types import SimpleNamespace

import pytest

from adminsys.core.change import Change
from adminsys.core.errors import NotRootError
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.runner import RunResult
from adminsys.gate.schema import Twin
from adminsys.readiness import Check, Readiness, render_readiness, twin_ready
from adminsys.roles.role import Role
from fakes import FakeRunner, make_host

A = "ht-demo-1"
TWIN = Twin(cgs="demo.cgs", account=A, area=f"/var/twin/{A}")
GATE = SimpleNamespace(twins=(TWIN,), profiles=SimpleNamespace(), orx=("alice",))
SUDO_DEV = f"(ht-demo-1 : devx-ht-demo-1) NOPASSWD: /usr/local/lib/tw/tw-serve {A} demo-1 dev *\n"
SUDO_USR = f"(ht-demo-1 : usrx-ht-demo-1) NOPASSWD: /usr/local/lib/tw/tw-serve {A} demo-1 usr\n"


class ScriptedRunner(FakeRunner):
    """Answers a read by the first rule whose text is in it; every other read succeeds."""

    def __init__(self, rules: dict[str, int | tuple[int, str]], root: bool = True) -> None:
        super().__init__(root=root)
        self.rules = rules

    def query(self, command: str) -> RunResult:
        self.queries.append(command)
        for text, answer in self.rules.items():
            if text in command:
                code, out = answer if isinstance(answer, tuple) else (answer, "")
                return RunResult(command, code, out, "")
        return RunResult(command, 0, "", "")


@dataclass(frozen=True)
class StubResource(Resource):
    label: str
    kind = "stub"

    def check(self, host):
        return ResourceState(True)

    def plan(self, host):
        return [Change("=", self.label, "")]


class StubRole(Role):
    name = "stub"
    description = "stub"

    def __init__(self, **options):
        self.options = options

    def resources(self, host):
        return [StubResource("stub")]


class StubTreeAcl:
    seen: list = []

    def __init__(self, path, entries=(), default_entries=(), exclude=(), depth=1):
        self.path, self.entries, self.default_entries = path, entries, default_entries
        self.exclude, self.depth = exclude, depth

    def plan(self, host):
        StubTreeAcl.seen.append(self)
        return [Change("=", f"tree-acl {self.path}", "")]


@pytest.fixture
def stubs(monkeypatch):
    StubTreeAcl.seen.clear()
    monkeypatch.setattr("adminsys.roles.role.load_role", lambda name, **o: StubRole(**o))
    module = types.ModuleType("adminsys.resources.tree_acl")
    module.TreeAcl = StubTreeAcl
    monkeypatch.setitem(sys.modules, "adminsys.resources.tree_acl", module)
    monkeypatch.setattr(
        "adminsys.roles.twin_host.HOME_ACL_EXCLUDE",
        (".ssh", ".secretdir", ".cgs", ".bash_history"),
        raising=False,
    )


def host_with(runner, fs_paths=True):
    host = make_host()
    host.runner = runner
    if fs_paths:
        for p in (f"/var/twin/{A}", f"/var/lib/twin-keys/{A}", f"/data/twin/{A}", f"/home/{A}"):
            host.fs.put(p + "/x")
    return host


def ok_rules():
    return {
        "sudo -l -U as-devx": (0, SUDO_DEV),
        "sudo -l -U as-usrx": (0, SUDO_USR),
    }


def by_name(report):
    return {(c.side, c.name): c for c in report.checks}


def test_ready_twin_holds_every_frozen_check(stubs):
    host = host_with(ScriptedRunner(ok_rules()))
    # "denied" probes run `test -r .. -o -x ..`; make those fail (refused) and writes fail for usrx
    host.runner.rules = {
        "-- test -r": 1,
        "-- test -w /home": 1,
        "-- test -w": 0,
        **ok_rules(),
    }
    (report,) = twin_ready(host, GATE)
    names = [(c.side, c.name) for c in report.checks]
    assert names == [
        ("ORX", "plan-empty"),
        ("ORX", "var-readable"),
        ("ORX", "keys-readable"),
        ("ORX", "acl-tree"),
        ("DEVX", "data-writable"),
        ("DEVX", "home-readable"),
        ("DEVX", "home-secrets-denied"),
        ("DEVX", "var-denied"),
        ("DEVX", "serve-dev"),
        ("USRX", "data-denied"),
        ("USRX", "var-denied"),
        ("USRX", "home-readable"),
        ("USRX", "home-not-writable"),
        ("USRX", "serve-usr"),
        ("USRX", "serve-dev-denied"),
    ]


def test_all_ok_gives_exit_ok_shape(stubs):
    runner = ScriptedRunner({})
    host = host_with(runner)
    # allowed probes succeed (0), refused probes need non-zero: script by path
    runner.rules = {
        f"test -r /data/twin/{A} -o": 1,
        f"test -r /var/twin/{A} -o": 1,
        f"/home/{A}/.ssh": 1,
        f"/home/{A}/.secretdir": 1,
        f"/home/{A}/.cgs": 1,
        f"test -w /home/{A}": 1,
        **ok_rules(),
    }
    (report,) = twin_ready(host, GATE)
    assert report.ok(), [c for c in report.checks if not c.ok]
    text = render_readiness([report])
    assert text.splitlines()[0] == f"twin {A}"
    assert "  ORX  ok  plan-empty" in text
    assert text.splitlines()[-1] == "ready: 1 of 1 twin(s)"


def test_failures_have_reasons(stubs):
    runner = ScriptedRunner({"-a -w /data": 1, **ok_rules()})
    host = host_with(runner)
    (report,) = twin_ready(host, GATE)
    c = by_name(report)[("DEVX", "data-writable")]
    assert not c.ok and "cannot reach" in c.detail
    assert not report.ok()
    line = "  DEVX  FAIL  data-writable  as-devx cannot reach /data/twin/ht-demo-1"
    assert line in render_readiness([report])


def test_absent_place_fails(stubs):
    host = host_with(ScriptedRunner(ok_rules()), fs_paths=False)
    (report,) = twin_ready(host, GATE)
    c = by_name(report)[("ORX", "var-readable")]
    assert not c.ok and "absent" in c.detail


def test_profile_user_that_cannot_run_fails_its_side(stubs):
    host = host_with(ScriptedRunner({"runuser -u as-usrx -- true": 1, **ok_rules()}))
    (report,) = twin_ready(host, GATE)
    usrx = [c for c in report.checks if c.side == "USRX"]
    assert usrx and all(not c.ok and "as-usrx" in c.detail for c in usrx)
    assert all(c.ok for c in report.checks if c.name in ("var-readable", "serve-dev"))


def test_serve_checks_read_sudo_listing(stubs):
    rules = {"sudo -l -U as-devx": (0, ""), "sudo -l -U as-usrx": (0, SUDO_USR + SUDO_DEV)}
    (report,) = twin_ready(host_with(ScriptedRunner(rules)), GATE)
    got = by_name(report)
    assert not got[("DEVX", "serve-dev")].ok
    assert got[("USRX", "serve-usr")].ok
    assert not got[("USRX", "serve-dev-denied")].ok


def test_sudo_listing_failure_is_a_failure(stubs):
    rules = {"sudo -l -U as-devx": 1, "sudo -l -U as-usrx": 1}
    (report,) = twin_ready(host_with(ScriptedRunner(rules)), GATE)
    got = by_name(report)
    assert not got[("DEVX", "serve-dev")].ok and not got[("USRX", "serve-dev-denied")].ok


def test_deep_widens_the_tree_check(stubs):
    twin_ready(host_with(ScriptedRunner(ok_rules())), GATE)
    twin_ready(host_with(ScriptedRunner(ok_rules())), GATE, deep=True)
    assert [t.depth for t in StubTreeAcl.seen] == [1, None]
    seen = StubTreeAcl.seen[0]
    assert seen.path == f"/home/{A}" and ".cgs" in seen.exclude


def test_plan_not_empty_fails(stubs, monkeypatch):
    class Dirty(StubResource):
        def plan(self, host):
            return [Change("~", "x", "cmd")]

    class DirtyRole(StubRole):
        def resources(self, host):
            return [Dirty("d")]

    monkeypatch.setattr("adminsys.roles.role.load_role", lambda name, **o: DirtyRole())
    (report,) = twin_ready(host_with(ScriptedRunner(ok_rules())), GATE)
    c = by_name(report)[("ORX", "plan-empty")]
    assert not c.ok and "1 to change" in c.detail


def test_read_only(stubs):
    runner = ScriptedRunner(ok_rules())
    twin_ready(host_with(runner), GATE)
    assert runner.calls == []
    assert runner.queries


def test_needs_root(stubs):
    host = host_with(ScriptedRunner({}, root=False))
    with pytest.raises(NotRootError):
        twin_ready(host, GATE)


def test_undeclared_account(stubs):
    with pytest.raises(ValueError, match="nope"):
        twin_ready(host_with(ScriptedRunner({})), GATE, ["nope"])


def test_one_account_only(stubs):
    other = Twin(cgs="o.cgs", account="ht-other", area="/var/twin/ht-other")
    gate = SimpleNamespace(twins=(TWIN, other), profiles=None, orx=())
    reports = twin_ready(host_with(ScriptedRunner(ok_rules())), gate, [A])
    assert [r.account for r in reports] == [A]


def test_render_counts():
    good = Readiness("a", (Check("ORX", "x", True),))
    bad = Readiness("b", (Check("ORX", "x", True), Check("USRX", "y", False, "why")))
    text = render_readiness([good, bad])
    assert "  USRX  FAIL  y  why" in text
    assert text.splitlines()[-1] == "ready: 1 of 2 twin(s)"
    assert good.ok() and not bad.ok()
