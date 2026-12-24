from __future__ import annotations

from dataclasses import dataclass

import pytest

from adminsys import readiness
from adminsys.core.change import Change
from adminsys.core.errors import NotRootError
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.runner import RunResult
from adminsys.gate.schema import Gate, Profiles, Twin
from adminsys.readiness import Check, Readiness, render_readiness, twin_ready
from adminsys.resources.tree_acl import TreeAcl
from adminsys.roles import twin_host
from adminsys.roles.role import Role
from fakes import FakeRunner, make_host

A = "ht-demo-1"
TWIN = Twin(cgs="demo.cgs", account=A, area=f"/var/twin/{A}")
PROFILES = Profiles.from_declared(("alice",), ("bob",), ())
GATE = Gate(name="g", orx=PROFILES.orx, twins=(TWIN,), profiles=PROFILES)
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


@pytest.fixture
def stub_roles(monkeypatch):
    """Only for the tests that need a plan known to be clean or dirty."""
    monkeypatch.setattr("adminsys.roles.role.load_role", lambda name, **o: StubRole(**o))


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


def test_ready_twin_holds_every_frozen_check():
    host = host_with(ScriptedRunner(ok_rules()))
    # "denied" probes run `test -r .. -o -x ..`; make those fail (refused) and writes fail for usrx
    host.runner.rules = {
        "-- bash -c 'test -r": 1,
        "-- bash -c 'test -w /home": 1,
        "-- bash -c 'test -w": 0,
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


def test_all_ok_gives_exit_ok_shape():
    runner = ScriptedRunner({})
    host = host_with(runner)
    # allowed probes succeed (0), refused probes need non-zero: script by path
    runner.rules = {
        f"test -r /data/twin/{A} -o": 1,
        f"test -r /var/twin/{A} -o": 1,
        f"/home/{A}/.ssh": 1,
        f"/home/{A}/.gnupg": 1,
        f"/home/{A}/.cgs": 1,
        f"test -w /home/{A}": 1,
        **ok_rules(),
    }
    (report,) = twin_ready(host, GATE)
    # the real plan and the real TreeAcl read nothing from the fakes, so those two fail here
    assert [c.name for c in report.checks if not c.ok] == ["plan-empty", "acl-tree"]
    text = render_readiness([report])
    assert text.splitlines()[0] == f"twin {A}"
    assert "  ORX  ok  var-readable" in text
    assert text.splitlines()[-1] == "ready: 0 of 1 twin(s)"


def test_failures_have_reasons():
    runner = ScriptedRunner({"-a -w /data": 1, **ok_rules()})
    host = host_with(runner)
    (report,) = twin_ready(host, GATE)
    c = by_name(report)[("DEVX", "data-writable")]
    assert not c.ok and "cannot reach" in c.detail
    assert not report.ok()
    line = "  DEVX  FAIL  data-writable  as-devx cannot reach /data/twin/ht-demo-1"
    assert line in render_readiness([report])


def test_absent_place_fails():
    host = host_with(ScriptedRunner(ok_rules()), fs_paths=False)
    (report,) = twin_ready(host, GATE)
    c = by_name(report)[("ORX", "var-readable")]
    assert not c.ok and "absent" in c.detail


def test_profile_user_that_cannot_run_fails_its_side():
    host = host_with(ScriptedRunner({"runuser -u as-usrx -- true": 1, **ok_rules()}))
    (report,) = twin_ready(host, GATE)
    usrx = [c for c in report.checks if c.side == "USRX"]
    assert usrx and all(not c.ok and "as-usrx" in c.detail for c in usrx)
    assert all(c.ok for c in report.checks if c.name in ("var-readable", "serve-dev"))


def test_serve_checks_read_sudo_listing():
    rules = {"sudo -l -U as-devx": (0, ""), "sudo -l -U as-usrx": (0, SUDO_USR + SUDO_DEV)}
    (report,) = twin_ready(host_with(ScriptedRunner(rules)), GATE)
    got = by_name(report)
    assert not got[("DEVX", "serve-dev")].ok
    assert got[("USRX", "serve-usr")].ok
    assert not got[("USRX", "serve-dev-denied")].ok


def test_sudo_listing_failure_is_a_failure():
    rules = {"sudo -l -U as-devx": 1, "sudo -l -U as-usrx": 1}
    (report,) = twin_ready(host_with(ScriptedRunner(rules)), GATE)
    got = by_name(report)
    assert not got[("DEVX", "serve-dev")].ok and not got[("USRX", "serve-dev-denied")].ok


def test_deep_widens_the_tree_check(monkeypatch):
    seen: list[TreeAcl] = []
    real_plan = TreeAcl.plan

    def spy(self, host):
        seen.append(self)
        return real_plan(self, host)

    monkeypatch.setattr(TreeAcl, "plan", spy)
    twin_ready(host_with(ScriptedRunner(ok_rules())), GATE)
    shallow = seen[-1]  # the plan-empty step plans the real roles first; the check is last
    seen.clear()
    twin_ready(host_with(ScriptedRunner(ok_rules())), GATE, deep=True)
    deep = seen[-1]
    assert (shallow.depth, deep.depth) == (1, None)
    assert shallow.path == f"/home/{A}" and shallow.exclude == twin_host.HOME_ACL_EXCLUDE


def test_plan_not_empty_fails(stub_roles, monkeypatch):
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


def test_read_only():
    runner = ScriptedRunner(ok_rules())
    twin_ready(host_with(runner), GATE)
    assert runner.calls == []
    assert runner.queries


def test_needs_root():
    host = host_with(ScriptedRunner({}, root=False))
    with pytest.raises(NotRootError):
        twin_ready(host, GATE)


def test_undeclared_account():
    with pytest.raises(ValueError, match="nope"):
        twin_ready(host_with(ScriptedRunner({})), GATE, ["nope"])


def test_one_account_only():
    other = Twin(cgs="o.cgs", account="ht-other", area="/var/twin/ht-other")
    gate = Gate(name="g", twins=(TWIN, other), profiles=PROFILES, orx=PROFILES.orx)
    reports = twin_ready(host_with(ScriptedRunner(ok_rules())), gate, [A])
    assert [r.account for r in reports] == [A]


def test_render_counts():
    good = Readiness("a", (Check("ORX", "x", True),))
    bad = Readiness("b", (Check("ORX", "x", True), Check("USRX", "y", False, "why")))
    text = render_readiness([good, bad])
    assert "  USRX  FAIL  y  why" in text
    assert text.splitlines()[-1] == "ready: 1 of 2 twin(s)"
    assert good.ok() and not bad.ok()


def test_plan_empty_with_a_clean_plan(stub_roles):
    (report,) = twin_ready(host_with(ScriptedRunner(ok_rules())), GATE)
    assert by_name(report)[("ORX", "plan-empty")].ok


def test_plan_empty_runs_the_real_roles_on_the_fakes():
    runner = ScriptedRunner(ok_rules())
    (report,) = twin_ready(host_with(runner), GATE)
    c = by_name(report)[("ORX", "plan-empty")]
    assert not c.ok and "to add" in c.detail  # nothing of the real plan exists on the fake host
    assert runner.calls == []
    assert any("getfacl" in q or "getent" in q or "id " in q for q in runner.queries)


def test_the_first_three_excluded_names_are_the_secret_folders():
    assert twin_host.HOME_ACL_EXCLUDE[:3] == (".ssh", ".gnupg", ".cgs")
    assert readiness._secret_names() == (".ssh", ".gnupg", ".cgs")
