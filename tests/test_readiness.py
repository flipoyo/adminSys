from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest

from adminsys import readiness
from adminsys.core.change import Change
from adminsys.core.errors import NotRootError
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.runner import RunResult
from adminsys.gate.schema import Gate, Profiles, Twin
from adminsys.readiness import Check, Readiness, render_readiness, twin_ready
from adminsys.resources.tree_acl import TreeAcl
from adminsys.roles import tw_connect, twin_host
from adminsys.roles.role import Role
from fakes import FakeRunner, make_host

A = "ht-demo-1"
TWIN = Twin(cgs="demo.cgs", account=A, area=f"/var/twin/{A}")
PROFILES = Profiles.from_declared(("alice",), ("bob",), ())
GATE = Gate(name="g", orx=PROFILES.orx, twins=(TWIN,), profiles=PROFILES)
# What `sudo -l -U as-usrx` says: the Defaults line names tw-gate whoever asks.
SUDO_DEFAULTS = "Defaults!/usr/local/lib/tw/tw-gate env_reset\n"
SUDO_GATE = SUDO_DEFAULTS + "    (root) NOPASSWD: /usr/local/lib/tw/tw-gate *\n"
SERVING = SimpleNamespace(
    name="g", orx=PROFILES.orx, twins=(TWIN,), profiles=PROFILES, serve=SimpleNamespace(), keys=()
)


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
    return {"sudo -l -U as-usrx": (0, SUDO_GATE)}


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
        ("USRX", "data-denied"),
        ("USRX", "var-denied"),
        ("USRX", "home-readable"),
        ("USRX", "home-not-writable"),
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
    others = [c for c in report.checks if c.side != "USRX"]
    assert all(c.ok for c in others if c.name in ("var-readable", "home-readable"))


def serving(**changes):
    return SimpleNamespace(**{**vars(SERVING), **changes})


@pytest.mark.parametrize(
    "listing",
    [SUDO_GATE, "    (root) NOPASSWD: /usr/local/lib/tw/tw-gate\n"],
    ids=["sudo", "sudo-rs"],
)
def test_a_serving_gate_has_one_host_report(stub_roles, listing):
    runner = ScriptedRunner({"sudo -l -U as-usrx": (0, listing)})
    twin, host = twin_ready(host_with(runner), SERVING)
    assert twin.account == A and "gate-usr" not in [c.name for c in twin.checks]
    assert host.account == "(serve)"
    assert [(c.side, c.name, c.ok) for c in host.checks] == [
        ("ORX", "plan-empty", True),
        ("USRX", "gate-usr", True),
        ("ORX", "cgs-env", True),
        ("ORX", "genkey-env", False),  # no sshKeyGen folder on the fake host
    ]


@pytest.mark.parametrize(
    "answer",
    [
        (0, ""),
        (0, SUDO_DEFAULTS),
        (0, "    (root) NOPASSWD: /usr/local/lib/tw/tw-gate-other *\n"),
        (0, "    (as-orx) NOPASSWD: /usr/local/lib/tw/tw-gate *\n"),
        (0, "    (root) NOPASSWD: /usr/local/lib/tw/tw-gate demo\n"),
        (1, SUDO_GATE),
    ],
)
def test_gate_usr_needs_the_rule(stub_roles, answer):
    runner = ScriptedRunner({"sudo -l -U as-usrx": answer})
    host = twin_ready(host_with(runner), SERVING)[-1]
    assert not by_name(host)[("USRX", "gate-usr")].ok and not host.ok()


def test_a_serving_gate_without_a_twin_is_checked(stub_roles):
    runner = ScriptedRunner({"sudo -l -U as-usrx": (0, "")})
    reports = twin_ready(host_with(runner), serving(twins=()))
    assert [r.account for r in reports] == ["(serve)"]
    assert render_readiness(reports).splitlines()[-1] == "ready: 0 of 1 twin(s)"


CHECKOUT = "/opt/adminSys"
CGITSYNC = f"{CHECKOUT}/.pixi/envs/cgs/bin/cgitsync"
GENKEY_PYTHON = f"{CHECKOUT}/sshKeyGen/.pixi/envs/default/bin/python"


def environments(monkeypatch, rules=None, sshkeygen=True):
    """The host report of a serving GATE installed at CHECKOUT, and its runner."""
    monkeypatch.setenv("ADMINSYS_ROOT", CHECKOUT)
    runner = ScriptedRunner({**ok_rules(), **(rules or {})})
    host = host_with(runner)
    if sshkeygen:
        host.fs.put(f"{CHECKOUT}/sshKeyGen/pixi.toml")
    return twin_ready(host, serving(twins=()))[0], runner


def test_both_environments_are_probed_as_orx_and_nothing_is_run(stub_roles, monkeypatch):
    report, runner = environments(monkeypatch)
    assert report.ok()
    assert f"runuser -u as-orx -- bash -c 'test -x {CGITSYNC}'" in runner.queries
    assert f"runuser -u as-orx -- {GENKEY_PYTHON} -I -B -c 'import sshKeyGen'" in runner.queries
    assert runner.calls == []


@pytest.mark.parametrize(
    ("rules", "name", "line"),
    [
        (
            {f"test -x {CGITSYNC}": 1},
            "cgs-env",
            f"  ORX  FAIL  cgs-env  as-orx cannot run {CGITSYNC}: "
            f"as root, cd {CHECKOUT} && pixi install -e cgs",
        ),
        (
            {"import sshKeyGen": 1},
            "genkey-env",
            f"  ORX  FAIL  genkey-env  as-orx cannot import sshKeyGen with {GENKEY_PYTHON}: "
            f"as root, cd {CHECKOUT}/sshKeyGen && pixi install",
        ),
    ],
)
def test_a_missing_environment_names_its_command(stub_roles, monkeypatch, rules, name, line):
    report, _ = environments(monkeypatch, rules)
    assert [c.name for c in report.checks if not c.ok] == [name]
    assert line in render_readiness([report]).splitlines()


def test_an_absent_sshkeygen_says_how_to_get_it(stub_roles, monkeypatch):
    report, _ = environments(monkeypatch, sshkeygen=False)
    assert (
        f"  ORX  FAIL  genkey-env  {CHECKOUT}/sshKeyGen is absent: install with "
        f".config/asys.cgs, then as root, cd {CHECKOUT}/sshKeyGen && pixi install"
    ) in render_readiness([report]).splitlines()


def test_tw_keys_runs_the_python_that_is_checked():
    script = (Path(__file__).parents[1] / "share" / "tw" / "tw-keys").read_text()
    assert f'"@ADMINSYS_ROOT@/{tw_connect.GENKEY_PYTHON}" -I -m sshKeyGen' in script


def test_an_asked_account_gets_no_host_report(stub_roles):
    reports = twin_ready(host_with(ScriptedRunner(ok_rules())), SERVING, [A])
    assert [r.account for r in reports] == [A]


def test_no_serve_no_host_report():
    (report,) = twin_ready(host_with(ScriptedRunner(ok_rules())), GATE)
    assert "gate-usr" not in [c.name for c in report.checks]
    assert twin_ready(host_with(ScriptedRunner({})), Gate(name="g")) == []


def loaded_roles(monkeypatch, gate, dirty=""):
    """The options plan-empty gives each role, and its verdict; the role `dirty` has a change."""
    seen = {}

    class Dirty(StubResource):
        def plan(self, host):
            return [Change("+", "x", "cmd")]

    class DirtyRole(StubRole):
        def resources(self, host):
            return [Dirty("d")]

    def load(name, **options):
        seen[name] = options
        return DirtyRole() if name == dirty else StubRole()

    monkeypatch.setattr("adminsys.roles.role.load_role", load)
    reports = twin_ready(host_with(ScriptedRunner(ok_rules())), gate)
    return seen, by_name(reports[0])[("ORX", "plan-empty")].ok


KEYS = (("alice", ("ssh-ed25519 AAAA a",)),)


def test_plan_empty_plans_the_serving_roles(monkeypatch):
    seen, ok = loaded_roles(monkeypatch, serving(keys=KEYS))
    assert ok and list(seen) == ["twin-host", "tw-connect", "host-entry"]
    assert seen["twin-host"]["serve"] is True
    assert seen["tw-connect"] == {"twins": (TWIN,), "serve": SERVING.serve}
    assert seen["host-entry"] == {"serve": True, "profiles": PROFILES, "keys": KEYS}


def test_plan_empty_plans_host_entry_for_keys_alone(monkeypatch):
    seen, _ = loaded_roles(monkeypatch, serving(serve=None, keys=KEYS))
    assert "serve" not in seen["twin-host"] and seen["host-entry"]["serve"] is False


def test_plan_empty_without_serve_or_keys(monkeypatch):
    seen, _ = loaded_roles(monkeypatch, GATE)
    assert list(seen) == ["twin-host", "tw-connect"] and "serve" not in seen["twin-host"]


@pytest.mark.parametrize("role", ["twin-host", "tw-connect", "host-entry"])
def test_a_change_of_any_role_fails_plan_empty(monkeypatch, role):
    assert not loaded_roles(monkeypatch, serving(), dirty=role)[1]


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
