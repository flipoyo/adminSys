from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

import adminsys
from adminsys import cli
from fakes import FakeRunner


def test_help_and_version(capsys):
    assert cli.main(["--help"]) == 0
    out = capsys.readouterr().out
    for word in ("detect", "plan", "apply"):
        assert word in out
    assert cli.main(["-h"]) == 0
    assert cli.main(["--version"]) == 0
    assert adminsys.__version__ in capsys.readouterr().out


def test_usage_errors(capsys):
    assert cli.main([]) == 2
    assert cli.main(["bogus"]) == 2
    assert cli.main(["plan"]) == 2  # neither gate nor role
    assert "GATE.toml" in capsys.readouterr().err


def test_gate_roles_need_a_gate():
    assert cli.main(["plan", "--role", "gate"]) == 2
    assert cli.main(["plan", "--role", "twin-host"]) == 2


@pytest.mark.parametrize(
    ("exc", "code"),
    [
        (ValueError("bad argument"), 1),
        (OSError("cannot read"), 1),
        (cli.NotRootError("need root"), 3),
        (cli.SafetyRefusal("locked out"), 3),
        (cli.UsageError("usage"), 2),
    ],
)
def test_main_maps_errors(monkeypatch, capsys, exc, code):
    def boom(args):
        raise exc

    monkeypatch.setattr(cli, "cmd_plan", boom)
    assert cli.main(["plan", "--role", "x"]) == code
    err = capsys.readouterr().err
    assert str(exc) in err and "Traceback" not in err


def test_runner_factory_is_a_replaceable_hook(monkeypatch):
    assert cli.RUNNER_FACTORY is cli.Runner
    monkeypatch.setattr(cli, "RUNNER_FACTORY", FakeRunner)
    assert isinstance(cli.RUNNER_FACTORY(), FakeRunner)


def test_refusals_helper():
    assert cli._refusals(SimpleNamespace()) == []
    assert cli._refusals(SimpleNamespace(refusals=lambda: [])) == []
    assert cli._refusals(SimpleNamespace(refusals=lambda: ["x"])) == ["x"]


def test_plan_exits_3_when_the_plan_refuses(monkeypatch, capsys):
    pytest.importorskip("adminsys.engine.plan")
    plan = SimpleNamespace(refusals=lambda: ["entry"])
    monkeypatch.setattr(cli, "_build_plan", lambda args: plan)
    monkeypatch.setattr("adminsys.engine.plan.render_plan", lambda p: "PLAN")
    assert cli.main(["plan", "--role", "x"]) == 3
    assert capsys.readouterr().out.strip() == "PLAN"


def test_apply_without_terminal_refuses(monkeypatch):
    pytest.importorskip("adminsys.engine.apply")
    plan = SimpleNamespace(refusals=lambda: [])
    monkeypatch.setattr(cli, "_build_plan", lambda args: plan)
    monkeypatch.setattr("adminsys.engine.plan.render_plan", lambda p: "PLAN")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert cli.main(["apply", "--role", "x"]) == 3


# -- the four verbs and twin-ready (AccessProfiles, lane CV) ---------------------------------

from types import SimpleNamespace as NS  # noqa: E402

from adminsys.core.change import Change  # noqa: E402
from adminsys.core.resource import Resource, ResourceState  # noqa: E402
from adminsys.gate.schema import Twin  # noqa: E402
from adminsys.roles.role import Role  # noqa: E402
from fakes import make_host  # noqa: E402

TWIN = Twin(cgs="demo.cgs", account="ht-demo-1", area="/var/twin/ht-demo-1")


class _Changing(Resource):
    kind = "stub"

    def __init__(self, label="thing"):
        self.label = label

    def describe(self):
        return f"stub {self.label}"

    def check(self, host):
        return ResourceState(False)

    def plan(self, host):
        return [Change("+", self.describe(), f"make {self.label}")]


class _Refusing(_Changing):
    def plan(self, host):
        from adminsys.core.errors import SafetyRefusal

        raise SafetyRefusal("no")


class _StubRole(Role):
    name = "stub"
    description = "stub"
    resource_class = _Changing

    def __init__(self, **options):
        self.options = options

    def resources(self, host):
        return [self.resource_class()]


@pytest.fixture
def verbs(monkeypatch):
    """A fake host and runner, a recording stub for load_role, a stub gate."""
    runner = FakeRunner()
    monkeypatch.setattr(cli, "RUNNER_FACTORY", lambda: runner)
    gate = NS(
        name="g",
        twins=(TWIN,),
        profiles=NS(tag="profiles"),
        orx=("alice",),
        roles=("base", "twin-host", "ssh-harden"),
    )
    monkeypatch.setattr("adminsys.gate.load.load_gate", lambda path: gate)
    loaded: list[tuple[str, dict]] = []

    def fake_load(name, **options):
        role = _StubRole(**options)
        loaded.append((name, options))
        return role

    monkeypatch.setattr("adminsys.roles.role.load_role", fake_load)
    monkeypatch.setattr("adminsys.host.detect_host", lambda fs, runner: _host(runner))
    return NS(runner=runner, gate=gate, loaded=loaded)


def _host(runner):
    host = make_host()
    host.runner = runner
    return host


def test_help_lists_the_new_verbs(capsys):
    assert cli.main(["--help"]) == 0
    out = capsys.readouterr().out
    for word in ("users", "system", "rebuild", "twin-ready"):
        assert word in out


def test_users_selects_twin_host_with_gate_options(verbs, capsys):
    assert cli.main(["users", "g.toml", "--yes"]) == 0
    assert verbs.loaded == [
        (
            "twin-host",
            {"twins": verbs.gate.twins, "profiles": verbs.gate.profiles, "orx": ("alice",)},
        )
    ]
    assert verbs.runner.calls == ["make thing"]
    assert "applied 1 change(s)" in capsys.readouterr().out


def test_users_without_yes_and_no_terminal_refuses(verbs, monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert cli.main(["users", "g.toml"]) == 3
    assert verbs.runner.calls == []
    assert "+ stub thing" in capsys.readouterr().out  # the plan was printed first


def test_users_asks_and_applies_on_y(verbs, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    assert cli.main(["users", "g.toml"]) == 0
    assert verbs.runner.calls == ["make thing"]


def test_users_declined_runs_nothing(verbs, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    assert cli.main(["users", "g.toml"]) == 3
    assert verbs.runner.calls == []


def test_a_plan_with_a_refusal_is_never_applied(verbs, monkeypatch):
    _StubRole.resource_class = _Refusing
    try:
        assert cli.main(["users", "g.toml", "--yes"]) == 3
    finally:
        _StubRole.resource_class = _Changing
    assert verbs.runner.calls == []


def test_system_selects_only_the_system_roles_in_order(verbs):
    assert cli.main(["system", "g.toml", "--yes"]) == 0
    assert [n for n, _ in verbs.loaded] == ["base", "ssh-harden"]


def test_system_without_any_system_role_is_usage(verbs):
    verbs.gate.roles = ("twin-host",)
    assert cli.main(["system", "g.toml", "--yes"]) == 2
    assert verbs.loaded == []


def test_rebuild_host_needs_no_gate(verbs):
    assert cli.main(["rebuild", "host", "--ref", "main", "--dir", "/srv/as", "--yes"]) == 0
    assert verbs.loaded == [("rebuild-host", {"ref": "main", "path": "/srv/as"})]


def test_rebuild_host_requires_ref():
    assert cli.main(["rebuild", "host"]) == 2


def test_rebuild_host_default_dir(verbs):
    assert cli.main(["rebuild", "host", "--ref", "v1", "--yes"]) == 0
    assert verbs.loaded[0][1]["path"] == "/opt/adminSys"


def test_rebuild_twin_finds_the_twin(verbs):
    assert cli.main(["rebuild", "twin", "ht-demo-1", "g.toml", "--dev", "x1", "--yes"]) == 0
    assert verbs.loaded == [("rebuild-twin", {"twin": TWIN, "dev": "x1"})]


def test_rebuild_twin_unknown_account_is_usage(verbs, capsys):
    assert cli.main(["rebuild", "twin", "nobody", "g.toml", "--yes"]) == 2
    assert "nobody" in capsys.readouterr().err


def test_rebuild_bad_ref_is_usage_with_the_real_role(monkeypatch):
    monkeypatch.setattr(cli, "RUNNER_FACTORY", FakeRunner)
    assert cli.main(["rebuild", "host", "--ref", "a;b", "--yes"]) == 2


def test_rebuild_needs_a_target():
    assert cli.main(["rebuild"]) == 2


def test_plan_passes_options_to_twin_host_and_tw_connect(verbs):
    verbs.gate.roles = ("twin-host", "tw-connect")
    assert cli.main(["plan", "g.toml"]) == 0
    assert verbs.loaded[1] == ("tw-connect", {"twins": verbs.gate.twins})
    assert set(verbs.loaded[0][1]) == {"twins", "profiles", "orx"}


def test_tw_connect_needs_a_gate():
    assert cli.main(["plan", "--role", "tw-connect"]) == 2


def test_apply_still_runs_every_role(verbs):
    assert cli.main(["apply", "g.toml", "--yes"]) == 0
    assert [n for n, _ in verbs.loaded] == ["base", "twin-host", "ssh-harden"]


def _ready_patch(monkeypatch, ok):
    from adminsys import readiness

    seen = {}

    def fake(host, gate, accounts=(), deep=False):
        seen.update(accounts=tuple(accounts), deep=deep)
        return [readiness.Readiness("ht-demo-1", (readiness.Check("ORX", "x", ok, "d"),))]

    monkeypatch.setattr("adminsys.readiness.twin_ready", fake)
    return seen


def test_twin_ready_exit_0_and_report(verbs, monkeypatch, capsys):
    seen = _ready_patch(monkeypatch, True)
    assert cli.main(["twin-ready", "g.toml"]) == 0
    out = capsys.readouterr().out
    assert "twin ht-demo-1" in out and out.strip().endswith("ready: 1 of 1 twin(s)")
    assert seen == {"accounts": (), "deep": False}
    assert verbs.runner.calls == []


def test_twin_ready_exit_4_when_not_ready(verbs, monkeypatch, capsys):
    _ready_patch(monkeypatch, False)
    assert cli.main(["twin-ready", "g.toml"]) == 4
    assert "FAIL" in capsys.readouterr().out


def test_twin_ready_account_and_deep(verbs, monkeypatch):
    seen = _ready_patch(monkeypatch, True)
    assert cli.main(["twin-ready", "g.toml", "ht-demo-1", "--deep"]) == 0
    assert seen == {"accounts": ("ht-demo-1",), "deep": True}


def test_twin_ready_not_root_is_3(verbs, monkeypatch):
    verbs.runner.root = False
    from adminsys.readiness import twin_ready as real

    monkeypatch.setattr("adminsys.readiness.twin_ready", real)
    assert cli.main(["twin-ready", "g.toml"]) == 3
