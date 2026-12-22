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
# Real Gate, Profiles, roles and resources on the fakes; patched only: load_gate (it reads a
# file), detect_host (a fake OS family), the confirmation prompt, and twin_ready where a fully
# ready twin cannot be built on the fakes.

from adminsys.gate.schema import Gate, Profiles, Twin  # noqa: E402
from fakes import make_host  # noqa: E402

TWIN = Twin(cgs="demo.cgs", account="ht-demo-1", area="/var/twin/ht-demo-1")
PROFILES = Profiles.from_declared(("alice",), ("bob",), ("carol",))


def _gate(roles=("base", "twin-host")):
    return Gate(name="g", orx=PROFILES.orx, roles=roles, twins=(TWIN,), profiles=PROFILES)


def _host(runner):
    host = make_host()
    host.runner = runner
    return host


@pytest.fixture
def verbs(monkeypatch):
    runner = FakeRunner(default_query_returncode=1)  # nothing exists yet: everything to add
    monkeypatch.setattr(cli, "RUNNER_FACTORY", lambda: runner)
    host = _host(runner)
    state = SimpleNamespace(runner=runner, gate=_gate(), host=host)
    monkeypatch.setattr("adminsys.gate.load.load_gate", lambda path: state.gate)
    monkeypatch.setattr("adminsys.host.detect_host", lambda fs, runner: host)
    return state


def test_help_lists_the_new_verbs(capsys):
    assert cli.main(["--help"]) == 0
    out = capsys.readouterr().out
    for word in ("users", "system", "rebuild", "twin-ready"):
        assert word in out


def test_users_plans_and_applies_the_twin_host_role_only(verbs, capsys):
    assert cli.main(["users", "g.toml", "--yes"]) == 0
    out = capsys.readouterr().out
    assert "as-orx" in out and "ht-demo-1" in out and "alice" in out
    assert "fake-svc-enable" not in out  # the role base is not selected
    assert any("ht-demo-1" in c for c in verbs.runner.calls)
    assert "applied" in out


def test_users_without_yes_and_no_terminal_refuses(verbs, monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert cli.main(["users", "g.toml"]) == 3
    assert verbs.runner.calls == []
    assert "ht-demo-1" in capsys.readouterr().out  # the plan was printed first


def test_users_asks_and_applies_on_y(verbs, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    assert cli.main(["users", "g.toml"]) == 0
    assert verbs.runner.calls


def test_users_declined_runs_nothing(verbs, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    assert cli.main(["users", "g.toml"]) == 3
    assert verbs.runner.calls == []


def test_a_plan_with_a_refusal_is_never_applied(verbs, capsys):
    # no checkout at /opt/adminSys on the fake host: Run refuses, and nothing runs
    assert cli.main(["rebuild", "host", "--ref", "main", "--yes"]) == 3
    assert verbs.runner.calls == []
    assert "refused" in capsys.readouterr().out


def test_system_selects_only_the_system_roles(verbs, capsys):
    verbs.gate = _gate(("base", "twin-host"))
    assert cli.main(["system", "g.toml", "--yes"]) == 0
    out = capsys.readouterr().out
    assert "fake-svc-enable" in out and "ht-demo-1" not in out


def test_system_without_any_system_role_is_usage(verbs):
    verbs.gate = _gate(("twin-host",))
    assert cli.main(["system", "g.toml", "--yes"]) == 2
    assert verbs.runner.calls == []


def test_rebuild_host_needs_no_gate_and_runs_its_three_steps(verbs):
    verbs.host.fs.put("/srv/as/.git/HEAD", "ref")
    assert cli.main(["rebuild", "host", "--ref", "main", "--dir", "/srv/as", "--yes"]) == 0
    assert verbs.runner.calls == [
        "git -C /srv/as fetch --quiet && git -C /srv/as checkout --detach main",
        "cd /srv/as && pixi install -e py",
        "chown -R root:root /srv/as && chmod -R go-w /srv/as",
    ]


def test_rebuild_host_requires_ref():
    assert cli.main(["rebuild", "host"]) == 2


def test_rebuild_twin_finds_the_twin(verbs):
    verbs.host.fs.put("/usr/local/lib/tw/tw-serve", "x")
    assert cli.main(["rebuild", "twin", "ht-demo-1", "g.toml", "--dev", "x1", "--yes"]) == 0
    assert verbs.runner.calls == [
        "sudo -u ht-demo-1 -g devx-ht-demo-1 -H /usr/local/lib/tw/tw-serve ht-demo-1 demo-1 dev x1"
    ]


def test_rebuild_twin_unknown_account_is_usage(verbs, capsys):
    assert cli.main(["rebuild", "twin", "nobody", "g.toml", "--yes"]) == 2
    assert "nobody" in capsys.readouterr().err


def test_rebuild_bad_ref_is_usage(verbs):
    assert cli.main(["rebuild", "host", "--ref", "a;b", "--yes"]) == 2


def test_rebuild_needs_a_target():
    assert cli.main(["rebuild"]) == 2


def test_plan_gives_the_options_to_twin_host_and_tw_connect(verbs, capsys):
    verbs.gate = _gate(("twin-host", "tw-connect"))
    assert cli.main(["plan", "g.toml"]) == 0
    out = capsys.readouterr().out
    assert "alice" in out and "/etc/sudoers.d/tw-connect" in out
    assert verbs.runner.calls == []


def test_tw_connect_needs_a_gate():
    assert cli.main(["plan", "--role", "tw-connect"]) == 2


def test_apply_still_runs_every_role(verbs, capsys):
    assert cli.main(["apply", "g.toml", "--yes"]) == 0
    out = capsys.readouterr().out
    assert "fake-svc-enable" in out and "ht-demo-1" in out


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


def test_twin_ready_account_and_deep(verbs, monkeypatch):
    seen = _ready_patch(monkeypatch, True)
    assert cli.main(["twin-ready", "g.toml", "ht-demo-1", "--deep"]) == 0
    assert seen == {"accounts": ("ht-demo-1",), "deep": True}


def test_twin_ready_exit_4_on_the_real_checks_of_an_empty_host(verbs, capsys):
    assert cli.main(["twin-ready", "g.toml"]) == 4
    out = capsys.readouterr().out
    assert "FAIL" in out and out.strip().endswith("ready: 0 of 1 twin(s)")
    assert verbs.runner.calls == []


def test_twin_ready_not_root_is_3(verbs):
    verbs.runner.root = False
    assert cli.main(["twin-ready", "g.toml"]) == 3
