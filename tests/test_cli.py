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
