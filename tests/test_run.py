from __future__ import annotations

import pytest

from adminsys.core.errors import SafetyRefusal
from adminsys.resources.run import Run


def test_plan_is_always_one_change(fake_host):
    changes = Run("demo", "echo hi").plan(fake_host)
    assert len(changes) == 1
    assert (changes[0].kind, changes[0].label, changes[0].command) == ("~", "run demo", "echo hi")
    assert changes[0].runs()


def test_check_is_never_present(fake_host):
    assert Run("demo", "echo hi").check(fake_host).present is False


def test_missing_required_path_refuses_and_names_it(fake_host):
    with pytest.raises(SafetyRefusal, match="/opt/x/.git"):
        Run("demo", "echo hi", requires=("/opt/x/.git",)).plan(fake_host)


def test_present_required_path_plans(fake_host):
    fake_host.fs.put("/opt/x/.git/HEAD", "ref")
    assert Run("demo", "echo hi", requires=("/opt/x/.git",)).plan(fake_host)[0].kind == "~"


def test_apply_runs_the_command(fake_host):
    Run("demo", "echo hi").apply(fake_host)
    assert fake_host.runner.calls == ["echo hi"]


def test_describe_and_equality():
    assert Run("demo", "x").describe() == "run demo"
    assert Run("demo", "x") == Run("demo", "x")
