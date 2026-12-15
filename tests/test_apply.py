"""Apply: root requirement, displayed changes only, stop at first failure, idempotence."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from adminsys.core.change import Change
from adminsys.core.errors import NotRootError, SafetyRefusal
from adminsys.core.resource import Resource, ResourceState
from adminsys.engine.apply import ApplyResult, apply_plan, require_root
from adminsys.engine.plan import build_plan
from adminsys.roles.role import Role
from fakes import FakeRunner, make_host


@dataclass(frozen=True)
class Thing(Resource):
    """Absent until "make <name>" ran; the query "has <name>" tells."""

    name: str
    kind = "thing"

    def check(self, host):
        return ResourceState(present=host.runner.query(f"has {self.name}").returncode == 0)

    def plan(self, host):
        if self.check(host).present:
            return [Change("=", f"thing {self.name}", "")]
        return [Change("+", f"thing {self.name}", f"make {self.name}")]


@dataclass(frozen=True)
class Pair(Resource):
    name: str
    kind = "pair"

    def check(self, host):
        return ResourceState(present=False)

    def plan(self, host):
        return [
            Change("+", f"pair {self.name} a", f"pre {self.name}"),
            Change("~", f"pair {self.name} b", f"post {self.name}"),
        ]


@dataclass(frozen=True)
class Refuser(Resource):
    kind = "refuser"
    name: str = "x"

    def check(self, host):
        return ResourceState(present=False)

    def plan(self, host):
        raise SafetyRefusal("no")


class FixedRole(Role):
    name = "fixed"
    description = "fixed"

    def __init__(self, things):
        self._things = things

    def resources(self, host):
        return list(self._things)


def host_of(root=True):
    host = make_host(root=root)
    host.runner = FakeRunner(root=root, default_query_returncode=1)
    for n in "abc":
        host.runner.mark_applied(f"make {n}", f"has {n}")
    return host


def plan_of(host, things):
    return build_plan(host, [FixedRole(things)])


def test_require_root_refuses():
    with pytest.raises(NotRootError):
        require_root(host_of(root=False))


def test_apply_refuses_without_root_and_runs_nothing():
    host = host_of(root=False)
    with pytest.raises(NotRootError):
        apply_plan(plan_of(host, [Thing("a")]))
    assert host.runner.calls == []


def test_apply_runs_the_displayed_changes_in_order():
    host = host_of()
    plan = plan_of(host, [Thing("a"), Thing("b"), Thing("c")])
    result = apply_plan(plan)
    assert host.runner.calls == ["make a", "make b", "make c"]
    assert list(result.applied) == plan.changes()
    assert result.failed is None and result.error == ""


def test_apply_never_replans():
    host = host_of()
    plan = plan_of(host, [Thing("a"), Thing("b")])
    queries_after_plan = list(host.runner.queries)
    host.runner.set_state("has a", 0)  # the machine moved since the plan was shown
    apply_plan(plan)
    assert host.runner.calls == ["make a", "make b"]  # still what was displayed
    assert host.runner.queries == queries_after_plan


def test_apply_skips_satisfied_resources():
    host = host_of()
    host.runner.set_state("has a", 0)
    result = apply_plan(plan_of(host, [Thing("a"), Thing("b")]))
    assert host.runner.calls == ["make b"]
    assert len(result.applied) == 1


def test_apply_stops_at_first_failure_and_failed_is_the_change():
    host = host_of()
    host.runner.set_state("make b", 1)
    plan = plan_of(host, [Thing("a"), Thing("b"), Thing("c")])
    result = apply_plan(plan)
    assert host.runner.calls == ["make a", "make b"]
    assert [c.label for c in result.applied] == ["thing a"]
    assert result.failed is plan.changes()[1]
    assert result.error


def test_failure_in_second_command_keeps_the_first_as_applied():
    host = host_of()
    host.runner.set_state("post x", 1)
    plan = plan_of(host, [Pair("x")])
    result = apply_plan(plan)
    assert [c.command for c in result.applied] == ["pre x"]
    assert result.failed.command == "post x"


def test_apply_refuses_a_plan_with_a_refusal_and_runs_nothing():
    host = host_of()
    plan = plan_of(host, [Thing("a"), Refuser()])
    with pytest.raises(SafetyRefusal):
        apply_plan(plan)
    assert host.runner.calls == []


def test_idempotence_second_apply_changes_nothing():
    host = host_of()
    things = [Thing("a"), Thing("b"), Thing("c")]
    first = apply_plan(plan_of(host, things))
    assert len(first.applied) == 3
    second_plan = plan_of(host, things)
    totals = second_plan.totals()
    assert (totals.add, totals.change, totals.unchanged) == (0, 0, 3)
    before = list(host.runner.calls)
    assert apply_plan(second_plan) == ApplyResult(())
    assert host.runner.calls == before
