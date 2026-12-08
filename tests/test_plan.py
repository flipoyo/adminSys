"""Plan: totals, ordering, de-duplication, refusals, display."""

from __future__ import annotations

from dataclasses import dataclass

from adminsys.core.change import Change
from adminsys.core.errors import SafetyRefusal
from adminsys.core.resource import Resource, ResourceState
from adminsys.engine.plan import Plan, PlanEntry, Totals, build_plan, render_plan
from adminsys.roles.role import Role
from fakes import make_host


@dataclass(frozen=True)
class Thing(Resource):
    name: str
    state: str = "+"  # the kind of Change its plan returns
    detail: str = ""
    kind = "thing"

    def check(self, host):
        return ResourceState(present=self.state == "=")

    def plan(self, host):
        cmd = "" if self.state == "=" else f"make {self.name}"
        return [Change(self.state, f"thing {self.name}", cmd, self.detail)]


@dataclass(frozen=True)
class Refuser(Resource):
    name: str
    kind = "refuser"

    def check(self, host):
        return ResourceState(present=False)

    def plan(self, host):
        raise SafetyRefusal("would lock out root")


class FixedRole(Role):
    description = "fixed"

    def __init__(self, name, things):
        self.name = name
        self._things = things

    def resources(self, host):
        return list(self._things)


class FakeLevel:
    name = "ORX"

    def resources(self, os):
        return [Thing("level-dir", "~")]


def host_of(level=None, pretty="AlmaLinux 10"):
    host = make_host(level=level)
    host.name = "htb1"
    host.pretty_name = pretty
    host.os.family = "rhel"
    return host


def test_totals_count_each_kind():
    role = FixedRole("r", [Thing("a", "+"), Thing("b", "~"), Thing("c", "="), Thing("d", "=")])
    plan = build_plan(host_of(), [role])
    assert plan.totals() == Totals(add=1, change=1, unchanged=2)
    assert [c.label for c in plan.changes()] == ["thing a", "thing b"]
    assert plan.role_names == ("r",)
    assert plan.refusals() == []


def test_level_resources_come_first():
    plan = build_plan(host_of(FakeLevel()), [FixedRole("r", [Thing("a")])])
    assert [e.resource.name for e in plan.entries] == ["level-dir", "a"]


def test_no_level_no_level_resources():
    plan = build_plan(host_of(), [FixedRole("r", [Thing("a")])])
    assert [e.resource.name for e in plan.entries] == ["a"]


def test_duplicate_resource_planned_once_across_roles():
    r1 = FixedRole("r1", [Thing("a"), Thing("b")])
    r2 = FixedRole("r2", [Thing("a"), Thing("c")])
    plan = build_plan(host_of(), [r1, r2])
    assert [e.resource.name for e in plan.entries] == ["a", "b", "c"]
    assert plan.role_names == ("r1", "r2")


def test_same_name_different_state_are_distinct():
    plan = build_plan(host_of(), [FixedRole("r", [Thing("a", "+"), Thing("a", "=")])])
    assert len(plan.entries) == 2


def test_refusal_does_not_stop_the_plan():
    role = FixedRole("r", [Thing("a"), Refuser("x"), Thing("b")])
    plan = build_plan(host_of(), [role])
    assert [e.resource.name for e in plan.entries] == ["a", "x", "b"]
    refusals = plan.refusals()
    assert len(refusals) == 1
    assert refusals[0].changes == ()
    assert refusals[0].refusal == "would lock out root"
    assert plan.totals() == Totals(add=2, change=0, unchanged=0)


def test_render_shape():
    role = FixedRole("r", [Thing("fail2ban", "+"), Thing("sshd", "="), Thing("dat", "~")])
    lines = render_plan(build_plan(host_of(FakeLevel()), [role])).splitlines()
    assert lines[0] == "host htb1 (rhel, AlmaLinux 10) — level ORX"
    assert any(ln.strip().startswith("+ thing fail2ban") and "make fail2ban" in ln for ln in lines)
    assert any(ln.strip() == "= thing sshd" for ln in lines)
    assert lines[-1] == "1 to add, 2 to change, 1 unchanged"


def test_render_columns_align():
    role = FixedRole("r", [Thing("a"), Thing("longer-name")])
    lines = render_plan(build_plan(host_of(), [role])).splitlines()
    assert lines[1].index("make a") == lines[2].index("make longer-name")


def test_render_without_level_or_pretty_name():
    text = render_plan(build_plan(host_of(pretty=""), [FixedRole("r", [])]))
    assert text.splitlines()[0] == "host htb1 (rhel) — level none"
    assert text.splitlines()[-1] == "0 to add, 0 to change, 0 unchanged"


def test_render_detail_is_a_shell_comment():
    role = FixedRole("r", [Thing("x", "+", "why")])
    text = render_plan(build_plan(host_of(), [role]))
    assert "make x  # why" in text
    assert "make x  why" not in text


def test_render_refusal_line_and_footer():
    role = FixedRole("r", [Thing("a"), Refuser("x")])
    lines = render_plan(build_plan(host_of(), [role])).splitlines()
    assert any(
        ln.strip().startswith("! refuser x") and "refused: would lock out root" in ln
        for ln in lines
    )
    assert lines[-1] == "1 to add, 0 to change, 0 unchanged, 1 refused"


def test_plan_does_not_run_anything():
    host = host_of()
    build_plan(host, [FixedRole("r", [Thing("a")])])
    assert host.runner.calls == []


def test_plan_entry_and_plan_are_frozen_values():
    e = PlanEntry(Thing("a"), ())
    assert e.refusal == ""
    assert Plan(host_of(), (), (e,)).entries == (e,)
