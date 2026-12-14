"""The plan: what every resource of a host would change, and how it is shown."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from adminsys.core.change import Change
from adminsys.core.errors import SafetyRefusal
from adminsys.core.resource import Resource
from adminsys.core.types import HostProtocol
from adminsys.roles.role import Role


@dataclass(frozen=True)
class PlanEntry:
    resource: Resource
    changes: tuple[Change, ...]  # () when the resource refused
    refusal: str = ""  # the SafetyRefusal message, "" when none


@dataclass(frozen=True)
class Totals:
    add: int
    change: int
    unchanged: int


@dataclass(frozen=True)
class Plan:
    host: HostProtocol
    role_names: tuple[str, ...]
    entries: tuple[PlanEntry, ...]

    def totals(self) -> Totals:
        kinds = [c.kind for e in self.entries for c in e.changes]
        return Totals(kinds.count("+"), kinds.count("~"), kinds.count("="))

    def changes(self) -> list[Change]:
        return [c for e in self.entries for c in e.changes if c.runs()]

    def refusals(self) -> list[PlanEntry]:
        return [e for e in self.entries if e.refusal]


def build_plan(host: HostProtocol, roles: Sequence[Role]) -> Plan:
    """Level resources first (when the host has a level), then each role in order.

    A resource listed twice (equal frozen dataclasses) is planned once. A SafetyRefusal
    raised by a resource's plan becomes that entry's refusal; the others are still planned.
    """
    resources: list[Resource] = []
    if host.level is not None:
        resources.extend(host.level.resources(host.os))
    for role in roles:
        resources.extend(role.resources(host))
    seen: list[Resource] = []
    entries: list[PlanEntry] = []
    for resource in resources:
        if resource in seen:
            continue
        seen.append(resource)
        try:
            entries.append(PlanEntry(resource, tuple(resource.plan(host))))
        except SafetyRefusal as exc:
            entries.append(PlanEntry(resource, (), str(exc) or "refused"))
    return Plan(host, tuple(r.name for r in roles), tuple(entries))


def render_plan(plan: Plan) -> str:
    """The display of the ticket: header, one line per change, totals."""
    host = plan.host
    family = host.os.family
    pretty = getattr(host, "pretty_name", "")
    where = f"{family}, {pretty}" if pretty else family
    header = f"host {host.name} ({where})"
    if host.level is not None:
        header += f" \N{EM DASH} level {host.level.name}"
    lines = [header]
    rows: list[tuple[str, str]] = []
    for entry in plan.entries:
        if entry.refusal:
            rows.append((f"! {entry.resource.describe()}", f"refused: {entry.refusal}"))
        for c in entry.changes:
            right = c.command
            if c.detail:
                right = f"{right}  # {c.detail}" if right else f"# {c.detail}"
            rows.append((f"{c.kind} {c.label}", right))
    width = max((len(left) for left, _ in rows), default=0)
    for left, right in rows:
        lines.append(f"  {left:<{width}}  {right}".rstrip())
    t = plan.totals()
    footer = f"{t.add} to add, {t.change} to change, {t.unchanged} unchanged"
    refused = len(plan.refusals())
    if refused:
        footer += f", {refused} refused"
    lines.append(footer)
    return "\n".join(lines)
