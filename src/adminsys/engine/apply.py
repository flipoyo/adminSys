"""Apply a plan: the displayed changes, in order, stopping at the first failure."""

from __future__ import annotations

from dataclasses import dataclass

from adminsys.core.change import Change
from adminsys.core.errors import CommandFailed, NotRootError, SafetyRefusal
from adminsys.core.types import HostProtocol
from adminsys.engine.plan import Plan


@dataclass(frozen=True)
class ApplyResult:
    applied: tuple[Change, ...]
    failed: Change | None = None
    error: str = ""


def require_root(host: HostProtocol) -> None:
    if not host.runner.is_root():
        raise NotRootError("apply changes the machine and needs root")


def apply_plan(plan: Plan) -> ApplyResult:
    """Run exactly the Changes of plan.changes(), in order; the plan is never recomputed.

    The Runner logs each command before it runs it. Nothing runs when the plan holds a
    refusal. Stops at the first failed command.
    """
    host = plan.host
    require_root(host)
    refused = plan.refusals()
    if refused:
        names = ", ".join(e.resource.describe() for e in refused)
        raise SafetyRefusal(f"the plan holds a refusal ({names}): nothing was run")
    applied: list[Change] = []
    for change in plan.changes():
        try:
            host.runner.run(change.command)
        except CommandFailed as exc:
            message = exc.stderr.strip() or str(exc)
            return ApplyResult(tuple(applied), change, message)
        applied.append(change)
    return ApplyResult(tuple(applied))
