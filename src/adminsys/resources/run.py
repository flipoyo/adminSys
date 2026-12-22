"""Run resource: one shell command that always runs, after its required paths exist."""

from __future__ import annotations

from dataclasses import dataclass
from typing import ClassVar

from adminsys.core.change import Change
from adminsys.core.errors import SafetyRefusal
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.types import HostProtocol


@dataclass(frozen=True)
class Run(Resource):
    """A command with no state to read: its plan is always one "~" Change.

    A path of `requires` that does not exist makes the plan refuse, naming it.
    """

    kind: ClassVar[str] = "run"

    label: str
    command: str
    requires: tuple[str, ...] = ()

    def describe(self) -> str:
        return f"run {self.label}"

    def check(self, host: HostProtocol) -> ResourceState:
        return ResourceState(present=False, current={})

    def plan(self, host: HostProtocol) -> list[Change]:
        for path in self.requires:
            if not host.fs.exists(path):
                raise SafetyRefusal(f"{self.describe()}: {path} does not exist")
        return [Change("~", self.describe(), self.command)]
