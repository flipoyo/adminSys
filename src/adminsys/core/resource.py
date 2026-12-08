"""A Resource: one thing a machine should have, checked, planned and applied."""

from __future__ import annotations

import dataclasses
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import ClassVar

from adminsys.core.change import Change
from adminsys.core.types import HostProtocol


@dataclass(frozen=True)
class ResourceState:
    present: bool  # the thing exists as wanted
    current: Mapping[str, str] = field(default_factory=dict)  # what was read, for the plan label


class Resource(ABC):
    """check and plan use host.runner.query and host.fs only, never host.runner.run."""

    kind: ClassVar[str]

    @abstractmethod
    def check(self, host: HostProtocol) -> ResourceState:
        """Read the machine, change nothing."""

    @abstractmethod
    def plan(self, host: HostProtocol) -> list[Change]:
        """Never empty: one "=" Change if satisfied."""

    def apply(self, host: HostProtocol) -> list[Change]:
        """Run every Change of plan() that runs; return those run. Idempotent."""
        done: list[Change] = []
        for change in self.plan(host):
            if change.runs():
                host.runner.run(change.command)
                done.append(change)
        return done

    def describe(self) -> str:
        """ "<kind> <first field>", e.g. "package fail2ban"."""
        if dataclasses.is_dataclass(self):
            fields = dataclasses.fields(self)
            if fields:
                return f"{self.kind} {getattr(self, fields[0].name)}"
        return self.kind
