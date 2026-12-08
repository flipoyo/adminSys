"""One line of a plan."""

from __future__ import annotations

from dataclasses import dataclass

from adminsys.core.types import ChangeKind


@dataclass(frozen=True)
class Change:
    kind: ChangeKind  # "+" to add, "~" to change, "=" already as wanted
    label: str  # "package fail2ban", "directory /dat", "sshd PasswordAuthentication no"
    command: str  # the EXACT shell command apply runs; "" when kind == "="
    detail: str = ""  # optional second column of the plan, "" if none

    def runs(self) -> bool:
        """True iff apply has a command to run."""
        return self.kind != "="
