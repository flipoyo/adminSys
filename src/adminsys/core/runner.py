"""Run commands on this machine (local only, never ssh)."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from typing import TextIO

from adminsys.core.errors import CommandFailed


@dataclass(frozen=True)
class RunResult:
    command: str
    returncode: int
    stdout: str
    stderr: str

    def ok(self) -> bool:
        return self.returncode == 0


class Runner:
    """Local command runner. run() changes the machine, query() only reads it."""

    def __init__(self, log: TextIO | None = None, shell: str = "/bin/bash") -> None:
        self.log = log
        self.shell = shell

    def _exec(self, command: str, input: str | None) -> RunResult:
        try:
            proc = subprocess.run(
                [self.shell, "-c", command],
                input=input,
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            return RunResult(command, 127, "", str(exc))
        return RunResult(command, proc.returncode, proc.stdout, proc.stderr)

    def run(self, command: str, *, check: bool = True, input: str | None = None) -> RunResult:
        """Run a command that changes the machine; log "$ <command>" before it runs."""
        if self.log is not None:
            self.log.write(f"$ {command}\n")
            self.log.flush()
        result = self._exec(command, input)
        if check and not result.ok():
            raise CommandFailed(command, result.returncode, result.stderr)
        return result

    def query(self, command: str) -> RunResult:
        """Run a read-only command; never raises, never logged as a change."""
        return self._exec(command, None)

    def is_root(self) -> bool:
        return os.geteuid() == 0
