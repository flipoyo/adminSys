"""The errors of adminsys; the command line maps each to an exit code."""

from __future__ import annotations


class AdminSysError(Exception):
    """Base of every error adminsys raises on purpose."""


class NotRootError(AdminSysError):
    """A command that changes the machine was asked without root rights."""


class SafetyRefusal(AdminSysError):
    """The change would be unsafe, e.g. ssh-harden would lock an account out."""


class CommandFailed(AdminSysError):
    """Runner.run with check=True ran a command that returned non-zero."""

    command: str
    returncode: int
    stderr: str

    def __init__(self, command: str, returncode: int, stderr: str = "") -> None:
        self.command = command
        self.returncode = returncode
        self.stderr = stderr
        super().__init__(f"command failed ({returncode}): {command}")


class GateError(AdminSysError):
    """Invalid gate TOML (raised by gate/)."""


class UnsupportedFamily(AdminSysError):
    """The OS family is not one adminsys knows."""
