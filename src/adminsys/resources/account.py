"""Unix accounts and groups: Group and User resources.

adminSys makes Unix accounts and groups only. Nothing here creates, reads or
writes a private key, a UniversalKey or a token.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from typing import ClassVar

from adminsys.core.change import Change
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.types import HostProtocol


def _q(value: object) -> str:
    return shlex.quote(str(value))


def _first_line_fields(stdout: str) -> list[str] | None:
    """Colon-separated fields of the first non-empty `getent` line, or None."""
    for line in stdout.splitlines():
        if line.strip():
            return line.strip().split(":")
    return None


def _field(fields: list[str], index: int) -> str:
    return fields[index] if len(fields) > index else ""


@dataclass(frozen=True)
class Group(Resource):
    name: str
    gid: int | None = None
    system: bool = False

    kind: ClassVar[str] = "group"

    def describe(self) -> str:
        return f"group {self.name}"

    def _read(self, host: HostProtocol) -> list[str] | None:
        res = host.runner.query(f"getent group {_q(self.name)}")
        if res.returncode != 0:
            return None
        return _first_line_fields(res.stdout) or [self.name, "x", ""]

    def check(self, host: HostProtocol) -> ResourceState:
        fields = self._read(host)
        if fields is None:
            return ResourceState(present=False)
        gid = _field(fields, 2)
        ok = self.gid is None or gid == str(self.gid)
        return ResourceState(present=ok, current={"gid": gid})

    def plan(self, host: HostProtocol) -> list[Change]:
        label = self.describe()
        fields = self._read(host)
        if fields is None:
            parts = ["groupadd"]
            if self.system:
                parts.append("--system")
            if self.gid is not None:
                parts += ["-g", _q(self.gid)]
            parts.append(_q(self.name))
            return [Change("+", label, " ".join(parts))]
        gid = _field(fields, 2)
        if self.gid is not None and gid != str(self.gid):
            cmd = f"groupmod -g {_q(self.gid)} {_q(self.name)}"
            return [Change("~", label, cmd, f"gid {gid} -> {self.gid}")]
        return [Change("=", label, "")]


@dataclass(frozen=True)
class User(Resource):
    """A Unix account. Groups are only ever added, never removed.

    `group` is the primary group, given to useradd (-g) at creation only; an existing
    account's primary group is never changed.

    On an existing account `shell` (default /bin/bash) is applied and would change the login
    shell: a role that must not touch a service account passes that account's current shell.
    """

    name: str
    groups: tuple[str, ...] = ()
    shell: str = "/bin/bash"
    home: str | None = None
    uid: int | None = None
    system: bool = False
    create_home: bool = True
    group: str | None = None

    kind: ClassVar[str] = "user"

    def describe(self) -> str:
        return f"user {self.name}"

    def _read(self, host: HostProtocol) -> list[str] | None:
        res = host.runner.query(f"getent passwd {_q(self.name)}")
        if res.returncode != 0:
            return None
        return _first_line_fields(res.stdout) or [self.name, "x", "", "", "", "", ""]

    def _missing_groups(self, host: HostProtocol) -> list[str]:
        res = host.runner.query(f"id -nG {_q(self.name)}")
        have = set(res.stdout.split()) if res.returncode == 0 else set()
        return [g for g in self.groups if g not in have]

    def _differences(self, host: HostProtocol, fields: list[str]) -> list[str]:
        """Usermod options that bring an existing user to what is wanted.

        Groups are only ever added, never removed.
        """
        opts: list[str] = []
        if self.uid is not None and _field(fields, 2) != str(self.uid):
            opts.append(f"-u {_q(self.uid)}")
        if self.home is not None and _field(fields, 5) != self.home:
            opts.append(f"-d {_q(self.home)}")
        if self.shell and _field(fields, 6) != self.shell:
            opts.append(f"-s {_q(self.shell)}")
        missing = self._missing_groups(host)
        if missing:
            opts.append(f"-a -G {_q(','.join(missing))}")
        return opts

    def check(self, host: HostProtocol) -> ResourceState:
        fields = self._read(host)
        if fields is None:
            return ResourceState(present=False)
        current = {
            "uid": _field(fields, 2),
            "home": _field(fields, 5),
            "shell": _field(fields, 6),
        }
        return ResourceState(present=not self._differences(host, fields), current=current)

    def plan(self, host: HostProtocol) -> list[Change]:
        label = self.describe()
        fields = self._read(host)
        if fields is None:
            parts = ["useradd"]
            if self.system:
                parts.append("--system")
            parts.append("-m" if self.create_home else "-M")
            if self.uid is not None:
                parts += ["-u", _q(self.uid)]
            if self.home is not None:
                parts += ["-d", _q(self.home)]
            if self.shell:
                parts += ["-s", _q(self.shell)]
            if self.group:
                parts += ["-g", _q(self.group)]
            if self.groups:
                parts += ["-G", _q(",".join(self.groups))]
            parts.append(_q(self.name))
            detail = f"groups {','.join(self.groups)}" if self.groups else ""
            return [Change("+", label, " ".join(parts), detail)]
        opts = self._differences(host, fields)
        if not opts:
            return [Change("=", label, "")]
        return [Change("~", label, f"usermod {' '.join(opts)} {_q(self.name)}")]
