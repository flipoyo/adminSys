"""Directory resource: owner, group, mode, ACL and quota of one path (lane L3b)."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from typing import ClassVar, Literal

from adminsys.core.change import Change
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.types import HostProtocol

_MODE_RE = re.compile(r"^[0-7]{3,4}$")
_PERMS_RE = re.compile(r"^[r-][w-][x-]$")
_SIZE_RE = re.compile(r"^(\d+)([KMGT]?)$")
_UNITS = {"": 1, "K": 1, "M": 1024, "G": 1024**2, "T": 1024**3}


def size_to_kib(size: str) -> int:
    """Turn "10G" into 1 KiB blocks; a bare number is already in KiB."""
    m = _SIZE_RE.match(size.strip().upper())
    if not m:
        raise ValueError(f"invalid quota size {size!r}")
    return int(m.group(1)) * _UNITS[m.group(2)]


@dataclass(frozen=True)
class AclEntry:
    principal_kind: Literal["user", "group"]
    principal: str
    perms: str
    default: bool = False

    def __post_init__(self) -> None:
        if self.principal_kind not in ("user", "group"):
            raise ValueError(f"invalid ACL principal kind {self.principal_kind!r}")
        if not self.principal:
            raise ValueError("empty ACL principal")
        if not _PERMS_RE.match(self.perms):
            raise ValueError(f"invalid ACL permissions {self.perms!r}")

    def spec(self) -> str:
        """The setfacl form: [d:]u|g:name:perms."""
        letter = "u" if self.principal_kind == "user" else "g"
        return f"{'d:' if self.default else ''}{letter}:{self.principal}:{self.perms}"

    def key(self) -> tuple[bool, str, str]:
        return (self.default, self.principal_kind, self.principal)


@dataclass(frozen=True)
class Quota:
    soft: str
    hard: str

    def __post_init__(self) -> None:
        if size_to_kib(self.soft) > size_to_kib(self.hard):
            raise ValueError("quota soft limit above hard limit")


@dataclass(frozen=True)
class Directory(Resource):
    """One directory: created when absent, then owner, group, mode, ACL and quota.

    The quota is a GROUP quota on the directory's `group` (`setquota -g`, read back with
    `repquota -g -a`), not a per-directory quota. It needs a filesystem with quotas enabled;
    a per-directory mechanism comes only when a level needs one.
    """

    kind: ClassVar[str] = "directory"

    path: str
    owner: str = "root"
    group: str = "root"
    mode: str = "0755"  # "" leaves the mode as the account or another tool made it
    acl: tuple[AclEntry, ...] = ()
    quota: Quota | None = None
    # A secret folder: closed to group and others, and no ACL (a parent with a default ACL
    # would hand it one). Checked on an existing folder too, whatever `mode` says.
    private: bool = False

    def __post_init__(self) -> None:
        if not self.path.startswith("/"):
            raise ValueError(f"directory path must be absolute: {self.path!r}")
        if self.mode and not _MODE_RE.match(self.mode):
            raise ValueError(f"invalid mode {self.mode!r}")
        if self.private and (self.acl or (self.mode and int(self.mode, 8) & 0o077)):
            raise ValueError(f"directory {self.path}: private excludes an ACL and an open mode")

    def describe(self) -> str:
        return f"directory {self.path}"

    # -- reading the machine -------------------------------------------------

    def _acl_missing(self, host: HostProtocol) -> list[AclEntry]:
        if not self.acl:
            return []
        res = host.runner.query(f"getfacl -p -c {shlex.quote(self.path)}")
        have: dict[tuple[bool, str, str], str] = {}
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                parts = line.split("#", 1)[0].strip().split(":")
                default = parts[0] == "default"
                if default:
                    parts = parts[1:]
                if len(parts) != 3 or parts[0] not in ("user", "group") or not parts[1]:
                    continue
                have[(default, parts[0], parts[1])] = parts[2]
        return [e for e in self.acl if have.get(e.key()) != e.perms]

    def _quota_ok(self, host: HostProtocol) -> bool:
        if self.quota is None:
            return True
        res = host.runner.query("repquota -g -a")
        if res.returncode != 0:
            return False
        soft, hard = size_to_kib(self.quota.soft), size_to_kib(self.quota.hard)
        for line in res.stdout.splitlines():
            cols = line.split()
            if len(cols) >= 5 and cols[0] == self.group and cols[3:5] == [str(soft), str(hard)]:
                return True
        return False

    def _diff(self, host: HostProtocol) -> dict[str, object]:
        fs = host.fs
        if not fs.exists(self.path):
            return {"absent": True}
        diff: dict[str, object] = {}
        owner = fs.owner(self.path)
        if owner is None or owner[0] != self.owner:
            diff["owner"] = owner[0] if owner else ""
        if owner is None or owner[1] != self.group:
            diff["group"] = owner[1] if owner else ""
        mode = fs.stat_mode(self.path)
        if self.mode and (mode is None or mode != int(self.mode, 8)):
            diff["mode"] = "" if mode is None else format(mode, "04o")
        if self.private and mode is not None and mode & 0o077:
            diff["mode"] = format(mode, "04o")
        missing = self._acl_missing(host)
        if missing:
            diff["acl"] = missing
        if not self._quota_ok(host):
            diff["quota"] = "unset"
        return diff

    def check(self, host: HostProtocol) -> ResourceState:
        diff = self._diff(host)
        if diff.get("absent"):
            return ResourceState(present=False, current={})
        current = {
            k: v if isinstance(v, str) else ",".join(e.spec() for e in v) for k, v in diff.items()
        }
        return ResourceState(present=not diff, current=current)

    # -- commands ------------------------------------------------------------

    def _acl_cmd(self, entries: list[AclEntry] | tuple[AclEntry, ...]) -> str:
        specs = ",".join(e.spec() for e in entries)
        return f"setfacl -m {shlex.quote(specs)} {shlex.quote(self.path)}"

    def _close_cmd(self) -> str:
        # setfacl first: under an ACL, the group bits of chmod change the mask only.
        q = shlex.quote(self.path)
        return f"setfacl -b {q} ; chmod go= {q}"

    def _quota_cmd(self) -> str:
        assert self.quota is not None
        soft, hard = size_to_kib(self.quota.soft), size_to_kib(self.quota.hard)
        return f"setquota -g {shlex.quote(self.group)} {soft} {hard} 0 0 -a"

    def plan(self, host: HostProtocol) -> list[Change]:
        label = self.describe()
        wanted = f"{self.owner}:{self.group} {self.mode or 'mode as found'}"
        diff = self._diff(host)
        q = shlex.quote(self.path)
        if diff.get("absent"):
            install = (
                f"install -d -o {shlex.quote(self.owner)} -g {shlex.quote(self.group)} "
                f"{'-m ' + self.mode + ' ' if self.mode else ''}{q}"
            )
            parts = [install]
            if self.private:
                parts.append(self._close_cmd())
            if self.acl:
                parts.append(self._acl_cmd(self.acl))
            if self.quota is not None:
                parts.append(self._quota_cmd())
            return [Change("+", label, " ; ".join(parts), wanted)]
        if not diff:
            return [Change("=", label, "", wanted)]
        parts: list[str] = []
        if "owner" in diff:
            parts.append(f"chown {shlex.quote(self.owner)}:{shlex.quote(self.group)} {q}")
        elif "group" in diff:
            parts.append(f"chgrp {shlex.quote(self.group)} {q}")
        if self.mode and diff.keys() & {"mode", "owner", "group"}:
            # re-assert the mode after a chown, which may clear special bits
            parts.append(f"chmod {self.mode} {q}")
        if self.private and diff.keys() & {"mode", "owner", "group"}:
            parts.append(self._close_cmd())
        missing = diff.get("acl")
        if missing:
            parts.append(self._acl_cmd(missing))  # type: ignore[arg-type]
        if "quota" in diff:
            parts.append(self._quota_cmd())
        detail = " ".join(k for k in diff)
        return [Change("~", label, " ; ".join(parts), detail)]
