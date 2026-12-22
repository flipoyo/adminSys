"""TreeAcl resource: the ACL of the content of a directory, not of the directory (lane RS)."""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from typing import ClassVar

from adminsys.core.change import Change
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.types import HostProtocol
from adminsys.resources.directory import AclEntry


def _setfacl_spec(entries: tuple[AclEntry, ...]) -> str:
    """The setfacl list without `d:`, `x` written `X` (a file is never made executable)."""
    letters = {"user": "u", "group": "g"}
    return ",".join(
        f"{letters[e.principal_kind]}:{e.principal}:{e.perms.replace('x', 'X')}" for e in entries
    )


def _parse(stdout: str) -> tuple[dict[tuple[bool, str, str], str], bool]:
    """Named entries of a getfacl listing, and whether any extended entry exists."""
    have: dict[tuple[bool, str, str], str] = {}
    extended = False
    for line in stdout.splitlines():
        parts = line.split("#", 1)[0].strip().split(":")
        default = bool(parts) and parts[0] == "default"
        if default:
            parts = parts[1:]
            extended = True
        if len(parts) != 3 or parts[0] not in ("user", "group", "other", "mask"):
            continue
        if parts[0] in ("user", "group") and parts[1]:
            have[(default, parts[0], parts[1])] = parts[2]
            extended = True
    return have, extended


@dataclass(frozen=True)
class TreeAcl(Resource):
    """The ACL of what is inside `path`, to `depth` levels; never of `path` itself."""

    kind: ClassVar[str] = "tree-acl"

    path: str
    entries: tuple[AclEntry, ...] = ()
    default_entries: tuple[AclEntry, ...] = ()
    exclude: tuple[str, ...] = ()
    depth: int | None = 1

    def __post_init__(self) -> None:
        if not self.path.startswith("/"):
            raise ValueError(f"tree-acl path must be absolute: {self.path!r}")
        if any(e.default for e in self.entries):
            raise ValueError("tree-acl entries must be access entries (default=False)")
        if any(not e.default for e in self.default_entries):
            raise ValueError("tree-acl default_entries must have default=True")
        if self.depth is not None and self.depth < 1:
            raise ValueError(f"tree-acl depth must be 1 or more, or None: {self.depth!r}")

    def describe(self) -> str:
        return f"tree-acl {self.path}"

    # -- reading the machine -------------------------------------------------

    def _is_dir(self, host: HostProtocol, p: str) -> bool:
        target = host.fs.path(p)
        return target.is_dir() and not target.is_symlink()

    def _in_order(self, host: HostProtocol, p: str, is_dir: bool) -> bool:
        res = host.runner.query(f"getfacl -P -p -c {shlex.quote(p)}")
        have: dict[tuple[bool, str, str], str] = {}
        if res.returncode == 0:
            have, _ = _parse(res.stdout)
        wanted = list(self.entries) + (list(self.default_entries) if is_dir else [])
        for e in wanted:
            got = have.get(e.key())
            if got is None:
                return False
            if is_dir or e.default:
                if got != e.perms:
                    return False
            elif got[:2] != e.perms[:2]:  # a file: the x bit is not compared
                return False
        return True

    def _clean(self, host: HostProtocol, p: str) -> bool:
        res = host.runner.query(f"getfacl -P -p -c {shlex.quote(p)}")
        if res.returncode != 0:
            return True
        return not _parse(res.stdout)[1]

    def _is_link(self, host: HostProtocol, p: str) -> bool:
        return host.fs.path(p).is_symlink()

    def _subtree_ok(self, host: HostProtocol, p: str, level: int) -> bool:
        if self._is_link(host, p):  # a symbolic link is never followed nor changed
            return True
        is_dir = self._is_dir(host, p)
        if not self._in_order(host, p, is_dir):
            return False
        if is_dir and (self.depth is None or level < self.depth):
            for name in host.fs.listdir(p):
                if not self._subtree_ok(host, f"{p.rstrip('/')}/{name}", level + 1):
                    return False
        return True

    def _out_of_order(self, host: HostProtocol) -> list[tuple[str, str]]:
        """(first-level path, "acl" or "clear") of every entry to fix."""
        if not host.fs.exists(self.path) or self._is_link(host, self.path):
            return []
        out: list[tuple[str, str]] = []
        for name in host.fs.listdir(self.path):
            p = f"{self.path.rstrip('/')}/{name}"
            if self._is_link(host, p):
                continue
            if name in self.exclude:
                if not self._clean(host, p):
                    out.append((p, "clear"))
            elif (self.entries or self.default_entries) and not self._subtree_ok(host, p, 1):
                out.append((p, "acl"))
        return out

    def check(self, host: HostProtocol) -> ResourceState:
        bad = self._out_of_order(host)
        return ResourceState(present=not bad, current={p: how for p, how in bad})

    # -- commands ------------------------------------------------------------

    def _command(self, p: str, how: str, host: HostProtocol) -> str:
        q = shlex.quote(p)
        if how == "clear":
            return f"setfacl -R -P -b {q}"
        parts: list[str] = []
        if self.entries:
            parts.append(f"setfacl -R -P -m {shlex.quote(_setfacl_spec(self.entries))} {q}")
        if self.default_entries and self._is_dir(host, p):
            parts.append(
                f"setfacl -R -P -d -m {shlex.quote(_setfacl_spec(self.default_entries))} {q}"
            )
        return " ; ".join(parts)

    def plan(self, host: HostProtocol) -> list[Change]:
        label = self.describe()
        if not host.fs.exists(self.path):
            return [Change("=", label, "", "absent")]
        bad = self._out_of_order(host)
        if not bad:
            return [Change("=", label, "", "content in order")]
        return [
            Change(
                "~",
                f"tree-acl {p}",
                self._command(p, how, host),
                "acl removed" if how == "clear" else "acl",
            )
            for p, how in bad
        ]
