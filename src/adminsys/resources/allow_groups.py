"""AllowGroups: sshd admits the members of these groups only (lane HOST of GateServe).

The line is written through the SshdSetting drop-in (`sshd -t`, then reload, the old file put
back when either fails). A mistake here locks people out of the host, so the plan refuses it,
and the command checks the machine once more before it writes.
"""

from __future__ import annotations

import os
import posixpath
import re
import shlex
import time
from dataclasses import dataclass
from typing import ClassVar

from adminsys.core.change import Change
from adminsys.core.errors import SafetyRefusal
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.types import HostProtocol
from adminsys.resources.sshd import SshdSetting, ignored_dropin

_GROUP_RE = re.compile(r"^[a-z_][a-z0-9_-]*$")


def _getent(host: HostProtocol, database: str, name: str) -> list[str]:
    """The colon-separated fields of one `getent` entry, [] when there is none."""
    res = host.runner.query(f"getent {database} {shlex.quote(name)}")
    if res.returncode != 0:
        return []
    for line in res.stdout.splitlines():
        if line.strip():
            return line.strip().split(":")
    return []


def is_expired(host: HostProtocol, login: str) -> bool:
    """True when the account has an expiry day that is past (needs root to be read)."""
    fields = _getent(host, "shadow", login)
    if len(fields) < 8 or not fields[7].isdigit():
        return False
    return int(fields[7]) <= int(time.time() // 86400)


@dataclass(frozen=True)
class AllowGroups(Resource):
    """`groups` are admitted (the administrative group must be one of them).

    `keyed` are the logins this apply gives a key to, `orx` the logins it puts in the
    administrative group, `usrx` every login it leaves in as-usrx.
    """

    kind: ClassVar[str] = "allow-groups"

    groups: tuple[str, ...]
    keyed: tuple[str, ...]
    orx: tuple[str, ...]
    usrx: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.groups or not all(_GROUP_RE.match(g) for g in self.groups):
            raise ValueError(f"invalid group list: {self.groups!r}")

    def describe(self) -> str:
        return f"sshd AllowGroups {' '.join(self.groups)}"

    def _setting(self) -> SshdSetting:
        return SshdSetting("AllowGroups", " ".join(self.groups), guard=False)

    def check(self, host: HostProtocol) -> ResourceState:
        return self._setting().check(host)

    # -- who would still get in ---------------------------------------------------------

    def _members(self, host: HostProtocol, group: str) -> set[str]:
        """The members of a group today, by its list or by a primary group in /etc/passwd."""
        fields = _getent(host, "group", group)
        if len(fields) < 3:
            return set()
        members = set(filter(None, fields[3].split(","))) if len(fields) > 3 else set()
        if host.fs.exists("/etc/passwd"):
            for line in host.fs.read_text("/etc/passwd").splitlines():
                entry = line.split(":")
                if len(entry) >= 7 and entry[3] == fields[2]:
                    members.add(entry[0])
        return members

    def _keeps_a_key(self, host: HostProtocol, login: str) -> bool:
        """Can this login still enter with a key, after this apply?"""
        fields = _getent(host, "passwd", login)
        if len(fields) >= 7 and fields[6].endswith(("nologin", "/false")):
            return False
        if login in self.keyed:
            return True
        if len(fields) < 6 or is_expired(host, login):
            return False
        path = posixpath.join(fields[5], ".ssh", "authorized_keys")
        try:
            if not host.fs.path(path).is_file():
                return False
            text = host.fs.read_text(path)
        except (OSError, UnicodeDecodeError):
            return False  # cannot be read: not proven, so not counted
        return any(ln.strip() and not ln.strip().startswith("#") for ln in text.splitlines())

    def _administrators(self, host: HostProtocol) -> list[str]:
        """The logins of the administrative group, today or after this apply, root left out."""
        sudo = host.os.sudo_group()
        if sudo not in self.groups:
            raise SafetyRefusal(
                f"{self.describe()} does not admit the administrative group {sudo}: refused"
            )
        found = self._members(host, sudo) | set(self.orx)
        return sorted(found - {"root"})

    def _refuse_a_lockout(self, host: HostProtocol) -> list[str]:
        """The administrators who keep a key; SafetyRefusal when the line would lock out."""
        ignored = ignored_dropin(host)
        if ignored:
            raise SafetyRefusal(f"{self.describe()}: {ignored}")
        admins = self._administrators(host)
        keyed = [a for a in admins if self._keeps_a_key(host, a)]
        if not keyed:
            raise SafetyRefusal(
                f"{self.describe()}: no ORX login and no member of {host.os.sudo_group()} has a "
                "key: the administrator would be locked out (declare one in [keys])"
            )
        # SUDO_USER=root is a root shell, as unset: root's ssh login is cut on purpose
        caller = os.environ.get("SUDO_USER", "")
        if caller not in ("", "root") and caller not in {*admins, *self.usrx}:
            raise SafetyRefusal(
                f"{self.describe()} would lock out {caller}, who runs this apply: it is in "
                f"neither {' nor '.join(self.groups)}"
            )
        return keyed

    # -- planning -----------------------------------------------------------------------

    def _last_check(self, host: HostProtocol, admins: list[str]) -> str:
        """Shell run just before the write, when every key and member should be in place."""
        sudo = shlex.quote(host.os.sudo_group())
        allowed = " ".join(f"-e {shlex.quote(g)}" for g in self.groups)
        return (
            f"ok=; for u in {' '.join(shlex.quote(a) for a in admins)}; do "
            f"id -nG \"$u\" 2>/dev/null | tr ' ' '\\n' | grep -qxF {sudo} || continue; "
            'f="$(getent passwd "$u" | cut -d: -f6)/.ssh/authorized_keys"; '
            '[ -f "$f" ] && grep -q -v -E \'^[[:space:]]*(#|$)\' "$f" && ok=1; done; '
            f'[ -n "$ok" ] || {{ echo "AllowGroups: no member of "{sudo}" has a key: '
            'refused" >&2; exit 1; }; '
            '[ -z "${SUDO_USER:-}" ] || [ "$SUDO_USER" = root ] || '
            f"id -nG \"$SUDO_USER\" | tr ' ' '\\n' | grep -qxF {allowed} || "
            '{ echo "AllowGroups would lock out $SUDO_USER: refused" >&2; exit 1; }'
        )

    def plan(self, host: HostProtocol) -> list[Change]:
        label = self.describe()
        (change,) = self._setting().plan(host)
        if not change.runs():
            return [Change("=", label, "")]
        admins = self._refuse_a_lockout(host)
        command = f"{self._last_check(host, admins)}; {change.command}"
        return [Change(change.kind, label, command, change.detail)]
