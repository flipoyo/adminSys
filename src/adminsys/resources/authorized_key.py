"""AuthorizedKey: one public key in a user's authorized_keys (lane L3c). Public keys only."""

from __future__ import annotations

import posixpath
import shlex
from dataclasses import dataclass
from typing import ClassVar

from adminsys.core.change import Change
from adminsys.core.errors import SafetyRefusal
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.types import HostProtocol
from adminsys.resources.omniscience import KEY_TYPES, looks_private, parse_public_key


def _home_of(host: HostProtocol, user: str) -> str:
    try:
        passwd = host.fs.read_text("/etc/passwd")
    except OSError:
        passwd = ""
    for line in passwd.splitlines():
        fields = line.split(":")
        if len(fields) >= 6 and fields[0] == user and fields[5]:
            return fields[5]
    return "/root" if user == "root" else f"/home/{user}"


def _key_id(line: str) -> tuple[str, str] | None:
    """(type, blob) of an authorized_keys line, options prefix allowed; None otherwise."""
    words = line.split()
    for i, word in enumerate(words[:-1]):
        if word in KEY_TYPES:
            return word, words[i + 1]
    return None


@dataclass(frozen=True)
class AuthorizedKey(Resource):
    """One public key of one user. The file is written **as that user** (`runuser`), never as
    root: a symbolic link put in a home can only lead where the user may already write. A
    custom `path` must therefore be writable by the user."""

    user: str
    public_key: str
    path: str | None = None  # default ~user/.ssh/authorized_keys

    kind: ClassVar[str] = "authorized_key"

    def __post_init__(self) -> None:
        if looks_private(self.public_key):
            raise SafetyRefusal("a private key is refused: adminSys installs public keys only")
        try:
            ktype, blob, comment = parse_public_key(self.public_key)
        except ValueError as exc:
            raise SafetyRefusal(f"public_key is not one public-key line: {exc}") from exc
        if not self.user or any(c in self.user for c in " /:\n"):
            raise ValueError("invalid user name")
        if self.path is not None and not self.path.startswith("/"):
            raise ValueError("path must be absolute")
        # normalised one-line form, so equal keys give equal (deduplicated) resources
        object.__setattr__(self, "public_key", f"{ktype} {blob} {comment}".strip())

    def _target(self, host: HostProtocol) -> str:
        return self.path or f"{_home_of(host, self.user)}/.ssh/authorized_keys"

    def describe(self) -> str:
        ktype, blob, comment = parse_public_key(self.public_key)
        return f"authorized_key {self.user} {ktype} {comment or '...' + blob[-12:]}"

    def check(self, host: HostProtocol) -> ResourceState:
        target = self._target(host)
        # a FIFO or a device put there by the user would hang root's read: never opened
        found = host.fs.path(target)
        try:
            if found.exists() and not found.is_file():
                raise SafetyRefusal(f"{target} is not a regular file: refused")
            text = host.fs.read_text(target)
        except FileNotFoundError:
            return ResourceState(present=False, current={"path": target})
        except OSError as exc:
            # not readable as this user (someone else's file): planned as to-add, and said so
            why = exc.strerror or type(exc).__name__
            return ResourceState(present=False, current={"path": target, "unreadable": why})
        ktype, blob, _ = parse_public_key(self.public_key)
        present = any(_key_id(line) == (ktype, blob) for line in text.splitlines())
        return ResourceState(present=present, current={"path": target})

    def plan(self, host: HostProtocol) -> list[Change]:
        state = self.check(host)
        label = self.describe()
        target = state.current["path"]
        if state.present:
            return [Change("=", label, "", target)]
        detail = target
        if "unreadable" in state.current:
            detail = f"{target} (unreadable: {state.current['unreadable']}; apply needs root)"
        command = (
            f"runuser -u {shlex.quote(self.user)} -- sh -c {shlex.quote(self._script(target))}"
        )
        return [Change("+", label, command, detail)]

    def _script(self, target: str) -> str:
        """What the user's own shell runs: append the key, on a line of its own."""
        q = shlex.quote
        t = q(target)
        steps = ["umask 077"]
        if self.path is None:
            steps.append(f"install -d -m 0700 {q(posixpath.dirname(target))}")
        key = q(self.public_key)
        steps += [
            f"{{ [ ! -e {t} ] || [ -f {t} ]; }}",
            f"touch {t}",
            f"chmod 0600 {t}",
            # a last line without a newline would swallow the new key, and lose both
            f'{{ [ -z "$(tail -c1 {t})" ] || echo >> {t}; }}',
            f"{{ grep -qxF {key} {t} || printf '%s\\n' {key} >> {t}; }}",
        ]
        return " && ".join(steps)
