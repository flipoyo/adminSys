from __future__ import annotations

import posixpath
import re
import shlex
from dataclasses import dataclass
from typing import ClassVar

from adminsys.core.change import Change
from adminsys.core.errors import SafetyRefusal
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.types import HostProtocol

_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*$")
_DROPIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.conf$")
_LINE_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+)(\S.*?)\s*$")

# Settings (lower-case key -> values) that can shut a person out unless that person already
# has a public key: the keep-a-session-open guard of docs/02 looks at the accounts first.
_NEEDS_KEYS: dict[str, frozenset[str]] = {
    "passwordauthentication": frozenset({"no"}),
    "kbdinteractiveauthentication": frozenset({"no"}),
    "challengeresponseauthentication": frozenset({"no"}),
    "permitrootlogin": frozenset({"no"}),
}
# Settings that remove the key way in for everyone: refused whatever the accounts hold.
_KILLS_KEYS: dict[str, frozenset[str]] = {"pubkeyauthentication": frozenset({"no"})}

_FIRST_HUMAN_UID = 1000
_NOBODY_UID = 65534


def _words(line: str) -> tuple[str, str] | None:
    """Split a sshd_config line into (lower-case key, value); None for blank or comment."""
    if line.lstrip().startswith("#"):
        return None
    m = _LINE_RE.match(line)
    if not m:
        return None
    return m.group(1).lower(), " ".join(m.group(2).split())


def ignored_dropin(host: HostProtocol) -> str:
    """ "" unless sshd_config is there and does not Include the drop-in folder: then why."""
    dropin_dir = host.os.sshd_dropin_dir()
    conf = posixpath.join(posixpath.dirname(dropin_dir), "sshd_config")
    if not host.fs.exists(conf):
        return ""
    name = posixpath.basename(dropin_dir)
    include = re.compile(rf"^\s*Include\s+\S*{re.escape(name)}/", re.IGNORECASE | re.MULTILINE)
    if include.search(host.fs.read_text(conf)):
        return ""
    return f"{conf} does not Include {name}/: the drop-in would be ignored"


@dataclass(frozen=True)
class SshdSetting(Resource):
    kind: ClassVar[str] = "sshd"

    key: str
    value: str
    dropin: str = "01-adminsys-hardening.conf"  # file name under os.sshd_dropin_dir()
    guard: bool = True  # refuse (SafetyRefusal) when an account has no authorized key

    def __post_init__(self) -> None:
        if not _KEY_RE.match(self.key):
            raise ValueError(f"invalid sshd keyword: {self.key!r}")
        if not self.value.strip() or "\n" in self.value or "\r" in self.value:
            raise ValueError(f"invalid sshd value: {self.value!r}")
        if not _DROPIN_RE.match(self.dropin):
            raise ValueError(f"invalid drop-in file name: {self.dropin!r}")

    def describe(self) -> str:
        return f"sshd {self.key} {self.value}"

    # -- reading the machine ------------------------------------------------------------

    def _wanted(self) -> str:
        return " ".join(self.value.split())

    def _dropin_path(self, host: HostProtocol) -> str:
        return posixpath.join(host.os.sshd_dropin_dir(), self.dropin)

    def _current(self, host: HostProtocol) -> str | None:
        path = self._dropin_path(host)
        if not host.fs.exists(path):
            return None
        for line in host.fs.read_text(path).splitlines():
            words = _words(line)
            if words and words[0] == self.key.lower():
                return words[1]  # sshd keeps the FIRST value it reads
        return None

    def check(self, host: HostProtocol) -> ResourceState:
        current = self._current(host)
        info = {"value": current} if current is not None else {}
        return ResourceState(present=current == self._wanted(), current=info)

    # -- the guard of docs/02 -----------------------------------------------------------

    @staticmethod
    def _login_accounts(host: HostProtocol) -> list[tuple[str, str]]:
        """(name, home) of every person who can log in; root alone if there is nobody."""
        people: list[tuple[str, str]] = []
        root: list[tuple[str, str]] = []
        if not host.fs.exists("/etc/passwd"):
            return people
        for line in host.fs.read_text("/etc/passwd").splitlines():
            f = line.split(":")
            if len(f) < 7 or not f[2].isdigit():
                continue
            name, uid, home, shell = f[0], int(f[2]), f[5], f[6]
            if shell.endswith(("nologin", "/false")):
                continue
            if uid == 0:
                root.append((name, home))
            elif _FIRST_HUMAN_UID <= uid < _NOBODY_UID:
                people.append((name, home))
        return people or root

    @staticmethod
    def _has_key(host: HostProtocol, home: str) -> bool:
        path = posixpath.join(home, ".ssh", "authorized_keys")
        try:
            if not host.fs.exists(path):
                return False
            text = host.fs.read_text(path)
        except OSError:
            return False  # cannot be read: not proven, so not counted
        return any(ln.strip() and not ln.strip().startswith("#") for ln in text.splitlines())

    def _enforce_guard(self, host: HostProtocol) -> None:
        key, value = self.key.lower(), self._wanted().lower()
        if value in _KILLS_KEYS.get(key, ()):
            raise SafetyRefusal(f"{self.describe()} would remove every key login: refused")
        if value not in _NEEDS_KEYS.get(key, ()):
            return
        accounts = self._login_accounts(host)
        if not accounts:
            raise SafetyRefusal(f"{self.describe()}: no login account found to check: refused")
        missing = [n for n, home in accounts if not self._has_key(host, home)]
        if missing:
            raise SafetyRefusal(
                f"{self.describe()} would lock out {', '.join(missing)}: no key in "
                "authorized_keys (add every key first, docs/02 and docs/03)"
            )
        ignored = ignored_dropin(host)
        if ignored:
            raise SafetyRefusal(ignored)

    # -- planning -----------------------------------------------------------------------

    def _command(self, host: HostProtocol) -> str:
        path = self._dropin_path(host)
        f = shlex.quote(path)
        bak = shlex.quote(path + ".adminsys-bak")
        pattern = shlex.quote(rf"^[[:space:]]*{self.key}([[:space:]]|=)")
        line = shlex.quote(f"{self.key} {self.value}")
        validate = host.os.sshd_validate_cmd()
        reload_ = host.os.service_reload_cmd("ssh")
        return (
            f'f={f}; bak={bak}; new=0; [ -e "$f" ] || new=1; '
            f"install -d -m 755 {shlex.quote(host.os.sshd_dropin_dir())} "
            f'&& touch "$f" && chmod 644 "$f" && cp -p "$f" "$bak" '
            f'&& {{ grep -v -i -E {pattern} "$bak"; printf \'%s\\n\' {line}; }} > "$f" '
            f'&& {validate} && {reload_} && rm -f "$bak" '
            '|| { if [ "$new" = 1 ]; then rm -f "$f" "$bak"; else mv -f "$bak" "$f"; fi; '
            "exit 1; }"
        )

    def plan(self, host: HostProtocol) -> list[Change]:
        label = self.describe()
        current = self._current(host)
        if current == self._wanted():
            return [Change("=", label, "")]
        if self.guard:
            self._enforce_guard(host)
        detail = "keep this session open, test from a new terminal"
        if current is not None:
            detail = f"was {current}; {detail}"
        kind = "~" if current is not None else "+"
        return [Change(kind, label, self._command(host), detail)]
