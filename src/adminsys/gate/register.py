"""Registration on a GATE: a person's request becomes a login of the declaration.

The request is what `htbs tw-connect` prints (HTBS docs/tw-connect.md section 6) and comes
from a person nobody has checked: every field is validated, and the edited declaration is
read back and compared with the old one plus the intended change before it is returned.
`register` and `unregister` write nothing; `save` does. The login of a request is the
requester's word too: it binds no account that exists on this machine.
"""

from __future__ import annotations

import base64
import copy
import fcntl
import hashlib
import os
import pwd
import re
import shlex
import tempfile
import tomllib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar

from adminsys.core.errors import GateError
from adminsys.core.resource import Resource
from adminsys.core.types import HostProtocol
from adminsys.gate.schema import SYSTEM_LOGINS, check_public_line, is_reserved, validate
from adminsys.resources.omniscience import parse_public_key
from adminsys.resources.run import Run
from adminsys.roles.role import Role

PROFILES = ("orx", "devx", "usrx")
REQUEST_KIND = "tw-connect"
REQUEST_MAX = 64 * 1024
SYSTEM_UID_MAX = 999  # below the first uid of a person
_NAME_RE = re.compile(r"[a-z][a-z0-9]*")
_ALIAS_RE = re.compile(r"[A-Za-z0-9_-]+")
_LOGIN_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}")


def _uid(login: str) -> int | None:
    """The uid of the account of this machine named login, None when there is none."""
    try:
        return pwd.getpwnam(login).pw_uid
    except KeyError:
        return None


def _check_login(login: str) -> None:
    """ValueError unless login can name a person's account."""
    if not _LOGIN_RE.fullmatch(login):
        raise ValueError(f"{login!r} is not a valid login")
    if is_reserved(login) or login in SYSTEM_LOGINS:
        raise ValueError(f"login {login!r} is reserved")
    uid = _uid(login)
    if uid is not None and uid <= SYSTEM_UID_MAX:
        raise ValueError(f"login {login!r} is reserved: it is a system account of this machine")


@dataclass(frozen=True)
class Request:
    name: str
    gate: str
    public_keys: tuple[str, ...]
    login: str = ""

    @classmethod
    def from_toml(cls, text: str) -> Request:
        """Read a request of kind "tw-connect"; ValueError otherwise. Unknown keys are
        ignored. The login and the key lines themselves are judged by `register`."""
        if len(text) > REQUEST_MAX:
            raise ValueError("the request is too long")
        try:
            data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, RecursionError) as exc:
            raise ValueError(f"the request is not TOML: {exc}") from exc
        if data.get("kind") != REQUEST_KIND:
            raise ValueError(f'kind must be "{REQUEST_KIND}"')
        name, gate = data.get("name"), data.get("gate")
        if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
            raise ValueError("name must be a twin name, lower-case letters and digits")
        if not isinstance(gate, str) or not _ALIAS_RE.fullmatch(gate):
            raise ValueError("gate must be a bare ssh alias")
        login = data.get("login", "")
        if not isinstance(login, str):
            raise ValueError("login must be a string")
        keys = data.get("public_keys")
        if not isinstance(keys, list) or not all(
            isinstance(k, str) and k.isprintable() for k in keys
        ):
            raise ValueError("public_keys must be a list of one-line strings")
        return cls(name=name, gate=gate, public_keys=tuple(keys), login=login)


@dataclass(frozen=True)
class Edit:
    path: Path
    login: str
    profile: str
    fingerprints: tuple[str, ...]
    text: str  # the whole new declaration
    base: str = ""  # sha256 hex of the bytes read


def fingerprint(public_key: str) -> str:
    """ "SHA256:..." of one public-key line, as `ssh-keygen -l` prints it."""
    _, blob, _ = parse_public_key(public_key)
    digest = hashlib.sha256(base64.b64decode(blob)).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


# --- the declaration text -----------------------------------------------------------------
# Only texts that tomllib already accepted are scanned. The scanner finds where the
# statements and the array items are; the result is checked by reading it back.


def _skip_string(text: str, i: int) -> int:
    quote = text[i]
    triple = text.startswith(quote * 3, i)
    end = quote * 3 if triple else quote
    j = i + len(end)
    while not text.startswith(end, j):
        j += 2 if quote == '"' and text[j] == "\\" else 1
    j += len(end)
    while triple and j < len(text) and text[j] == quote:  # quotes that end the content
        j += 1
    return j


def _skip_blank(text: str, i: int) -> int:
    """Past spaces, newlines and comments."""
    while i < len(text):
        if text[i] in " \t\r\n":
            i += 1
        elif text[i] == "#":
            i = _line_end(text, i)
        else:
            break
    return i


def _line_end(text: str, i: int) -> int:
    """The index after the newline of the line holding i, or the end of the text."""
    j = text.find("\n", i)
    return len(text) if j < 0 else j + 1


def _value_end(text: str, i: int) -> int:
    if text[i] in "\"'":
        return _skip_string(text, i)
    if text[i] in "[{":
        depth, j = 0, i
        while True:
            c = text[j]
            if c in "\"'":
                j = _skip_string(text, j)
                continue
            if c == "#":
                j = _line_end(text, j)
                continue
            if c in "[{":
                depth += 1
            elif c in "]}":
                depth -= 1
                if depth == 0:
                    return j + 1
            j += 1
    j = i
    while j < len(text) and text[j] not in ",]}#\r\n":
        j += 1
    while text[j - 1] in " \t":
        j -= 1
    return j


def _find(text: str, i: int, char: str) -> int:
    """The index of char from i, quoted keys skipped."""
    while text[i] != char:
        i = _skip_string(text, i) if text[i] in "\"'" else i + 1
    return i


def _path_of(toml: str) -> tuple[str, ...]:
    node: Any = tomllib.loads(toml)
    path = []
    while isinstance(node, dict) and node:
        key, node = next(iter(node.items()))
        path.append(key)
    return tuple(path)


@dataclass(frozen=True)
class _Statement:
    table: tuple[str, ...]  # the header it stands under
    path: tuple[str, ...]  # full key path; for a header, the table itself
    header: bool
    start: int  # start of its first line
    value: int  # start of the value
    value_end: int
    end: int  # after the newline that ends it


def _statements(text: str) -> list[_Statement]:
    out: list[_Statement] = []
    table: tuple[str, ...] = ()
    i = _skip_blank(text, 0)
    while i < len(text):
        start = text.rfind("\n", 0, i) + 1
        if text[i] == "[":
            double = text.startswith("[[", i)
            close = _find(text, i + 1, "]") + (2 if double else 1)
            table = _path_of(text[i:close])
            end = _line_end(text, close)
            out.append(_Statement(table, table, True, start, close, close, end))
        else:
            eq = _find(text, i, "=")
            path = table + _path_of(text[i:eq] + "=0")
            value = eq + 1
            while text[value] in " \t":
                value += 1
            value_end = _value_end(text, value)
            end = _line_end(text, value_end)
            out.append(_Statement(table, path, False, start, value, value_end, end))
        i = _skip_blank(text, end)
    return out


def _items(text: str, start: int) -> list[tuple[int, int, int]]:
    """(start, end, index of the following comma or -1) of each item of the array at start."""
    out = []
    i = _skip_blank(text, start + 1)
    while text[i] != "]":
        item, end = i, _value_end(text, i)
        i = _skip_blank(text, end)
        comma = -1
        if text[i] == ",":
            comma, i = i, _skip_blank(text, i + 1)
        out.append((item, end, comma))
    return out


def _quote(value: str) -> str:
    """value as one TOML basic string."""
    out = []
    for c in value:
        if c in '"\\':
            out.append("\\" + c)
        elif c < " " or c == "\x7f":
            out.append(f"\\u{ord(c):04X}")
        else:
            out.append(c)
    return '"' + "".join(out) + '"'


def _newline(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def _array(values: Sequence[str], nl: str) -> str:
    if len(values) == 1:
        return f"[{_quote(values[0])}]"
    return "[" + nl + "".join(f"    {_quote(v)},{nl}" for v in values) + "]"


def _append_item(text: str, at: int, value: str) -> str:
    """text with value added to the array whose "[" is at index at."""
    items = _items(text, at)
    new = _quote(value)
    if not items:
        return text[: at + 1] + new + text[at + 1 :]
    item, end, comma = items[-1]
    line = text.rfind("\n", 0, item) + 1
    indent = text[line:item]
    if line <= at or indent.strip():  # on one line
        if comma < 0:
            return text[:end] + ", " + new + text[end:]
        return text[: comma + 1] + " " + new + text[comma + 1 :]
    if comma < 0:
        text = text[:end] + "," + text[end:]
        comma = end
    eol = text.find("\n", comma)
    closing = _value_end(text, at) - 1
    if eol < 0 or eol > closing:  # the "]" is on the line of the last item
        return text[: comma + 1] + " " + new + text[comma + 1 :]
    if text[eol - 1] == "\r":
        eol -= 1
    return text[:eol] + _newline(text) + indent + new + "," + text[eol:]


def _drop_item(text: str, at: int, value: str) -> str:
    """text without the item `value` of the array whose "[" is at index at."""
    items = _items(text, at)
    for n, (item, end, comma) in enumerate(items):
        if tomllib.loads("v=" + text[item:end])["v"] != value:
            continue
        cut = end if comma < 0 else comma + 1
        if comma < 0 and n > 0:  # the last one: its separator goes with it
            previous = items[n - 1][2]
            if not text[previous + 1 : item].strip():
                return text[:previous] + text[cut:]
        line = text.rfind("\n", 0, item) + 1
        rest = text[cut : _line_end(text, cut)]
        if line > at and not text[line:item].strip() and not rest.strip():
            return text[:line] + text[_line_end(text, cut) :]  # it was alone on its line
        while comma >= 0 and cut < len(text) and text[cut] in " \t":
            cut += 1
        return text[:item] + text[cut:]
    return text


def _add_statement(text: str, data: dict[str, Any], table: str, key: str, value: str) -> str:
    """text with `key = value` added to [table]."""
    nl = _newline(text)
    found = _statements(text)
    header = [s for s in found if s.header and s.path == (table,)]
    if header:
        last = [header[0], *(s for s in found if not s.header and s.table == (table,))][-1]
        at, line = last.end, f"{key} = {value}"
    else:
        dotted = [s for s in found if not s.header and not s.table and s.path[0] == table]
        dotted = [s for s in dotted if len(s.path) > 1]
        if dotted:
            at, line = dotted[-1].end, f"{table}.{key} = {value}"
        elif table not in data:
            at, line = len(text), f"{nl}[{table}]{nl}{key} = {value}"
        else:
            raise ValueError(f"[{table}] is written in a form asys cannot edit: edit it by hand")
    head = text[:at]
    if head and not head.endswith("\n"):
        head += nl
    return head + line + nl + text[at:]


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _read(path: Path) -> tuple[str, dict[str, Any], str]:
    """The declaration, its data and the digest of its bytes; ValueError when it is unreadable
    or already invalid."""
    try:
        raw = Path(path).read_bytes()
        text = raw.decode("utf-8")
        data = tomllib.loads(text)
        validate(data)
    except OSError as exc:
        raise ValueError(f"{path}: cannot read the declaration: {exc.strerror or exc}") from exc
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, GateError) as exc:
        raise ValueError(f"{path}: the declaration is not valid: {exc}") from exc
    return text, data, _digest(raw)


def _checked(path: Path, build: Callable[[], str], expected: dict[str, Any]) -> str:
    """The text build() returns, if it reads back as `expected` and is a valid declaration."""
    by_hand = f"{path}: asys cannot edit this declaration safely: edit it by hand"
    try:
        text = build()
        data = tomllib.loads(text)
    except (IndexError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(by_hand) from exc
    try:
        validate(data)
    except GateError as exc:
        raise ValueError(f"{path}: the new declaration is refused: {exc}") from exc

    def plain(d: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in d.items() if not (k == "keys" and not v)}

    if plain(data) != plain(expected):
        raise ValueError(by_hand)
    return text


def _declared_in(data: dict[str, Any], login: str) -> str:
    """The profile list of [host] that holds login, "" when none."""
    return next((p for p in PROFILES if login in data.get("host", {}).get(p, [])), "")


def register(path: Path, request: Request, profile: str = "usrx", login: str = "") -> Edit:
    """The declaration with the requester added to [host] <profile> and [keys].

    `login` is the one ORX types, after checking who asks; without it the login of the
    request is taken, and only if no account has that name. Writes nothing. ValueError says
    why a request is refused.
    """
    if profile not in PROFILES:
        raise ValueError(f"profile {profile!r} is not one of {', '.join(PROFILES)}")
    typed = bool(login)
    login = login or request.login
    if not login:
        raise ValueError("no login: the request holds none, give one with --login")
    _check_login(login)
    text, data, base = _read(path)
    serve = validate(data).serve
    if serve is not None and request.name not in serve.twins:
        raise ValueError(f"twin {request.name!r} is not served here: see [serve] twins")
    where = _declared_in(data, login)
    if where:
        raise ValueError(f"login {login!r} is already declared, in [host] {where}")
    if not typed and _uid(login) is not None:
        raise ValueError(
            f"an account named {login!r} exists on this machine and the request only claims "
            f"it: check that the requester is that person, then give --login {login}"
        )
    if not request.public_keys:
        raise ValueError("the request holds no key")
    lines: dict[tuple[str, str], str] = {}  # one line per key, whatever its comment
    for n, raw in enumerate(request.public_keys):
        try:
            line = check_public_line(f"public_keys[{n}]", raw.strip())
        except GateError as exc:
            raise ValueError(str(exc)) from exc
        lines.setdefault(parse_public_key(line)[:2], line)
    keys = list(lines.values())

    expected = copy.deepcopy(data)
    expected.setdefault("host", {}).setdefault(profile, []).append(login)
    expected.setdefault("keys", {})[login] = keys

    def build() -> str:
        arrays = [s for s in _statements(text) if not s.header and s.path == ("host", profile)]
        if arrays:
            new = _append_item(text, arrays[0].value, login)
        else:
            new = _add_statement(text, data, "host", profile, _array([login], _newline(text)))
        return _add_statement(new, data, "keys", login, _array(keys, _newline(text)))

    return Edit(
        path=Path(path),
        login=login,
        profile=profile,
        fingerprints=tuple(fingerprint(k) for k in keys),
        text=_checked(path, build, expected),
        base=base,
    )


def unregister(path: Path, login: str) -> Edit:
    """The declaration without login in [host] and [keys]. Writes nothing.

    Who is needed to get back in is refused: the caller of sudo, the last ORX login, and the
    only ORX login that has keys.
    """
    _check_login(login)
    if login == os.environ.get("SUDO_USER"):
        raise ValueError(f"login {login!r} is yours: nobody removes themselves")
    text, data, base = _read(path)
    profile = _declared_in(data, login)
    if not profile:
        raise ValueError(f"login {login!r} is not declared in [host]")
    if profile == "orx":
        others = [o for o in data["host"]["orx"] if o != login]
        keys = data.get("keys", {})
        if not others:
            raise ValueError(f"login {login!r} is the last of [host] orx: edit the file by hand")
        if keys.get(login) and not any(keys.get(o) for o in others):
            raise ValueError(
                f"login {login!r} is the only ORX login with [keys]: edit the file by hand"
            )
    removed = data.get("keys", {}).get(login, [])

    expected = copy.deepcopy(data)
    expected["host"][profile].remove(login)
    expected.get("keys", {}).pop(login, None)

    def build() -> str:
        arrays = [s for s in _statements(text) if not s.header and s.path == ("host", profile)]
        new = _drop_item(text, arrays[0].value, login) if arrays else text
        for s in _statements(new):
            if not s.header and s.path == ("keys", login):
                return new[: s.start] + new[s.end :]
        return new

    return Edit(
        path=Path(path),
        login=login,
        profile=profile,
        fingerprints=tuple(fingerprint(k) for k in removed),
        text=_checked(path, build, expected),
        base=base,
    )


def save(edit: Edit) -> None:
    """Replace the declaration by edit.text: a temporary file and a rename, mode and owner
    kept. A link is followed, so that the file it names is the one replaced.

    One writer at a time: the folder is locked, and ValueError is raised when the file is no
    longer the one the edit was made from."""
    target = Path(edit.path).resolve()
    folder = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(folder, fcntl.LOCK_EX)
        if _digest(target.read_bytes()) != edit.base:
            raise ValueError(f"{edit.path}: changed since it was read: run the command again")
        _replace(target, edit.text)
    finally:
        os.close(folder)  # releases the lock


def _replace(target: Path, text: str) -> None:
    before = target.stat()
    fd, temporary = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.")
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(text.encode("utf-8"))
            out.flush()
            own = os.fstat(out.fileno())
            if (own.st_uid, own.st_gid) != (before.st_uid, before.st_gid):
                os.fchown(out.fileno(), before.st_uid, before.st_gid)
            os.fchmod(out.fileno(), before.st_mode & 0o7777)
            os.fsync(out.fileno())
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


# --- removing access on the machine -------------------------------------------------------


def _home_of(host: HostProtocol, login: str) -> str:
    try:
        passwd = host.fs.read_text("/etc/passwd")
    except OSError:
        passwd = ""
    for line in passwd.splitlines():
        fields = line.split(":")
        if len(fields) >= 6 and fields[0] == login and fields[5]:
            return fields[5]
    return f"/home/{login}"


class UnregisterRole(Role):
    """Cut a person's access. The account and its home are kept, an open session too."""

    name: ClassVar[str] = "unregister"
    description: ClassVar[str] = "lock and expire a login, drop its sudo group and ssh keys"

    def __init__(self, login: str) -> None:
        _check_login(login)
        self.login = login

    def resources(self, host: HostProtocol) -> list[Resource]:
        login = shlex.quote(self.login)
        group = shlex.quote(host.os.sudo_group())
        keys = shlex.quote(f"{_home_of(host, self.login)}/.ssh/authorized_keys")
        exists = f"getent passwd {login} >/dev/null"
        member = f"id -nG {login} 2>/dev/null | tr ' ' '\\n' | grep -qxF -- {group}"
        return [
            Run(f"lock {self.login}", f"if {exists}; then usermod -L -e 1 {login}; fi"),
            Run(
                f"remove {self.login} from the administrators",
                f"if {member}; then gpasswd -d {login} {group}; fi",
            ),
            Run(
                f"remove the keys of {self.login}",
                f"if {exists}; then runuser -u {login} -- env -i PATH=/usr/bin:/bin "
                f"rm -f -- {keys}; fi",
            ),
        ]
