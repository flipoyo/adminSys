"""The declaration of a GATE: the dataclasses and their validation (lane L5)."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from adminsys.core.errors import GateError

ACCOUNT_MAX = 27  # 32 minus len("devx-"): the group devx-<account> is limited to 32
LOGIN_MAX = 32
PROFILE_NAMES = ("as-orx", "as-devx", "as-usrx")
RESERVED_PREFIX = "as-"  # D7; devx- and usrx- stay reserved too
RESERVED_PREFIXES = ("as-", "devx-", "usrx-")
PERSON_REFUSAL = (
    "person: [[person]] is no longer accepted: a profile is held for the whole host, not per "
    "twin, so a login in devx is DEVX on every twin. Write each login once in [host] orx, "
    "devx or usrx, in its highest profile"
)
_RESERVED_WHY = (
    "an as- name is a profile, devx- and usrx- are per-twin groups: "
    "a name must not start with as-, devx- or usrx-"
)
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_ACCOUNT_RE = re.compile(rf"^[a-z_][a-z0-9_-]{{0,{ACCOUNT_MAX - 1}}}$")
_LOGIN_RE = re.compile(rf"^[a-z_][a-z0-9_-]{{0,{LOGIN_MAX - 1}}}$")
_GATE_KEYS = {"name", "roles"}
_HOST_KEYS = {"orx", "devx", "usrx"}
_TWIN_KEYS = {"cgs", "account", "area"}
PRIVATE_ROOT = "/var/twin"  # private data of a TWIN, held by ORX: PRIVATE_ROOT/<account>
PUBLIC_ROOT = "/data/twin"  # public data (input, output), derived by the roles, never in the TOML


@dataclass(frozen=True)
class Twin:
    """A TWIN hosted by the GATE.

    ``area`` is always the PRIVATE area: the TOML value, or /var/twin/<account> when the
    key is absent. The public area /data/twin/<account> is derived from the account by the
    roles and is not stored here.
    """

    cgs: str
    account: str
    area: str


def is_reserved(name: str) -> bool:
    """True when name starts with as-, devx- or usrx-."""
    return name.startswith(RESERVED_PREFIXES)


@dataclass(frozen=True)
class Profiles:
    """The three profiles of the host, the cascade already resolved.

    orx = declared orx; devx = orx + declared devx; usrx = orx + devx + declared usrx.
    """

    orx: tuple[str, ...] = ()
    devx: tuple[str, ...] = ()
    usrx: tuple[str, ...] = ()

    @classmethod
    def from_declared(cls, orx, devx, usrx) -> Profiles:  # type: ignore[no-untyped-def]
        """Apply the cascade to the declared lists (declaration order, orx first, no repeat)."""
        o = tuple(dict.fromkeys(orx))
        d = tuple(dict.fromkeys((*o, *devx)))
        u = tuple(dict.fromkeys((*d, *usrx)))
        return cls(orx=o, devx=d, usrx=u)

    @property
    def logins(self) -> tuple[str, ...]:
        """Every login of the host, once."""
        return self.usrx


@dataclass(frozen=True)
class Gate:
    name: str
    orx: tuple[str, ...] = ()  # = profiles.orx, kept for the sudo group
    roles: tuple[str, ...] = ()
    twins: tuple[Twin, ...] = ()
    profiles: Profiles = Profiles()


def _unknown(where: str, table: Mapping[str, Any], allowed: set[str]) -> None:
    extra = sorted(set(table) - allowed)
    if extra:
        raise GateError(
            f"{where}: unknown key(s) {', '.join(extra)}; allowed: {', '.join(sorted(allowed))}"
        )


def _string(where: str, table: Mapping[str, Any], key: str) -> str:
    if key not in table:
        raise GateError(f"{where}.{key}: missing")
    value = table[key]
    if not isinstance(value, str) or not value.strip():
        raise GateError(f"{where}.{key}: must be a non-empty string")
    return value


def _twin(index: int, table: Any) -> Twin:
    where = f"twin[{index}]"
    if not isinstance(table, Mapping):
        raise GateError(f"{where}: must be a table")
    _unknown(where, table, _TWIN_KEYS)
    cgs = _string(where, table, "cgs")
    account = _string(where, table, "account")
    if not _ACCOUNT_RE.match(account):
        raise GateError(
            f"{where}.account: {account!r} is not a valid Unix account name of 1 to "
            f"{ACCOUNT_MAX} characters (the group devx-<account> is limited to 32)"
        )
    if is_reserved(account):
        raise GateError(f"{where}.account: {account!r} is reserved: {_RESERVED_WHY}")
    if "area" not in table:
        return Twin(cgs=cgs, account=account, area=f"{PRIVATE_ROOT}/{account}")
    area = _string(where, table, "area")
    if not area.startswith("/") or ".." in area.split("/") or area == "/":
        raise GateError(f"{where}.area: {area!r} must be an absolute path below /, without ..")
    norm = posixpath.normpath(area)
    if norm == PUBLIC_ROOT or norm.startswith(PUBLIC_ROOT + "/"):
        owner = norm[len(PUBLIC_ROOT) + 1 :].split("/")[0]
        hit = (
            f"it collides with the public area {PUBLIC_ROOT}/{owner} of account {owner!r}"
            if owner
            else f"it is the root {PUBLIC_ROOT} of the public tree"
        )
        raise GateError(
            f"{where}.area: private area {area!r} must not be {PUBLIC_ROOT} or below it: "
            f"the public tree is {PUBLIC_ROOT}/<account>, derived from the account; {hit}"
        )
    return Twin(cgs=cgs, account=account, area=area)


def _login(where: str, value: Any) -> str:
    if not isinstance(value, str) or not _LOGIN_RE.match(value):
        raise GateError(
            f"{where}: {value!r} is not a valid login (1 to {LOGIN_MAX} characters, "
            "lowercase letters, digits, '_' or '-')"
        )
    if is_reserved(value):
        raise GateError(f"{where}: login {value!r} is reserved: {_RESERVED_WHY}")
    return value


def _logins(key: str, host: Mapping[str, Any]) -> tuple[str, ...]:
    raw = host.get(key, [])
    if not isinstance(raw, list):
        raise GateError(f"host.{key}: must be a list of logins")
    out = tuple(_login(f"host.{key}[{i}]", v) for i, v in enumerate(raw))
    if len(set(out)) != len(out):
        raise GateError(f"host.{key}: duplicate login")
    return out


def validate(data: Mapping[str, Any]) -> Gate:
    """Turn parsed TOML into a Gate; raise GateError naming the faulty key."""
    if not isinstance(data, Mapping):
        raise GateError("gate declaration must be a table")
    if "person" in data:
        raise GateError(PERSON_REFUSAL)
    _unknown("<top>", data, {"gate", "host", "twin"})
    table = data.get("gate")
    if table is None:
        raise GateError("gate: missing [gate] table")
    if not isinstance(table, Mapping):
        raise GateError("gate: must be a table")
    if "level" in table:
        raise GateError(
            "gate.level: no longer accepted: one level for the whole host is gone; a profile "
            "is held for the whole host: write each login in [host] orx, devx or usrx"
        )
    _unknown("gate", table, _GATE_KEYS)

    name = _string("gate", table, "name")
    if not _NAME_RE.match(name):
        raise GateError(f"gate.name: {name!r} must be letters, digits, '.', '_' or '-'")

    host = data.get("host", {})
    if not isinstance(host, Mapping):
        raise GateError("host: must be a table")
    _unknown("host", host, _HOST_KEYS)
    orx, devx, usrx = (_logins(k, host) for k in ("orx", "devx", "usrx"))
    declared = {"orx": orx, "devx": devx, "usrx": usrx}
    for i, k1 in enumerate(declared):
        for k2 in list(declared)[i + 1 :]:
            both = sorted(set(declared[k1]) & set(declared[k2]))
            if both:
                raise GateError(
                    f"host.{k1} and host.{k2}: login {both[0]!r} is in both: write a login "
                    "once, in its highest profile"
                )

    roles_raw = table.get("roles", [])
    if not isinstance(roles_raw, list) or not all(
        isinstance(r, str) and r.strip() for r in roles_raw
    ):
        raise GateError("gate.roles: must be a list of non-empty strings")
    if len(set(roles_raw)) != len(roles_raw):
        raise GateError("gate.roles: duplicate role")

    twins_raw = data.get("twin", [])
    if not isinstance(twins_raw, list):
        raise GateError("twin: must be an array of tables ([[twin]])")
    twins = tuple(_twin(i, t) for i, t in enumerate(twins_raw))
    accounts = [t.account for t in twins]
    for acc in accounts:
        if accounts.count(acc) > 1:
            raise GateError(f"twin.account: {acc!r} declared twice")
    areas = [t.area for t in twins]  # a defaulted private area counts like an explicit one
    for area in areas:
        if areas.count(area) > 1:
            raise GateError(f"twin.area: {area!r} declared twice")

    for key, logins in declared.items():
        for login in logins:
            if login in accounts:
                raise GateError(f"host.{key}: {login!r} is the account of a declared twin")

    profiles = Profiles.from_declared(orx, devx, usrx)
    return Gate(name=name, orx=profiles.orx, roles=tuple(roles_raw), twins=twins, profiles=profiles)
