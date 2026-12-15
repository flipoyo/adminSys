"""The declaration of a GATE: the dataclasses and their validation (lane L5)."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from adminsys.core.errors import GateError

ACCOUNT_MAX = 27  # 32 minus len("devx-"): the group devx-<account> is limited to 32
LOGIN_MAX = 32
PERSON_LEVELS = ("DEVX", "USRX")
_RENAMED = {"DEV": "DEVX", "USR": "USRX"}
_RESERVED_PREFIXES = ("devx-", "usrx-")
_RESERVED_NAME = "as-orx"
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_ACCOUNT_RE = re.compile(rf"^[a-z_][a-z0-9_-]{{0,{ACCOUNT_MAX - 1}}}$")
_LOGIN_RE = re.compile(rf"^[a-z_][a-z0-9_-]{{0,{LOGIN_MAX - 1}}}$")
_GATE_KEYS = {"name", "roles"}
_HOST_KEYS = {"orx"}
_PERSON_KEYS = {"login", "twin", "level"}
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


@dataclass(frozen=True)
class Person:
    """A login holding DEVX or USRX on one twin (``twin`` is the twin's account)."""

    login: str
    twin: str
    level: Literal["DEVX", "USRX"]


@dataclass(frozen=True)
class Gate:
    name: str
    orx: tuple[str, ...] = ()  # logins of [host] orx
    roles: tuple[str, ...] = ()
    twins: tuple[Twin, ...] = ()
    persons: tuple[Person, ...] = ()  # in file order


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
    if account.startswith(_RESERVED_PREFIXES) or account == _RESERVED_NAME:
        raise GateError(
            f"{where}.account: {account!r} must not start with devx- or usrx- nor be "
            f"{_RESERVED_NAME}: its own group would collide with a per-twin group"
        )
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
    if value.startswith(_RESERVED_PREFIXES) or value == _RESERVED_NAME:
        raise GateError(
            f"{where}: login {value!r} must not start with devx- or usrx- nor be {_RESERVED_NAME}"
        )
    return value


def _person(index: int, table: Any, accounts: list[str]) -> Person:
    where = f"person[{index}]"
    if not isinstance(table, Mapping):
        raise GateError(f"{where}: must be a table")
    _unknown(where, table, _PERSON_KEYS)
    login = _login(f"{where}.login", _string(where, table, "login"))
    twin = _string(where, table, "twin")
    level = _string(where, table, "level")
    if level == "ORX":
        raise GateError(f"{where}.level: ORX is given by [host] orx, not by [[person]]")
    if level in _RENAMED:
        raise GateError(f"{where}.level: {level!r} is now spelled {_RENAMED[level]!r}")
    if level not in PERSON_LEVELS:
        raise GateError(f"{where}.level: {level!r} must be one of {', '.join(PERSON_LEVELS)}")
    if login in accounts:
        raise GateError(f"{where}.login: {login!r} is the account of a declared twin")
    if twin not in accounts:
        raise GateError(f"{where}.twin: {twin!r} is not the account of a declared [[twin]]")
    return Person(login=login, twin=twin, level=level)  # type: ignore[arg-type]


def validate(data: Mapping[str, Any]) -> Gate:
    """Turn parsed TOML into a Gate; raise GateError naming the faulty key."""
    if not isinstance(data, Mapping):
        raise GateError("gate declaration must be a table")
    _unknown("<top>", data, {"gate", "host", "twin", "person"})
    table = data.get("gate")
    if table is None:
        raise GateError("gate: missing [gate] table")
    if not isinstance(table, Mapping):
        raise GateError("gate: must be a table")
    if "level" in table:
        raise GateError(
            "gate.level: no longer accepted: one level for the whole host is gone; levels "
            "are per twin ([[person]] login, twin, level DEVX or USRX) and ORX is given by "
            "[host] orx"
        )
    _unknown("gate", table, _GATE_KEYS)

    name = _string("gate", table, "name")
    if not _NAME_RE.match(name):
        raise GateError(f"gate.name: {name!r} must be letters, digits, '.', '_' or '-'")

    host = data.get("host", {})
    if not isinstance(host, Mapping):
        raise GateError("host: must be a table")
    _unknown("host", host, _HOST_KEYS)
    orx_raw = host.get("orx", [])
    if not isinstance(orx_raw, list):
        raise GateError("host.orx: must be a list of logins")
    orx = tuple(_login(f"host.orx[{i}]", v) for i, v in enumerate(orx_raw))
    if len(set(orx)) != len(orx):
        raise GateError("host.orx: duplicate login")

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

    persons_raw = data.get("person", [])
    if not isinstance(persons_raw, list):
        raise GateError("person: must be an array of tables ([[person]])")
    persons = tuple(_person(i, p, accounts) for i, p in enumerate(persons_raw))
    seen: set[tuple[str, str]] = set()
    for person in persons:
        key = (person.login, person.twin)
        if key in seen:
            raise GateError(f"person: {person.login!r} on twin {person.twin!r} declared twice")
        seen.add(key)
    for login in orx:
        if login in accounts:
            raise GateError(f"host.orx: {login!r} is the account of a declared twin")

    return Gate(name=name, orx=orx, roles=tuple(roles_raw), twins=twins, persons=persons)
