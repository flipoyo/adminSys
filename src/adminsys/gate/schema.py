"""The declaration of a GATE: the dataclasses and their validation (lane L5)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from adminsys.core.errors import GateError
from adminsys.levels import Level, get_level

LEVEL_NAMES = ("ORX", "DEV", "USR")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_ACCOUNT_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_GATE_KEYS = {"name", "level", "roles"}
_TWIN_KEYS = {"cgs", "account", "area"}


@dataclass(frozen=True)
class Twin:
    cgs: str
    account: str
    area: str


@dataclass(frozen=True)
class Gate:
    name: str
    level: Level  # read from the TOML, never from the atCGS register (D3)
    roles: tuple[str, ...] = ()
    twins: tuple[Twin, ...] = ()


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
    area = _string(where, table, "area")
    if not _ACCOUNT_RE.match(account):
        raise GateError(f"{where}.account: {account!r} is not a valid Unix account name")
    if not area.startswith("/") or ".." in area.split("/") or area == "/":
        raise GateError(f"{where}.area: {area!r} must be an absolute path below /, without ..")
    return Twin(cgs=cgs, account=account, area=area)


def validate(data: Mapping[str, Any]) -> Gate:
    """Turn parsed TOML into a Gate; raise GateError naming the faulty key."""
    if not isinstance(data, Mapping):
        raise GateError("gate declaration must be a table")
    _unknown("<top>", data, {"gate", "twin"})
    table = data.get("gate")
    if table is None:
        raise GateError("gate: missing [gate] table")
    if not isinstance(table, Mapping):
        raise GateError("gate: must be a table")
    _unknown("gate", table, _GATE_KEYS)

    name = _string("gate", table, "name")
    if not _NAME_RE.match(name):
        raise GateError(f"gate.name: {name!r} must be letters, digits, '.', '_' or '-'")

    level_name = _string("gate", table, "level")
    if level_name not in LEVEL_NAMES:
        raise GateError(f"gate.level: {level_name!r} must be one of {', '.join(LEVEL_NAMES)}")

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
    areas = [t.area for t in twins]
    for area in areas:
        if areas.count(area) > 1:
            raise GateError(f"twin.area: {area!r} declared twice")

    return Gate(name=name, level=get_level(level_name), roles=tuple(roles_raw), twins=twins)
