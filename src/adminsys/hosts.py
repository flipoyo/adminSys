"""The host inventory: names and addresses kept in the git-crypt secrets repository.

The inventory is read from secrets/hosts.toml (AdditionalSpecs.md 8.15). Nothing here
creates, edits or deletes a file under secrets/. An error never repeats a value read
from the file, so an address never reaches a log or a traceback.
"""

from __future__ import annotations

import os
import re
import shlex
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from adminsys.core.errors import AdminSysError

DOC = "docs/04-secrets-git-crypt.md"
ENV_DIR_VAR = "ADMINSYS_SECRETS"
HOSTS_FILE = "hosts.toml"
DECLARATIONS_DIR = "hosts"
FAMILIES: tuple[str, ...] = ("rhel", "debian")
DEFAULT_PORT = 22
LOCKED_MAGIC = b"\x00GITCRYPT"
NAME_RE: re.Pattern[str] = re.compile(r"^[A-Z][A-Z0-9]*(_[A-Z0-9]+)*$")
RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "SHELL",
        "USER",
        "LOGNAME",
        "PWD",
        "OLDPWD",
        "IFS",
        "TERM",
        "LANG",
        "EDITOR",
        "DISPLAY",
    }
)
RESERVED_PREFIXES: tuple[str, ...] = ("BASH", "LD_", "SSH_")
ENV_FILE_MODE = 0o600
ENV_DIR_MODE = 0o700

MAX_NAME_LEN = 32
MAX_ADDRESS_LEN = 253
ADDRESS_RE = re.compile(r"^[A-Za-z0-9.:-]+$")
LOGIN_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
KEYS_REQUIRED = ("address", "login", "family")
KEYS_ALLOWED = frozenset({"address", "port", "login", "family"})
ENV_HEADER = "# written by asys hosts env --write; overwritten at every run, do not edit"


class InventoryError(AdminSysError):
    """Base of the inventory refusals; the command line prints it, exit 1."""


class SecretsMissing(InventoryError):
    """No secrets directory, an empty one, or no hosts.toml."""


class SecretsLocked(InventoryError):
    """A file is still git-crypt ciphertext."""


class InventoryInvalid(InventoryError):
    """The TOML or the schema is refused."""


@dataclass(frozen=True)
class Host:
    name: str
    address: str = field(repr=False)
    port: int
    login: str
    family: str


def _missing(path: Path) -> SecretsMissing:
    return SecretsMissing(
        f"host inventory missing: {path} is not there or is empty; "
        f"mount the secrets repository at secrets/ (see {DOC})"
    )


def _locked(path: Path) -> SecretsLocked:
    return SecretsLocked(
        f"host inventory locked: {path} is still encrypted by git-crypt; "
        f"unlock the secrets repository on this machine (see {DOC})"
    )


def _invalid(path: Path, reason: str) -> InventoryInvalid:
    return InventoryInvalid(f"host inventory invalid: {path}: {reason} (see {DOC})")


def default_secrets_dir() -> Path:
    env = os.environ.get(ENV_DIR_VAR)
    if env:
        return Path(env)
    return Path(__file__).parents[2] / "secrets"


def is_locked(path: Path) -> bool:
    try:
        with open(path, "rb") as handle:
            return handle.read(len(LOCKED_MAGIC)) == LOCKED_MAGIC
    except OSError:
        return False


def _name_problem(name: str) -> str | None:
    if len(name) > MAX_NAME_LEN or not NAME_RE.match(name):
        return "a table name is not an upper case shell identifier of at most 32 characters"
    if name in RESERVED_NAMES or name.startswith(RESERVED_PREFIXES):
        return "a table name is reserved by the shell"
    return None


def _host_from_table(path: Path, name: str, table: Mapping[str, Any]) -> Host:
    for key in sorted(table):
        if key not in KEYS_ALLOWED:
            raise _invalid(path, f"[{name}]: unknown key")
    for key in KEYS_REQUIRED:
        if key not in table:
            raise _invalid(path, f"[{name}] {key}: missing")
    address = table["address"]
    if (
        not isinstance(address, str)
        or not address
        or len(address) > MAX_ADDRESS_LEN
        or not ADDRESS_RE.match(address)
    ):
        raise _invalid(
            path,
            f"[{name}] address: must be a non-empty string of at most 253 "
            "letters, digits, dots, colons and hyphens",
        )
    port = table.get("port", DEFAULT_PORT)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise _invalid(path, f"[{name}] port: must be an integer from 1 to 65535")
    login = table["login"]
    if not isinstance(login, str) or not LOGIN_RE.match(login):
        raise _invalid(path, f"[{name}] login: must be a lower case account name")
    family = table["family"]
    if not isinstance(family, str) or family not in FAMILIES:
        raise _invalid(path, f"[{name}] family: must be one of {', '.join(FAMILIES)}")
    return Host(name=name, address=address, port=port, login=login, family=family)


def load_inventory(secrets_dir: Path | None = None) -> dict[str, Host]:
    base = Path(secrets_dir) if secrets_dir is not None else default_secrets_dir()
    if not base.is_dir() or next(iter(base.iterdir()), None) is None:
        raise _missing(base)
    path = base / HOSTS_FILE
    if not path.is_file():
        raise _missing(path)
    if is_locked(path):
        raise _locked(path)
    try:
        data = tomllib.loads(path.read_bytes().decode("utf-8"))
    except UnicodeDecodeError:
        raise _invalid(path, "not valid UTF-8") from None
    except tomllib.TOMLDecodeError as exc:
        match = re.search(r"\(at line (\d+), column (\d+)\)", str(exc))
        where = f"line {match.group(1)}, column {match.group(2)}" if match else "unknown position"
        raise _invalid(path, f"not valid TOML at {where}") from None
    if not data:
        raise _invalid(path, "no host is declared")
    hosts: dict[str, Host] = {}
    for name in sorted(data):
        table = data[name]
        if not isinstance(table, dict):
            raise _invalid(path, "a top-level entry is not a table")
        problem = _name_problem(name)
        if problem is not None:
            raise _invalid(path, problem)
        hosts[name] = _host_from_table(path, name, table)
    return hosts


def declaration_path(name: str, secrets_dir: Path | None = None) -> Path:
    base = Path(secrets_dir) if secrets_dir is not None else default_secrets_dir()
    if not NAME_RE.match(name):
        raise _invalid(
            base / DECLARATIONS_DIR, "the host name is not an upper case shell identifier"
        )
    path = base / DECLARATIONS_DIR / f"{name}.toml"
    if not path.is_file():
        raise _missing(path)
    if is_locked(path):
        raise _locked(path)
    return path


def render_list(hosts: Mapping[str, Host]) -> str:
    if not hosts:
        return ""
    width = max(len(name) for name in hosts)
    return "\n".join(f"{name.ljust(width)}  {hosts[name].family}" for name in sorted(hosts))


def render_env(hosts: Mapping[str, Host]) -> str:
    return "\n".join(f"export {name}={shlex.quote(hosts[name].address)}" for name in sorted(hosts))


def env_file_path() -> Path:
    return Path.home() / ".config" / "adminsys" / "hosts.env"


def write_env_file(hosts: Mapping[str, Host], path: Path | None = None) -> Path:
    default = path is None
    target = env_file_path() if path is None else Path(path)
    directory = target.parent
    created = not directory.is_dir()
    directory.mkdir(parents=True, mode=ENV_DIR_MODE, exist_ok=True)
    if default or created:
        os.chmod(directory, ENV_DIR_MODE)
    body = "\n".join(line for line in (ENV_HEADER, render_env(hosts)) if line) + "\n"
    tmp = directory / f".{target.name}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, ENV_FILE_MODE)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(body)
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return target
