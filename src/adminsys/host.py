"""The host: what a Resource may touch of the machine, and `asys detect`.

Lane L1. ``render_detect`` prints the eight lines of ``bin/sys detect``.
"""

from __future__ import annotations

import os
import shlex
import socket
from dataclasses import dataclass
from typing import TYPE_CHECKING

from adminsys import __version__
from adminsys.core.errors import UnsupportedFamily
from adminsys.core.fs import Fs
from adminsys.core.runner import Runner
from adminsys.os import get_family

if TYPE_CHECKING:
    from adminsys.levels import Level
    from adminsys.os.base import OsFamily

_RHEL_IDS = {"rhel", "fedora", "centos", "almalinux", "rocky"}
_DEBIAN_IDS = {"debian", "ubuntu"}


@dataclass
class Host:
    """Satisfies HostProtocol."""

    name: str
    os: OsFamily
    runner: Runner
    fs: Fs
    level: Level | None = None
    pretty_name: str = ""  # PRETTY_NAME of /etc/os-release


def parse_os_release(text: str) -> dict[str, str]:
    """KEY=value lines of os-release, with shell quoting removed."""
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        try:
            parts = shlex.split(value)
        except ValueError:
            parts = [value.strip("\"'")]
        out[key.strip()] = " ".join(parts)
    return out


def _family_from_release(info: dict[str, str]) -> str:
    """Same rule as detect_family of lib/common.sh: rhel clones first, then debian ones."""
    ids = set(f"{info.get('ID', '')} {info.get('ID_LIKE', '')}".split())
    if ids & _RHEL_IDS:
        return "rhel"
    if ids & _DEBIAN_IDS:
        return "debian"
    raise UnsupportedFamily(
        f"unsupported system (ID={info.get('ID', '')!r}, ID_LIKE={info.get('ID_LIKE', '')!r}); "
        "override with family='rhel' or 'debian' (ADMINSYS_FAMILY)"
    )


def detect_host(
    fs: Fs | None = None,
    runner: Runner | None = None,
    name: str | None = None,
    level: Level | None = None,
    family: str | None = None,
) -> Host:
    """Build the Host of this machine.

    family: explicit override, else ADMINSYS_FAMILY, else ID / ID_LIKE of the fs
    /etc/os-release. Raises UnsupportedFamily.
    """
    fs = fs if fs is not None else Fs()
    runner = runner if runner is not None else Runner()
    info: dict[str, str] = {}
    try:
        info = parse_os_release(fs.read_text("/etc/os-release"))
    except (FileNotFoundError, OSError):
        pass
    chosen = family or os.environ.get("ADMINSYS_FAMILY") or _family_from_release(info)
    return Host(
        name=name if name is not None else socket.gethostname(),
        os=get_family(chosen),
        runner=runner,
        fs=fs,
        level=level,
        pretty_name=info.get("PRETTY_NAME", ""),
    )


def _version() -> str:
    return __version__


def render_detect(host: Host) -> str:
    """The eight lines of `bin/sys detect`, same labels, same column."""
    o = host.os
    rows = [
        ("adminSys", _version()),
        ("family", f"{o.family}  ({o.label})"),
        ("pretty name", host.pretty_name or "?"),
        ("pkg manager", o.pkg_manager),
        ("admin group", o.admin_group),
        ("ssh service", o.ssh_unit),
        ("MAC", o.mac),
        ("os layer", f"os/{o.family}/"),
    ]
    return "\n".join(f"{label:<13}: {value}" for label, value in rows)
