"""packages.ini as data, and the parts of an OS family that do not depend on which one.

Lane L1. The packages.ini files stay at ``os/<family>/packages.ini`` in the repository root;
this module only reads them. ``OsFamily`` (os/base.py) calls it for its package data.
"""

from __future__ import annotations

import os
from pathlib import Path

#: the groups `sys base` installs by default (GROUPS_DEFAULT of common/base.sh)
DEFAULT_GROUPS: tuple[str, ...] = (
    "core",
    "editors",
    "git",
    "monitor",
    "network",
    "ssh",
    "crypt",
    "security",
    "containers",
)


def repo_root() -> Path:
    """The repository root: ADMINSYS_ROOT, else three levels above src/adminsys/os/."""
    env = os.environ.get("ADMINSYS_ROOT")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[3]


def packages_ini_path(family: str) -> Path:
    """Path of ``os/<family>/packages.ini`` under the repository root."""
    return repo_root() / "os" / family / "packages.ini"


def read_packages_ini(path: Path) -> dict[str, list[str]]:
    """Parse packages.ini the way ``pkg_group`` of lib/common.sh does.

    Blank lines and lines starting with ``#`` are skipped, ``[name]`` opens a group, every
    other line holds whitespace-separated package names of the open group. A group that
    appears twice is concatenated. Lines before the first section are ignored.
    """
    groups: dict[str, list[str]] = {}
    current: str | None = None
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            groups.setdefault(current, [])
            continue
        if current is not None:
            groups[current].extend(line.split())
    return groups
