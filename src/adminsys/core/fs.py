"""Read the machine's files, under the real root or a fake one."""

from __future__ import annotations

import grp
import pwd
from pathlib import Path


class Fs:
    def __init__(self, root: Path = Path("/")) -> None:
        self.root = Path(root)

    def path(self, p: str) -> Path:
        """p is absolute; returns root / p."""
        return self.root / p.lstrip("/")

    def exists(self, p: str) -> bool:
        return self.path(p).exists()

    def read_text(self, p: str) -> str:
        return self.path(p).read_text()

    def listdir(self, p: str) -> list[str]:
        target = self.path(p)
        if not target.is_dir():
            return []
        return sorted(entry.name for entry in target.iterdir())

    def stat_mode(self, p: str) -> int | None:
        try:
            return self.path(p).stat().st_mode & 0o7777
        except FileNotFoundError:
            return None

    def owner(self, p: str) -> tuple[str, str] | None:
        try:
            st = self.path(p).stat()
        except FileNotFoundError:
            return None
        try:
            user = pwd.getpwuid(st.st_uid).pw_name
        except KeyError:
            user = str(st.st_uid)
        try:
            group = grp.getgrgid(st.st_gid).gr_name
        except KeyError:
            group = str(st.st_gid)
        return (user, group)
