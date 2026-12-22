"""File resource: the text, owner, group and mode of one file, written after a check (lane RS)."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from typing import ClassVar

from adminsys.core.change import Change
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.types import HostProtocol

_MODE_RE = re.compile(r"^[0-7]{3,4}$")


@dataclass(frozen=True)
class File(Resource):
    """One text file. Its directory must exist (a Directory listed before makes it).

    The command writes the content to a temporary file, runs `check_cmd` on that copy
    (`{path}` stands for it) and installs it only when the check succeeds: a failing check
    never touches the real file. The temporary file is removed in every case.
    """

    kind: ClassVar[str] = "file"

    path: str
    content: str
    owner: str = "root"
    group: str = "root"
    mode: str = "0644"
    check_cmd: str = ""

    def __post_init__(self) -> None:
        if not self.path.startswith("/"):
            raise ValueError(f"file path must be absolute: {self.path!r}")
        if "\0" in self.content:
            raise ValueError("file content holds a NUL")
        if not _MODE_RE.match(self.mode):
            raise ValueError(f"invalid mode {self.mode!r}")

    def describe(self) -> str:
        return f"file {self.path}"

    def _diff(self, host: HostProtocol) -> dict[str, str] | None:
        """None when the file is absent, else what differs (empty when satisfied)."""
        fs = host.fs
        if not fs.exists(self.path):
            return None
        diff: dict[str, str] = {}
        try:
            text: str | None = fs.read_text(self.path)
        except (OSError, UnicodeDecodeError):
            text = None
        if text != self.content:
            diff["content"] = "differs"
        owner = fs.owner(self.path)
        if owner is None or owner[0] != self.owner:
            diff["owner"] = owner[0] if owner else ""
        if owner is None or owner[1] != self.group:
            diff["group"] = owner[1] if owner else ""
        mode = fs.stat_mode(self.path)
        if mode is None or mode != int(self.mode, 8):
            diff["mode"] = "" if mode is None else format(mode, "04o")
        return diff

    def check(self, host: HostProtocol) -> ResourceState:
        diff = self._diff(host)
        if diff is None:
            return ResourceState(present=False, current={})
        return ResourceState(present=not diff, current=diff)

    def _command(self) -> str:
        steps = [f'tmp=$(mktemp) && printf %s {shlex.quote(self.content)} > "$tmp"']
        if self.check_cmd:
            steps.append(self.check_cmd.replace("{path}", '"$tmp"'))
        steps.append(
            f"install -o {shlex.quote(self.owner)} -g {shlex.quote(self.group)} "
            f'-m {self.mode} "$tmp" {shlex.quote(self.path)}'
        )
        script = " && ".join(steps) + '; rc=$?; rm -f "$tmp"; exit $rc'
        return f"sh -c {shlex.quote(script)}"

    def plan(self, host: HostProtocol) -> list[Change]:
        label = self.describe()
        wanted = f"{self.owner}:{self.group} {self.mode}"
        diff = self._diff(host)
        if diff is None:
            return [Change("+", label, self._command(), wanted)]
        if not diff:
            return [Change("=", label, "", wanted)]
        return [Change("~", label, self._command(), " ".join(diff))]
