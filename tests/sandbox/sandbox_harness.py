"""A disposable machine for integration tests: a user namespace with its own root.

No container engine and no root are needed. It holds a real kernel's users, groups, modes,
ACLs and sudo, so what asys writes is checked by what the kernel then allows. The root of the
namespace is the calling user on the host, so boot.sh detaches the host's tree with
pivot_root and drops the capabilities to mount or chroot; test_sandbox_boundary.py holds it
to that. It is a test fixture for this repository's code, not a jail for hostile code.

It is not a whole distribution: no systemd, no package manager. Only roles that need
neither run here; packages and services stay with tests/containers and a real host.
"""

from __future__ import annotations

import functools
import shlex
import shutil
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
UNSHARE = [
    "unshare",
    "--user",
    "--map-root-user",
    "--map-auto",
    "--mount",
    "--pid",
    "--fork",
    "--net",
    "--uts",
    "--ipc",
]
TOOLS = ("unshare", "newuidmap", "newgidmap", "setpriv", "setfacl", "getfacl", "sudo", "visudo")
TIMEOUT = 60  # seconds for one command: a hung one fails, it does not hang the suite


@functools.cache
def unavailable() -> str:
    """ "" when the sandbox can run on this machine, else why it cannot."""
    missing = [t for t in TOOLS if shutil.which(t) is None]
    if missing:
        return f"missing {', '.join(missing)}"
    probe = subprocess.run(
        [*UNSHARE, "mount", "-t", "tmpfs", "probe", "/mnt"], capture_output=True, text=True
    )
    return "" if probe.returncode == 0 else f"user namespaces unusable: {probe.stderr.strip()}"


@dataclass(frozen=True)
class Result:
    command: str
    returncode: int
    output: str

    def check(self) -> Result:
        assert self.returncode == 0, f"$ {self.command}\n{self.output}"
        return self


class Sandbox:
    """One machine, kept alive by one shell. Use as a context manager."""

    def __init__(self) -> None:
        self.proc = subprocess.Popen(
            [*UNSHARE, "bash", str(HERE / "boot.sh"), str(REPO)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

    def __enter__(self) -> Sandbox:
        self.run("true").check()
        return self

    def __exit__(self, *exc: object) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.close()
        self.proc.wait(timeout=30)

    def run(self, command: str) -> Result:
        """Run a shell command as the sandbox's root; stdout and stderr are merged."""
        assert self.proc.stdin is not None and self.proc.stdout is not None
        mark = f"__end_{uuid.uuid4().hex}"
        self.proc.stdin.write(
            f"timeout {TIMEOUT} bash -c {shlex.quote(command)} </dev/null 2>&1;"
            f" printf '\\n{mark} %s\\n' $?\n"
        )
        self.proc.stdin.flush()
        lines: list[str] = []
        for line in self.proc.stdout:
            if line.startswith(mark):
                return Result(command, int(line.split()[1]), "".join(lines).rstrip("\n"))
            lines.append(line)
        raise RuntimeError(f"the sandbox died on: {command}\n{''.join(lines)}")

    def as_user(self, user: str, command: str) -> Result:
        """Run as `user`, with the groups the machine gives that user now."""
        return self.run(f"runuser -u {shlex.quote(user)} -- bash -c {shlex.quote(command)}")

    def write(self, path: str, text: str) -> None:
        self.run(f"printf %s {shlex.quote(text)} > {shlex.quote(path)}").check()
