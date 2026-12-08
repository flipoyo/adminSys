"""Container harness: start a disposable machine, run adminSys in it, read its state.

Machine-changing commands run ONLY inside the container. The repository is copied
into the container (never mounted writable), so nothing reaches the workstation.

Containers run systemd as PID 1 (/sbin/init). Podman gets --systemd=always. Docker has no
such flag, so it gets --privileged --cgroupns=host with tmpfs on /run and /tmp: that is the
equivalent, and acceptable because the container is disposable and removed after the test.

Notes: `run_asys` needs the adminsys package installed inside the container (wave B does
that); `MachineState.enabled_units` is only meaningful once systemd runs, which `start`
waits for.
"""

from __future__ import annotations

import shutil
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
FAMILIES = {"rhel": "Containerfile.almalinux", "debian": "Containerfile.debian"}
REMOTE_ROOT = "/opt/adminsys"
IMAGE_PREFIX = "adminsys-test"
ALMA_TAG = "10"  # AlmaLinux release of the rhel family; not verified without an engine
BUILD_ARGS = {"rhel": ["--build-arg", f"ALMA_TAG={ALMA_TAG}"], "debian": []}

# One shell script prints the machine's state as `## section` blocks.
_STATE_SCRIPT = r"""
echo "## os-release"; . /etc/os-release; echo "${ID}"
echo "## packages"
if command -v rpm >/dev/null 2>&1; then rpm -qa --qf '%{NAME}\n'
else dpkg-query -W -f='${Package}\n'; fi | sort
echo "## users"; cut -d: -f1 /etc/passwd | sort
echo "## groups"; cut -d: -f1 /etc/group | sort
echo "## enabled-units"
ls /etc/systemd/system/*.wants 2>/dev/null | grep '\.service$' | sort -u
echo "## sshd-config"
grep -hEv '^[[:space:]]*(#|$)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | sort
true
"""


def find_engine() -> str | None:
    """Return 'podman' or 'docker' when usable, else None (tests then skip)."""
    for name in ("podman", "docker"):
        if shutil.which(name) is None:
            continue
        try:
            probe = subprocess.run([name, "info"], capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if probe.returncode == 0:
            return name
    return None


@dataclass
class MachineState:
    """What a container looks like at one moment."""

    os_id: str = ""
    packages: set[str] = field(default_factory=set)
    users: set[str] = field(default_factory=set)
    groups: set[str] = field(default_factory=set)
    enabled_units: set[str] = field(default_factory=set)
    sshd_config: list[str] = field(default_factory=list)

    @classmethod
    def parse(cls, text: str) -> MachineState:
        sections: dict[str, list[str]] = {}
        current = ""
        for line in text.splitlines():
            if line.startswith("## "):
                current = line[3:].strip()
                sections[current] = []
            elif current and line.strip():
                sections[current].append(line.strip())
        osr = sections.get("os-release") or [""]
        return cls(
            os_id=osr[0],
            packages=set(sections.get("packages", [])),
            users=set(sections.get("users", [])),
            groups=set(sections.get("groups", [])),
            enabled_units=set(sections.get("enabled-units", [])),
            sshd_config=sections.get("sshd-config", []),
        )


class Container:
    """One disposable machine of a family. Use as a context manager."""

    def __init__(self, engine: str, family: str) -> None:
        if family not in FAMILIES:
            raise ValueError(f"unknown family {family!r}; expected one of {sorted(FAMILIES)}")
        self.engine = engine
        self.family = family
        self.image = f"{IMAGE_PREFIX}-{family}"
        self.name = f"{IMAGE_PREFIX}-{family}-{uuid.uuid4().hex[:8]}"
        self.started = False

    def _engine(
        self, *args: str, check: bool = True, timeout: int | None = 900
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.engine, *args], capture_output=True, text=True, check=check, timeout=timeout
        )

    def start(self) -> Container:
        self._engine(
            "build",
            *BUILD_ARGS[self.family],
            "-t",
            self.image,
            "-f",
            str(HERE / FAMILIES[self.family]),
            str(HERE),
        )
        if self.engine == "podman":
            flags = ["--systemd=always"]
        else:
            flags = ["--privileged", "--cgroupns=host", "--tmpfs", "/run", "--tmpfs", "/tmp"]
        self._engine("run", "-d", "--name", self.name, *flags, self.image)
        self.started = True
        self.wait_for_systemd()
        self.copy_repo()
        return self

    def wait_for_systemd(self, seconds: int = 60) -> None:
        """Block until systemd has finished booting (running or degraded)."""
        probe = (
            f"for _ in $(seq {seconds}); do "
            "s=$(systemctl is-system-running 2>/dev/null); "
            'case "$s" in running|degraded) exit 0;; esac; sleep 1; done; exit 1'
        )
        if self.run(probe, timeout=seconds + 30).returncode != 0:
            raise RuntimeError("systemd did not finish booting in the container")

    def copy_repo(self) -> None:
        """Copy the working tree (no .git, secrets, caches or agent files) to REMOTE_ROOT."""
        self._engine("exec", self.name, "mkdir", "-p", REMOTE_ROOT)
        excludes = [
            ".git",
            ".pixi",
            ".claude",
            "secrets",
            "__pycache__",
            ".agent",
            "ComplexGitSync",
            ".pytest_cache",
            ".ruff_cache",
            "*.egg-info",
        ]
        tar_cmd = ["tar", "-C", str(REPO_ROOT)]
        tar_cmd += [f"--exclude={e}" for e in excludes] + ["-cf", "-", "."]
        tar = subprocess.Popen(tar_cmd, stdout=subprocess.PIPE)
        extract = subprocess.run(
            [self.engine, "exec", "-i", self.name, "tar", "-C", REMOTE_ROOT, "-xf", "-"],
            stdin=tar.stdout,
            capture_output=True,
            timeout=300,
        )
        tar.wait()
        if tar.returncode != 0 or extract.returncode != 0:
            raise RuntimeError(f"copying the repository failed: {extract.stderr.decode()}")

    def run(
        self, command: str, check: bool = False, timeout: int | None = 900
    ) -> subprocess.CompletedProcess[str]:
        """Run a shell command as root inside the container, from the repository copy."""
        return self._engine(
            "exec",
            "-e",
            f"ADMINSYS_ROOT={REMOTE_ROOT}",
            "-w",
            REMOTE_ROOT,
            self.name,
            "bash",
            "-c",
            command,
            check=check,
            timeout=timeout,
        )

    def run_common(
        self, script: str, *args: str, timeout: int | None = 1800
    ) -> subprocess.CompletedProcess[str]:
        """Run common/<script>.sh inside the container."""
        return self.run(" ".join(["bash", f"common/{script}.sh", *args]), timeout=timeout)

    def run_asys(self, *args: str, timeout: int | None = 1800) -> subprocess.CompletedProcess[str]:
        """Run asys inside the container (the package must be installed there)."""
        return self.run(" ".join(["asys", *args]), timeout=timeout)

    def state(self) -> MachineState:
        return MachineState.parse(self.run(_STATE_SCRIPT, check=True).stdout)

    def remove(self) -> None:
        if self.started:
            self._engine("rm", "-f", self.name, check=False, timeout=120)
            self.started = False

    def __enter__(self) -> Container:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.remove()
