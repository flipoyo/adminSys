"""The fakes every lane tests with (AdditionalSpecs.md section 8.8)."""

from __future__ import annotations

import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from adminsys.core.errors import CommandFailed
from adminsys.core.fs import Fs
from adminsys.core.runner import Runner, RunResult
from adminsys.os.base import OsFamily

if TYPE_CHECKING:
    from adminsys.levels import Level


class FakeOsFamily(OsFamily):
    """Family "fake": every command is a recognisable string, e.g. "fake-install x"."""

    family = "fake"
    label = "Fake"
    pkg_manager = "fakepm"
    mac = "fakemac"
    admin_group = "fakeadmin"
    ssh_unit = "fakessh"
    SERVICE_UNITS: ClassVar[Mapping[str, str]] = {
        "ssh": "fakessh",
        "firewall": "fakefw",
        "intrusion-guard": "fakeguard",
        "time-sync": "faketime",
        "auto-update": "fakeupdate",
    }

    def __init__(self, groups: Mapping[str, Sequence[str]] | None = None) -> None:
        self._groups = {k: list(v) for k, v in (groups or {}).items()}

    def _read_groups(self) -> dict[str, list[str]]:
        return self._groups

    def pkg_installed_cmd(self, pkg: str) -> str:
        return f"fake-installed {pkg}"

    def pkg_install_cmd(self, pkg: str) -> str:
        return f"fake-install {pkg}"

    def pkg_refresh_cmd(self) -> str:
        return "fake-refresh"

    def upgrade_cmd(self) -> str:
        return "fake-upgrade"

    def autoremove_cmd(self) -> str:
        return "fake-autoremove"

    def list_updates_cmd(self) -> str:
        return "fake-list-updates"

    def needs_reboot_cmd(self) -> str:
        return "fake-needs-reboot"

    def extra_repos_cmds(self) -> list[str]:
        return ["fake-extra-repo"]

    def fix_context_cmd(self, path: str) -> str | None:
        return f"fake-fix-context {path}"

    def service_enabled_cmd(self, service_id: str) -> str:
        return f"fake-svc-enabled {self.service_unit(service_id)}"

    def service_enable_cmd(self, service_id: str) -> str:
        return f"fake-svc-enable {self.service_unit(service_id)}"

    def service_disable_cmd(self, service_id: str) -> str:
        return f"fake-svc-disable {self.service_unit(service_id)}"

    def service_reload_cmd(self, service_id: str) -> str:
        return f"fake-svc-reload {self.service_unit(service_id)}"

    def firewall_rule_present_cmd(self, rule: Any) -> str:
        return f"fake-fw-present {rule.rule_kind} {rule.value} {rule.proto}"

    def firewall_rule_add_cmd(self, rule: Any) -> str:
        return f"fake-fw-add {rule.rule_kind} {rule.value} {rule.proto}"


class FakeRunner(Runner):
    """A Runner with no subprocess; answers come from a table."""

    def __init__(
        self,
        responses: Mapping[str, RunResult | int] | None = None,
        default_returncode: int = 0,
        root: bool = True,
        default_query_returncode: int | None = None,
    ) -> None:
        super().__init__()
        self.default_returncode = default_returncode
        self.default_query_returncode = (
            default_returncode if default_query_returncode is None else default_query_returncode
        )
        self.root = root
        self.calls: list[str] = []
        self.queries: list[str] = []
        self._state: dict[str, RunResult] = {}
        self._applied: dict[str, list[str]] = {}
        for command, response in (responses or {}).items():
            if isinstance(response, RunResult):
                self._state[command] = response
            else:
                self.set_state(command, response)

    def set_state(self, command: str, returncode: int, stdout: str = "") -> None:
        """What a later run() or query() of exactly that command returns."""
        self._state[command] = RunResult(command, returncode, stdout, "")

    def mark_applied(self, run_command: str, query_command: str) -> None:
        """A run() of run_command makes query_command return 0 from then on."""
        self._applied.setdefault(run_command, []).append(query_command)

    def _answer(self, command: str, default: int) -> RunResult:
        found = self._state.get(command)
        if found is not None:
            return found
        return RunResult(command, default, "", "")

    def run(self, command: str, *, check: bool = True, input: str | None = None) -> RunResult:
        self.calls.append(command)
        result = self._answer(command, self.default_returncode)
        if result.ok():
            for query_command in self._applied.get(command, []):
                self.set_state(query_command, 0)
        if check and not result.ok():
            raise CommandFailed(command, result.returncode, result.stderr)
        return result

    def query(self, command: str) -> RunResult:
        self.queries.append(command)
        return self._answer(command, self.default_query_returncode)

    def is_root(self) -> bool:
        return self.root


class FakeRootFs(Fs):
    """An Fs over a temporary directory; ownership is recorded, not chowned."""

    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self._owners: dict[str, tuple[str, str]] = {}

    def put(
        self,
        p: str,
        text: str = "",
        mode: int = 0o644,
        owner: tuple[str, str] = ("root", "root"),
    ) -> None:
        target = self.path(p)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        target.chmod(mode)
        self._owners[target.as_posix()] = owner

    def owner(self, p: str) -> tuple[str, str] | None:
        if not self.exists(p):
            return None
        return self._owners.get(self.path(p).as_posix(), ("root", "root"))

    def os_release(self, id: str, id_like: str = "", pretty: str = "") -> None:
        lines = [f"ID={id}"]
        if id_like:
            lines.append(f'ID_LIKE="{id_like}"')
        if pretty:
            lines.append(f'PRETTY_NAME="{pretty}"')
        self.put("/etc/os-release", "\n".join(lines) + "\n")


def make_host(
    family: OsFamily | None = None,
    level: Level | None = None,
    root: bool = True,
    fs_root: Path | None = None,
) -> Any:
    """A Host (L1's adminsys.host.Host) built from the fakes."""
    from adminsys.host import Host

    if fs_root is None:
        fs_root = Path(tempfile.mkdtemp(prefix="adminsys-fakefs-"))
    return Host(
        name="fakehost",
        os=family or FakeOsFamily(),
        runner=FakeRunner(root=root),
        fs=FakeRootFs(fs_root),
        level=level,
    )
