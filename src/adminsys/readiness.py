"""twin-ready: is each declared twin ready for ORX, DEVX and USRX? Read-only (section 8.16.7).

Every probe goes through host.runner.query (`runuser -u <profile user> -- bash -c 'test ...'`,
`sudo -l -U <profile user>`) and host.fs; nothing is written. Acting as the profile users needs
root: `twin_ready` raises NotRootError otherwise.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Literal

from adminsys.core.errors import AdminSysError
from adminsys.core.types import HostProtocol
from adminsys.engine.apply import require_root
from adminsys.gate.schema import Gate, Twin
from adminsys.roles.tw_connect import CGITSYNC, GATE_PATH, GENKEY_PYTHON, checkout_root

Side = Literal["ORX", "DEVX", "USRX"]

PROFILE_USER: dict[str, str] = {"ORX": "as-orx", "DEVX": "as-devx", "USRX": "as-usrx"}
KEYS_ROOT = "/var/lib/twin-keys"
SERVE_ACCOUNT = "(serve)"  # the account of the host's own report
DATA_ROOT = "/data/twin"
HOME_ROOT = "/home"
# The first three names of twin_host.HOME_ACL_EXCLUDE are the three secret folders of a home
# (the guards allow those names in roles/twin_host.py only).
SECRET_COUNT = 3


@dataclass(frozen=True)
class Check:
    side: Side
    name: str
    ok: bool
    detail: str = ""


@dataclass(frozen=True)
class Readiness:
    account: str
    checks: tuple[Check, ...]

    def ok(self) -> bool:
        return all(c.ok for c in self.checks)


def _secret_names() -> tuple[str, ...]:
    from adminsys.roles import twin_host

    return tuple(twin_host.HOME_ACL_EXCLUDE[:SECRET_COUNT])


class _Prober:
    """The reads of one run, with the answers kept so that each is asked once."""

    def __init__(self, host: HostProtocol) -> None:
        self.host = host
        self._alive: dict[str, str] = {}
        self._sudo: dict[str, tuple[bool, str]] = {}

    def unavailable(self, user: str) -> str:
        """ "" when commands can be run as `user`, else the reason."""
        if user not in self._alive:
            res = self.host.runner.query(f"runuser -u {shlex.quote(user)} -- true")
            self._alive[user] = "" if res.returncode == 0 else f"cannot run commands as {user}"
        return self._alive[user]

    def can(self, user: str, path: str, tests: str) -> bool:
        """True when `user` passes every test of `tests` ("r", "rx", "w", "rwx") on path."""
        return self._test(user, " -a ".join(f"-{t} {shlex.quote(path)}" for t in tests))

    def _test(self, user: str, expr: str) -> bool:
        # The builtin of bash asks the kernel (access(2)). Some external `test` binaries
        # (uutils, on Ubuntu) read the mode bits only and are wrong on every ACL.
        command = f"runuser -u {shlex.quote(user)} -- bash -c {shlex.quote(f'test {expr}')}"
        return self.host.runner.query(command).returncode == 0

    def refused(self, user: str, path: str) -> bool:
        """True when `user` can neither read nor traverse path."""
        q = shlex.quote(path)
        return not self._test(user, f"-r {q} -o -x {q}")

    def sudo_rules(self, user: str) -> tuple[bool, str]:
        if user not in self._sudo:
            res = self.host.runner.query(f"sudo -l -U {shlex.quote(user)}")
            self._sudo[user] = (res.returncode == 0, res.stdout)
        return self._sudo[user]


def _gate_listed(listing: str) -> bool:
    """True when `sudo -l` gives tw-gate as root: the Defaults line alone names it too.

    sudo prints the rule with its "*"; sudo-rs (Ubuntu) leaves it out.
    """
    pattern = rf"\(root\)[^\n]*NOPASSWD:[^\n]*(?<!\S){re.escape(GATE_PATH)}(?: \*)?[ \t]*(?=,|$)"
    return re.search(pattern, listing, re.MULTILINE) is not None


def _plan_empty(host: HostProtocol, gate: Gate) -> Check:
    from adminsys.engine.plan import build_plan
    from adminsys.roles.role import load_role

    serve, keys = gate.serve, gate.keys
    try:
        twin_host: dict[str, object] = {
            "twins": gate.twins,
            "profiles": gate.profiles,
            "orx": gate.orx,
        }
        if serve is not None:
            twin_host["serve"] = True
        roles = [
            load_role("twin-host", **twin_host),
            load_role("tw-connect", twins=gate.twins, serve=serve),
        ]
        if serve is not None or keys:
            entry = load_role(
                "host-entry", serve=serve is not None, profiles=gate.profiles, keys=keys
            )
            roles.append(entry)
        plan = build_plan(host, roles)
    except (AdminSysError, ValueError, OSError) as exc:
        return Check("ORX", "plan-empty", False, f"cannot plan: {exc}")
    totals = plan.totals()
    refused = len(plan.refusals())
    ok = totals.add == 0 and totals.change == 0 and refused == 0
    detail = f"{totals.add} to add, {totals.change} to change" + (
        f", {refused} refused" if refused else ""
    )
    return Check("ORX", "plan-empty", ok, "" if ok else detail)


def _acl_tree(host: HostProtocol, twin: Twin, deep: bool) -> Check:
    from adminsys.resources.directory import AclEntry
    from adminsys.resources.tree_acl import TreeAcl

    entries = (AclEntry("group", "as-devx", "rwx"), AclEntry("group", "as-usrx", "r-x"))
    defaults = tuple(
        AclEntry(e.principal_kind, e.principal, e.perms, default=True) for e in entries
    )
    try:
        resource = TreeAcl(
            path=f"{HOME_ROOT}/{twin.account}",
            entries=entries,
            default_entries=defaults,
            exclude=_exclude(),
            depth=None if deep else 1,
        )
        changes = resource.plan(host)
    except (AdminSysError, ValueError) as exc:
        return Check("ORX", "acl-tree", False, f"cannot check: {exc}")
    todo = [c for c in changes if c.runs()]
    return Check("ORX", "acl-tree", not todo, "" if not todo else f"{len(todo)} to fix")


def _exclude() -> tuple[str, ...]:
    from adminsys.roles import twin_host

    return tuple(twin_host.HOME_ACL_EXCLUDE)


def _guard(
    side: Side, name: str, probe: _Prober, user: str, fn: Callable[[], tuple[bool, str]]
) -> Check:
    """Run one check; a check that cannot run is not ok, with its reason."""
    reason = probe.unavailable(user)
    if reason:
        return Check(side, name, False, reason)
    try:
        ok, detail = fn()
    except (AdminSysError, ValueError, OSError) as exc:
        return Check(side, name, False, f"cannot check: {exc}")
    return Check(side, name, ok, "" if ok else detail)


def _present(host: HostProtocol, path: str) -> bool:
    return host.fs.exists(path)


def _twin_checks(
    host: HostProtocol, gate: Gate, twin: Twin, deep: bool, probe: _Prober, plan_check: Check
) -> tuple[Check, ...]:
    a = twin.account
    var, keys = twin.area, f"{KEYS_ROOT}/{a}"
    data, home = f"{DATA_ROOT}/{a}", f"{HOME_ROOT}/{a}"
    orx, devx, usrx = PROFILE_USER["ORX"], PROFILE_USER["DEVX"], PROFILE_USER["USRX"]

    def readable(user: str, path: str, tests: str = "rx") -> Callable[[], tuple[bool, str]]:
        def run() -> tuple[bool, str]:
            if not _present(host, path):
                return False, f"{path} is absent"
            return probe.can(user, path, tests), f"{user} cannot reach {path}"

        return run

    def denied(user: str, path: str) -> Callable[[], tuple[bool, str]]:
        def run() -> tuple[bool, str]:
            if not _present(host, path):
                return False, f"{path} is absent"
            return probe.refused(user, path), f"{user} reaches {path}"

        return run

    def secrets_denied(user: str) -> Callable[[], tuple[bool, str]]:
        def run() -> tuple[bool, str]:
            open_ = [n for n in _secret_names() if not probe.refused(user, f"{home}/{n}")]
            return not open_, f"{user} reaches {', '.join(open_)}"

        return run

    def not_writable(user: str, path: str) -> Callable[[], tuple[bool, str]]:
        def run() -> tuple[bool, str]:
            if not _present(host, path):
                return False, f"{path} is absent"
            return not probe.can(user, path, "w"), f"{user} writes {path}"

        return run

    return (
        plan_check,
        _guard("ORX", "var-readable", probe, orx, readable(orx, var)),
        _guard("ORX", "keys-readable", probe, orx, readable(orx, keys)),
        _acl_tree(host, twin, deep),
        _guard("DEVX", "data-writable", probe, devx, readable(devx, data, "rwx")),
        _guard("DEVX", "home-readable", probe, devx, readable(devx, home)),
        _guard("DEVX", "home-secrets-denied", probe, devx, secrets_denied(devx)),
        _guard("DEVX", "var-denied", probe, devx, denied(devx, var)),
        _guard("USRX", "data-denied", probe, usrx, denied(usrx, data)),
        _guard("USRX", "var-denied", probe, usrx, denied(usrx, var)),
        _guard("USRX", "home-readable", probe, usrx, readable(usrx, home)),
        _guard("USRX", "home-not-writable", probe, usrx, not_writable(usrx, home)),
    )


def _environment_checks(probe: _Prober) -> tuple[Check, Check]:
    """The two environments serving runs as as-orx; the detail names what installs them.

    Read only: asys installs neither, and without them the first tw-connect fails.
    """
    host, root = probe.host, checkout_root()
    orx = PROFILE_USER["ORX"]

    def cgs_env() -> tuple[bool, str]:
        cgitsync = f"{root}/{CGITSYNC}"
        fix = f"cd {shlex.quote(str(root))} && pixi install -e cgs"
        return probe.can(orx, cgitsync, "x"), f"{orx} cannot run {cgitsync}: as root, {fix}"

    def genkey_env() -> tuple[bool, str]:
        folder, python = f"{root}/sshKeyGen", f"{root}/{GENKEY_PYTHON}"
        fix = f"cd {shlex.quote(folder)} && pixi install"
        if not _present(host, folder):
            return False, (
                f"{folder} is absent: install with .config/asys.cgs, then as root, {fix}"
            )
        command = (
            f"runuser -u {orx} -- {shlex.quote(python)} -I -B -c {shlex.quote('import sshKeyGen')}"
        )
        done = host.runner.query(command).returncode == 0
        return done, f"{orx} cannot import sshKeyGen with {python}: as root, {fix}"

    return (
        _guard("ORX", "cgs-env", probe, orx, cgs_env),
        _guard("ORX", "genkey-env", probe, orx, genkey_env),
    )


def _serve_report(probe: _Prober, plan_check: Check) -> Readiness:
    """The host's own report on a serving GATE: true of it with or without a twin."""
    usrx = PROFILE_USER["USRX"]

    def gate_rule() -> tuple[bool, str]:
        listed, text = probe.sudo_rules(usrx)
        if not listed:
            return False, f"sudo -l -U {usrx} failed"
        return _gate_listed(text), f"{usrx} may not run {GATE_PATH}"

    gate_usr = _guard("USRX", "gate-usr", probe, usrx, gate_rule)
    return Readiness(SERVE_ACCOUNT, (plan_check, gate_usr, *_environment_checks(probe)))


def twin_ready(
    host: HostProtocol, gate: Gate, accounts: Sequence[str] = (), deep: bool = False
) -> list[Readiness]:
    """The readiness of each declared twin, or of `accounts`; ValueError for an undeclared one."""
    declared = {t.account: t for t in gate.twins}
    for account in accounts:
        if account not in declared:
            raise ValueError(f"no twin with the account {account!r} is declared")
    require_root(host)
    wanted = [declared[a] for a in accounts] if accounts else list(gate.twins)
    probe = _Prober(host)
    served = not accounts and gate.serve is not None
    if not wanted and not served:
        return []
    plan_check = _plan_empty(host, gate)
    reports = [
        Readiness(t.account, _twin_checks(host, gate, t, deep, probe, plan_check)) for t in wanted
    ]
    if served:
        reports.append(_serve_report(probe, plan_check))
    return reports


def render_readiness(reports: Sequence[Readiness]) -> str:
    lines: list[str] = []
    for report in reports:
        lines.append(f"twin {report.account}")
        for c in report.checks:
            lines.append(f"  {c.side}  {'ok' if c.ok else 'FAIL'}  {c.name}  {c.detail}".rstrip())
    ready = sum(1 for r in reports if r.ok())
    lines.append(f"ready: {ready} of {len(reports)} twin(s)")
    return "\n".join(lines)
