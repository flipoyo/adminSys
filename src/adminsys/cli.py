"""The asys command line. One parser, built by build_parser()."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from adminsys import __version__
from adminsys.core.errors import AdminSysError, NotRootError, SafetyRefusal
from adminsys.core.fs import Fs
from adminsys.core.runner import Runner

# Frozen test hook (AdditionalSpecs.md 8.2): a test replaces it with monkeypatch.setattr.
RUNNER_FACTORY: Callable[[], Runner] = Runner

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_REFUSED, EXIT_NOT_READY = 0, 1, 2, 3, 4

NEEDS_GATE = ("gate", "twin-host", "tw-connect")
SYSTEM_ROLES = ("base", "build", "ssh-harden")


class UsageError(AdminSysError):
    """The command line is valid for argparse but not for asys."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="asys", description="Administer a Linux-like server with adminSys."
    )
    parser.add_argument("--version", action="version", version=f"asys {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    detect = sub.add_parser("detect", help="print the OS family and its settings")
    detect.add_argument("--root", metavar="PATH", default="/", help="root of the filesystem")
    detect.set_defaults(func=cmd_detect)

    for name, helptext in (
        ("plan", "show what would change; changes nothing, needs no root"),
        ("apply", "show the plan, then run it; needs root"),
    ):
        p = sub.add_parser(name, help=helptext)
        p.add_argument("gate", nargs="?", metavar="GATE.toml", help="gate declaration")
        p.add_argument(
            "--role", action="append", default=[], metavar="NAME", help="a role (repeatable)"
        )
        p.add_argument("--root", metavar="PATH", default="/", help="root of the filesystem")
        if name == "apply":
            p.add_argument("--yes", action="store_true", help="do not ask for confirmation")
            p.set_defaults(func=cmd_apply)
        else:
            p.set_defaults(func=cmd_plan)

    for name, helptext in (
        ("users", "profiles, logins, groups, ACLs and answer places of a declaration"),
        ("system", "the system roles of a declaration (base, build, ssh-harden)"),
    ):
        p = sub.add_parser(name, help=helptext)
        p.add_argument("gate", metavar="GATE.toml", help="gate declaration")
        p.add_argument("--root", metavar="PATH", default="/", help="root of the filesystem")
        p.add_argument("--yes", action="store_true", help="do not ask for confirmation")
        p.set_defaults(func=cmd_users if name == "users" else cmd_system)

    rebuild = sub.add_parser("rebuild", help="rebuild the host checkout or a twin environment")
    rebuild_sub = rebuild.add_subparsers(dest="rebuild_target", metavar="TARGET", required=True)
    rb_host = rebuild_sub.add_parser("host", help="/opt/adminSys at REF, pixi install -e py")
    rb_host.add_argument("--ref", required=True, metavar="REF", help="branch, tag or commit")
    rb_host.add_argument("--dir", metavar="PATH", default="/opt/adminSys", help="the checkout")
    rb_twin = rebuild_sub.add_parser("twin", help="the environment of a twin, through tw-serve")
    rb_twin.add_argument("account", metavar="ACCOUNT", help="account of a declared twin")
    rb_twin.add_argument("gate", metavar="GATE.toml", help="gate declaration")
    rb_twin.add_argument("--dev", metavar="STR", default="", help="the dev form of the recipe")
    for rb in (rb_host, rb_twin):
        rb.add_argument("--root", metavar="PATH", default="/", help="root of the filesystem")
        rb.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    rebuild.set_defaults(func=cmd_rebuild)

    ready = sub.add_parser("twin-ready", help="read-only readiness of the declared twins")
    ready.add_argument("gate", metavar="GATE.toml", help="gate declaration")
    ready.add_argument("account", nargs="?", default=None, metavar="ACCOUNT", help="one twin")
    ready.add_argument("--deep", action="store_true", help="walk the whole tree of each home")
    ready.add_argument("--root", metavar="PATH", default="/", help="root of the filesystem")
    ready.set_defaults(func=cmd_twin_ready)

    hosts = sub.add_parser(
        "hosts", help="the host inventory (needs the unlocked secrets repository)"
    )
    hosts.add_argument(
        "--secrets", metavar="PATH", default=None, help="the secrets directory (default: secrets/)"
    )
    hosts_sub = hosts.add_subparsers(dest="hosts_action", metavar="ACTION", required=True)
    hosts_sub.add_parser("list", help="print the host names and families")
    env = hosts_sub.add_parser("env", help="print export lines, one per host")
    env.add_argument(
        "--write", action="store_true", help="write ~/.config/adminsys/hosts.env instead"
    )
    hosts.set_defaults(func=cmd_hosts)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse: --help, --version (0) and usage errors (2)
        return exc.code if isinstance(exc.code, int) else EXIT_USAGE
    if getattr(args, "func", None) is None:
        parser.print_usage(sys.stderr)
        return EXIT_USAGE
    try:
        return args.func(args)
    except UsageError as exc:
        print(f"asys: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except (NotRootError, SafetyRefusal) as exc:
        print(f"asys: refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except (AdminSysError, ValueError, OSError) as exc:
        print(f"asys: error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def cmd_detect(args: argparse.Namespace) -> int:
    from adminsys.host import detect_host, render_detect

    host = detect_host(fs=Fs(Path(args.root)), runner=RUNNER_FACTORY())
    print(render_detect(host))
    return EXIT_OK


def cmd_hosts(args: argparse.Namespace) -> int:
    from adminsys import hosts as inventory

    secrets = Path(args.secrets) if args.secrets else None
    found = inventory.load_inventory(secrets)
    if args.hosts_action == "list":
        print(inventory.render_list(found))
    elif args.write:
        path = inventory.write_env_file(found)
        print(f"wrote {path}")
        print(
            "[ -f ~/.config/adminsys/hosts.env ] && . ~/.config/adminsys/hosts.env", file=sys.stderr
        )
    else:
        print(inventory.render_env(found))
    return EXIT_OK


def _load_gate(path: str) -> Any:
    from adminsys.gate.load import load_gate

    return load_gate(Path(path))


def _role_options(name: str, gate: Any) -> dict[str, Any]:
    if name in NEEDS_GATE and gate is None:
        raise UsageError(f"role {name!r} needs a GATE.toml")
    if name == "gate":
        return {"gate": gate}
    if name == "twin-host":
        return {"twins": gate.twins, "profiles": gate.profiles, "orx": gate.orx}
    if name == "tw-connect":
        return {"twins": gate.twins}
    return {}


def _make_roles(names: Sequence[str], gate: Any) -> list[Any]:
    from adminsys.roles.role import load_role

    roles = []
    for name in names:
        options = _role_options(name, gate)
        try:
            roles.append(load_role(name, **options))
        except ValueError as exc:
            raise UsageError(str(exc)) from exc
    return roles


def _plan_roles(args: argparse.Namespace, roles: Sequence[Any]) -> Any:
    """Detect the host and plan these roles (no level: none is passed)."""
    from adminsys.engine.plan import build_plan
    from adminsys.host import detect_host

    host = detect_host(fs=Fs(Path(args.root)), runner=RUNNER_FACTORY())
    return build_plan(host, roles)


def _build_plan(args: argparse.Namespace) -> Any:
    """Load gate and roles, detect the host, return the Plan."""
    gate = None
    names: list[str] = []
    if args.gate:
        gate = _load_gate(args.gate)
        names.extend(gate.roles)
    names.extend(args.role)
    if gate is None and not names:
        raise UsageError("give a GATE.toml or at least one --role")
    for name in names:
        _role_options(name, gate)  # a role that needs a gate says so before any work
    return _plan_roles(args, _make_roles(names, gate))


def _refusals(plan: Any) -> list[Any]:
    """The refusing entries of a Plan (Plan.refusals, lane L4)."""
    refusals = getattr(plan, "refusals", None)
    return list(refusals()) if callable(refusals) else []


def cmd_plan(args: argparse.Namespace) -> int:
    plan = _build_plan(args)
    from adminsys.engine.plan import render_plan

    print(render_plan(plan))
    if _refusals(plan):
        return EXIT_REFUSED
    return EXIT_OK


def _finish(plan: Any, yes: bool) -> int:
    """Print the plan, refuse on a refusal, confirm, apply."""
    from adminsys.engine.apply import apply_plan
    from adminsys.engine.plan import render_plan

    print(render_plan(plan))
    if _refusals(plan):
        raise SafetyRefusal("the plan holds a refusal: nothing was run")
    if not yes:
        if not sys.stdin.isatty():
            raise SafetyRefusal("no terminal to confirm on: pass --yes")
        if input("Apply this plan? [y/N] ").strip().lower() not in ("y", "yes"):
            raise SafetyRefusal("not confirmed")
    result = apply_plan(plan)
    if result.failed is not None:
        print(f"asys: failed: {result.failed.label}: {result.error}", file=sys.stderr)
        return EXIT_ERROR
    print(f"applied {len(result.applied)} change(s)")
    return EXIT_OK


def cmd_apply(args: argparse.Namespace) -> int:
    return _finish(_build_plan(args), args.yes)


def cmd_users(args: argparse.Namespace) -> int:
    gate = _load_gate(args.gate)
    return _finish(_plan_roles(args, _make_roles(["twin-host"], gate)), args.yes)


def cmd_system(args: argparse.Namespace) -> int:
    gate = _load_gate(args.gate)
    names = [n for n in gate.roles if n in SYSTEM_ROLES]
    if not names:
        raise UsageError(f"the declaration holds none of the roles {', '.join(SYSTEM_ROLES)}")
    return _finish(_plan_roles(args, _make_roles(names, gate)), args.yes)


def cmd_rebuild(args: argparse.Namespace) -> int:
    from adminsys.roles.role import load_role

    try:
        if args.rebuild_target == "host":
            role = load_role("rebuild-host", ref=args.ref, path=args.dir)
        else:
            gate = _load_gate(args.gate)
            twin = next((t for t in gate.twins if t.account == args.account), None)
            if twin is None:
                raise UsageError(f"no twin with the account {args.account!r} in {args.gate}")
            role = load_role("rebuild-twin", twin=twin, dev=args.dev)
    except ValueError as exc:
        raise UsageError(str(exc)) from exc
    return _finish(_plan_roles(args, [role]), args.yes)


def cmd_twin_ready(args: argparse.Namespace) -> int:
    from adminsys.host import detect_host
    from adminsys.readiness import render_readiness, twin_ready

    gate = _load_gate(args.gate)
    accounts = (args.account,) if args.account else ()
    host = detect_host(fs=Fs(Path(args.root)), runner=RUNNER_FACTORY())
    reports = twin_ready(host, gate, accounts, deep=args.deep)
    print(render_readiness(reports))
    return EXIT_OK if all(r.ok() for r in reports) else EXIT_NOT_READY


if __name__ == "__main__":
    sys.exit(main())
