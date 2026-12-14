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

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_REFUSED = 0, 1, 2, 3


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


def _build_plan(args: argparse.Namespace) -> Any:
    """Load gate and roles, detect the host, return the Plan."""
    gate = None
    names: list[str] = []
    if args.gate:
        from adminsys.gate.load import load_gate

        gate = load_gate(Path(args.gate))
        names.extend(gate.roles)
    names.extend(args.role)
    if gate is None and not names:
        raise UsageError("give a GATE.toml or at least one --role")
    for name in names:
        if name in ("gate", "twin-host") and gate is None:
            raise UsageError(f"role {name!r} needs a GATE.toml")

    from adminsys.engine.plan import build_plan
    from adminsys.host import detect_host
    from adminsys.roles.role import load_role

    roles = []
    for name in names:
        options: dict[str, Any] = {}
        if name == "gate":
            options["gate"] = gate
        elif name == "twin-host":
            options["twins"] = gate.twins  # type: ignore[union-attr]
        try:
            roles.append(load_role(name, **options))
        except ValueError as exc:
            raise UsageError(str(exc)) from exc

    host = detect_host(fs=Fs(Path(args.root)), runner=RUNNER_FACTORY())
    return build_plan(host, roles)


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


def cmd_apply(args: argparse.Namespace) -> int:
    plan = _build_plan(args)
    from adminsys.engine.apply import apply_plan
    from adminsys.engine.plan import render_plan

    print(render_plan(plan))
    if _refusals(plan):
        raise SafetyRefusal("the plan holds a refusal: nothing was run")
    if not args.yes:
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


if __name__ == "__main__":
    sys.exit(main())
