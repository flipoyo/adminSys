"""The asys command line. One parser, built by build_parser()."""

from __future__ import annotations

import argparse
import contextlib
import importlib
import os
import re
import shlex
import sys
import tomllib
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import Any

from adminsys import __version__
from adminsys.core.errors import AdminSysError, NotRootError, SafetyRefusal
from adminsys.core.fs import Fs
from adminsys.core.runner import Runner

# Frozen test hook (AdditionalSpecs.md 8.2): a test replaces it with monkeypatch.setattr.
RUNNER_FACTORY: Callable[[], Runner] = Runner

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_REFUSED, EXIT_NOT_READY = 0, 1, 2, 3, 4

NEEDS_GATE = ("gate", "twin-host", "tw-connect", "host-entry")
SYSTEM_ROLES = ("base", "build", "ssh-harden")

GATE_COPY = "/etc/adminsys/gate.toml"  # the GATE's own copy of the declaration (8.17.1)
_SERVED_NAME = re.compile(r"[a-z][a-z0-9]*")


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
    rb_twin = rebuild_sub.add_parser("twin", help="the environment of a twin")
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

    connect = sub.add_parser("tw-connect", help="serve the twin NAME to the SUDO_USER login")
    connect.set_defaults(func=cmd_tw_connect)
    twin = sub.add_parser("twin", help="the served twins of a GATE")
    twin_sub = twin.add_subparsers(dest="twin_action", metavar="ACTION", required=True)
    install = twin_sub.add_parser("install", help="install NAME ahead of its first tw-connect")
    install.set_defaults(func=cmd_twin_install)
    for p in (connect, install):
        p.add_argument("name", metavar="NAME", help="a twin of [serve] twins")
        p.add_argument("--dry-run", action="store_true", help="print the bash, run nothing")

    register = sub.add_parser("register", help="declare the login of an htbs request and apply")
    register.add_argument("file", metavar="FILE", help="the request, or - for standard input")
    register.add_argument(
        "--profile", choices=("usrx", "devx", "orx"), default="usrx", help="default: usrx"
    )
    register.add_argument("--login", metavar="L", default="", help="the login, over the request")
    register.set_defaults(func=cmd_register)
    unregister = sub.add_parser("unregister", help="remove a declared login and lock it")
    unregister.add_argument("login", metavar="LOGIN", help="a declared login")
    unregister.set_defaults(func=cmd_unregister)
    for p in (register, unregister):
        p.add_argument(
            "--gate", metavar="GATE.toml", default=GATE_COPY, help=f"default: {GATE_COPY}"
        )
        p.add_argument("--dry-run", action="store_true", help="print the bash, write nothing")
        p.add_argument("--yes", action="store_true", help="do not ask for confirmation")
        p.set_defaults(root="/")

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
        options = {"twins": gate.twins, "profiles": gate.profiles, "orx": gate.orx}
        return options if gate.serve is None else {**options, "serve": True}
    if name == "tw-connect":
        options = {"twins": gate.twins}
        return options if gate.serve is None else {**options, "serve": gate.serve}
    if name == "host-entry":
        return {"serve": gate.serve is not None, "profiles": gate.profiles, "keys": gate.keys}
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


def _confirm(yes: bool, question: str) -> None:
    if yes:
        return
    if not sys.stdin.isatty():
        raise SafetyRefusal("no terminal to confirm on: pass --yes")
    if input(question).strip().lower() not in ("y", "yes"):
        raise SafetyRefusal("not confirmed")


def _show(plan: Any, refused: str = "the plan holds a refusal: nothing was run") -> None:
    """Print the plan; raise on a refusal."""
    from adminsys.engine.plan import render_plan

    print(render_plan(plan))
    if _refusals(plan):
        raise SafetyRefusal(refused)


def _apply(plan: Any) -> int:
    from adminsys.engine.apply import apply_plan

    result = apply_plan(plan)
    if result.failed is not None:
        print(f"asys: failed: {result.failed.label}: {result.error}", file=sys.stderr)
        return EXIT_ERROR
    print(f"applied {len(result.applied)} change(s)")
    return EXIT_OK


def _finish(plan: Any, yes: bool) -> int:
    """Print the plan, refuse on a refusal, confirm, apply."""
    _show(plan)
    _confirm(yes, "Apply this plan? [y/N] ")
    return _apply(plan)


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


# -- GateServe (8.17.9): serve.py and register.py are reached through these two only -----------


def _serve_api() -> Any:
    return importlib.import_module("adminsys.gate.serve")


def _register_api() -> Any:
    return importlib.import_module("adminsys.gate.register")


def _require_root(what: str) -> None:
    if not RUNNER_FACTORY().is_root():
        raise NotRootError(f"{what} changes the machine and needs root")


def _serving_host() -> Any:
    from adminsys.host import detect_host

    return detect_host(fs=Fs(Path("/")), runner=RUNNER_FACTORY())


def _check_name(name: str) -> None:
    if not _SERVED_NAME.fullmatch(name):
        raise UsageError(f"bad NAME {name!r}: a lower-case letter, then letters or digits")


def _serve_failed(exc: Any) -> int:
    """The exit code a ServeError carries (8.17.9), with the one line of main()."""
    kind = "refused" if exc.code == EXIT_REFUSED else "error"
    print(f"asys: {kind}: {exc}", file=sys.stderr)
    return exc.code


def _serve_dry_run(name: str) -> int:
    api = _serve_api()
    try:
        script = api.serve_script(name, api.load_settings(Fs(Path("/"))))
    except api.ServeError as exc:
        return _serve_failed(exc)
    print(script.rstrip("\n"))
    return EXIT_OK


def cmd_tw_connect(args: argparse.Namespace) -> int:
    """stdout holds the answer and nothing else."""
    _check_name(args.name)
    if args.dry_run:
        return _serve_dry_run(args.name)
    _require_root("tw-connect")
    login = os.environ.get("SUDO_USER", "")  # never from an argument
    if login in ("", "root"):
        raise SafetyRefusal("no login: SUDO_USER is empty or root; run it through sudo")
    api = _serve_api()
    try:
        with contextlib.redirect_stdout(sys.stderr):
            served = api.serve(args.name, login, _serving_host())
    except api.ServeError as exc:
        return _serve_failed(exc)
    sys.stdout.write(served.answer if served.answer.endswith("\n") else served.answer + "\n")
    return EXIT_OK


def cmd_twin_install(args: argparse.Namespace) -> int:
    _check_name(args.name)
    if args.dry_run:
        return _serve_dry_run(args.name)
    _require_root("twin install")
    api = _serve_api()
    try:
        api.install(args.name, _serving_host())
    except api.ServeError as exc:
        return _serve_failed(exc)
    print(f"installed {args.name}")
    return EXIT_OK


def _declaration_copy(args: argparse.Namespace) -> Path:
    if not args.dry_run:
        _require_root(args.command)  # before anything is saved
    path = Path(args.gate)
    if not path.is_file():
        raise UsageError(f"{path}: no such declaration (--gate GATE.toml)")
    return path


def _gate_from_text(text: str) -> Any:
    from adminsys.gate.schema import validate

    return validate(tomllib.loads(text))


def _print_script(plan: Any) -> int:
    """The commands of a plan as bash; none when it holds a refusal."""
    refused = _refusals(plan)
    for entry in refused:
        print(f"# refused: {entry.resource.describe()}: {entry.refusal}")
    if refused:
        return EXIT_REFUSED
    for change in plan.changes():
        print(f"# {change.label}")
        print(change.command)
    return EXIT_OK


def _show_edit(args: argparse.Namespace, edit: Any) -> None:
    mark = "# " if args.dry_run else ""  # a dry run prints bash
    print(f"{mark}login {edit.login}, profile {edit.profile}")
    for fingerprint in edit.fingerprints:
        print(f"{mark}key {fingerprint}")


def _save(api: Any, edit: Any) -> None:
    api.save(edit)
    print(f"saved {edit.path}: copy it back to adminSys-secrets")


@contextlib.contextmanager
def _after_save(path: Path) -> Iterator[list[int]]:
    """Say how to finish when the role gate refuses or fails once the file is saved.

    The body puts its exit code in the list it is given.
    """
    hint = f"asys: to finish: asys apply {shlex.quote(str(path))} --role gate"
    code: list[int] = []
    try:
        yield code
    except BaseException:
        print(hint, file=sys.stderr)
        raise
    if code != [EXIT_OK]:
        print(hint, file=sys.stderr)


def cmd_register(args: argparse.Namespace) -> int:
    """Plan the role gate of the new file, then confirm, save and apply."""
    if args.file == "-" and not (args.yes or args.dry_run):
        raise UsageError("register -: the request is on standard input, pass --yes or --dry-run")
    path = _declaration_copy(args)
    api = _register_api()
    text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
    request = api.Request.from_toml(text)
    edit = api.register(path, request, profile=args.profile, login=args.login)
    _show_edit(args, edit)
    plan = _plan_roles(args, _make_roles(["gate"], _gate_from_text(edit.text)))
    if args.dry_run:
        return _print_script(plan)
    _show(plan, "the plan holds a refusal: nothing was saved, nothing was run")
    _confirm(args.yes, f"Change {path} and apply? [y/N] ")
    _save(api, edit)
    with _after_save(path) as code:
        code.append(_apply(plan))
    return code[0]


def cmd_unregister(args: argparse.Namespace) -> int:
    """Cut access first (the role unregister alone), save, then the role gate of the new file."""
    path = _declaration_copy(args)
    api = _register_api()
    edit = api.unregister(path, args.login)
    gate = _gate_from_text(edit.text)
    _show_edit(args, edit)
    cut = _plan_roles(args, [api.UnregisterRole(args.login)])
    if args.dry_run:
        status = _print_script(cut)
        if status != EXIT_OK:
            return status
        print(f"# save {path}")
        return _print_script(_plan_roles(args, _make_roles(["gate"], gate)))
    _show(cut, "the plan holds a refusal: nothing was saved, nothing was run")
    _confirm(args.yes, f"Cut the access of {args.login} and change {path}? [y/N] ")
    if _apply(cut) != EXIT_OK:
        print("asys: nothing was saved: run the same command again", file=sys.stderr)
        return EXIT_ERROR
    _save(api, edit)
    with _after_save(path) as code:
        plan = _plan_roles(args, _make_roles(["gate"], gate))
        _show(plan, "the plan of the role gate holds a refusal")
        code.append(_apply(plan))
    return code[0]


if __name__ == "__main__":
    sys.exit(main())
