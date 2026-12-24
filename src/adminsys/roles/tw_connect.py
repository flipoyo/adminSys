"""The role "tw-connect": the scripts of a serving GATE, its sudo rule and the key places.

AdditionalSpecs.md section 8.16.6 and 8.17. In this order: /var/lib/twin-keys and one key
place per twin account; then, on a serving GATE, /usr/local/lib/tw, tw-gate, tw-keys,
tw-connect, /etc/adminsys/serve.toml and last the sudoers rule, checked by visudo before it
is installed. Needs the role twin-host before it (the accounts and the as- profiles).
"""

from __future__ import annotations

import json
import os
import re
import shlex
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from adminsys.core.errors import SafetyRefusal
from adminsys.core.resource import Resource
from adminsys.core.types import HostProtocol
from adminsys.gate.schema import Twin
from adminsys.resources.directory import Directory
from adminsys.roles.role import Role

if TYPE_CHECKING:
    from adminsys.gate.schema import ServeConfig

LIB_DIR = "/usr/local/lib/tw"
GATE_PATH = f"{LIB_DIR}/tw-gate"
KEYS_HELPER_PATH = f"{LIB_DIR}/tw-keys"
CONNECT_PATH = "/usr/local/bin/tw-connect"
ETC_DIR = "/etc/adminsys"
SERVE_TOML_PATH = f"{ETC_DIR}/serve.toml"
KEYS_ROOT = "/var/lib/twin-keys"
KEYS_MODE = "2750"
KEYS_GROUP = "as-orx"
SUDOERS_PATH = "/etc/sudoers.d/tw-connect"
ROOT_MARK = "@ADMINSYS_ROOT@"
# Under the checkout: what serving calls in the two environments `apply` does not install.
CGITSYNC = ".pixi/envs/cgs/bin/cgitsync"
GENKEY_PYTHON = "sshKeyGen/.pixi/envs/default/bin/python"  # as in share/tw/tw-keys
# What serving runs, under the checkout: searched whole. The first two must be there.
NEEDED_TREES = ("src", ".pixi/envs/py")
OPTIONAL_TREES = (".pixi/envs/cgs", "sshKeyGen")
# The folders between the checkout and its environments: whoever writes one replaces them.
BETWEEN = (".pixi", ".pixi/envs")

SUDOERS_TEXT = (
    "# Managed by adminSys (role tw-connect): do not edit.\n"
    f"Defaults!{GATE_PATH} env_reset\n"
    f"%as-usrx ALL=(root) NOPASSWD: {GATE_PATH} *\n"
)


def render_serve_toml(serve: ServeConfig, root: Path) -> str:
    """What serving needs of the declaration: no login, key or address."""

    def text(value: str) -> str:
        return json.dumps(value, ensure_ascii=False)  # a TOML basic string too

    pairs = [
        ("gate", text(serve.gate)),
        ("prefix", text(serve.prefix)),
        ("transfer", text(serve.transfer)),
        ("branch", text(serve.branch)),
        ("fallback_branch", text(serve.fallback_branch)),
        ("twins", "[" + ", ".join(text(t) for t in serve.twins) + "]"),
        ("cgitsync", text(f"{root}/{CGITSYNC}")),
        ("tw_keys", text(KEYS_HELPER_PATH)),
    ]
    head = "# Managed by adminSys (role tw-connect): do not edit.\n"
    return head + "".join(f"{key} = {value}\n" for key, value in pairs)


def checkout_root() -> Path:
    """The checkout serving runs from: ADMINSYS_ROOT, else the one this file is in."""
    env = os.environ.get("ADMINSYS_ROOT")
    # Resolved: the folders above a link are not the folders above what it names.
    return (Path(env) if env else Path(__file__).parents[3]).resolve()


def _unsafe_find(root: Path, trees: Sequence[Path]) -> str:
    """One find that prints the first entry someone else than root can change.

    The checkout, the folders above it and those of BETWEEN are looked at alone (-prune),
    `trees` whole. Links are not followed, and their mode says nothing. Above the checkout
    and on it, a sticky folder may be writable: nobody renames root's entry there.
    """

    def any_of(paths: Sequence[Path]) -> str:
        # -path takes a pattern: a folder named with one of its characters is taken literally.
        names = (re.sub(r"([*?\[\]\\])", r"\\\1", str(p)) for p in paths)
        return " -o ".join(f"-path {shlex.quote(n)}" for n in names)

    above = [*reversed(root.parents), root]
    alone = [*above, *(root / part for part in BETWEEN)]
    starts = " ".join(shlex.quote(str(p)) for p in [*alone, *trees])
    writable = "\\( -perm -0002 -o -perm -0020 ! -group root \\)"
    sticky = f"\\( -type d -perm -1000 \\( {any_of(above)} \\) \\)"
    bad = f"\\( ! -user root -o ! -type l {writable} ! {sticky} \\)"
    return f"find -P {starts} {bad} -print -quit -o \\( {any_of(alone)} \\) -prune"


def _require_root_only(host: HostProtocol, root: Path) -> None:
    """SafetyRefusal unless only root can change what serving runs (section 8.16.6)."""
    refusal = f"tw-connect: serving would run code from {root}, but"
    for part in NEEDED_TREES:
        if not host.fs.exists(str(root / part)):
            raise SafetyRefusal(f"{refusal} {root / part} is absent")
    trees = [root / part for part in NEEDED_TREES]
    trees += [root / part for part in OPTIONAL_TREES if host.fs.exists(str(root / part))]
    result = host.runner.query(_unsafe_find(root, trees))
    if result.stdout.strip():
        found = result.stdout.strip()
        raise SafetyRefusal(f"{refusal} others than root can change {found}")
    if result.returncode != 0:
        raise SafetyRefusal(f"{refusal} it cannot be checked: {result.stderr.strip()}")


class TwConnectRole(Role):
    name = "tw-connect"
    description = "tw-connect, tw-gate, tw-keys, serve.toml, the sudoers rule and the key places"

    def __init__(self, twins: Sequence[Twin] = (), serve: ServeConfig | None = None) -> None:
        self.twins = tuple(twins)
        self.serve = serve

    def resources(self, host: HostProtocol) -> list[Resource]:
        out: list[Resource] = []
        if self.twins:
            out.append(Directory(KEYS_ROOT, "root", "root", "0755"))
            for t in self.twins:
                out.append(Directory(f"{KEYS_ROOT}/{t.account}", t.account, KEYS_GROUP, KEYS_MODE))
        if self.serve is not None:
            out.extend(self._serving(host, self.serve))
        return out

    def _serving(self, host: HostProtocol, serve: ServeConfig) -> list[Resource]:
        from adminsys.resources.file import File

        root = checkout_root()
        _require_root_only(host, root)

        def script(name: str) -> str:
            return (root / "share" / "tw" / name).read_text().replace(ROOT_MARK, str(root))

        return [
            Directory(LIB_DIR, "root", "root", "0755"),
            File(GATE_PATH, script("tw-gate"), "root", "root", "0755"),
            File(KEYS_HELPER_PATH, script("tw-keys"), "root", "root", "0755"),
            File(CONNECT_PATH, script("tw-connect"), "root", "root", "0755"),
            Directory(ETC_DIR, "root", "root", "0755"),
            File(SERVE_TOML_PATH, render_serve_toml(serve, root), "root", "root", "0644"),
            File(
                SUDOERS_PATH,
                SUDOERS_TEXT,
                "root",
                "root",
                "0440",
                check_cmd="visudo -cf {path}",
            ),
        ]


ROLE = TwConnectRole
