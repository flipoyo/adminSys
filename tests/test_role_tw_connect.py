"""roles/tw_connect.py (lane TW): scripts, key places and the sudoers rule, on a stubbed File."""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import types
from dataclasses import dataclass
from pathlib import Path

import pytest

from adminsys.gate.schema import Twin
from adminsys.resources.directory import Directory
from adminsys.roles.role import load_role
from adminsys.roles.tw_connect import ROLE, TwConnectRole
from fakes import make_host

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = [ROOT / "share" / "tw" / "tw-connect", ROOT / "share" / "tw" / "tw-serve"]

TWINS = [
    Twin(cgs="demo", account="ht-demo-1", area="/var/twin/ht-demo-1"),
    Twin(cgs="alice", account="ht-alice", area="/var/twin/ht-alice"),
]


@pytest.fixture(autouse=True)
def file_stub(monkeypatch):
    """A File with the signature of section 8.16.4, used only when lane RS has not merged."""
    if importlib.util.find_spec("adminsys.resources.file") is not None:
        return

    @dataclass(frozen=True)
    class File:
        path: str
        content: str
        owner: str = "root"
        group: str = "root"
        mode: str = "0644"
        check_cmd: str = ""

    mod = types.ModuleType("adminsys.resources.file")
    mod.File = File  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "adminsys.resources.file", mod)


def plan(twins=TWINS):
    return TwConnectRole(twins).resources(make_host())


def test_role_name_and_discovery():
    assert ROLE is TwConnectRole
    assert TwConnectRole.name == "tw-connect"
    assert isinstance(load_role("tw-connect", twins=TWINS), TwConnectRole)


def test_no_twins_no_resources():
    assert plan([]) == []


def test_order_and_attributes():
    r = plan()
    assert [type(x).__name__ for x in r] == [
        "Directory",
        "File",
        "File",
        "Directory",
        "Directory",
        "Directory",
        "File",
    ]
    assert r[0] == Directory("/usr/local/lib/tw", "root", "root", "0755")
    assert (r[1].path, r[1].owner, r[1].group, r[1].mode) == (
        "/usr/local/lib/tw/tw-serve",
        "root",
        "root",
        "0755",
    )
    assert (r[2].path, r[2].mode) == ("/usr/local/bin/tw-connect", "0755")
    assert r[1].content == (ROOT / "share/tw/tw-serve").read_text()
    assert r[2].content == (ROOT / "share/tw/tw-connect").read_text()
    assert r[3] == Directory("/var/lib/twin-keys", "root", "root", "0755")
    assert r[4] == Directory("/var/lib/twin-keys/ht-demo-1", "ht-demo-1", "as-orx", "2750")
    assert r[5] == Directory("/var/lib/twin-keys/ht-alice", "ht-alice", "as-orx", "2750")
    s = r[6]
    assert (s.path, s.owner, s.group, s.mode, s.check_cmd) == (
        "/etc/sudoers.d/tw-connect",
        "root",
        "root",
        "0440",
        "visudo -cf {path}",
    )


def test_sudoers_text_exact():
    text = plan()[-1].content
    assert text == (
        "# Managed by adminSys (role tw-connect): do not edit.\n"
        "%as-devx            ALL=(ht-demo-1 : devx-ht-demo-1) NOPASSWD: "
        "/usr/local/lib/tw/tw-serve ht-demo-1 demo-1 dev *\n"
        "%as-usrx, %as-devx  ALL=(ht-demo-1 : usrx-ht-demo-1) NOPASSWD: "
        "/usr/local/lib/tw/tw-serve ht-demo-1 demo-1 usr\n"
        "%as-devx            ALL=(ht-alice : devx-ht-alice) NOPASSWD: "
        "/usr/local/lib/tw/tw-serve ht-alice alice dev *\n"
        "%as-usrx, %as-devx  ALL=(ht-alice : usrx-ht-alice) NOPASSWD: "
        "/usr/local/lib/tw/tw-serve ht-alice alice usr\n"
    )


def test_sudoers_account_without_prefix_uses_account_as_recipe():
    t = Twin(cgs="x", account="plain", area="/var/twin/plain")
    assert "tw-serve plain plain usr\n" in plan([t])[-1].content


def test_scripts_present_and_executable():
    for s in SCRIPTS:
        assert s.is_file()
        assert os.access(s, os.X_OK)
        assert s.read_text().startswith("#!/usr/bin/env bash\n")
        assert "set -euo pipefail" in s.read_text()


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_bash_syntax(script):
    subprocess.run(["bash", "-n", str(script)], check=True)


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_shellcheck(script):
    exe = shutil.which("shellcheck")
    if exe is None:
        pytest.skip("shellcheck not available")
    subprocess.run([exe, str(script)], check=True)


def run(script, *args):
    return subprocess.run(
        ["bash", str(script), *args], capture_output=True, text=True, check=False
    ).returncode


def test_tw_connect_refusals():
    c = SCRIPTS[0]
    assert run(c) == 2
    assert run(c, "Bad") == 2
    assert run(c, "demo", "0") == 2
    assert run(c, "demo", "1", "dev") == 2
    assert run(c, "demo", "1", "dev", "BAD") == 2
    assert run(c, "demo", "1", "run", "x") == 2
    assert run(c, "nosuchtwinzz", "7") == 3  # no such account


def test_tw_serve_refuses_other_identity():
    s = SCRIPTS[1]
    assert run(s, "ht-nobody-zz", "nobody-zz", "usr") == 5
    assert run(s, "ht-demo-1") == 2
    assert run(s, "Bad", "bad", "usr") == 2
