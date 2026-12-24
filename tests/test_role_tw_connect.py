"""roles/tw_connect.py and share/tw (lane WAY): the resources, and the scripts on stand-ins."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

from adminsys.core.errors import SafetyRefusal
from adminsys.gate.schema import Twin
from adminsys.resources.directory import Directory
from adminsys.roles.role import load_role
from adminsys.roles.tw_connect import ROLE, TwConnectRole, render_serve_toml

ROOT = Path(__file__).resolve().parents[1]
SHARE = ROOT / "share" / "tw"
SCRIPTS = [SHARE / "tw-connect", SHARE / "tw-gate", SHARE / "tw-keys"]
PYTHON = f"{ROOT}/.pixi/envs/py/bin/python"

TWINS = [
    Twin(cgs="demo", account="ht-demo-1", area="/var/twin/ht-demo-1"),
    Twin(cgs="alice", account="ht-alice", area="/var/twin/ht-alice"),
]
SERVE = SimpleNamespace(
    gate="MOLO1",
    prefix="ht",
    transfer="gitlab:htas1",
    branch="HT-BETA",
    fallback_branch="main",
    twins=("synthcase",),
)


@pytest.fixture(autouse=True)
def no_override(monkeypatch):
    monkeypatch.delenv("ADMINSYS_ROOT", raising=False)


@pytest.fixture
def host(fake_host):
    """A fake host that holds what serving runs; its find (a read) finds nothing.

    What find really refuses is judged in tests/sandbox.
    """
    fake_host.fs.put(f"{ROOT}/src/x")
    fake_host.fs.put(PYTHON, mode=0o755)
    return fake_host


def test_role_name_and_discovery():
    assert ROLE is TwConnectRole
    assert TwConnectRole.name == "tw-connect"
    role = load_role("tw-connect", twins=TWINS, serve=SERVE)
    assert isinstance(role, TwConnectRole) and role.serve is SERVE


def test_nothing_declared_no_resources(host):
    assert TwConnectRole().resources(host) == []
    assert TwConnectRole([], None).resources(host) == []


def test_twins_alone_get_their_key_places_and_no_rule(host):
    assert TwConnectRole(TWINS).resources(host) == [
        Directory("/var/lib/twin-keys", "root", "root", "0755"),
        Directory("/var/lib/twin-keys/ht-demo-1", "ht-demo-1", "as-orx", "2750"),
        Directory("/var/lib/twin-keys/ht-alice", "ht-alice", "as-orx", "2750"),
    ]


def described(resource):
    return (resource.path, resource.owner, resource.group, resource.mode)


def test_serving_order_and_attributes(host):
    r = TwConnectRole(TWINS, SERVE).resources(host)
    assert r[:3] == TwConnectRole(TWINS).resources(host)
    assert [described(x) for x in r[3:]] == [
        ("/usr/local/lib/tw", "root", "root", "0755"),
        ("/usr/local/lib/tw/tw-gate", "root", "root", "0755"),
        ("/usr/local/lib/tw/tw-keys", "root", "root", "0755"),
        ("/usr/local/bin/tw-connect", "root", "root", "0755"),
        ("/etc/adminsys", "root", "root", "0755"),
        ("/etc/adminsys/serve.toml", "root", "root", "0644"),
        ("/etc/sudoers.d/tw-connect", "root", "root", "0440"),
    ]
    assert r[-1].check_cmd == "visudo -cf {path}"
    assert r[-1].content == (
        "# Managed by adminSys (role tw-connect): do not edit.\n"
        "Defaults!/usr/local/lib/tw/tw-gate env_reset\n"
        "%as-usrx ALL=(root) NOPASSWD: /usr/local/lib/tw/tw-gate *\n"
    )
    for resource, name in zip(r[4:7], ("tw-gate", "tw-keys", "tw-connect"), strict=True):
        source = (SHARE / name).read_text()
        assert resource.content == source.replace("@ADMINSYS_ROOT@", str(ROOT))
        assert "@ADMINSYS_ROOT@" not in resource.content
    assert f'exec "{PYTHON}" -I -B -m adminsys tw-connect "$1"' in r[4].content


def test_a_serving_gate_without_twins_has_no_key_place(host):
    paths = [x.path for x in TwConnectRole((), SERVE).resources(host)]
    assert paths[0] == "/usr/local/lib/tw" and "/var/lib/twin-keys" not in paths


def searches(host):
    return [q for q in host.runner.queries if q.startswith("find ")]


def test_one_find_looks_at_the_checkout_and_what_it_runs(host):
    host.fs.put(f"{ROOT}/sshKeyGen/x")
    TwConnectRole(TWINS, SERVE).resources(host)
    (command,) = searches(host)
    starts = command.split(" \\( ")[0].split()[2:]
    above = [str(p) for p in [*reversed(ROOT.parents), ROOT]]
    between = [f"{ROOT}/.pixi", f"{ROOT}/.pixi/envs"]
    trees = [f"{ROOT}/src", f"{ROOT}/.pixi/envs/py", f"{ROOT}/sshKeyGen"]
    assert starts == above + between + trees  # no cgs environment here: not searched
    assert "-print -quit" in command and command.startswith("find -P ")


def test_without_serve_nothing_is_searched(host):
    TwConnectRole(TWINS).resources(host)
    assert searches(host) == []


@pytest.mark.parametrize("part", ["src", ".pixi/envs/py"])
def test_a_checkout_without_what_serving_runs_is_refused(host, part):
    target = host.fs.path(str(ROOT / part))
    target.rename(target.with_name("moved-away"))
    with pytest.raises(SafetyRefusal, match="is absent"):
        TwConnectRole(TWINS, SERVE).resources(host)


@pytest.mark.parametrize(
    ("returncode", "stdout", "said"),
    [(0, "/opt/as/src/x.py\n", "can change /opt/as/src/x.py"), (1, "", "cannot be checked")],
)
def test_what_find_says_refuses(host, returncode, stdout, said):
    TwConnectRole(TWINS, SERVE).resources(host)
    host.runner.set_state(searches(host)[0], returncode, stdout)
    with pytest.raises(SafetyRefusal, match=said):
        TwConnectRole(TWINS, SERVE).resources(host)


def test_serve_toml():
    text = render_serve_toml(SERVE, Path("/opt/adminSys"))
    assert tomllib.loads(text) == {
        "gate": "MOLO1",
        "prefix": "ht",
        "transfer": "gitlab:htas1",
        "branch": "HT-BETA",
        "fallback_branch": "main",
        "twins": ["synthcase"],
        "cgitsync": "/opt/adminSys/.pixi/envs/cgs/bin/cgitsync",
        "tw_keys": "/usr/local/lib/tw/tw-keys",
    }


def test_scripts_present_and_executable():
    assert sorted(p.name for p in SHARE.iterdir()) == [p.name for p in SCRIPTS]
    for s in SCRIPTS:
        assert os.access(s, os.X_OK)
        assert s.read_text().startswith("#!/usr/bin/env bash\n")
        assert "set -euo pipefail" in s.read_text()


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_bash_syntax(script):
    subprocess.run(["bash", "-n", str(script)], check=True)


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_shellcheck(script):
    exe = shutil.which("shellcheck") or shutil.which(
        "shellcheck", path=str(ROOT / ".pixi/envs/default/bin")
    )
    if exe is None:
        pytest.skip("shellcheck not available")
    subprocess.run([exe, str(script)], check=True)


# The scripts, run on stand-ins found first in PATH (the sandbox runs them for real).


def stand_in(folder: Path, name: str, body: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)
    return path


def run(script, *args, path: Path, env=None):
    environment = {"PATH": f"{path}:/usr/bin:/bin", **(env or {})}
    return subprocess.run(
        ["bash", str(script), *args], capture_output=True, text=True, env=environment, check=False
    )


def test_tw_connect_runs_one_sudo_command(tmp_path):
    stand_in(tmp_path, "id", 'echo "bob as-usrx as-devx"\n')
    stand_in(tmp_path, "sudo", 'echo "SUDO $*"\n')
    done = run(SHARE / "tw-connect", "demo", path=tmp_path)
    assert (done.returncode, done.stdout) == (0, "SUDO -n /usr/local/lib/tw/tw-gate demo\n")


def test_tw_connect_refusals(tmp_path):
    stand_in(tmp_path, "id", 'echo "mallory as-usrx-not"\n')
    stand_in(tmp_path, "sudo", 'echo "SUDO $*"\n')
    script = SHARE / "tw-connect"
    for args in ((), ("Demo",), ("demo", "1"), ("demo", "1", "dev", "x"), ("d;id",), ("",)):
        done = run(script, *args, path=tmp_path)
        assert (done.returncode, done.stdout) == (2, ""), args
    done = run(script, "demo", path=tmp_path)
    assert (done.returncode, done.stdout) == (3, "") and "not registered" in done.stderr


def installed(tmp_path: Path, name: str) -> Path:
    """The script as the role installs it, for a checkout at tmp_path/checkout."""
    checkout = tmp_path / "checkout"
    script = tmp_path / name
    script.write_text((SHARE / name).read_text().replace("@ADMINSYS_ROOT@", str(checkout)))
    return script


def test_tw_gate_execs_asys_with_the_one_name(tmp_path):
    stand_in(tmp_path / "checkout/.pixi/envs/py/bin", "python", 'echo "PY $*"\n')
    script = installed(tmp_path, "tw-gate")
    done = run(script, "demo", path=tmp_path)
    assert (done.returncode, done.stdout) == (0, "PY -I -B -m adminsys tw-connect demo\n")
    for args in ((), ("demo", "x"), ("demo x",), ("--dry-run",), ("/etc/passwd",)):
        done = run(script, *args, path=tmp_path)
        assert (done.returncode, done.stdout) == (2, ""), args


def keys_setup(tmp_path: Path, rows, listing: int = 0, agent: int = 0, user: str = "as-orx"):
    bin_dir = tmp_path / "bin"
    stand_in(bin_dir, "id", f"echo {user}\n")
    python_dir = tmp_path / "checkout/.pixi/envs/py/bin"
    python_dir.mkdir(parents=True)
    (python_dir / "python").symlink_to(sys.executable)
    (tmp_path / "rows.json").write_text(json.dumps(rows, indent=2, sort_keys=True))
    genkey = stand_in(
        bin_dir,
        "genkey",
        f'echo "$*" >> {tmp_path}/genkey.log\n'
        f'case "$2" in list) cat {tmp_path}/rows.json; exit {listing};;\n'
        f"agent) echo AGENT-SAYS; exit {agent};; esac\n",
    )
    keys = tmp_path / "keys"
    keys.mkdir()
    env = {"TW_KEYS_DIR": str(keys), "TW_GENKEY": str(genkey)}
    return installed(tmp_path, "tw-keys"), bin_dir, keys, env


def row(repo, name="orx", provider="github", state="live", kind="ssh"):
    return {"name": name, "repo": repo, "provider": provider, "state": state, "kind": kind}


def git_values(config: Path) -> list[str]:
    out = subprocess.run(
        ["git", "config", "-f", str(config), "--list"], capture_output=True, text=True, check=True
    )
    return out.stdout.splitlines()


def test_tw_keys_writes_the_configuration_of_the_live_ssh_keys(tmp_path):
    rows = [
        row("Own/ht-demo"),
        row("Own/ht-demo-pipeline", provider="codeberg"),
        row("Own/gone", state="revoked"),
        row("Own/crypt", kind="gpg"),
    ]
    script, bin_dir, keys, env = keys_setup(tmp_path, rows)
    done = run(script, "orx", path=bin_dir, env=env)
    config = keys / "orx.gitconfig"
    assert (done.returncode, done.stdout) == (0, f"{config}\n"), done.stderr
    assert "AGENT-SAYS" in done.stderr
    assert config.stat().st_mode & 0o777 == 0o600
    assert sorted(p.name for p in keys.iterdir()) == ["orx.gitconfig"]
    host = subprocess.run(["uname", "-n"], capture_output=True, text=True).stdout.strip()
    assert git_values(config) == [
        "user.name=as-orx",
        f"user.email=as-orx@{host}",
        f"core.sshcommand=ssh -F {keys}/orx.ssh_config",
        "url.github-orx-own-ht-demo:Own/ht-demo.git.insteadof=git@github.com:Own/ht-demo.git",
        "url.codeberg-orx-own-ht-demo-pipeline:Own/ht-demo-pipeline.git.insteadof="
        "git@codeberg.org:Own/ht-demo-pipeline.git",
    ]
    assert (tmp_path / "genkey.log").read_text().splitlines() == [
        f"temp list --name orx --dir {keys} --json",
        f"temp agent --name orx --dir {keys} --ssh-config {keys}/orx.ssh_config",
    ]


@pytest.mark.parametrize(
    ("setup", "args", "code"),
    [
        ({"rows": []}, ["orx"], 3),
        ({"rows": [row("o/r", state="expired")]}, ["orx"], 3),
        ({"rows": [row("o/r", kind="gpg")]}, ["orx"], 3),
        ({"rows": [row("o/r")], "listing": 1}, ["orx"], 1),
        ({"rows": [row("o/r")], "agent": 7}, ["orx"], 1),
        ({"rows": [row("o/r; rm -rf x")]}, ["orx"], 1),
        ({"rows": [row("o/r")], "user": "root"}, ["orx"], 5),
        ({"rows": [row("o/r")]}, [], 2),
        ({"rows": [row("o/r")]}, ["Orx"], 2),
        ({"rows": [row("o/r")]}, ["a" * 17], 2),
        ({"rows": [row("o/r")]}, ["orx", "x"], 2),
    ],
)
def test_tw_keys_exit_codes(tmp_path, setup, args, code):
    script, bin_dir, keys, env = keys_setup(tmp_path, **setup)
    done = run(script, *args, path=bin_dir, env=env)
    assert (done.returncode, done.stdout) == (code, ""), done.stderr
    assert not list(keys.iterdir())


def test_tw_keys_write_failure_is_exit_1_and_leaves_nothing(tmp_path):
    script, bin_dir, keys, env = keys_setup(tmp_path, [row("o/r")])
    stand_in(bin_dir, "git", "exit 9\n")
    done = run(script, "orx", path=bin_dir, env=env)
    assert (done.returncode, done.stdout) == (1, ""), done.stderr
    assert not list(keys.iterdir())


def test_tw_keys_dry_run_runs_nothing_and_prints_bash(tmp_path):
    script, bin_dir, keys, env = keys_setup(tmp_path, [row("o/r")], user="root")
    done = run(script, "--dry-run", "orx", path=bin_dir, env=env)
    assert done.returncode == 0, done.stderr
    assert not (tmp_path / "genkey.log").exists() and not list(keys.iterdir())
    subprocess.run(["bash", "-n"], input=done.stdout, text=True, check=True)
    assert "temp agent" in done.stdout and env["TW_GENKEY"] in done.stdout
