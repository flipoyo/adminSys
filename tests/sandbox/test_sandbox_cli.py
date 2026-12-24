"""The GateServe verbs as installed, run on the sandbox machine by real people.

The end to end of a serve is test_sandbox_serve.py (lane SERVE). A test that needs another
lane skips, naming it, until that lane is merged.
"""

from __future__ import annotations

import importlib.util
import shlex
import tomllib

import pytest

from conftest import declaration

ASYS = "$ADMINSYS_ROOT/.pixi/envs/py/bin/asys"
COPY = "/etc/adminsys/gate.toml"
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl dave@x"
SERVE_TABLES = f"""[keys]
alice = ["{KEY}"]
[serve]
gate = "MOLO1"
prefix = "ht"
transfer = "gitlab:htas1"
branch = "HT-BETA"
fallback_branch = "main"
twins = ["synthcase"]
"""
REQUEST = 'kind = "tw-connect"\nname = "synthcase"\ngate = "MOLO1"\nlogin = "dave"\n'
REQUEST += f'public_keys = ["{KEY}"]\n'
SERVE_TOML = """gate = "MOLO1"
prefix = "ht"
transfer = "gitlab:htas1"
branch = "HT-BETA"
fallback_branch = "main"
twins = ["synthcase"]
cgitsync = "/usr/local/bin/cgitsync"
tw_keys = "/usr/local/lib/tw/tw-keys"
"""


def needs(module: str, lane: str) -> None:
    if importlib.util.find_spec(module) is None:
        pytest.skip(f"needs lane {lane}: {module} is not merged")


def streams(machine, command: str):
    """(exit code, stdout, stderr) of a command."""
    code = machine.run(f"{command} >/tmp/out 2>/tmp/err").returncode
    return code, machine.run("cat /tmp/out").output, machine.run("cat /tmp/err").output


@pytest.mark.parametrize(
    "argv", ["tw-connect synthcase", "twin install synthcase", "unregister bob --yes"]
)
def test_a_person_without_root_is_refused(gate, argv):
    command = f"SUDO_USER=carol {ASYS} {argv}"
    code, out, err = streams(gate, f"runuser -u carol -- bash -c {shlex.quote(command)}")
    assert (code, out) == (3, "") and "needs root" in err, err


@pytest.mark.parametrize("env", ["env -u SUDO_USER", "SUDO_USER=root", "SUDO_USER="])
def test_tw_connect_without_a_person_is_refused(machine, env):
    code, out, err = streams(machine, f"{env} {ASYS} tw-connect synthcase")
    assert (code, out) == (3, "") and "SUDO_USER" in err, err


def test_a_bad_name_is_usage(machine):
    code, out, err = streams(machine, f"SUDO_USER=carol {ASYS} tw-connect ../x")
    assert (code, out) == (2, "") and "bad NAME" in err, err


def test_register_names_the_missing_copy_of_the_gate(machine):
    code, _, err = streams(machine, f"{ASYS} register /tmp/none --yes")
    assert code == 2 and COPY in err, err
    code, _, err = streams(machine, f"{ASYS} register - </dev/null")
    assert code == 2 and "--yes" in err, err


def test_tw_connect_of_an_unknown_twin_and_the_dry_run(machine):
    needs("adminsys.gate.serve", "SERVE")
    machine.run("mkdir -p /etc/adminsys").check()
    machine.write("/etc/adminsys/serve.toml", SERVE_TOML)
    code, out, err = streams(machine, f"SUDO_USER=root {ASYS} tw-connect other --dry-run")
    assert (code, out) == (5, "") and "other" in err, err
    code, out, err = streams(machine, f"{ASYS} tw-connect synthcase --dry-run")
    assert code == 0 and "cgitsync" in out, err
    machine.run("bash -n /tmp/out").check()


def declared(machine) -> tuple[list[str], list[str]]:
    """The logins of [host] and of [keys] in the GATE's copy (a key comment is not a login)."""
    data = tomllib.loads(machine.run(f"cat {COPY}").check().output)
    return [x for logins in data["host"].values() for x in logins], list(data["keys"])


def test_register_then_unregister_a_person(machine):
    needs("adminsys.gate.register", "REG")
    needs("adminsys.roles.host_entry", "HOST")
    machine.run("mkdir -p /etc/adminsys").check()
    machine.write(COPY, declaration() + SERVE_TABLES)
    machine.run(f"chmod 600 {COPY}").check()
    machine.write("/root/request.toml", REQUEST)
    before = machine.run(f"cat {COPY}").check().output

    code, out, err = streams(machine, f"{ASYS} register /root/request.toml --dry-run")
    assert code == 0 and "dave" in out, err
    machine.run("bash -n /tmp/out").check()
    assert machine.run(f"cat {COPY}").check().output == before
    assert machine.run("id dave").returncode != 0

    result = machine.run(f"{ASYS} register /root/request.toml --yes").check()
    assert "adminSys-secrets" in result.output and "SHA256:" in result.output
    assert "as-usrx" in machine.run("id -nG dave").check().output.split()
    hosted, keyed = declared(machine)
    assert "dave" in hosted and "dave" in keyed
    machine.run("test -s /home/dave/.ssh/authorized_keys").check()
    assert machine.run(f"stat -c '%U %a' {COPY}").check().output == "root 600"

    machine.run(f"{ASYS} unregister dave --yes").check()
    assert "as-usrx" not in machine.run("id -nG dave").check().output.split()
    machine.run("test ! -e /home/dave/.ssh/authorized_keys").check()
    assert machine.run("getent shadow dave").check().output.split(":")[7] == "1"  # expired
    hosted, keyed = declared(machine)
    assert "dave" not in hosted and "dave" not in keyed
    assert "alice" in hosted and "alice" in keyed
