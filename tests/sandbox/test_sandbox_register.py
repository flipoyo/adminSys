"""Registration on a real machine: the GATE's copy stays root's alone, and `unregister`
removes what the kernel and sudo would let the person do."""

from __future__ import annotations

import shlex

from conftest import APPLY, GATE_PATH, declaration

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB a@b"
# the ORX login keeps a key, or sshd's AllowGroups is rightly refused
ORX_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC orx@b"
SERVE = (
    '[serve]\ngate = "MOLO1"\nprefix = "ht"\ntransfer = "gitlab:htas1"\n'
    'branch = "HT-BETA"\nfallback_branch = "main"\ntwins = ["synthcase"]\n'
)
UNREGISTER = """
from adminsys.engine.apply import apply_plan
from adminsys.engine.plan import build_plan
from adminsys.gate.register import UnregisterRole
from adminsys.host import detect_host

result = apply_plan(build_plan(detect_host(), [UnregisterRole("dan")]))
assert result.failed is None, result.error
"""


def python(machine, code: str):
    return machine.run(f"python -c {shlex.quote(code)}")


def register(machine) -> None:
    python(
        machine,
        "from pathlib import Path\n"
        "from adminsys.gate import register as r\n"
        f"request = r.Request('synthcase', 'MOLO1', ({KEY!r},), 'dan')\n"
        f"r.save(r.register(Path({GATE_PATH!r}), request))\n",
    ).check()


def person(machine) -> None:
    """dan as HOST's apply would leave an administrator: account, sudo group, key."""
    machine.run("getent group sudo >/dev/null || groupadd sudo").check()
    machine.run("useradd -m -G sudo dan").check()
    machine.as_user(
        "dan", f"mkdir -p ~dan/.ssh && echo {shlex.quote(KEY)} > ~dan/.ssh/authorized_keys"
    ).check()


def test_register_keeps_the_gate_copy_to_root_and_the_apply_takes_it(machine):
    machine.write(GATE_PATH, declaration() + SERVE + f'[keys]\nalice = ["{ORX_KEY}"]\n')
    machine.run(f"chmod 0600 {GATE_PATH}").check()
    register(machine)
    assert machine.run(f"stat -c '%U:%G %a' {GATE_PATH}").check().output == "root:root 600"
    machine.run(APPLY).check()
    assert "as-usrx" in machine.run("id -nG dan").check().output.split()


def test_unregister_removes_access_twice_over_and_keeps_the_account(machine):
    person(machine)
    python(machine, UNREGISTER).check()
    python(machine, UNREGISTER).check()
    assert "sudo" not in machine.run("id -nG dan").check().output.split()
    assert machine.run("test -e /home/dan/.ssh/authorized_keys").returncode != 0
    assert machine.run("test -d /home/dan").returncode == 0
    shadow = machine.run("getent shadow dan").check().output.split(":")
    assert shadow[1].startswith("!") and shadow[7] == "1", shadow


def test_unregister_of_a_login_never_applied_does_nothing(machine):
    python(machine, UNREGISTER).check()
    assert machine.run("getent passwd dan").returncode != 0


def test_a_link_in_the_home_does_not_make_root_remove_a_file(machine):
    person(machine)
    machine.run("mkdir -p /root/.ssh && echo keep > /root/.ssh/authorized_keys").check()
    machine.as_user("dan", "rm -r /home/dan/.ssh && ln -s /root/.ssh /home/dan/.ssh").check()
    python(machine, UNREGISTER)
    assert machine.run("getent shadow dan").check().output.split(":")[7] == "1", "it did not run"
    assert machine.run("cat /root/.ssh/authorized_keys").check().output == "keep"


def test_a_system_account_of_the_machine_is_not_registered(machine):
    machine.run("useradd -r svc").check()
    out = python(
        machine,
        "from pathlib import Path\n"
        "from adminsys.gate import register as r\n"
        f"r.register(Path({GATE_PATH!r}), r.Request('synthcase', 'MOLO1', ({KEY!r},), 'svc'))\n",
    )
    assert out.returncode != 0 and "system account" in out.output, out.output


def test_a_requested_login_binds_no_account_of_the_machine(machine):
    person(machine)
    code = (
        "from pathlib import Path\n"
        "from adminsys.gate import register as r\n"
        f"request = r.Request('synthcase', 'MOLO1', ({KEY!r},), 'dan')\n"
        f"r.save(r.register(Path({GATE_PATH!r}), request LOGIN))\n"
    )
    out = python(machine, code.replace(" LOGIN", ""))
    assert out.returncode != 0 and "--login dan" in out.output, out.output
    assert "dan" not in machine.run(f"cat {GATE_PATH}").check().output
    python(machine, code.replace(" LOGIN", ", login='dan'")).check()
    assert "dan" in machine.run(f"cat {GATE_PATH}").check().output
