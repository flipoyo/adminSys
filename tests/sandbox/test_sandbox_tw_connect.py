"""tw-connect and tw-serve as installed, run by real people through real sudo.

`pixi` is a stand-in that prints who runs it, in which group and folder, with what.
"""

from __future__ import annotations

import pytest

from conftest import ACCOUNT, APPLY

HOME = f"/home/{ACCOUNT}"
PIXI = '#!/bin/sh\necho "PIXI $* user=$(id -un) group=$(id -gn) cwd=$PWD"\n'
# The secure_path each family ships: the RHEL one has no /usr/local/bin.
SECURE_PATHS = {
    "debian": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "rhel": "/sbin:/bin:/usr/sbin:/usr/bin",
}


def set_secure_path(machine, family: str) -> None:
    machine.run(
        f"sed -i 's|secure_path=.*|secure_path=\"{SECURE_PATHS[family]}\"|' /etc/sudoers"
    ).check()


@pytest.fixture(scope="module")
def served(gate):
    """The GATE with a pixi and the recipes the twin's DEVX would write."""
    gate.write("/usr/local/bin/pixi", PIXI)
    gate.run("chmod 755 /usr/local/bin/pixi").check()
    # DEVX writes in .config, but only the twin can make it: the home itself is read-only to DEVX.
    gate.as_user(ACCOUNT, f"mkdir -p {HOME}/.config").check()
    for name in ("demo-1.cgs", "demo-1-dev-bob.cgs"):
        gate.as_user("bob", f"echo recipe > {HOME}/.config/{name}").check()
    return gate


@pytest.mark.parametrize("family", sorted(SECURE_PATHS))
@pytest.mark.parametrize("user", ["carol", "bob", "alice"])
def test_usr_session(served, family, user):
    set_secure_path(served, family)
    out = served.as_user(user, "tw-connect demo 1").check().output
    assert (
        f"PIXI run cgitsync bootstrap .config/demo-1.cgs demo-1 user={ACCOUNT} "
        f"group=usrx-{ACCOUNT} cwd={HOME}"
    ) in out


@pytest.mark.parametrize("family", sorted(SECURE_PATHS))
def test_dev_session(served, family):
    set_secure_path(served, family)
    out = served.as_user("bob", "tw-connect demo 1 dev bob").check().output
    assert f"demo-1-dev-bob.cgs demo-1-dev-bob user={ACCOUNT} group=devx-{ACCOUNT}" in out


def test_usrx_is_refused_the_dev_mode(served):
    result = served.as_user("carol", "tw-connect demo 1 dev bob")
    assert result.returncode == 4 and "PIXI" not in result.output, result.output


SERVE = f"/usr/local/lib/tw/tw-serve {ACCOUNT} demo-1"
AS_DEVX = f"sudo -n -u {ACCOUNT} -g devx-{ACCOUNT}"
AS_USRX = f"sudo -n -u {ACCOUNT} -g usrx-{ACCOUNT}"


def refused_by_sudo(result) -> bool:
    """sudo itself said no: a failure further on (a missing recipe) would prove nothing."""
    return result.returncode != 0 and "sudo" in result.output and "PIXI" not in result.output


@pytest.mark.parametrize(
    "command",
    [
        f"sudo -n -u {ACCOUNT} id",
        f"{AS_DEVX} {SERVE} dev bob",
        f"{AS_USRX} {SERVE} dev bob",
        f"{AS_USRX} {SERVE} usr extra",
        "sudo -n id",
    ],
)
def test_sudo_gives_usrx_nothing_else(served, command):
    """What tw-connect refuses politely, sudo must refuse when tw-connect is bypassed."""
    result = served.as_user("carol", command)
    assert refused_by_sudo(result), result.output


def test_the_refused_commands_are_real_ones(served):
    """The same lines, by someone allowed to: so their refusal above is sudo's doing."""
    assert "PIXI" in served.as_user("bob", f"{AS_DEVX} {SERVE} dev bob").check().output
    assert "PIXI" in served.as_user("carol", f"{AS_USRX} {SERVE} usr").check().output


def test_a_login_without_profile_is_refused(served):
    served.run("id mallory >/dev/null 2>&1 || useradd -m mallory").check()
    assert served.as_user("mallory", "tw-connect demo 1").returncode == 4
    bypass = (
        f"sudo -n -u {ACCOUNT} -g usrx-{ACCOUNT} /usr/local/lib/tw/tw-serve {ACCOUNT} demo-1 usr"
    )
    result = served.as_user("mallory", bypass)
    assert refused_by_sudo(result), result.output


@pytest.mark.parametrize(
    ("arguments", "code"),
    [
        ("", 2),
        ("Demo", 2),
        ("'demo;id'", 2),
        ("../demo", 2),
        ("demo 0", 2),
        ("demo 1x", 2),
        ("demo 1 dev", 2),
        ("demo 1 dev '../x'", 2),
        ("demo 1 dev a b", 2),
        ("demo 1 usr", 2),
        ("demo 9", 3),
        ("nothing", 3),
    ],
)
def test_bad_arguments(served, arguments, code):
    result = served.as_user("bob", f"tw-connect {arguments}")
    assert result.returncode == code and "PIXI" not in result.output, result.output


def test_a_missing_recipe_is_said(served):
    result = served.as_user("bob", "tw-connect demo 1 dev nobody")
    assert result.returncode == 3 and "missing" in result.output, result.output


def test_apply_restores_a_script_changed_by_hand(machine):
    machine.run(APPLY).check()
    machine.run("echo 'echo tampered' >> /usr/local/lib/tw/tw-serve").check()
    machine.run("grep -q tampered /usr/local/lib/tw/tw-serve").check()
    machine.run(APPLY).check()
    assert "tampered" not in machine.run("cat /usr/local/lib/tw/tw-serve").output
