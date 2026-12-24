"""The real `asys apply` of a GATE, judged by what the kernel then allows each person.

People of the default declaration: alice (ORX), bob (DEVX), carol (USRX); one twin.
"""

from __future__ import annotations

import pytest

from conftest import ACCOUNT, APPLY, GATE_PATH, PLAN, declaration

VAR = f"/var/twin/{ACCOUNT}"
DATA = f"/data/twin/{ACCOUNT}"
HOME = f"/home/{ACCOUNT}"
KEYS = f"/var/lib/twin-keys/{ACCOUNT}"


def can(machine, user: str, flags: str, path: str) -> bool:
    """access(2) as `user`: the builtin of bash, since some `test` binaries ignore ACLs."""
    expr = " && ".join(f"[[ -{flag} {path} ]]" for flag in flags)
    return machine.as_user(user, expr).returncode == 0


def test_one_apply_converges(machine):
    machine.run(APPLY).check()
    again = machine.run(PLAN).check().output
    assert "0 to add, 0 to change" in again, again


@pytest.mark.parametrize(
    ("user", "path", "allowed"),
    [
        ("alice", VAR, "rx"),
        ("bob", VAR, ""),
        ("carol", VAR, ""),
        ("alice", DATA, "rwx"),
        ("bob", DATA, "rwx"),
        ("carol", DATA, ""),
        ("bob", HOME, "rx"),
        ("carol", HOME, "rx"),
        ("alice", KEYS, "rx"),
        ("bob", KEYS, ""),
        ("carol", KEYS, ""),
        (ACCOUNT, DATA, "rwx"),
        (ACCOUNT, HOME, "rwx"),
    ],
)
def test_who_reaches_what(gate, user, path, allowed):
    got = "".join(flag for flag in "rwx" if can(gate, user, flag, path))
    assert got == allowed


@pytest.mark.parametrize("user", ["alice", "bob", "carol"])
@pytest.mark.parametrize("folder", [".cgs", ".cgs/.ukey"])
def test_no_person_reaches_a_secret_folder(gate, user, folder):
    assert can(gate, ACCOUNT, "x", f"{HOME}/{folder}"), "the folder is not there"
    assert not any(can(gate, user, flag, f"{HOME}/{folder}") for flag in "rwx")


def test_apply_closes_a_secret_folder_found_open(machine):
    machine.run(APPLY).check()
    machine.run(f"chmod 0755 {HOME}/.cgs && setfacl -m g:as-devx:rwx {HOME}/.cgs").check()
    machine.run(APPLY).check()
    assert not any(can(machine, "bob", flag, f"{HOME}/.cgs") for flag in "rwx")
    assert "0 to add, 0 to change" in machine.run(PLAN).check().output


@pytest.mark.parametrize("folder", [".ssh", ".gnupg"])
def test_a_secret_folder_made_later_by_the_twin_is_closed(gate, folder):
    """ssh and gpg make theirs 0700, which empties the mask of the inherited ACL."""
    gate.as_user(ACCOUNT, f"install -d -m 0700 {HOME}/{folder}").check()
    assert can(gate, ACCOUNT, "x", f"{HOME}/{folder}")
    for user in ("bob", "carol"):
        assert not any(can(gate, user, flag, f"{HOME}/{folder}") for flag in "rwx")


def test_what_devx_writes_in_the_home_usrx_reads_and_cannot_change(gate):
    gate.as_user(ACCOUNT, f"mkdir {HOME}/work").check()
    gate.as_user("bob", f"echo result > {HOME}/work/out").check()
    assert gate.as_user("carol", f"cat {HOME}/work/out").check().output == "result"
    assert gate.as_user("carol", f"echo x >> {HOME}/work/out").returncode != 0
    assert gate.as_user("carol", f"touch {HOME}/work/new").returncode != 0


def test_data_written_by_one_devx_is_writable_by_another(gate):
    gate.as_user("bob", f"echo a > {DATA}/shared").check()
    gate.as_user("alice", f"echo b >> {DATA}/shared").check()
    assert gate.as_user("carol", f"cat {DATA}/shared").returncode != 0


def test_no_home_is_group_writable(gate):
    """sshd StrictModes refuses a key login when it is, the ACL mask counting as group."""
    homes = " ".join(f"/home/{n}" for n in ("alice", "bob", "carol", ACCOUNT, "as-orx"))
    listing = gate.run(f"stat -c '%A %n' {homes}").check().output
    for line in listing.splitlines():
        assert line[5] != "w", line


def test_profiles_are_locked_and_no_person_is_in_a_twins_own_group(gate):
    for profile in ("as-orx", "as-devx", "as-usrx"):
        status = gate.run(f"getent shadow {profile}").check().output
        assert status.split(":")[1].startswith(("!", "*")), status
        assert gate.run(f"getent passwd {profile}").output.endswith("/usr/sbin/nologin")
    assert gate.run(f"getent group {ACCOUNT}").check().output.endswith(":")


def test_twin_ready_agrees_with_the_kernel(machine):
    machine.run(APPLY).check()
    report = machine.run(f"asys twin-ready {GATE_PATH}").check().output
    assert "ready: 1 of 1 twin(s)" in report, report


def test_twin_ready_sees_data_opened_to_usrx(machine):
    """An ACL the plain mode bits do not show: the report must still find it."""
    machine.run(APPLY).check()
    machine.run(f"setfacl -m g:as-usrx:rx {DATA}").check()
    report = machine.run(f"asys twin-ready {GATE_PATH}")
    assert report.returncode == 4, report.output
    assert "USRX  FAIL  data-denied" in report.output, report.output


def test_a_link_in_the_home_gives_no_acl_on_its_target(machine):
    machine.run(APPLY).check()
    machine.run("install -d -m 0700 /srv/victim && touch /srv/victim/file").check()
    machine.as_user(ACCOUNT, f"ln -s /srv/victim {HOME}/trap").check()
    machine.run(f"test -L {HOME}/trap").check()
    machine.run(APPLY).check()
    acl = machine.run("getfacl -R -p /srv/victim").check().output
    assert "as-devx" not in acl and "as-usrx" not in acl, acl


def test_a_login_removed_from_the_declaration_loses_access(machine):
    machine.run(APPLY).check()
    assert can(machine, "bob", "w", DATA)
    machine.write(GATE_PATH, declaration(devx=()))
    machine.run(APPLY).check()
    assert not can(machine, "bob", "w", DATA)
    assert not can(machine, "bob", "r", HOME)
    machine.run("getent passwd bob").check()  # the account is kept
    assert "0 to add, 0 to change" in machine.run(PLAN).check().output


def test_apply_takes_over_a_host_set_up_by_hand(machine):
    """Groups and places made by hand, with one member too many: access stays, he goes."""
    machine.run(
        "groupadd as-devx && useradd -m bob && useradd -m mallory && usermod -aG as-devx mallory"
        f" && install -d /data /data/twin && install -d -m 0755 {DATA}"
    ).check()
    machine.run(APPLY).check()
    assert "mallory" not in machine.run("getent group as-devx").check().output
    assert can(machine, "bob", "w", DATA)
    assert not can(machine, "mallory", "r", DATA)
    assert "0 to add, 0 to change" in machine.run(PLAN).check().output


def test_two_twins_stay_apart(machine):
    other = "ht-other-1"
    machine.write(GATE_PATH, declaration(accounts=(ACCOUNT, other)))
    machine.run(APPLY).check()
    assert not can(machine, ACCOUNT, "r", f"/data/twin/{other}")
    assert not can(machine, other, "r", HOME)
    assert "0 to add, 0 to change" in machine.run(PLAN).check().output


def test_plan_changes_nothing(machine):
    # A machine with something to change: a plan must still leave every bit as it was.
    machine.run(APPLY).check()
    machine.run(f"chmod 0755 {HOME}/.cgs && echo x >> /etc/sudoers.d/tw-connect").check()
    trees = "/etc /home /var /data /usr/local"
    snapshot = (
        f"find {trees} -printf '%p %M %U:%G %s %l\\n' | sort; getfacl -R -P -p {trees};"
        f" find {trees} -type f -print0 | sort -z | xargs -0 sha256sum"
    )
    before = machine.run(snapshot).check().output
    machine.run(PLAN).check()
    assert machine.run(snapshot).output == before


def test_a_rhel_family_host_converges_with_wheel(machine):
    """The detection and the RHEL commands, on this kernel; not an AlmaLinux run."""
    machine.write("/etc/os-release", 'ID=almalinux\nID_LIKE="rhel fedora"\n')
    machine.run(APPLY).check()
    assert "wheel" in machine.run("id -nG alice").output.split()
    assert "0 to add, 0 to change" in machine.run(PLAN).check().output


def test_asys_users_alone_gives_the_same_access(machine):
    machine.run(f"asys users {GATE_PATH} --yes").check()
    assert can(machine, "bob", "w", DATA) and not can(machine, "carol", "r", DATA)
    assert not can(machine, "bob", "r", f"{HOME}/.cgs")
