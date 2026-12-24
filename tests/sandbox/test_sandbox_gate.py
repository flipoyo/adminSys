"""The real `asys apply` of a GATE, judged by what the kernel then allows each person.

People of the default declaration: alice (ORX), bob (DEVX), carol (USRX); one twin.
"""

from __future__ import annotations

import base64
import json
import shlex
import struct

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
    machine.run(f"chmod 0755 {HOME}/.cgs && chmod 0700 {KEYS}").check()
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


# -- who may enter (GateServe, lane HOST): the real resources, applied by the real engine ------

SERVE_APPLY = """
import json, sys
from adminsys.core.errors import SafetyRefusal
from adminsys.engine.apply import apply_plan
from adminsys.engine.plan import build_plan, render_plan
from adminsys.gate.schema import Profiles
from adminsys.host import detect_host
from adminsys.roles.host_entry import HostEntryRole
from adminsys.roles.twin_host import TwinHostRole

mode, keys = sys.argv[1], json.loads(sys.argv[2])
profiles = Profiles.from_declared(("alice",), ("bob",), ("carol",))
host = detect_host()
plan = build_plan(
    host, [TwinHostRole((), profiles, serve=True), HostEntryRole(True, profiles, keys)]
)
print(render_plan(plan))
if mode == "apply":
    try:
        result = apply_plan(plan)
    except SafetyRefusal as exc:
        sys.exit(print(exc) or 3)
    if result.failed:
        sys.exit(print(result.failed.label, result.error) or 1)
elif mode == "last":
    open("/tmp/last", "w").write(plan.changes()[-1].command)
"""
DROPIN = "/etc/ssh/sshd_config.d/01-adminsys-hardening.conf"
ALLOW = "AllowGroups as-usrx sudo"


def public_key(seed: str) -> str:
    raw = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + seed.encode() * 32
    return f"ssh-ed25519 {base64.b64encode(raw).decode()} {seed}@laptop"


def serve(machine, *logins: str, mode: str = "apply", env: str = ""):
    machine.write("/root/serve.py", SERVE_APPLY)
    keys = json.dumps([[name, [public_key(name[0])]] for name in logins])
    return machine.run(f"{env} python /root/serve.py {mode} {shlex.quote(keys)}")


def test_a_serving_gate_converges_and_admits_its_profiles_and_administrators(machine):
    serve(machine, "alice", "carol").check()
    assert machine.run(f"cat {DROPIN}").check().output == ALLOW
    calls = machine.run("cat /run/sandbox/calls").check().output.splitlines()
    assert calls == ["sshd -t", "systemctl reload-or-restart ssh"]
    again = serve(machine, "alice", "carol", mode="plan").check().output
    assert "0 to add, 0 to change" in again, again
    stat = machine.run("stat -c '%U:%G %a %n' /home/carol/.ssh{,/authorized_keys}").check()
    assert stat.output.splitlines() == [
        "carol:carol 700 /home/carol/.ssh",
        "carol:carol 600 /home/carol/.ssh/authorized_keys",
    ]
    assert machine.as_user("carol", "cat ~carol/.ssh/authorized_keys").check().output == public_key(
        "c"
    )


def test_the_back_end_is_as_orx_only(machine):
    serve(machine, "alice").check()
    listing = machine.run("stat -c '%U:%G %a' /var/.cgs /var/.cgs/.tempkeys").check().output
    assert listing.splitlines() == ["as-orx:as-orx 700"] * 2
    machine.as_user("as-orx", "touch /var/.cgs/.tempkeys/x").check()
    for user in ("alice", "bob", "carol"):
        assert not any(can(machine, user, flag, "/var/.cgs") for flag in "rwx")


@pytest.mark.parametrize("command", ["sshd", "systemctl"])
def test_a_refused_configuration_or_reload_leaves_no_allow_groups(machine, command):
    machine.run(f"touch /run/sandbox/{command}-refuses").check()
    result = serve(machine, "alice")
    assert result.returncode == 1 and "AllowGroups" in result.output, result.output
    assert machine.run(f"test -e {DROPIN}").returncode == 1
    calls = machine.run("cat /run/sandbox/calls").check().output
    assert ("systemctl" in calls) is (command == "systemctl"), calls


def test_no_administrator_key_means_nothing_is_run(machine):
    result = serve(machine, "carol")
    assert result.returncode == 3 and "nothing was run" in result.output, result.output
    assert machine.run("getent passwd carol").returncode != 0
    assert machine.run(f"test -e {DROPIN}").returncode == 1


def test_the_caller_who_would_be_shut_out_is_refused(machine):
    result = serve(machine, "alice", env="SUDO_USER=mallory")
    assert result.returncode == 3 and machine.run(f"test -e {DROPIN}").returncode == 1
    serve(machine, "alice", env="SUDO_USER=alice").check()


def test_sudo_from_a_root_shell_is_not_a_caller_to_keep(machine):
    serve(machine, "alice", env="SUDO_USER=root").check()  # the plan and the command
    assert machine.run(f"cat {DROPIN}").output == ALLOW


def test_a_serving_gate_without_a_twin_has_data(machine):
    serve(machine, "alice").check()
    assert machine.run("stat -c '%U:%G %a' /data").check().output == "root:root 755"
    assert machine.run("test -e /data/twin").returncode == 1


def test_the_last_check_looks_at_the_machine_before_it_writes(machine):
    """The plan counted a key that is not there when the command runs: nothing is written."""
    serve(machine, "alice").check()
    machine.run(f"rm {DROPIN}").check()
    serve(machine, "alice", mode="last").check()
    machine.run("mv /home/alice/.ssh/authorized_keys /tmp/held").check()
    result = machine.run("bash /tmp/last")
    assert result.returncode == 1 and "no member of sudo has a key" in result.output, result.output
    assert machine.run(f"test -e {DROPIN}").returncode == 1
    machine.run("mv /tmp/held /home/alice/.ssh/authorized_keys && bash /tmp/last").check()
    assert machine.run(f"cat {DROPIN}").output == ALLOW


def test_an_expired_login_is_opened_again(machine):
    serve(machine, "alice", "carol").check()
    machine.run("usermod -L -e 1 carol").check()
    serve(machine, "alice", "carol").check()
    assert machine.run("getent shadow carol").output.split(":")[7] == ""


def victim(machine) -> str:
    machine.run("install -d /srv/dir && echo untouched > /srv/victim && chmod 644 /srv/victim")
    return "stat -c '%U:%G %a' /srv/victim /srv/dir; cat /srv/victim; ls -A /srv/dir"


@pytest.mark.parametrize(
    "trap",
    [
        "mkdir -m 700 ~/.ssh && ln -s /srv/victim ~/.ssh/authorized_keys",
        "mkdir -m 700 ~/.ssh && ln -s /srv/dir/made ~/.ssh/authorized_keys",
        "ln -s /srv/dir ~/.ssh",
    ],
    ids=["file", "dangling", "folder"],
)
def test_a_link_in_a_home_is_never_followed_by_root(machine, trap):
    serve(machine, "alice").check()
    look = victim(machine)
    before = machine.run(look).check().output
    machine.as_user("carol", f"HOME=/home/carol; {trap}").check()
    result = serve(machine, "alice", "carol")
    assert result.returncode == 1 and "authorized_key carol" in result.output, result.output
    assert machine.run(look).output == before


def test_the_real_sshd_accepts_the_line_and_reads_it(machine):
    if machine.run("test -x /usr/sbin/sshd").returncode != 0:
        pytest.skip("no sshd on this machine")
    serve(machine, "alice").check()
    machine.run("echo 'sshd:x:999:65534::/run/sshd:/usr/sbin/nologin' >> /etc/passwd").check()
    machine.run("mkdir -p -m 755 /run/sshd && ssh-keygen -q -t ed25519 -N '' -f /tmp/hk").check()
    shown = machine.run("/usr/sbin/sshd -T -f /etc/ssh/sshd_config -h /tmp/hk").check().output
    assert [w for w in shown.splitlines() if w.startswith("allowgroups ")] == [
        "allowgroups as-usrx",
        "allowgroups sudo",
    ]


def test_asys_profile_answers_from_the_real_groups(machine):
    serve(machine, "alice").check()
    machine.run("useradd -m dave").check()
    for user, word, code in [
        ("alice", "orx", 0),
        ("bob", "devx", 0),
        ("carol", "usrx", 0),
        ("dave", "unregistered", 3),
    ]:
        got = machine.as_user(user, "asys-profile")
        assert (got.output, got.returncode) == (word, code)


def test_asys_apply_of_a_declaration_with_serve(machine):
    text = declaration() + f'[keys]\nalice = ["{public_key("a")}"]\n'
    text += '[serve]\ngate = "SANDBOX"\nprefix = "ht"\ntransfer = "gitlab:htas1"\n'
    text += 'branch = "HT-BETA"\nfallback_branch = "main"\ntwins = ["synthcase"]\n'
    machine.write(GATE_PATH, text)
    machine.run(APPLY).check()
    assert machine.run(f"cat {DROPIN}").check().output == ALLOW
    assert "0 to add, 0 to change" in machine.run(PLAN).check().output
