"""roles/host_entry.py, resources/allow_groups.py and share/host/asys-profile, on fakes."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

import pytest

from adminsys.core.errors import SafetyRefusal
from adminsys.engine.plan import build_plan
from adminsys.gate.schema import Profiles
from adminsys.os.debian import Debian
from adminsys.os.rhel import Rhel
from adminsys.resources.allow_groups import AllowGroups
from adminsys.resources.authorized_key import AuthorizedKey
from adminsys.resources.file import File
from adminsys.roles.host_entry import ROLE, HostEntryRole, Unexpired
from adminsys.roles.role import load_role
from fakes import FakeOsFamily, FakeRunner, make_host

PROFILE_SCRIPT = Path(__file__).resolve().parents[1] / "share" / "host" / "asys-profile"
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA a@x"
KEY2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB b@x"
PROFILES = Profiles.from_declared(("alice",), ("bob",), ("carol",))
LABEL = "sshd AllowGroups as-usrx fakeadmin"


@pytest.fixture(autouse=True)
def no_sudo_user(monkeypatch):
    monkeypatch.delenv("SUDO_USER", raising=False)


@pytest.fixture
def host(tmp_path):
    host = make_host(family=FakeOsFamily(), fs_root=tmp_path)
    host.runner = FakeRunner(default_query_returncode=2)
    host.fs.put("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n")
    return host


def account(host, name, uid=1000, gid=1000, shell="/bin/bash", key=False, expire=""):
    line = f"{name}:x:{uid}:{gid}::/home/{name}:{shell}"
    host.runner.set_state(f"getent passwd {name}", 0, line)
    host.runner.set_state(f"getent shadow {name}", 0, f"{name}:!:20000:0:99999:7::{expire}:")
    if key:
        host.fs.put(f"/home/{name}/.ssh/authorized_keys", KEY + "\n")


def admins(host, *names, gid=27):
    host.runner.set_state("getent group fakeadmin", 0, f"fakeadmin:x:{gid}:{','.join(names)}")


def allow(keyed=(), orx=("alice",), usrx=("alice", "bob", "carol")):
    return AllowGroups(("as-usrx", "fakeadmin"), keyed, orx, usrx)


def refused(resource, host, match):
    with pytest.raises(SafetyRefusal, match=match):
        resource.plan(host)
    assert host.runner.calls == []


# -- the role ---------------------------------------------------------------------------


def test_role_surface():
    assert ROLE is HostEntryRole and HostEntryRole.name == "host-entry"
    assert isinstance(load_role("host-entry", serve=False), HostEntryRole)


def test_serving_resources_in_order_allow_groups_last(host):
    keys = (("alice", (KEY, KEY2)), ("carol", (KEY,)))
    res = HostEntryRole(True, PROFILES, keys).resources(host)
    assert res[:-2] == [
        Unexpired("alice"),
        AuthorizedKey("alice", KEY),
        AuthorizedKey("alice", KEY2),
        Unexpired("carol"),
        AuthorizedKey("carol", KEY),
    ]
    assert isinstance(res[-2], File)
    assert (res[-2].path, res[-2].mode, res[-2].owner) == (
        "/usr/local/bin/asys-profile",
        "0755",
        "root",
    )
    assert res[-2].content == PROFILE_SCRIPT.read_text()
    assert res[-1] == allow(keyed=("alice", "carol"))


def test_not_serving_gives_keys_only(host):
    res = HostEntryRole(False, PROFILES, (("bob", (KEY,)),)).resources(host)
    assert [r.kind for r in res] == ["unexpired", "authorized_key"]


@pytest.mark.parametrize("family", [Rhel, Debian])
def test_the_line_names_the_administrative_group_of_the_family(host, family):
    host.os = family()
    last = HostEntryRole(True, PROFILES).resources(host)[-1]
    assert last.groups == ("as-usrx", host.os.sudo_group())


def test_an_expired_account_is_unexpired_and_only_then(host):
    account(host, "carol")
    assert [c.kind for c in Unexpired("carol").plan(host)] == ["="]
    account(host, "carol", expire="1")
    (change,) = Unexpired("carol").plan(host)
    assert change.kind == "~" and change.command == "usermod -e '' carol"
    account(host, "carol", expire=str(int(time.time() // 86400) + 30))
    assert [c.kind for c in Unexpired("carol").plan(host)] == ["="]
    assert [c.kind for c in Unexpired("nobody-yet").plan(host)] == ["="]


# -- never lock out the administrator ---------------------------------------------------


def test_refused_when_nobody_has_a_key(host):
    refused(allow(), host, "locked out")
    admins(host, "root-like")
    account(host, "root-like")
    refused(allow(), host, "locked out")


def test_a_key_of_a_plain_user_or_of_root_does_not_count(host):
    account(host, "carol", key=True)
    account(host, "root", uid=0, key=True)
    admins(host, "root")
    refused(allow(keyed=("carol",), orx=()), host, "locked out")


def test_allowed_by_a_declared_orx_key(host):
    (change,) = allow(keyed=("alice",)).plan(host)
    assert change.kind == "+" and change.label == LABEL
    cmd = change.command
    assert "'AllowGroups as-usrx fakeadmin'" in cmd
    assert cmd.index("has a key") < cmd.index("sshd -t") < cmd.index("fake-svc-reload fakessh")


def test_allowed_by_a_key_on_disk_of_a_member_or_a_primary_group(host):
    admins(host, "op")
    account(host, "op", key=True)
    assert allow(orx=()).plan(host)[0].kind == "+"
    admins(host)
    host.fs.put("/etc/passwd", "eve:x:1001:27::/home/eve:/bin/bash\n")
    account(host, "eve", gid=27, key=True)
    assert allow(orx=()).plan(host)[0].kind == "+"


@pytest.mark.parametrize(
    "broken", [{"shell": "/usr/sbin/nologin"}, {"expire": "1"}], ids=["nologin", "expired"]
)
def test_an_administrator_who_cannot_log_in_does_not_count(host, broken):
    admins(host, "op")
    account(host, "op", key=True, **broken)
    refused(allow(orx=()), host, "locked out")


def test_a_comment_is_not_a_key(host):
    admins(host, "op")
    account(host, "op")
    host.fs.put("/home/op/.ssh/authorized_keys", "# gone\n\n")
    refused(allow(orx=()), host, "locked out")


def test_the_caller_of_sudo_must_be_admitted(host, monkeypatch):
    monkeypatch.setenv("SUDO_USER", "mallory")
    refused(allow(keyed=("alice",)), host, "mallory")
    monkeypatch.setenv("SUDO_USER", "carol")
    assert allow(keyed=("alice",)).plan(host)[0].kind == "+"
    monkeypatch.setenv("SUDO_USER", "op")
    admins(host, "op")
    assert allow(keyed=("alice",)).plan(host)[0].kind == "+"


def test_a_root_shell_under_sudo_counts_as_no_caller(host, monkeypatch):
    monkeypatch.setenv("SUDO_USER", "root")
    (change,) = allow(keyed=("alice",)).plan(host)
    assert change.kind == "+" and '[ "$SUDO_USER" = root ]' in change.command
    refused(allow(), host, "locked out")  # the key rule still holds


def test_refused_when_sshd_would_ignore_the_dropin(host):
    host.fs.put("/etc/ssh/sshd_config", "Port 22\n")
    refused(allow(keyed=("alice",)), host, "Include")


def test_refused_when_the_administrative_group_is_left_out(host):
    refused(AllowGroups(("as-usrx",), ("alice",), ("alice",)), host, "administrative group")


def test_a_satisfied_line_is_unchanged(host):
    host.fs.put(
        "/etc/ssh/sshd_config.d/01-adminsys-hardening.conf",
        "PasswordAuthentication no\nAllowGroups as-usrx fakeadmin\n",
    )
    (change,) = allow().plan(host)
    assert change.kind == "=" and not change.command and allow().check(host).present


def test_the_refusal_stops_the_whole_plan(host):
    plan = build_plan(host, [HostEntryRole(True, PROFILES)])
    assert [e.resource.describe() for e in plan.refusals()] == [LABEL]


# -- asys-profile -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("groups", "word", "code"),
    [
        ("x as-usrx as-devx as-orx", "orx", 0),
        ("x as-usrx as-devx", "devx", 0),
        ("x as-usrx", "usrx", 0),
        ("x fakeadmin as-orxx xas-usrx", "unregistered", 3),
    ],
)
def test_asys_profile_words(tmp_path, groups, word, code):
    fake_id = tmp_path / "id"
    fake_id.write_text(f"#!/bin/sh\necho '{groups}'\n")
    fake_id.chmod(0o755)
    done = subprocess.run(
        ["bash", str(PROFILE_SCRIPT)],
        env={"PATH": f"{tmp_path}:/usr/bin:/bin"},
        capture_output=True,
        text=True,
    )
    assert (done.stdout, done.returncode) == (word + "\n", code)


def test_asys_profile_takes_no_argument():
    done = subprocess.run(
        ["bash", str(PROFILE_SCRIPT), "carol"], capture_output=True, text=True, check=False
    )
    assert done.returncode == 2 and done.stdout == ""
    assert PROFILE_SCRIPT.stat().st_mode & 0o111
