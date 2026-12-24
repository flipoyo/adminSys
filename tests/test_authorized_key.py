from __future__ import annotations

import base64
import dataclasses
import os
import shlex
import struct
import subprocess

import pytest

from adminsys.core.errors import SafetyRefusal
from adminsys.resources.authorized_key import AuthorizedKey


def fake_key(ktype: str = "ssh-ed25519", seed: str = "A") -> str:
    name = ktype.encode()
    raw = struct.pack(">I", len(name)) + name + seed.encode() * 16
    return f"{ktype} {base64.b64encode(raw).decode()}"


AK = "/home/alice/.ssh/authorized_keys"


def test_plan_adds_when_absent(fake_host, fake_runner) -> None:
    res = AuthorizedKey("alice", fake_key() + " alice@test")
    (change,) = res.plan(fake_host)
    assert change.kind == "+"
    assert change.label.startswith("authorized_key alice ssh-ed25519")
    assert AK in change.command
    assert "chmod 0600" in change.command and "install -d -m 0700" in change.command
    assert fake_runner.calls == []  # plan never runs


def test_home_from_passwd(fake_host, fake_fs) -> None:
    fake_fs.put("/etc/passwd", "alice:x:1000:1000::/srv/alice:/bin/bash\n")
    (change,) = AuthorizedKey("alice", fake_key()).plan(fake_host)
    assert "/srv/alice/.ssh/authorized_keys" in change.command


def test_present_is_unchanged(fake_host, fake_fs) -> None:
    key = fake_key()
    fake_fs.put(AK, f'from="x" {key} other\n')
    res = AuthorizedKey("alice", key + " comment")
    assert res.check(fake_host).present
    (change,) = res.plan(fake_host)
    assert change.kind == "=" and not change.runs() and change.command == ""


def test_other_key_in_file_still_adds(fake_host, fake_fs) -> None:
    fake_fs.put(AK, fake_key(seed="Z") + "\n")
    (change,) = AuthorizedKey("alice", fake_key()).plan(fake_host)
    assert change.kind == "+"


def test_custom_path_does_not_touch_parent(fake_host) -> None:
    (change,) = AuthorizedKey("alice", fake_key(), path="/etc/keys/alice").plan(fake_host)
    assert "install -d" not in change.command
    assert "/etc/keys/alice" in change.command


def test_apply_runs_then_second_plan_is_unchanged(fake_host, fake_runner, fake_fs) -> None:
    res = AuthorizedKey("alice", fake_key())
    ran = res.apply(fake_host)
    assert [c.kind for c in ran] == ["+"] and fake_runner.calls == [ran[0].command]
    fake_fs.put(AK, fake_key() + "\n")  # what the command did on the machine
    assert [c.kind for c in res.plan(fake_host)] == ["="]
    assert res.apply(fake_host) == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any file")
def test_unreadable_file_does_not_crash_plan(fake_host, fake_fs) -> None:
    fake_fs.put(AK, fake_key() + "\n", mode=0o000)
    res = AuthorizedKey("alice", fake_key())
    state = res.check(fake_host)
    assert not state.present and "unreadable" in state.current
    (change,) = res.plan(fake_host)
    assert change.kind == "+" and "unreadable" in change.detail


@pytest.mark.parametrize(
    "bad",
    [
        "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
        "-----BEGIN " + "RSA PRIVATE KEY-----\nabc",
        "not a key",
        "ssh-ed25519",
        "ssh-ed25519 !!!notbase64",
        fake_key() + "\nssh-rsa AAAA",
        "",
    ],
)
def test_refuses_non_public(bad: str) -> None:
    with pytest.raises(SafetyRefusal):
        AuthorizedKey("alice", bad)


def test_command_quotes_shell_metacharacters(fake_host) -> None:
    (change,) = AuthorizedKey("alice", fake_key() + " a;rm -rf x $(y)").plan(fake_host)
    assert "'" in change.command  # comment is quoted, never raw


def test_frozen_and_equal() -> None:
    a = AuthorizedKey("alice", fake_key())
    assert a == AuthorizedKey("alice", fake_key())
    with pytest.raises(dataclasses.FrozenInstanceError):
        a.user = "bob"  # type: ignore[misc]


def as_the_user(command: str, user: str = "alice") -> list[str]:
    """The argv behind `runuser -u <user> --`: the script the user's own shell runs."""
    words = shlex.split(command)
    assert words[:4] == ["runuser", "-u", user, "--"], command
    return words[4:]


def test_the_whole_write_runs_as_the_user(fake_host) -> None:
    (change,) = AuthorizedKey("alice", fake_key()).plan(fake_host)
    argv = as_the_user(change.command)
    assert argv[:2] == ["sh", "-c"] and len(argv) == 3  # nothing left for root to run
    assert "chown" not in argv[2]


def script_for_real(fake_host, fake_fs, key: str) -> list[str]:
    """The planned script, its home moved under the fake root, without the runuser."""
    (change,) = AuthorizedKey("alice", key).plan(fake_host)
    argv = as_the_user(change.command)
    home = "/home/alice"
    return [*argv[:2], argv[2].replace(home, fake_fs.path(home).as_posix())]


def write_for_real(fake_host, fake_fs, key: str) -> int:
    return subprocess.run(script_for_real(fake_host, fake_fs, key), check=False).returncode


def test_script_makes_the_file_closed_and_appends_once(fake_host, fake_fs) -> None:
    fake_fs.path("/home/alice").mkdir(parents=True)
    argv = script_for_real(fake_host, fake_fs, fake_key())
    assert subprocess.run(argv, check=False).returncode == 0
    assert subprocess.run(argv, check=False).returncode == 0
    path = fake_fs.path(AK)
    assert path.read_text() == fake_key() + "\n"
    assert path.stat().st_mode & 0o777 == 0o600 and path.parent.stat().st_mode & 0o777 == 0o700


def test_a_last_line_without_newline_is_not_glued_to_the_new_key(fake_host, fake_fs) -> None:
    fake_fs.put(AK, fake_key(seed="Z"))
    assert write_for_real(fake_host, fake_fs, fake_key()) == 0
    assert fake_fs.path(AK).read_text().splitlines() == [fake_key(seed="Z"), fake_key()]


def test_a_fifo_in_the_place_of_the_file_is_refused_unread(fake_host, fake_fs) -> None:
    fake_fs.path(AK).parent.mkdir(parents=True)
    os.mkfifo(fake_fs.path(AK))
    with pytest.raises(SafetyRefusal, match="not a regular file"):
        AuthorizedKey("alice", fake_key()).plan(fake_host)
