"""Tests of resources/file.py (lane RS): fakes for the plan, a real shell for the command."""

from __future__ import annotations

import getpass
import grp
import os
import subprocess

import pytest

from adminsys.resources.file import File


def test_validation():
    with pytest.raises(ValueError):
        File("rel", "x")
    with pytest.raises(ValueError):
        File("/f", "a\0b")
    with pytest.raises(ValueError):
        File("/f", "x", mode="rw")
    assert File("/f", "x").describe() == "file /f"


def test_absent_is_created(fake_host):
    f = File("/etc/f", "hello\n", mode="0440", check_cmd="test -s {path}")
    assert not f.check(fake_host).present
    (c,) = f.plan(fake_host)
    assert c.kind == "+" and c.label == "file /etc/f"
    assert "test -s " in c.command and "install -o root -g root -m 0440" in c.command


def test_satisfied_is_equal(fake_host):
    fake_host.fs.put("/etc/f", "hello\n", mode=0o440, owner=("root", "g"))
    f = File("/etc/f", "hello\n", group="g", mode="0440")
    assert f.check(fake_host).present
    (c,) = f.plan(fake_host)
    assert c.kind == "=" and not c.runs()


@pytest.mark.parametrize(
    "kw, detail",
    [
        ({"content": "other"}, "content"),
        ({"owner": "bob"}, "owner"),
        ({"group": "bob"}, "group"),
        ({"mode": "0600"}, "mode"),
    ],
)
def test_each_difference_is_a_change(fake_host, kw, detail):
    fake_host.fs.put("/etc/f", "hello\n", mode=0o644)
    args = {"content": "hello\n", "owner": "root", "group": "root", "mode": "0644"} | kw
    (c,) = File("/etc/f", **args).plan(fake_host)
    assert c.kind == "~" and c.detail == detail and c.runs()


def _real(tmp_path, check_cmd):
    me, grp_name = getpass.getuser(), grp.getgrgid(os.getgid()).gr_name
    target = tmp_path / "t"
    f = File(str(target), "new\n", owner=me, group=grp_name, mode="0640", check_cmd=check_cmd)
    return f, target


def test_real_shell_check_passes_installs(tmp_path, fake_host):
    f, target = _real(tmp_path, "grep -q new {path}")
    (c,) = f.plan(fake_host)
    assert subprocess.run(c.command, shell=True).returncode == 0
    assert target.read_text() == "new\n" and (target.stat().st_mode & 0o777) == 0o640


def test_real_shell_failing_check_never_touches_real_file(tmp_path, fake_host):
    f, target = _real(tmp_path, "grep -q nope {path}")
    target.write_text("old\n")
    (c,) = f.plan(fake_host)
    assert c.kind in ("+", "~")
    assert subprocess.run(c.command, shell=True).returncode != 0
    assert target.read_text() == "old\n"


def test_real_shell_content_with_quotes_is_exact(tmp_path, fake_host):
    me, grp_name = getpass.getuser(), grp.getgrgid(os.getgid()).gr_name
    target = tmp_path / "q"
    text = 'it\'s $HOME `x` "y"\n'
    (c,) = File(str(target), text, owner=me, group=grp_name).plan(fake_host)
    assert subprocess.run(c.command, shell=True).returncode == 0
    assert target.read_text() == text
