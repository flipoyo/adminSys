"""Tests of resources.pixi.PixiInstall, on the fakes of lane C0."""

from __future__ import annotations

import subprocess

from adminsys.resources.pixi import PROFILE, PixiInstall
from fakes import FakeRunner

TEST_BIN = "test -x /usr/local/bin/pixi"
VERSION = "/usr/local/bin/pixi --version"


def absent(fake_host):
    fake_host.runner = FakeRunner(default_query_returncode=1)
    return fake_host


def present(fake_host, profile=True):
    fake_host.runner = FakeRunner()
    fake_host.runner.set_state(VERSION, 0, "pixi 0.1.0\n")
    if profile:
        fake_host.fs.put(PROFILE, "x")
    return fake_host


def test_check_absent(fake_host):
    assert not PixiInstall().check(absent(fake_host)).present


def test_check_present_reads_version(fake_host):
    st = PixiInstall().check(present(fake_host))
    assert st.present and st.current["version"] == "pixi 0.1.0"


def test_missing_profile_is_not_present(fake_host):
    assert not PixiInstall().check(present(fake_host, profile=False)).present


def test_plan_absent_carries_exact_command(fake_host):
    (c,) = PixiInstall().plan(absent(fake_host))
    assert c.kind == "+" and c.label == "pixi /usr/local/bin" and c.runs()
    assert "/usr/local/bin/pixi" in c.command
    assert "unknown-linux-musl" in c.command and "sha256sum" in c.command
    assert PROFILE in c.command
    assert subprocess.run(["bash", "-n", "-c", c.command], check=False).returncode == 0


def test_plan_present_is_equal_and_never_upgrades(fake_host):
    h = present(fake_host)
    (c,) = PixiInstall().plan(h)
    assert c.kind == "=" and c.command == "" and not c.runs()
    assert h.runner.calls == []


def test_custom_prefix(fake_host):
    (c,) = PixiInstall(prefix="/opt/bin/").plan(absent(fake_host))
    assert "/opt/bin/pixi" in c.command and c.label == "pixi /opt/bin/"


def test_plan_never_runs(fake_host):
    h = absent(fake_host)
    PixiInstall().plan(h)
    assert h.runner.calls == []


def test_apply_is_idempotent(fake_host):
    h = absent(fake_host)
    r = PixiInstall()
    (c,) = r.plan(h)
    h.runner.mark_applied(c.command, TEST_BIN)
    assert [x.command for x in r.apply(h)] == [c.command]
    h.fs.put(PROFILE, "x")
    assert r.apply(h) == []
    assert h.runner.calls == [c.command]
    assert all(x.kind == "=" for x in r.plan(h))
