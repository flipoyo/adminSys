from __future__ import annotations

import io
from dataclasses import dataclass

import pytest

import adminsys
from adminsys.core.change import Change
from adminsys.core.errors import CommandFailed, UnsupportedFamily
from adminsys.core.fs import Fs
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.runner import Runner, RunResult
from adminsys.os import get_family
from fakes import FakeOsFamily, FakeRootFs, FakeRunner, make_host


def test_version():
    assert isinstance(adminsys.__version__, str)


def test_change_runs():
    assert Change("+", "package x", "do").runs()
    assert Change("~", "package x", "do").runs()
    assert not Change("=", "package x", "").runs()


def test_runner_run_logs_and_checks():
    log = io.StringIO()
    runner = Runner(log=log)
    assert runner.run("echo hi").stdout == "hi\n"
    assert log.getvalue() == "$ echo hi\n"
    with pytest.raises(CommandFailed) as exc:
        runner.run("echo oops >&2; exit 3")
    assert exc.value.returncode == 3 and "oops" in exc.value.stderr
    assert runner.run("exit 2", check=False).returncode == 2


def test_runner_query_is_silent_and_never_raises():
    log = io.StringIO()
    runner = Runner(log=log)
    assert not runner.query("exit 1").ok()
    assert log.getvalue() == ""
    assert runner.run("cat", input="in").stdout == "in"


def test_fs(tmp_path):
    fs = FakeRootFs(tmp_path)
    assert fs.path("/etc/x") == tmp_path / "etc" / "x"
    assert not fs.exists("/etc/x") and fs.listdir("/etc") == []
    assert fs.stat_mode("/etc/x") is None and fs.owner("/etc/x") is None
    fs.put("/etc/x", "a", mode=0o600, owner=("u", "g"))
    fs.put("/etc/a")
    assert fs.read_text("/etc/x") == "a"
    assert fs.listdir("/etc") == ["a", "x"]
    assert fs.stat_mode("/etc/x") == 0o600
    assert fs.owner("/etc/x") == ("u", "g")
    with pytest.raises(FileNotFoundError):
        fs.read_text("/nope")
    real = Fs(tmp_path)
    assert real.owner("/etc/a") is not None
    assert real.owner("/etc/zzz") is None


def test_os_release(tmp_path):
    fs = FakeRootFs(tmp_path)
    fs.os_release("rocky", "rhel fedora", "Rocky Linux")
    text = fs.read_text("/etc/os-release")
    assert "ID=rocky" in text and "Rocky Linux" in text


def test_fake_os_family():
    fam = FakeOsFamily({"core": ["a", "b"], "ssh": ["c"], "other": ["d"]})
    assert fam.pkg_install_cmd("x") == "fake-install x"
    assert fam.groups() == ["core", "ssh", "other"]
    assert fam.packages("core") == ["a", "b"]
    with pytest.raises(KeyError):
        fam.packages("zzz")
    assert fam.service_unit("ssh") == "fakessh"
    assert fam.service_unit("firewall") == "fakefw"
    with pytest.raises(KeyError):
        fam.service_unit("nope")
    assert fam.sudo_group() == "fakeadmin"
    assert fam.sshd_dropin_dir() == "/etc/ssh/sshd_config.d"


def test_fake_os_family_default_groups():
    pytest.importorskip("adminsys.os.packages")
    fam = FakeOsFamily({"core": ["a"], "zzz": ["d"]})
    assert fam.default_groups() == ["core"]


def test_fake_os_family_services():
    fam = FakeOsFamily()
    assert set(fam.SERVICE_UNITS) == set(fam.SERVICE_IDS)
    assert fam.service_enable_cmd("ssh") == "fake-svc-enable fakessh"
    assert fam.service_disable_cmd("firewall") == "fake-svc-disable fakefw"
    assert fam.service_enabled_cmd("time-sync").startswith("fake-svc-enabled")
    assert fam.service_reload_cmd("ssh") == "fake-svc-reload fakessh"


def test_get_family_unknown():
    with pytest.raises(UnsupportedFamily):
        get_family("plan9")


def test_fake_runner():
    runner = FakeRunner({"a": 1, "b": RunResult("b", 0, "out", "")})
    assert runner.query("a").returncode == 1
    assert runner.query("b").stdout == "out"
    assert runner.query("zzz").ok()
    with pytest.raises(CommandFailed):
        runner.run("a")
    assert runner.run("a", check=False).returncode == 1
    assert runner.calls == ["a", "a"] and runner.queries == ["a", "b", "zzz"]
    runner.set_state("c", 4, "x")
    assert runner.query("c").stdout == "x"
    assert FakeRunner(root=False).is_root() is False


def test_fake_runner_default_query_returncode():
    runner = FakeRunner(default_query_returncode=1)
    assert runner.query("x").returncode == 1
    assert runner.run("x").ok()
    both = FakeRunner(default_returncode=5)
    assert both.query("x").returncode == 5


@dataclass(frozen=True)
class Thing(Resource):
    name: str
    kind = "thing"

    def check(self, host):
        return ResourceState(present=host.runner.query("have").ok())

    def plan(self, host):
        if self.check(host).present:
            return [Change("=", f"thing {self.name}", "")]
        return [Change("+", f"thing {self.name}", "make")]


def test_resource_apply_is_idempotent():
    pytest.importorskip("adminsys.host")
    host = make_host()
    host.runner.set_state("have", 1)
    host.runner.mark_applied("make", "have")
    thing = Thing("t")
    assert thing.describe() == "thing t"
    first = thing.apply(host)
    assert [c.command for c in first] == ["make"]
    assert [c.kind for c in thing.plan(host)] == ["="]
    assert thing.apply(host) == []
    assert host.runner.calls == ["make"]


def test_resource_is_abstract():
    with pytest.raises(TypeError):
        Resource()  # type: ignore[abstract]
