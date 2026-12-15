"""host.py: detect_host and render_detect on a fake /etc/os-release (lane L1)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from adminsys import host as host_mod
from adminsys.core.errors import UnsupportedFamily
from adminsys.core.fs import Fs
from adminsys.host import Host, detect_host, parse_os_release, render_detect
from fakes import FakeOsFamily, FakeRunner, make_host

ROOT = Path(__file__).resolve().parents[1]

ALMA = (
    'NAME="AlmaLinux"\nID="almalinux"\nID_LIKE="rhel centos fedora"\n'
    'PRETTY_NAME="AlmaLinux 10.0 (Purple Lion)"\n'
)
UBUNTU = 'NAME="Ubuntu"\nID=ubuntu\nID_LIKE=debian\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\n'
DEBIAN = 'ID=debian\nPRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n'
FEDORA = "ID=fedora\n"
ARCH = 'ID=arch\nPRETTY_NAME="Arch Linux"\n'


@pytest.fixture(autouse=True)
def _no_env(monkeypatch):
    monkeypatch.delenv("ADMINSYS_FAMILY", raising=False)


def release(fake_fs, text):
    """Put a raw os-release text in the fake root; None leaves the file absent."""
    if text is not None:
        fake_fs.put("/etc/os-release", text)
    return fake_fs


@pytest.mark.parametrize(
    ("text", "family", "pretty"),
    [
        (ALMA, "rhel", "AlmaLinux 10.0 (Purple Lion)"),
        (UBUNTU, "debian", "Ubuntu 24.04.1 LTS"),
        (DEBIAN, "debian", "Debian GNU/Linux 13 (trixie)"),
        (FEDORA, "rhel", ""),
    ],
)
def test_detect_from_os_release(fake_fs, text, family, pretty):
    h = detect_host(fs=release(fake_fs, text), name="gate1")
    assert h.os.family == family
    assert h.pretty_name == pretty
    assert h.name == "gate1"
    assert h.level is None


def test_unsupported_family(fake_fs):
    with pytest.raises(UnsupportedFamily):
        detect_host(fs=release(fake_fs, ARCH), name="x")
    with pytest.raises(UnsupportedFamily):
        detect_host(fs=release(fake_fs, None), name="x")


def test_override_beats_os_release(fake_fs):
    h = detect_host(fs=release(fake_fs, ALMA), name="x", family="debian")
    assert h.os.family == "debian"
    assert h.pretty_name == "AlmaLinux 10.0 (Purple Lion)"


def test_env_override(fake_fs, monkeypatch):
    monkeypatch.setenv("ADMINSYS_FAMILY", "rhel")
    assert detect_host(fs=release(fake_fs, ARCH), name="x").os.family == "rhel"


def test_unknown_override_raises(fake_fs):
    with pytest.raises(UnsupportedFamily):
        detect_host(fs=release(fake_fs, ALMA), name="x", family="macos")


def test_default_name_is_hostname(fake_fs, monkeypatch):
    monkeypatch.setattr(host_mod.socket, "gethostname", lambda: "box")
    assert detect_host(fs=release(fake_fs, ALMA)).name == "box"


def test_parse_os_release_quotes():
    assert parse_os_release("A=\"x y\"\n# c\nB=z\nC='q'\n") == {"A": "x y", "B": "z", "C": "q"}


def test_render_detect_has_the_eight_lines_of_bin_sys(fake_fs, monkeypatch):
    monkeypatch.setattr(host_mod, "_version", lambda: "9.9.9")
    out = render_detect(detect_host(fs=release(fake_fs, ALMA), name="x"))
    assert out.splitlines() == [
        "adminSys     : 9.9.9",
        "family       : rhel  (RHEL family (AlmaLinux, Rocky, RHEL, CentOS Stream, Fedora))",
        "pretty name  : AlmaLinux 10.0 (Purple Lion)",
        "pkg manager  : dnf",
        "admin group  : wheel",
        "ssh service  : sshd",
        "MAC          : SELinux",
        "os layer     : os/rhel/",
    ]


def test_render_detect_unknown_pretty_name(fake_fs):
    out = render_detect(detect_host(fs=release(fake_fs, FEDORA), name="x"))
    assert "pretty name  : ?" in out.splitlines()


@pytest.mark.parametrize("family", ["rhel", "debian"])
def test_same_output_as_bin_sys_detect(family, monkeypatch):
    """asys detect and bin/sys detect agree on this machine, for either family override."""
    sh = subprocess.run(
        [str(ROOT / "bin" / "sys"), "detect"],
        env={"ADMINSYS_FAMILY": family, "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=True,
    ).stdout.rstrip("\n")
    version = sh.splitlines()[0].split(": ", 1)[1]
    monkeypatch.setattr(host_mod, "_version", lambda: version)
    assert render_detect(detect_host(family=family, name="x")) == sh


def test_host_is_a_plain_mutable_dataclass_with_keywords():
    h = Host(name="n", os=FakeOsFamily(), runner=FakeRunner(), fs=Fs())
    assert h.level is None
    assert h.pretty_name == ""
    h.pretty_name = "x"
    assert h.pretty_name == "x"


def test_make_host_builds_a_host(tmp_path):
    h = make_host(fs_root=tmp_path)
    assert isinstance(h, Host)
    assert h.name == "fakehost"


def test_get_family_registry_has_both():
    from adminsys.os import FAMILIES, get_family

    assert {"rhel", "debian"} <= set(FAMILIES)
    assert get_family("debian").family == "debian"


def test_fake_fs_os_release_helper(fake_fs):
    fake_fs.os_release("almalinux", "rhel centos fedora", "AlmaLinux 10")
    h = detect_host(fs=fake_fs, name="x")
    assert (h.os.family, h.pretty_name) == ("rhel", "AlmaLinux 10")
