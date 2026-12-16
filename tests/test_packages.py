"""os/packages.py: packages.ini read as data (lane L1)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from adminsys.os.debian import Debian
from adminsys.os.packages import packages_ini_path, read_packages_ini
from adminsys.os.rhel import Rhel

ROOT = Path(__file__).resolve().parents[1]

DEFAULTS = [
    "core",
    "editors",
    "git",
    "monitor",
    "network",
    "ssh",
    "crypt",
    "security",
]


def test_path_follows_repo_root():
    assert packages_ini_path("rhel") == ROOT / "os" / "rhel" / "packages.ini"


def test_adminsys_root_env_wins(monkeypatch, tmp_path):
    monkeypatch.setenv("ADMINSYS_ROOT", str(tmp_path))
    assert packages_ini_path("debian") == tmp_path / "os" / "debian" / "packages.ini"


def test_parse_skips_comments_and_splits_names(tmp_path):
    ini = tmp_path / "p.ini"
    ini.write_text("# head\n\n[a]\n# c\nx y  z\n\tw\n[b]\nq\n[a]\nv\n")
    assert read_packages_ini(ini) == {"a": ["x", "y", "z", "w", "v"], "b": ["q"]}


@pytest.mark.parametrize("family", ["rhel", "debian"])
def test_real_files_have_the_groups(family):
    data = read_packages_ini(packages_ini_path(family))
    assert "core" in data and "ssh" in data and "build" in data
    assert all(names for names in data.values())


def test_groups_match_between_families():
    assert Rhel().groups() == Debian().groups()


@pytest.mark.parametrize("cls", [Rhel, Debian])
def test_default_groups_are_those_of_sys_base_without_containers(cls):
    assert cls().default_groups() == DEFAULTS
    assert "build" not in cls().default_groups()
    assert "containers" not in cls().default_groups()  # opt-in for asys since 0.6.2
    assert "containers" in cls().groups()  # the group itself stays, for with_groups


def test_packages_and_unknown_group():
    assert "openssh-server" in Rhel().packages("ssh")
    assert "openssh-server" in Debian().packages("ssh")
    with pytest.raises(KeyError):
        Rhel().packages("nope")


@pytest.mark.parametrize(("fam", "cls"), [("rhel", Rhel), ("debian", Debian)])
def test_agrees_with_shell_pkg_group(fam, cls):
    """The Python reading equals pkg_group of lib/common.sh."""
    for g in cls().groups():
        out = subprocess.run(
            ["bash", "-c", f"FAMILY={fam}; source lib/common.sh; pkg_group {g}"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split()
        assert out == cls().packages(g), (fam, g)


def test_debian_security_installs_what_fail2ban_bans_with():
    """Debian 13 bans through nftables: without the package fail2ban only counts a ban."""
    group = Debian().packages("security")
    assert "nftables" in group
    assert group.index("nftables") < group.index("fail2ban")
