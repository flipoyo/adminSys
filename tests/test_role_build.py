"""roles/build.py (lane J1)."""

from __future__ import annotations

import pytest

from adminsys.engine.apply import apply_plan
from adminsys.engine.plan import build_plan
from adminsys.os.debian import Debian
from adminsys.os.rhel import Rhel
from adminsys.resources.package import Package
from adminsys.roles.build import ROLE, Build
from adminsys.roles.role import available_roles, load_role
from fakes import FakeOsFamily, FakeRunner, make_host

GROUPS = {"build": ["gcc", "make"], "autotools": ["cmake", "make"]}


def host_of(family, tmp_path):
    host = make_host(family=family, fs_root=tmp_path)
    host.runner = FakeRunner(default_query_returncode=1)
    return host


def test_discovery():
    assert ROLE is Build and Build.name == "build" and "build" in available_roles()
    assert load_role("build", with_autotools=True).with_autotools is True


def test_packages_only(tmp_path):
    host = host_of(FakeOsFamily(GROUPS), tmp_path)
    assert Build().resources(host) == [Package("gcc"), Package("make")]
    assert Build(with_autotools=True).resources(host) == [
        Package("gcc"),
        Package("make"),
        Package("cmake"),
    ]


@pytest.mark.parametrize("family", [Rhel, Debian])
def test_real_families_follow_packages_ini(family, tmp_path):
    host = host_of(family(), tmp_path)
    names = [r.name for r in Build(with_autotools=True).resources(host)]
    for pkg in host.os.packages("build") + host.os.packages("autotools"):
        assert pkg in names
    assert len(names) == len(set(names))


def test_missing_group_is_value_error(tmp_path):
    host = host_of(FakeOsFamily({"core": ["a"]}), tmp_path)
    with pytest.raises(ValueError, match="build"):
        Build().resources(host)


def test_plan_and_second_plan_empty(tmp_path):
    host = host_of(Rhel(), tmp_path)
    plan = build_plan(host, [Build()])
    assert all(c.command.startswith("dnf -y install ") for c in plan.changes())
    assert plan.totals().add == len(plan.changes()) > 0
    apply_plan(plan)
    for c in plan.changes():
        host.runner.set_state(host.os.pkg_installed_cmd(c.label.split()[1]), 0)
    totals = build_plan(host, [Build()]).totals()
    assert (totals.add, totals.change) == (0, 0)


TOOLCHAIN = {
    "Debian": {
        "gcc": "gcc",
        "gfortran": "gfortran",
        "make": "make",
        "bison": "bison",
        "flex": "flex",
    },
    "Rhel": {
        "gcc": "gcc",
        "gfortran": "gcc-gfortran",
        "make": "make",
        "bison": "bison",
        "flex": "flex",
    },
}


@pytest.mark.parametrize("family", [Rhel, Debian])
def test_build_group_provides_cawaqs_toolchain(family, tmp_path):
    """AdditionalSpecs 8.13.5 (ticket CawaqsToolchain, row 5): gcc, gfortran, make, bison
    and flex each come from an installed package of the group build, per family."""
    host = host_of(family(), tmp_path)
    names = [r.name for r in Build().resources(host)]
    for command, package in TOOLCHAIN[family.__name__].items():
        assert package in host.os.packages("build"), command
        assert package in names, command
