from __future__ import annotations

from adminsys.core.change import Change
from adminsys.resources.package import Package
from fakes import FakeRunner


def _absent(fake_host) -> None:
    fake_host.runner = FakeRunner(default_query_returncode=1)


def test_missing_package_plans_install(fake_host) -> None:
    _absent(fake_host)
    assert Package("fail2ban").plan(fake_host) == [
        Change("+", "package fail2ban", fake_host.os.pkg_install_cmd("fail2ban"))
    ]
    assert fake_host.runner.calls == []


def test_present_package_is_unchanged(fake_host) -> None:
    (c,) = Package("git").plan(fake_host)
    assert (c.kind, c.command, c.runs()) == ("=", "", False)
    assert Package("git").check(fake_host).present


def test_apply_is_idempotent(fake_host) -> None:
    _absent(fake_host)
    os_ = fake_host.os
    install = os_.pkg_install_cmd("git")
    fake_host.runner.mark_applied(install, os_.pkg_installed_cmd("git"))
    pkg = Package("git")
    assert [c.command for c in pkg.apply(fake_host)] == [install]
    assert pkg.apply(fake_host) == []
    assert fake_host.runner.calls == [install]
    assert [c.kind for c in pkg.plan(fake_host)] == ["="]


def test_check_only_queries(fake_host) -> None:
    _absent(fake_host)
    assert not Package("x").check(fake_host).present
    assert fake_host.runner.queries == [fake_host.os.pkg_installed_cmd("x")]
    assert fake_host.runner.calls == []


def test_label_and_equality() -> None:
    assert Package("a") == Package("a")
    assert Package.kind == "package"
