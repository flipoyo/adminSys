from __future__ import annotations

import pytest

from adminsys.core.change import Change
from adminsys.core.errors import AdminSysError
from adminsys.resources.service import Service
from fakes import FakeRunner


def _inactive(fake_host) -> None:
    fake_host.runner = FakeRunner(default_query_returncode=1)


def test_inactive_service_plans_enable(fake_host) -> None:
    _inactive(fake_host)
    assert Service("ssh").plan(fake_host) == [
        Change("+", "service ssh", fake_host.os.service_enable_cmd("ssh"), "enable and start")
    ]
    assert fake_host.runner.calls == []


def test_active_service_is_unchanged(fake_host) -> None:
    (c,) = Service("firewall").plan(fake_host)
    assert (c.kind, c.command) == ("=", "")
    assert Service("firewall").check(fake_host).present


def test_apply_is_idempotent(fake_host) -> None:
    _inactive(fake_host)
    os_ = fake_host.os
    enable = os_.service_enable_cmd("time-sync")
    fake_host.runner.mark_applied(enable, os_.service_enabled_cmd("time-sync"))
    svc = Service("time-sync")
    assert [c.command for c in svc.apply(fake_host)] == [enable]
    assert svc.apply(fake_host) == []
    assert fake_host.runner.calls == [enable]


def test_unknown_id_is_an_error(fake_host) -> None:
    with pytest.raises(AdminSysError):
        Service("nope").plan(fake_host)


def test_disabled_wanted_and_already_off_is_unchanged(fake_host) -> None:
    _inactive(fake_host)
    (c,) = Service("ssh", enabled=False).plan(fake_host)
    assert (c.kind, c.command) == ("=", "")


def test_disabled_wanted_but_active_plans_disable(fake_host) -> None:
    assert Service("ssh", enabled=False).plan(fake_host) == [
        Change("~", "service ssh", fake_host.os.service_disable_cmd("ssh"), "disable and stop")
    ]


def test_disable_apply_is_idempotent(fake_host) -> None:
    os_ = fake_host.os
    disable = os_.service_disable_cmd("ssh")
    fake_host.runner.mark_applied(disable, os_.service_enabled_cmd("ssh"))
    # "active" is answered 0 by default; a disable must flip it to inactive
    fake_host.runner.set_state(os_.service_enabled_cmd("ssh"), 0)
    svc = Service("ssh", enabled=False)
    assert [c.command for c in svc.apply(fake_host)] == [disable]
    # FakeRunner can only flip a query to 0, so model the effect by hand
    fake_host.runner.set_state(os_.service_enabled_cmd("ssh"), 1)
    assert [c.kind for c in svc.plan(fake_host)] == ["="]
