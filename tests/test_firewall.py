"""Tests of resources/firewall.py, against the fakes of tests/fakes.py."""

from __future__ import annotations

import pytest

from adminsys.resources.firewall import FirewallRule

SSH = FirewallRule("service", "ssh")
PORT = FirewallRule("port", "8443")
SSH_PRESENT = "fake-fw-present service ssh tcp"
SSH_ADD = "fake-fw-add service ssh tcp"


def test_labels() -> None:
    assert SSH.kind == "firewall"
    assert SSH.describe() == "firewall service ssh"
    assert PORT.describe() == "firewall port 8443/tcp"
    assert FirewallRule("port", "53", "udp").describe() == "firewall port 53/udp"


def test_plan_adds_with_exact_command(fake_host) -> None:
    fake_host.runner.set_state("fake-fw-present port 8443 tcp", 1)
    (change,) = PORT.plan(fake_host)
    assert change.kind == "+"
    assert change.label == "firewall port 8443/tcp"
    assert change.command == "fake-fw-add port 8443 tcp"
    assert change.runs()
    assert not PORT.check(fake_host).present


def test_plan_satisfied(fake_host) -> None:
    fake_host.runner.set_state(SSH_PRESENT, 0)
    (change,) = SSH.plan(fake_host)
    assert change.kind == "=" and change.command == "" and not change.runs()
    assert SSH.check(fake_host).present


def test_check_and_plan_never_run(fake_host) -> None:
    SSH.check(fake_host)
    SSH.plan(fake_host)
    assert fake_host.runner.calls == []
    assert fake_host.runner.queries


def test_apply_idempotent(fake_host) -> None:
    fake_host.runner.set_state(SSH_PRESENT, 1)
    fake_host.runner.mark_applied(SSH_ADD, SSH_PRESENT)
    first = SSH.apply(fake_host)
    assert [c.command for c in first] == [SSH_ADD]
    second = SSH.apply(fake_host)
    assert second == []
    assert fake_host.runner.calls == [SSH_ADD]
    assert [c.kind for c in SSH.plan(fake_host)] == ["="]


def test_equal_rules_are_equal_and_frozen() -> None:
    assert FirewallRule("service", "ssh") == SSH
    with pytest.raises(AttributeError):
        SSH.value = "http"  # type: ignore[misc]


@pytest.mark.parametrize(
    "args",
    [
        ("port", "80; reboot"),
        ("port", "http"),
        ("service", "ssh && id"),
        ("service", ""),
        ("other", "ssh"),
        ("port", "80", "icmp"),
    ],
)
def test_invalid_rejected(args: tuple[str, ...]) -> None:
    with pytest.raises(ValueError):
        FirewallRule(*args)  # type: ignore[arg-type]
