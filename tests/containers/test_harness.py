"""Smoke test of the harness itself: a container starts, reports its family, is removed."""

from __future__ import annotations

from harness import Container, MachineState

EXPECTED_ID = {"rhel": "almalinux", "debian": "debian"}


def test_parse_state_without_engine() -> None:
    text = "## os-release\ndebian\n## packages\nbash\ngit\n## users\nroot\n"
    state = MachineState.parse(text)
    assert state.os_id == "debian"
    assert state.packages == {"bash", "git"}
    assert state.users == {"root"}


def test_machine_state_and_detect(machine: Container) -> None:
    state = machine.state()
    assert state.os_id == EXPECTED_ID[machine.family]
    assert "root" in state.users
    detect = machine.run("bash bin/sys detect")
    assert detect.returncode == 0, detect.stderr
    assert f"family       : {machine.family}" in detect.stdout
