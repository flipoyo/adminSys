"""Fixtures of the sandbox tests: a machine of their own, on which the real asys ran."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from sandbox_harness import Sandbox, unavailable

ACCOUNT = "ht-demo-1"
GATE_PATH = "/root/gate.toml"
APPLY = f"asys apply {GATE_PATH} --role gate --yes"
PLAN = f"asys plan {GATE_PATH} --role gate"


def declaration(orx=("alice",), devx=("bob",), usrx=("carol",), accounts=(ACCOUNT,)) -> str:
    def names(logins):
        return "[" + ", ".join(f'"{n}"' for n in logins) + "]"

    text = f'[gate]\nname = "sandbox"\n[host]\norx = {names(orx)}\n'
    text += f"devx = {names(devx)}\nusrx = {names(usrx)}\n"
    for account in accounts:
        text += f'[[twin]]\ncgs = "example:fake/Twin:fake.cgs"\naccount = "{account}"\n'
        text += f'area = "/var/twin/{account}"\n'
    return text


def require_sandbox() -> None:
    reason = unavailable()
    if reason:
        pytest.skip(f"no sandbox: {reason}")


@pytest.fixture
def machine() -> Iterator[Sandbox]:
    """An empty machine with the default declaration written, nothing applied."""
    require_sandbox()
    with Sandbox() as m:
        m.write(GATE_PATH, declaration())
        yield m


@pytest.fixture(scope="module")
def gate() -> Iterator[Sandbox]:
    """A machine after one `asys apply`. Shared by a module: its tests only read or add files."""
    require_sandbox()
    with Sandbox() as m:
        m.write(GATE_PATH, declaration())
        m.run(APPLY).check()
        yield m
