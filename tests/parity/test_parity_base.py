"""SKELETON of a parity check of `asys plan --role base` against `bin/sys base`.

Parity with bin/sys base is NOT proven by this file. The container harness does NOT install
the adminsys package inside the container yet (a follow-up ticket will), so `asys` does not
exist there and these tests cannot pass even when an engine exists. They are kept as the
shape of the future check: plan on a fresh AlmaLinux and a fresh Debian machine, run
`bin/sys base` inside the container only, plan again, expect no package or service left to
add. Without podman or docker they skip. They have never been run on any container.
Known differences, named in roles/base.py: system upgrade, package index refresh, extra
repositories, the intrusion-guard jail file, skipping of missing packages.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "containers"))

from harness import FAMILIES, Container, find_engine  # noqa: E402

pytestmark = pytest.mark.container

FOOTER = re.compile(r"(\d+) to add, (\d+) to change, (\d+) unchanged")


def counts(output: str) -> tuple[int, int, int]:
    found = FOOTER.search(output)
    assert found, f"no plan footer in: {output!r}"
    return tuple(int(x) for x in found.groups())  # type: ignore[return-value]


@pytest.fixture(scope="module")
def engine() -> str:
    found = find_engine()
    if found is None:
        pytest.skip(
            "parity NOT checked: no container engine; and the harness does not install "
            "adminsys in the container yet, so this test is only a skeleton"
        )
    return found


@pytest.fixture(params=sorted(FAMILIES))
def box(request: pytest.FixtureRequest, engine: str):
    machine = Container(engine, request.param)
    try:
        machine.start()
        yield machine
    finally:
        machine.remove()


def test_plan_before_and_after_sys_base(box: Container) -> None:
    probe = box.run("command -v asys")
    if probe.returncode != 0:
        pytest.fail(
            "skeleton: asys is not installed in the container (the harness does not install "
            "adminsys yet); parity with bin/sys base is NOT proven"
        )
    before = box.run_asys("plan", "--role", "base")
    assert before.returncode in (0, 3), before.stderr
    add_before, _, _ = counts(before.stdout)
    assert add_before > 0, "a fresh machine must have something to add"

    base = box.run("bash bin/sys base --no-services", timeout=3600)
    assert base.returncode == 0, base.stdout[-2000:] + base.stderr[-2000:]
    services = box.run("bash bin/sys base", timeout=3600)
    assert services.returncode == 0, services.stdout[-2000:] + services.stderr[-2000:]

    after = box.run_asys("plan", "--role", "base")
    assert after.returncode in (0, 3), after.stderr
    add_after, change_after, _ = counts(after.stdout)
    leftovers = [ln for ln in after.stdout.splitlines() if ln.startswith(("+", "~"))]
    assert (add_after, change_after) == (0, 0), "\n".join(leftovers)


def test_packages_of_the_plan_are_installed_by_sys_base(box: Container) -> None:
    box.run("bash bin/sys base --no-services", timeout=3600)
    state = box.state()
    wanted = box.run_asys("plan", "--role", "base")
    missing = [ln for ln in wanted.stdout.splitlines() if re.match(r"^\+\s+package\s", ln)]
    assert not missing, "\n".join(missing)
    assert state.packages
