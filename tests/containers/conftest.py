"""Fixtures of the container harness. Skips cleanly when no engine is usable."""

from __future__ import annotations

import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from harness import FAMILIES, Container, find_engine  # noqa: E402


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for item in items:
        if "containers" in Path(str(item.fspath)).parts:
            item.add_marker(pytest.mark.container)


@pytest.fixture(scope="session")
def container_engine() -> str:
    engine = find_engine()
    if engine is None:
        pytest.skip("no container engine (podman or docker) available")
    return engine


@pytest.fixture(params=sorted(FAMILIES))
def machine(request: pytest.FixtureRequest, container_engine: str) -> Iterator[Container]:
    """A fresh disposable machine of each family; removed after the test."""
    box = Container(container_engine, request.param)
    try:
        box.start()
        yield box
    finally:
        box.remove()
