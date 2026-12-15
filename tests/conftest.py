"""Fixtures and the container marker."""

from __future__ import annotations

import shutil

import pytest

from fakes import FakeRootFs, FakeRunner, make_host


def pytest_collection_modifyitems(config, items):
    if shutil.which("podman") is None:
        skip = pytest.mark.skip(reason="podman not available")
        for item in items:
            if "container" in item.keywords:
                item.add_marker(skip)


@pytest.fixture
def fake_fs(tmp_path) -> FakeRootFs:
    return FakeRootFs(tmp_path)


@pytest.fixture
def fake_runner() -> FakeRunner:
    return FakeRunner()


@pytest.fixture
def fake_host(fake_fs, fake_runner):
    host = make_host(fs_root=fake_fs.root)
    host.fs = fake_fs
    host.runner = fake_runner
    return host
