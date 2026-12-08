"""Shared types: the kind of a Change and what a Resource may touch of a host."""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal, Protocol

if TYPE_CHECKING:
    from adminsys.core.fs import Fs
    from adminsys.core.runner import Runner
    from adminsys.levels import Level
    from adminsys.os.base import OsFamily

ChangeKind = Literal["+", "~", "="]


class HostProtocol(Protocol):
    """What a Resource may touch of a host."""

    name: str
    os: OsFamily
    runner: Runner
    fs: Fs
    level: Level | None
