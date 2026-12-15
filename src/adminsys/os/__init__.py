"""The OS layer: one OsFamily per distribution family, found by name."""

from __future__ import annotations

from adminsys.core.errors import UnsupportedFamily
from adminsys.os.base import OsFamily

FAMILIES: dict[str, type[OsFamily]] = {}


def _register(module: str, cls: str) -> None:
    """Import adminsys.os.<module>.<cls> when the module exists (stubs until merge)."""
    import importlib

    try:
        mod = importlib.import_module(f"adminsys.os.{module}")
    except ModuleNotFoundError as exc:
        if exc.name != f"adminsys.os.{module}":
            raise
        return
    family = getattr(mod, cls)
    FAMILIES[family.family] = family


_register("rhel", "Rhel")
_register("debian", "Debian")


def get_family(name: str) -> OsFamily:
    try:
        return FAMILIES[name]()
    except KeyError:
        raise UnsupportedFamily(f"unsupported OS family: {name!r}") from None


__all__ = ["FAMILIES", "OsFamily", "get_family"]
