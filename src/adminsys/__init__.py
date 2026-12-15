"""adminSys: administration of Linux-like systems, the OS-dependent part isolated in os/."""

from __future__ import annotations

from importlib import metadata

try:
    __version__ = metadata.version("adminsys")
except metadata.PackageNotFoundError:  # running from a plain checkout, not installed
    __version__ = "0+unknown"

__all__ = ["__version__"]
