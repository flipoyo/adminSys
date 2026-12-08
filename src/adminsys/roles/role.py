"""A Role: a named, ordered set of resources. Discovery is by module, no registry."""

from __future__ import annotations

import importlib
import pkgutil
import re
from abc import ABC, abstractmethod
from typing import Any, ClassVar

from adminsys.core.resource import Resource
from adminsys.core.types import HostProtocol

_NAME = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$")
_NOT_ROLES = {"role"}


class Role(ABC):
    name: ClassVar[str]
    description: ClassVar[str]

    @abstractmethod
    def resources(self, host: HostProtocol) -> list[Resource]:
        """The resources of this role; the order matters."""


def load_role(name: str, **options: Any) -> Role:
    """Import adminsys.roles.<name>, take its ROLE class and build it with options."""
    if not _NAME.match(name) or name in _NOT_ROLES:
        raise ValueError(f"unknown role: {name}")
    module_name = f"adminsys.roles.{name.replace('-', '_')}"
    try:
        module = importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        if exc.name == module_name:
            raise ValueError(f"unknown role: {name}") from exc
        raise
    cls = getattr(module, "ROLE", None)
    if not (isinstance(cls, type) and issubclass(cls, Role)):
        raise ValueError(f"unknown role: {name} (module has no ROLE)")
    return cls(**options)


def available_roles() -> list[str]:
    """Module names under roles/, with the underscore turned back into a dash."""
    import adminsys.roles as package

    names = [
        m.name.replace("_", "-")
        for m in pkgutil.iter_modules(package.__path__)
        if not m.name.startswith("_") and m.name not in _NOT_ROLES
    ]
    return sorted(names)
