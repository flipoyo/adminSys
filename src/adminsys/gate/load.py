"""Load a GATE declaration file (lane L5)."""

from __future__ import annotations

import tomllib
from pathlib import Path

from adminsys.core.errors import GateError
from adminsys.gate.schema import Gate, validate


def load_gate(path: Path) -> Gate:
    """Parse a GATE TOML file and validate it; raise GateError on any fault."""
    path = Path(path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise GateError(f"{path}: cannot read gate file: {exc.strerror or exc}") from exc
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise GateError(f"{path}: invalid TOML: {exc}") from exc
    try:
        return validate(data)
    except GateError as exc:
        raise GateError(f"{path}: {exc}") from exc
