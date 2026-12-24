"""The answer of ``tw-connect``: one TOML document (AdditionalSpecs.md section 8.17.5).

The keys, their order and their checks are the ones of HTBS, ``docs/tw-connect.md`` section 7.
"""

from __future__ import annotations

from dataclasses import dataclass, fields

_ESCAPES = {
    "\\": "\\\\",
    '"': '\\"',
    "\b": "\\b",
    "\t": "\\t",
    "\n": "\\n",
    "\f": "\\f",
    "\r": "\\r",
}


def _basic_string(value: str) -> str:
    """``value`` as one TOML basic string: tomllib gives it back character for character."""
    out = []
    for char in value:
        if char in _ESCAPES:
            out.append(_ESCAPES[char])
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append(f"\\u{ord(char):04X}")
        else:
            out.append(char)
    return '"' + "".join(out) + '"'


@dataclass(frozen=True)
class Answer:
    """What a GATE answers. The fields are in the order the keys are written."""

    tw: str
    twx: str
    i: int
    branch: str
    pipeline: str
    local: str
    cgs: str
    home: str
    host_ts: str
    state: str
    merkle_root: str
    gts: str
    role: str = "usrx"
    pixi: str = ""

    def to_toml(self) -> str:
        """The document: ``i`` a bare integer, ``role`` always, ``pixi`` when there is one."""
        lines = []
        for field in fields(self):
            value = getattr(self, field.name)
            if field.name == "pixi" and not value:
                continue
            text = str(value) if field.name == "i" else _basic_string(value)
            lines.append(f"{field.name} = {text}\n")
        return "".join(lines)
