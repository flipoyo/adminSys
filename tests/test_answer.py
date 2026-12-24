"""The answer of tw-connect, judged by tomllib and by the released HTBS client when it is here."""

from __future__ import annotations

import os
import sys
import tomllib
from pathlib import Path

import pytest

from adminsys.gate.answer import Answer

ROOT = "0" * 63 + "a"
GTS = (
    '[document]\nnote = "a \\"quoted\\" \\\\ back"\n\n[tree_integrity]\n'
    f'merkle_root = "{ROOT}"\nlines = ["├── x", """three quotes"""]\n\ttab\r\x7f\x01\b\f\n'
)
ORDER = [
    "tw", "twx", "i", "branch", "pipeline", "local", "cgs", "home", "host_ts", "state",
    "merkle_root", "gts", "role", "pixi",
]  # fmt: skip


def answer(role: str = "usrx", pixi: str = "") -> Answer:
    """The example of docs/tw-connect.md section 7."""
    return Answer(
        tw="ht-synthcase",
        twx="synthcase-1",
        i=1,
        branch="HT-BETA",
        pipeline="gitlab:htas1/ht-synthcase-pipeline",
        local="MOLO1:htbs-20261223101500/ht-synthcase",
        cgs="gitlab:htas1/ht-synthcase",
        home="/home/synthcase-1",
        host_ts="htbs-20261223101500",
        state="ht-synthcase-1.gts",
        merkle_root=ROOT,
        gts=GTS,
        role=role,
        pixi=pixi,
    )


def test_keys_order_types_and_role_always_sent():
    text = answer().to_toml()
    data = tomllib.loads(text)
    assert list(data) == ORDER[:-1]  # no pixi when there is none
    assert data["role"] == "usrx"
    assert "\ni = 1\n" in text and data["i"] == 1
    assert len(text.splitlines()) == len(data)  # every string is one basic string on one line


def test_strings_come_back_character_for_character():
    pixi = '[tasks]\nhtas = "echo \\"hi\\""\n'
    data = tomllib.loads(answer(pixi=pixi).to_toml())
    assert list(data) == ORDER
    assert data["gts"] == GTS
    assert data["pixi"] == pixi


def htbs_source() -> Path | None:
    """The released client: HTBS_SRC, else a checkout beside one of the parents of this tree."""
    if os.environ.get("HTBS_SRC"):
        return Path(os.environ["HTBS_SRC"])
    for parent in Path(__file__).resolve().parents:
        for found in sorted(parent.glob("HydrologicalTwinBetaSeries*/src")):
            if (found / "HydrologicalTwinBetaSeries" / "connect.py").is_file():
                return found
    return None


@pytest.mark.parametrize(("role", "task"), [("usrx", "htas"), ("devx", "htas-dev")])
def test_the_client_accepts_the_answer(role, task, monkeypatch):
    source = htbs_source()
    if source is None:
        pytest.skip("no HTBS checkout near this tree (set HTBS_SRC to its src/)")
    monkeypatch.syspath_prepend(str(source))
    monkeypatch.setattr(sys, "dont_write_bytecode", True)  # the client is read only
    from HydrologicalTwinBetaSeries.connect import Answer as Client
    from HydrologicalTwinBetaSeries.names import PipelineRecord, TwinName

    record = PipelineRecord.from_toml(source.parent / ".config" / "pipeline.toml")
    ours = answer(role, f'[tasks]\n{task} = "run"\n')
    read = Client.parse(ours.to_toml(), TwinName(record, "synthcase"))
    assert read.gts == GTS and read.role == role and read.pixi == ours.pixi
    assert read.local == ours.local and read.home == ours.home
