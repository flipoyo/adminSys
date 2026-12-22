from __future__ import annotations

import pytest

from adminsys.core.errors import GateError
from adminsys.gate.load import load_gate

TOML = """
[gate]
name = "fakegate1"
roles = ["base", "ssh-harden", "gate"]

[host]
orx = ["alice"]
devx = ["bob"]
usrx = ["carol"]

[[twin]]
cgs = "example:fake/Twin:fake.cgs"
account = "faketwin"
area = "/srv/twins/fake"

[[twin]]
cgs = "example:fake/Twin:other.cgs"
account = "exampletwin"
"""


def test_load(tmp_path):
    p = tmp_path / "g.toml"
    p.write_text(TOML)
    g = load_gate(p)
    assert g.name == "fakegate1" and g.orx == ("alice",)
    assert g.roles == ("base", "ssh-harden", "gate")
    assert g.twins[0].account == "faketwin" and g.twins[0].area == "/srv/twins/fake"
    assert g.profiles.devx == ("alice", "bob")
    assert g.profiles.usrx == ("alice", "bob", "carol")
    assert g.profiles.logins == ("alice", "bob", "carol")
    assert g.twins[1].area == "/var/twin/exampletwin"


def test_missing_file(tmp_path):
    with pytest.raises(GateError, match="cannot read"):
        load_gate(tmp_path / "nope.toml")


def test_bad_toml(tmp_path):
    p = tmp_path / "g.toml"
    p.write_text("[gate\nname=")
    with pytest.raises(GateError, match="invalid TOML"):
        load_gate(p)


def test_invalid_names_file_and_key(tmp_path):
    p = tmp_path / "g.toml"
    p.write_text('[gate]\nname = "g"\nlevel = "ORX"\n')
    with pytest.raises(GateError) as e:
        load_gate(p)
    assert "g.toml" in str(e.value) and "gate.level" in str(e.value)


def test_person_refused(tmp_path):
    p = tmp_path / "g.toml"
    p.write_text('[gate]\nname = "g"\n[[person]]\nlogin = "bob"\ntwin = "t"\nlevel = "DEVX"\n')
    with pytest.raises(GateError) as e:
        load_gate(p)
    assert "g.toml" in str(e.value) and "[[person]] is no longer accepted" in str(e.value)
