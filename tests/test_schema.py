from __future__ import annotations

import pytest

from adminsys.core.errors import GateError
from adminsys.gate.schema import ACCOUNT_MAX, Gate, Person, Twin, validate

GOOD = {
    "gate": {"name": "fakegate1", "roles": ["base", "gate"]},
    "host": {"orx": ["alice"]},
    "twin": [
        {"cgs": "example:fake/Twin:fake.cgs", "account": "faketwin", "area": "/srv/twins/fake"}
    ],
    "person": [{"login": "bob", "twin": "faketwin", "level": "DEVX"}],
}


def test_valid():
    g = validate(GOOD)
    assert isinstance(g, Gate)
    assert g.name == "fakegate1" and g.orx == ("alice",)
    assert g.roles == ("base", "gate")
    assert g.twins == (Twin("example:fake/Twin:fake.cgs", "faketwin", "/srv/twins/fake"),)
    assert g.persons == (Person("bob", "faketwin", "DEVX"),)
    assert not hasattr(g, "level")


def test_minimal_defaults():
    g = validate({"gate": {"name": "g"}})
    assert g.roles == () and g.twins == () and g.orx == () and g.persons == ()


def bad(data, fragment):
    with pytest.raises(GateError) as e:
        validate(data)
    assert fragment in str(e.value)


def test_errors_name_the_key():
    bad({}, "[gate]")
    bad({"gate": {}}, "gate.name")
    bad({"gate": {"name": "bad name"}}, "gate.name")
    bad({"gate": {"name": "g", "roles": "base"}}, "gate.roles")
    bad({"gate": {"name": "g", "roles": ["a", "a"]}}, "duplicate")
    bad({"gate": {"name": "g", "extra": 1}}, "extra")
    bad({"gate": {"name": "g"}, "other": 1}, "other")
    bad({"gate": {"name": "g"}, "twin": {}}, "twin")


def test_twin_errors():
    base = {"gate": {"name": "g"}}
    t = {"cgs": "x", "account": "acc", "area": "/srv/x"}
    bad({**base, "twin": [{**t, "area": "srv/x"}]}, "twin[0].area")
    bad({**base, "twin": [{**t, "area": "/srv/../etc"}]}, "twin[0].area")
    bad({**base, "twin": [{**t, "account": "Bad Acc"}]}, "twin[0].account")
    bad({**base, "twin": [{"cgs": "x", "account": "a", "area": ""}]}, "twin[0].area")
    bad({**base, "twin": [{"cgs": "x", "account": "a", "area": "/"}]}, "twin[0].area")
    bad({**base, "twin": [{**t, "k": 1}]}, "twin[0]")
    bad({**base, "twin": [t, {**t, "area": "/srv/y"}]}, "declared twice")
    bad({**base, "twin": [t, {**t, "account": "b"}]}, "declared twice")


def _gate(*twins):
    return {"gate": {"name": "g"}, "twin": list(twins)}


def test_area_absent_defaults_to_private_root():
    g = validate(_gate({"cgs": "x", "account": "exampletwin"}))
    assert g.twins[0].area == "/var/twin/exampletwin"


def test_area_present_is_kept():
    g = validate(_gate({"cgs": "x", "account": "exampletwin", "area": "/srv/example-org/t"}))
    assert g.twins[0].area == "/srv/example-org/t"


def test_both_forms_in_one_file():
    g = validate(
        _gate(
            {"cgs": "x", "account": "exampletwin"},
            {"cgs": "y", "account": "othertwin", "area": "/srv/other"},
        )
    )
    assert [t.area for t in g.twins] == ["/var/twin/exampletwin", "/srv/other"]


def test_same_account_rejected_when_areas_defaulted():
    bad(_gate({"cgs": "x", "account": "a"}, {"cgs": "y", "account": "a"}), "declared twice")


def test_explicit_area_equal_to_other_derived_private_area():
    bad(
        _gate(
            {"cgs": "x", "account": "exampletwin"},
            {"cgs": "y", "account": "othertwin", "area": "/var/twin/exampletwin"},
        ),
        "twin.area",
    )


def test_explicit_area_colliding_with_derived_public_area():
    bad(
        _gate({"cgs": "x", "account": "exampletwin", "area": "/data/twin/exampletwin"}),
        "twin[0].area",
    )


@pytest.mark.parametrize(
    "area", ["/data/twin", "/data/twin/", "/data/twin/other", "/data/twin/htas/sub"]
)
def test_private_area_in_public_tree_rejected(area):
    bad(_gate({"cgs": "x", "account": "exampletwin", "area": area}), "twin[0].area")
    bad(_gate({"cgs": "x", "account": "exampletwin", "area": area}), repr(area))


def test_public_collision_names_account():
    bad(_gate({"cgs": "x", "account": "exampletwin", "area": "/data/twin/other/x"}), "'other'")
    bad(
        _gate(
            {"cgs": "x", "account": "exampletwin"},
            {"cgs": "y", "account": "othertwin", "area": "/data/twin/exampletwin"},
        ),
        "twin[1].area",
    )


@pytest.mark.parametrize("area", ["/data/twinx", "/data/other-twin/x", "/data/twinx/twin"])
def test_sibling_of_public_tree_accepted(area):
    g = validate(_gate({"cgs": "x", "account": "exampletwin", "area": area}))
    assert g.twins[0].area == area


def test_gate_level_refused_with_reason():
    for refused_level in ("ORX", "DEVX", "USR"):
        with pytest.raises(GateError) as e:
            validate({"gate": {"name": "g", "level": refused_level}})
        msg = str(e.value)
        assert "gate.level" in msg and "per twin" in msg and "[host] orx" in msg


TWINS = [{"cgs": "x", "account": "htas"}, {"cgs": "y", "account": "other"}]


def _full(*persons, orx=None, twins=TWINS):
    data = {"gate": {"name": "g"}, "twin": list(twins), "person": list(persons)}
    if orx is not None:
        data["host"] = {"orx": orx}
    return data


def _p(login="bob", twin="htas", level="DEVX"):
    return {"login": login, "twin": twin, "level": level}


def test_persons_in_file_order_and_one_login_on_two_twins():
    g = validate(_full(_p(), _p(twin="other", level="USRX"), _p("carol", level="USRX")))
    assert [(p.login, p.twin, p.level) for p in g.persons] == [
        ("bob", "htas", "DEVX"),
        ("bob", "other", "USRX"),
        ("carol", "htas", "USRX"),
    ]


def test_login_in_orx_and_person():
    g = validate(_full(_p("alice"), orx=["alice"]))
    assert g.orx == ("alice",) and g.persons[0].login == "alice"


def test_person_level_errors():
    bad(_full(_p(level="DEV")), "'DEVX'")
    bad(_full(_p(level="USR")), "'USRX'")
    bad(_full(_p(level="ORX")), "ORX is given by [host] orx")
    bad(_full(_p(level="BOSS")), "person[0].level")
    bad(_full({"login": "bob", "twin": "htas"}), "person[0].level")


def test_person_errors():
    bad(_full(_p(), _p()), "declared twice")
    bad(_full(_p(twin="nope")), "person[0].twin")
    bad(_full(_p(login="Bad Login")), "person[0].login")
    bad(_full(_p(login="devx-bob")), "person[0].login")
    bad(_full(_p(login="usrx-bob")), "person[0].login")
    bad(_full(_p(login="as-orx")), "person[0].login")
    bad(_full(_p(login="htas")), "account of a declared twin")
    bad(_full({**_p(), "k": 1}), "person[0]")
    bad({**_full(), "person": {}}, "person")


def test_orx_errors():
    bad(_full(orx=["alice", "alice"]), "duplicate")
    bad(_full(orx="alice"), "host.orx")
    bad(_full(orx=["devx-a"]), "host.orx")
    bad(_full(orx=["htas"]), "host.orx")
    bad({"gate": {"name": "g"}, "host": {"x": 1}}, "host")
    bad({"gate": {"name": "g"}, "host": []}, "host")


def test_account_length_and_names():
    assert ACCOUNT_MAX == 27
    ok = "a" * 27
    assert validate(_full(twins=[{"cgs": "x", "account": ok}])).twins[0].account == ok
    for acc in ("a" * 28, "", "devx-htas", "usrx-htas", "as-orx"):
        bad(_full(twins=[{"cgs": "x", "account": acc}]), "twin[0].account")
