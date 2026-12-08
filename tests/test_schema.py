from __future__ import annotations

import pytest

from adminsys.core.errors import GateError
from adminsys.gate.schema import Gate, Twin, validate

GOOD = {
    "gate": {"name": "fakegate1", "level": "ORX", "roles": ["base", "gate"]},
    "twin": [
        {"cgs": "example:fake/Twin:fake.cgs", "account": "faketwin", "area": "/dat/twins/fake"}
    ],
}


def test_valid():
    g = validate(GOOD)
    assert isinstance(g, Gate)
    assert g.name == "fakegate1" and g.level.name == "ORX"
    assert g.roles == ("base", "gate")
    assert g.twins == (Twin("example:fake/Twin:fake.cgs", "faketwin", "/dat/twins/fake"),)


@pytest.mark.parametrize("lv", ["ORX", "DEV", "USR"])
def test_levels(lv):
    assert validate({"gate": {"name": "g", "level": lv}}).level.name == lv


def test_minimal_defaults():
    g = validate({"gate": {"name": "g", "level": "USR"}})
    assert g.roles == () and g.twins == ()


def bad(data, fragment):
    with pytest.raises(GateError) as e:
        validate(data)
    assert fragment in str(e.value)


def test_errors_name_the_key():
    bad({}, "[gate]")
    bad({"gate": {"level": "ORX"}}, "gate.name")
    bad({"gate": {"name": "g"}}, "gate.level")
    bad({"gate": {"name": "g", "level": "orx"}}, "gate.level")
    bad({"gate": {"name": "g", "level": "ROOT"}}, "gate.level")
    bad({"gate": {"name": "bad name", "level": "ORX"}}, "gate.name")
    bad({"gate": {"name": "g", "level": "ORX", "roles": "base"}}, "gate.roles")
    bad({"gate": {"name": "g", "level": "ORX", "roles": ["a", "a"]}}, "duplicate")
    bad({"gate": {"name": "g", "level": "ORX", "extra": 1}}, "extra")
    bad({"gate": {"name": "g", "level": "ORX"}, "other": 1}, "other")
    bad({"gate": {"name": "g", "level": "ORX"}, "twin": {}}, "twin")


def test_twin_errors():
    base = {"gate": {"name": "g", "level": "ORX"}}
    t = {"cgs": "x", "account": "acc", "area": "/dat/x"}
    bad({**base, "twin": [{**t, "area": "dat/x"}]}, "twin[0].area")
    bad({**base, "twin": [{**t, "area": "/dat/../etc"}]}, "twin[0].area")
    bad({**base, "twin": [{**t, "account": "Bad Acc"}]}, "twin[0].account")
    bad({**base, "twin": [{"cgs": "x", "account": "a", "area": ""}]}, "twin[0].area")
    bad({**base, "twin": [{"cgs": "x", "account": "a", "area": "/"}]}, "twin[0].area")
    bad({**base, "twin": [{**t, "k": 1}]}, "twin[0]")
    bad({**base, "twin": [t, {**t, "area": "/dat/y"}]}, "declared twice")
    bad({**base, "twin": [t, {**t, "account": "b"}]}, "declared twice")


def _gate(*twins):
    return {"gate": {"name": "g", "level": "ORX"}, "twin": list(twins)}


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
