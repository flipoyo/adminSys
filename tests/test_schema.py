from __future__ import annotations

import pytest

from adminsys.core.errors import GateError
from adminsys.gate.schema import (
    ACCOUNT_MAX,
    PERSON_REFUSAL,
    PROFILE_NAMES,
    RESERVED_PREFIXES,
    Gate,
    Profiles,
    ServeConfig,
    Twin,
    is_reserved,
    validate,
)

GOOD = {
    "gate": {"name": "fakegate1", "roles": ["base", "gate"]},
    "host": {"orx": ["alice"], "devx": ["bob"], "usrx": ["carol"]},
    "twin": [
        {"cgs": "example:fake/Twin:fake.cgs", "account": "faketwin", "area": "/srv/twins/fake"}
    ],
}


def test_valid():
    g = validate(GOOD)
    assert isinstance(g, Gate)
    assert g.name == "fakegate1" and g.orx == ("alice",)
    assert g.roles == ("base", "gate")
    assert g.twins == (Twin("example:fake/Twin:fake.cgs", "faketwin", "/srv/twins/fake"),)
    assert g.profiles == Profiles(
        orx=("alice",), devx=("alice", "bob"), usrx=("alice", "bob", "carol")
    )
    assert not hasattr(g, "level")


def test_minimal_defaults():
    g = validate({"gate": {"name": "g"}})
    assert g.roles == () and g.twins == () and g.orx == () and g.profiles == Profiles()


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
        assert "gate.level" in msg and "orx, devx or usrx" in msg


TWINS = [{"cgs": "x", "account": "htas"}, {"cgs": "y", "account": "other"}]


def _full(host=None, orx=None, twins=TWINS):
    data = {"gate": {"name": "g"}, "twin": list(twins)}
    if orx is not None:
        host = {**(host or {}), "orx": orx}
    if host is not None:
        data["host"] = host
    return data


def test_profiles_cascade_and_order():
    g = validate(_full({"orx": ["zed", "alice"], "devx": ["bob"], "usrx": ["carol", "dan"]}))
    assert g.orx == ("zed", "alice") == g.profiles.orx
    assert g.profiles.devx == ("zed", "alice", "bob")
    assert g.profiles.usrx == ("zed", "alice", "bob", "carol", "dan")
    assert g.profiles.logins == g.profiles.usrx


def test_from_declared_no_repeat():
    p = Profiles.from_declared(["a"], ["a", "b"], ["b", "c"])
    assert p == Profiles(("a",), ("a", "b"), ("a", "b", "c"))


def test_login_in_two_lists_names_both_keys():
    bad(_full({"orx": ["alice"], "devx": ["alice"]}), "host.orx and host.devx")
    bad(_full({"devx": ["bob"], "usrx": ["bob"]}), "host.devx and host.usrx")
    bad(_full({"orx": ["bob"], "usrx": ["bob"]}), "host.orx and host.usrx")


def test_person_refused_with_reason_before_unknown_keys():
    assert "[[person]] is no longer accepted" in PERSON_REFUSAL
    for extra in ([{"login": "bob", "twin": "htas", "level": "DEVX"}], {}, [{"k": 1}]):
        with pytest.raises(GateError) as e:
            validate({**_full(), "person": extra, "weird": 1})
        assert PERSON_REFUSAL in str(e.value)


def test_login_errors():
    for key in ("orx", "devx", "usrx"):
        bad(_full({key: ["Bad Login"]}), f"host.{key}[0]")
        bad(_full({key: "bob"}), f"host.{key}")
        bad(_full({key: ["bob", "bob"]}), "duplicate")
        bad(_full({key: ["htas"]}), "account of a declared twin")
        for name in ("devx-bob", "usrx-bob", "as-orx", "as-bob", "as-"):
            bad(_full({key: [name]}), "reserved")


def test_is_reserved_and_profile_names():
    assert RESERVED_PREFIXES == ("as-", "devx-", "usrx-")
    assert all(is_reserved(n) for n in PROFILE_NAMES)
    assert is_reserved("as-x") and is_reserved("devx-x") and is_reserved("usrx-x")
    assert not is_reserved("bob") and not is_reserved("asx") and not is_reserved("ht-as-x")


def test_orx_errors():
    bad(_full(orx=["alice", "alice"]), "duplicate")
    bad(_full(orx="alice"), "host.orx")
    bad(_full(orx=["devx-a"]), "host.orx")
    bad(_full(orx=["htas"]), "host.orx")
    bad(_full({"x": 1}), "host")
    bad({"gate": {"name": "g"}, "host": {"x": 1}}, "host")
    bad({"gate": {"name": "g"}, "host": []}, "host")


def test_account_length_and_names():
    assert ACCOUNT_MAX == 27
    ok = "a" * 27
    assert validate(_full(twins=[{"cgs": "x", "account": ok}])).twins[0].account == ok
    for acc in ("a" * 28, "", "devx-htas", "usrx-htas", "as-orx", "as-htas"):
        bad(_full(twins=[{"cgs": "x", "account": acc}]), "twin[0].account")


SERVE = {
    "gate": "MOLO1",
    "prefix": "ht",
    "transfer": "gitlab:htas1",
    "branch": "HT-BETA",
    "fallback_branch": "main",
    "twins": ["synthcase", "other2"],
}
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB a@b"


def test_serve_and_keys():
    g = validate({**GOOD, "serve": SERVE, "keys": {"carol": [KEY], "alice": []}})
    assert g.serve == ServeConfig(
        "MOLO1", "ht", "gitlab:htas1", "HT-BETA", "main", ("synthcase", "other2")
    )
    assert g.keys == (("carol", (KEY,)), ("alice", ()))
    plain = validate(GOOD)
    assert plain.serve is None and plain.keys == ()


@pytest.mark.parametrize("key", sorted(SERVE))
def test_every_serve_key_is_required(key):
    bad({**GOOD, "serve": {k: v for k, v in SERVE.items() if k != key}}, f"serve.{key}")


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("gate", "molo1"),
        ("gate", "MOLO1\n"),
        ("prefix", "h-t"),
        ("transfer", "MOLO1:x"),
        ("transfer", "gitlab:a/b"),
        ("branch", "-x"),
        ("fallback_branch", "a b"),
        ("twins", "synthcase"),
        ("twins", ["Synth"]),
        ("twins", ["a|b"]),
        ("twins", ["a", "a"]),
    ],
)
def test_bad_serve_value_names_the_key(key, value):
    bad({**GOOD, "serve": {**SERVE, key: value}}, f"serve.{key}")


def test_unknown_serve_key_and_table_types():
    bad({**GOOD, "serve": {**SERVE, "x": 1}}, "serve")
    bad({**GOOD, "serve": 1}, "serve")
    bad({**GOOD, "keys": []}, "keys")


@pytest.mark.parametrize(
    ("keys", "fragment"),
    [
        ({"mallory": [KEY]}, "not a login"),
        ({"carol": KEY}, "keys.carol"),
        ({"carol": [1]}, "keys.carol[0]"),
        ({"carol": ['command="x" ' + KEY]}, "keys.carol[0]"),
        ({"carol": [KEY + "\nssh-rsa x"]}, "keys.carol[0]"),
        ({"carol": [KEY.replace(" ", "\x0b", 1)]}, "keys.carol[0]"),
    ],
)
def test_bad_keys(keys, fragment):
    bad({**GOOD, "keys": keys}, fragment)


def test_a_served_place_is_nobody_s_name():
    host = {"usrx": ["synthcase-1"]}
    bad({"gate": {"name": "g"}, "host": host, "serve": SERVE}, "host.usrx")
    bad({**_full(twins=[{"cgs": "x", "account": "other2-30"}]), "serve": SERVE}, "twin.account")
    assert validate({"gate": {"name": "g"}, "host": host}).serve is None
    validate({"gate": {"name": "g"}, "host": {"usrx": ["synthcase"]}, "serve": SERVE})


@pytest.mark.parametrize("login", ["bob\n", "alice\n"])
def test_a_newline_after_a_login_or_an_account_is_refused(login):
    bad(_full({"usrx": [login]}), "host.usrx[0]")
    bad(_full(twins=[{"cgs": "x", "account": login}]), "twin[0].account")


@pytest.mark.parametrize("login", ["root", "nobody"])
@pytest.mark.parametrize("profile", ["orx", "devx", "usrx"])
def test_a_system_login_is_refused_in_host(profile, login):
    bad(_full({profile: [login]}), f"host.{profile}[0]")


def test_serve_needs_a_twin():
    bad({**GOOD, "serve": {**SERVE, "twins": []}}, "serve.twins")
