from __future__ import annotations

import pytest

from adminsys.engine.plan import build_plan
from adminsys.gate.schema import Twin
from adminsys.resources.run import Run
from adminsys.roles.rebuild_host import RebuildHost
from adminsys.roles.rebuild_twin import RebuildTwin, recipe_name
from adminsys.roles.role import load_role

TWIN = Twin(cgs="demo.cgs", account="ht-demo-1", area="/var/twin/ht-demo-1")


def test_rebuild_host_three_runs(fake_host):
    res = RebuildHost("main").resources(fake_host)
    assert all(isinstance(r, Run) for r in res)
    assert [r.label for r in res] == ["host checkout", "host environment", "host rights"]
    assert res[0].command == (
        "git -C /opt/adminSys fetch --quiet && git -C /opt/adminSys checkout --detach main"
    )
    assert res[0].requires == ("/opt/adminSys/.git",)
    assert res[1].command == "cd /opt/adminSys && pixi install -e py"
    assert res[2].command == "chown -R root:root /opt/adminSys && chmod -R go-w /opt/adminSys"


def test_rebuild_host_custom_path(fake_host):
    res = RebuildHost("v1.2.3", path="/srv/as").resources(fake_host)
    assert "git -C /srv/as" in res[0].command and res[0].requires == ("/srv/as/.git",)


@pytest.mark.parametrize("ref", ["", "-x", "a b", "a;b", "$(x)", "a`b`"])
def test_rebuild_host_refuses_a_bad_ref(ref):
    with pytest.raises(ValueError):
        RebuildHost(ref)


def test_rebuild_host_plan_refuses_without_checkout(fake_host):
    plan = build_plan(fake_host, [RebuildHost("main")])
    assert len(plan.refusals()) == 1 and "/opt/adminSys/.git" in plan.refusals()[0].refusal


def bootstrap(group: str, recipe: str) -> str:
    return (
        f"sudo -u ht-demo-1 -g {group} -H sh -c "
        f"""'cd "$HOME" && PATH="/usr/local/bin:$PATH" """
        f"""exec pixi run cgitsync bootstrap .config/{recipe}.cgs {recipe}'"""
    )


def test_rebuild_twin_usr(fake_host):
    (run,) = RebuildTwin(TWIN).resources(fake_host)
    assert run.label == "twin ht-demo-1"
    assert run.command == bootstrap("usrx-ht-demo-1", "demo-1")
    assert run.requires == ("/home/ht-demo-1/.config/demo-1.cgs",)


def test_rebuild_twin_dev(fake_host):
    (run,) = RebuildTwin(TWIN, dev="x1").resources(fake_host)
    assert run.command == bootstrap("devx-ht-demo-1", "demo-1-dev-x1")
    assert run.requires == ("/home/ht-demo-1/.config/demo-1-dev-x1.cgs",)


def test_rebuild_twin_refuses_without_its_recipe(fake_host):
    plan = build_plan(fake_host, [RebuildTwin(TWIN)])
    assert len(plan.refusals()) == 1 and "demo-1.cgs" in plan.refusals()[0].refusal
    fake_host.fs.put("/home/ht-demo-1/.config/demo-1.cgs")
    assert not build_plan(fake_host, [RebuildTwin(TWIN)]).refusals()


@pytest.mark.parametrize("dev", ["A", "-a", "a b", "a;b", "x" * 32])
def test_rebuild_twin_refuses_a_bad_dev(dev):
    with pytest.raises(ValueError):
        RebuildTwin(TWIN, dev=dev)


def test_recipe_name():
    assert recipe_name("ht-demo") == "demo"
    assert recipe_name("ht-demo-2") == "demo-2"
    assert recipe_name("other") == "other"


def test_roles_load_by_name():
    assert isinstance(load_role("rebuild-host", ref="main"), RebuildHost)
    assert isinstance(load_role("rebuild-twin", twin=TWIN), RebuildTwin)
