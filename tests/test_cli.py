from __future__ import annotations

import io
import sys
from types import SimpleNamespace

import pytest

import adminsys
from adminsys import cli
from fakes import FakeRunner


def test_help_and_version(capsys):
    assert cli.main(["--help"]) == 0
    out = capsys.readouterr().out
    for word in ("detect", "plan", "apply"):
        assert word in out
    assert cli.main(["-h"]) == 0
    assert cli.main(["--version"]) == 0
    assert adminsys.__version__ in capsys.readouterr().out


def test_usage_errors(capsys):
    assert cli.main([]) == 2
    assert cli.main(["bogus"]) == 2
    assert cli.main(["plan"]) == 2  # neither gate nor role
    assert "GATE.toml" in capsys.readouterr().err


def test_gate_roles_need_a_gate():
    assert cli.main(["plan", "--role", "gate"]) == 2
    assert cli.main(["plan", "--role", "twin-host"]) == 2


@pytest.mark.parametrize(
    ("exc", "code"),
    [
        (ValueError("bad argument"), 1),
        (OSError("cannot read"), 1),
        (cli.NotRootError("need root"), 3),
        (cli.SafetyRefusal("locked out"), 3),
        (cli.UsageError("usage"), 2),
    ],
)
def test_main_maps_errors(monkeypatch, capsys, exc, code):
    def boom(args):
        raise exc

    monkeypatch.setattr(cli, "cmd_plan", boom)
    assert cli.main(["plan", "--role", "x"]) == code
    err = capsys.readouterr().err
    assert str(exc) in err and "Traceback" not in err


def test_runner_factory_is_a_replaceable_hook(monkeypatch):
    assert cli.RUNNER_FACTORY is cli.Runner
    monkeypatch.setattr(cli, "RUNNER_FACTORY", FakeRunner)
    assert isinstance(cli.RUNNER_FACTORY(), FakeRunner)


def test_refusals_helper():
    assert cli._refusals(SimpleNamespace()) == []
    assert cli._refusals(SimpleNamespace(refusals=lambda: [])) == []
    assert cli._refusals(SimpleNamespace(refusals=lambda: ["x"])) == ["x"]


def test_plan_exits_3_when_the_plan_refuses(monkeypatch, capsys):
    pytest.importorskip("adminsys.engine.plan")
    plan = SimpleNamespace(refusals=lambda: ["entry"])
    monkeypatch.setattr(cli, "_build_plan", lambda args: plan)
    monkeypatch.setattr("adminsys.engine.plan.render_plan", lambda p: "PLAN")
    assert cli.main(["plan", "--role", "x"]) == 3
    assert capsys.readouterr().out.strip() == "PLAN"


def test_apply_without_terminal_refuses(monkeypatch):
    pytest.importorskip("adminsys.engine.apply")
    plan = SimpleNamespace(refusals=lambda: [])
    monkeypatch.setattr(cli, "_build_plan", lambda args: plan)
    monkeypatch.setattr("adminsys.engine.plan.render_plan", lambda p: "PLAN")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert cli.main(["apply", "--role", "x"]) == 3


# -- the four verbs and twin-ready (AccessProfiles, lane CV) ---------------------------------
# Real Gate, Profiles, roles and resources on the fakes; patched only: load_gate (it reads a
# file), detect_host (a fake OS family), the confirmation prompt, and twin_ready where a fully
# ready twin cannot be built on the fakes.

from adminsys.gate.schema import Gate, Profiles, Twin  # noqa: E402
from adminsys.resources.run import Run  # noqa: E402
from fakes import make_host  # noqa: E402

TWIN = Twin(cgs="demo.cgs", account="ht-demo-1", area="/var/twin/ht-demo-1")
PROFILES = Profiles.from_declared(("alice",), ("bob",), ("carol",))


def _gate(roles=("base", "twin-host")):
    return Gate(name="g", orx=PROFILES.orx, roles=roles, twins=(TWIN,), profiles=PROFILES)


def _host(runner):
    host = make_host()
    host.runner = runner
    return host


@pytest.fixture
def verbs(monkeypatch):
    runner = FakeRunner(default_query_returncode=1)  # nothing exists yet: everything to add
    monkeypatch.setattr(cli, "RUNNER_FACTORY", lambda: runner)
    host = _host(runner)
    state = SimpleNamespace(runner=runner, gate=_gate(), host=host)
    monkeypatch.setattr("adminsys.gate.load.load_gate", lambda path: state.gate)
    monkeypatch.setattr("adminsys.host.detect_host", lambda fs, runner: host)
    return state


def test_help_lists_the_new_verbs(capsys):
    assert cli.main(["--help"]) == 0
    out = capsys.readouterr().out
    for word in ("users", "system", "rebuild", "twin-ready"):
        assert word in out


def test_users_plans_and_applies_the_twin_host_role_only(verbs, capsys):
    assert cli.main(["users", "g.toml", "--yes"]) == 0
    out = capsys.readouterr().out
    assert "as-orx" in out and "ht-demo-1" in out and "alice" in out
    assert "fake-svc-enable" not in out  # the role base is not selected
    assert any("ht-demo-1" in c for c in verbs.runner.calls)
    assert "applied" in out


def test_users_without_yes_and_no_terminal_refuses(verbs, monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert cli.main(["users", "g.toml"]) == 3
    assert verbs.runner.calls == []
    assert "ht-demo-1" in capsys.readouterr().out  # the plan was printed first


def test_users_asks_and_applies_on_y(verbs, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    assert cli.main(["users", "g.toml"]) == 0
    assert verbs.runner.calls


def test_users_declined_runs_nothing(verbs, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    assert cli.main(["users", "g.toml"]) == 3
    assert verbs.runner.calls == []


def test_a_plan_with_a_refusal_is_never_applied(verbs, capsys):
    # no checkout at /opt/adminSys on the fake host: Run refuses, and nothing runs
    assert cli.main(["rebuild", "host", "--ref", "main", "--yes"]) == 3
    assert verbs.runner.calls == []
    assert "refused" in capsys.readouterr().out


def test_system_selects_only_the_system_roles(verbs, capsys):
    verbs.gate = _gate(("base", "twin-host"))
    assert cli.main(["system", "g.toml", "--yes"]) == 0
    out = capsys.readouterr().out
    assert "fake-svc-enable" in out and "ht-demo-1" not in out


def test_system_without_any_system_role_is_usage(verbs):
    verbs.gate = _gate(("twin-host",))
    assert cli.main(["system", "g.toml", "--yes"]) == 2
    assert verbs.runner.calls == []


def test_rebuild_host_needs_no_gate_and_runs_its_three_steps(verbs):
    verbs.host.fs.put("/srv/as/.git/HEAD", "ref")
    assert cli.main(["rebuild", "host", "--ref", "main", "--dir", "/srv/as", "--yes"]) == 0
    assert verbs.runner.calls == [
        "git -C /srv/as fetch --quiet && git -C /srv/as checkout --detach main",
        "cd /srv/as && pixi install -e py",
        "chown -R root:root /srv/as && chmod -R go-w /srv/as",
    ]


def test_rebuild_host_requires_ref():
    assert cli.main(["rebuild", "host"]) == 2


def test_rebuild_twin_finds_the_twin(verbs, monkeypatch):
    """The role's own command is the role's test; here: which twin and which dev string."""
    seen = []

    def load(name, **options):
        seen.append((name, options))
        role = SimpleNamespace(name=name)
        role.resources = lambda host: [Run("rebuild", "stub-rebuild")]
        return role

    monkeypatch.setattr("adminsys.roles.role.load_role", load)
    assert cli.main(["rebuild", "twin", "ht-demo-1", "g.toml", "--dev", "x1", "--yes"]) == 0
    assert seen == [("rebuild-twin", {"twin": TWIN, "dev": "x1"})]
    assert verbs.runner.calls == ["stub-rebuild"]


def test_rebuild_twin_unknown_account_is_usage(verbs, capsys):
    assert cli.main(["rebuild", "twin", "nobody", "g.toml", "--yes"]) == 2
    assert "nobody" in capsys.readouterr().err


def test_rebuild_bad_ref_is_usage(verbs):
    assert cli.main(["rebuild", "host", "--ref", "a;b", "--yes"]) == 2


def test_the_help_of_rebuild_does_not_name_tw_serve(capsys):
    for argv in (["--help"], ["rebuild", "--help"], ["rebuild", "twin", "--help"]):
        assert cli.main(argv) == 0
        out = capsys.readouterr().out
        assert "twin" in out and "tw-serve" not in out


def test_rebuild_needs_a_target():
    assert cli.main(["rebuild"]) == 2


def test_plan_gives_the_options_to_twin_host_and_tw_connect(verbs, monkeypatch, capsys):
    from adminsys.roles import role

    seen, real = {}, role.load_role

    def load(name, **options):
        seen[name] = options
        return real(name, **options)

    monkeypatch.setattr(role, "load_role", load)
    verbs.gate = _gate(("twin-host", "tw-connect"))
    assert cli.main(["plan", "g.toml"]) == 0
    assert "alice" in capsys.readouterr().out
    assert seen["tw-connect"] == {"twins": (TWIN,)}
    assert seen["twin-host"] == {"twins": (TWIN,), "profiles": PROFILES, "orx": PROFILES.orx}
    assert verbs.runner.calls == []


def test_tw_connect_needs_a_gate():
    assert cli.main(["plan", "--role", "tw-connect"]) == 2


def test_apply_still_runs_every_role(verbs, capsys):
    assert cli.main(["apply", "g.toml", "--yes"]) == 0
    out = capsys.readouterr().out
    assert "fake-svc-enable" in out and "ht-demo-1" in out


def _ready_patch(monkeypatch, ok):
    from adminsys import readiness

    seen = {}

    def fake(host, gate, accounts=(), deep=False):
        seen.update(accounts=tuple(accounts), deep=deep)
        return [readiness.Readiness("ht-demo-1", (readiness.Check("ORX", "x", ok, "d"),))]

    monkeypatch.setattr("adminsys.readiness.twin_ready", fake)
    return seen


def test_twin_ready_exit_0_and_report(verbs, monkeypatch, capsys):
    seen = _ready_patch(monkeypatch, True)
    assert cli.main(["twin-ready", "g.toml"]) == 0
    out = capsys.readouterr().out
    assert "twin ht-demo-1" in out and out.strip().endswith("ready: 1 of 1 twin(s)")
    assert seen == {"accounts": (), "deep": False}
    assert verbs.runner.calls == []


def test_twin_ready_account_and_deep(verbs, monkeypatch):
    seen = _ready_patch(monkeypatch, True)
    assert cli.main(["twin-ready", "g.toml", "ht-demo-1", "--deep"]) == 0
    assert seen == {"accounts": ("ht-demo-1",), "deep": True}


def test_twin_ready_exit_4_on_the_real_checks_of_an_empty_host(verbs, capsys):
    assert cli.main(["twin-ready", "g.toml"]) == 4
    out = capsys.readouterr().out
    assert "FAIL" in out and out.strip().endswith("ready: 0 of 1 twin(s)")
    assert verbs.runner.calls == []


def test_twin_ready_not_root_is_3(verbs):
    verbs.runner.root = False
    assert cli.main(["twin-ready", "g.toml"]) == 3


# -- GateServe (8.17.9, lane CLI) --------------------------------------------------------------
# SERVE and REG are replaced at _serve_api and _register_api, the only two ways cli reaches them.

ANSWER = 'tw = "ht-synthcase"\ni = 1\n'


class StubServeError(cli.AdminSysError):
    def __init__(self, message, code):
        super().__init__(message)
        self.code = code


@pytest.fixture
def serving(verbs, monkeypatch):
    monkeypatch.setenv("SUDO_USER", "carol")
    state = SimpleNamespace(calls=[], error=None, data="", runner=verbs.runner, host=verbs.host)

    def serve(name, login, host):
        print("noise of a lane")  # must not reach stdout
        state.calls.append(("serve", name, login, host))
        if state.error:
            raise state.error
        return SimpleNamespace(answer=ANSWER, data=state.data)

    def install(name, host):
        state.calls.append(("install", name, host))
        if state.error:
            raise state.error

    def serve_script(name, settings):
        if name != "synthcase":
            raise StubServeError(f"unknown twin {name}", 5)
        return f"# serve {name} {settings}\n"

    api = SimpleNamespace(
        ServeError=StubServeError,
        serve=serve,
        install=install,
        serve_script=serve_script,
        load_settings=lambda fs: "SETTINGS",
    )
    monkeypatch.setattr(cli, "_serve_api", lambda: api)
    return state


def test_help_lists_the_gate_verbs(capsys):
    assert cli.main(["--help"]) == 0
    out = capsys.readouterr().out
    for word in ("tw-connect", "register", "unregister", "served twins"):
        assert word in out
    assert cli.main(["twin", "--help"]) == 0
    assert "install" in capsys.readouterr().out


def test_tw_connect_prints_the_answer_and_nothing_else(serving, capsys):
    assert cli.main(["tw-connect", "synthcase"]) == 0
    captured = capsys.readouterr()
    assert captured.out == ANSWER
    assert "noise" in captured.err
    assert serving.calls == [("serve", "synthcase", "carol", serving.host)]


def test_tw_connect_leaves_the_data_place_to_serve(serving, capsys):
    serving.data = "/data/synthcase-1"  # serve() itself tells a DEVX: once, not twice
    assert cli.main(["tw-connect", "synthcase"]) == 0
    captured = capsys.readouterr()
    assert captured.out == ANSWER and "/data/synthcase-1" not in captured.err


@pytest.mark.parametrize("code", [1, 3, 5, 6])
@pytest.mark.parametrize("argv", [["tw-connect", "synthcase"], ["twin", "install", "synthcase"]])
def test_a_serve_error_gives_its_code_and_an_empty_stdout(serving, capsys, argv, code):
    serving.error = StubServeError("why not", code)
    assert cli.main(argv) == code
    captured = capsys.readouterr()
    assert captured.out == "" and "why not" in captured.err and "Traceback" not in captured.err


@pytest.mark.parametrize("argv", [["tw-connect", "synthcase"], ["twin", "install", "synthcase"]])
def test_serving_without_root_is_3(serving, capsys, argv):
    serving.runner.root = False
    assert cli.main(argv) == 3
    captured = capsys.readouterr()
    assert captured.out == "" and "root" in captured.err
    assert serving.calls == []


@pytest.mark.parametrize("login", [None, "", "root"])
def test_tw_connect_without_a_person_is_3(serving, monkeypatch, capsys, login):
    if login is None:
        monkeypatch.delenv("SUDO_USER")
    else:
        monkeypatch.setenv("SUDO_USER", login)
    assert cli.main(["tw-connect", "synthcase"]) == 3
    assert "SUDO_USER" in capsys.readouterr().err
    assert serving.calls == []


@pytest.mark.parametrize("name", ["Synth", "1a", "a-1", "a/b", "", "a b", "a\n"])
def test_a_bad_name_is_usage(serving, capsys, name):
    for argv in (["tw-connect", name], ["twin", "install", name]):
        assert cli.main(argv) == 2
        assert "bad NAME" in capsys.readouterr().err
    assert serving.calls == []


def test_twin_install_installs(serving, monkeypatch):
    monkeypatch.delenv("SUDO_USER")
    assert cli.main(["twin", "install", "synthcase"]) == 0
    assert serving.calls == [("install", "synthcase", serving.host)]


@pytest.mark.parametrize("argv", [["tw-connect"], ["twin", "install"]])
def test_serve_dry_run_needs_no_root_and_serves_nothing(serving, monkeypatch, capsys, argv):
    serving.runner.root = False
    monkeypatch.delenv("SUDO_USER")
    assert cli.main([*argv, "synthcase", "--dry-run"]) == 0
    assert capsys.readouterr().out == "# serve synthcase SETTINGS\n"
    assert cli.main([*argv, "other", "--dry-run"]) == 5
    assert capsys.readouterr().out == ""
    assert serving.calls == []


def test_the_two_apis_import_their_modules(monkeypatch):
    monkeypatch.setattr(cli.importlib, "import_module", lambda name: name)
    assert cli._serve_api() == "adminsys.gate.serve"
    assert cli._register_api() == "adminsys.gate.register"


def test_role_options_of_a_serving_gate():
    serve = object()
    gate = SimpleNamespace(twins=("t",), profiles="p", orx=("o",), serve=serve)
    assert cli._role_options("tw-connect", gate) == {"twins": ("t",), "serve": serve}
    assert cli._role_options("twin-host", gate)["serve"] is True
    gate.serve = None
    assert cli._role_options("tw-connect", gate) == {"twins": ("t",)}
    assert "serve" not in cli._role_options("twin-host", gate)


def test_role_options_of_host_entry():
    keys = (("carol", ("k",)),)
    gate = SimpleNamespace(profiles="p", serve=object(), keys=keys)
    assert cli._role_options("host-entry", gate) == {"serve": True, "profiles": "p", "keys": keys}
    plain = Gate(name="g")  # no [serve], no [keys]
    assert cli._role_options("host-entry", plain) == {
        "serve": False,
        "profiles": Profiles(),
        "keys": (),
    }


def test_role_options_of_a_role_without_a_gate():
    assert cli._role_options("base", None) == {}


def test_host_entry_needs_a_gate(capsys):
    assert cli.main(["plan", "--role", "host-entry"]) == 2
    assert "needs a GATE.toml" in capsys.readouterr().err


OLD_GATE = '[gate]\nname = "g"\n[host]\nusrx = ["carol"]\n'
NEW_GATE = '[gate]\nname = "g"\n[host]\nusrx = ["carol", "dave"]\n'


@pytest.fixture
def registry(verbs, monkeypatch, tmp_path):
    gate = tmp_path / "gate.toml"
    gate.write_text(OLD_GATE)
    request = tmp_path / "request.toml"
    request.write_text("the request")
    events = verbs.runner.calls  # commands and "save", in order
    state = SimpleNamespace(
        gate=gate, request=request, calls=[], saved=[], events=events, runner=verbs.runner
    )
    state.refused = set()  # names of the roles whose plan refuses

    class StubRequest:
        @classmethod
        def from_toml(cls, text):
            if text != "the request":
                raise ValueError("kind is not tw-connect")
            return "REQUEST"

    def register(path, request, profile="usrx", login=""):
        state.calls.append(("register", path, request, profile, login))
        return SimpleNamespace(
            path=path, login="dave", profile=profile, fingerprints=("SHA256:abc",), text=NEW_GATE
        )

    def unregister(path, login):
        state.calls.append(("unregister", path, login))
        return SimpleNamespace(
            path=path, login=login, profile="usrx", fingerprints=(), text=OLD_GATE
        )

    def role(name, command):
        def resources(host):
            requires = ("/absent",) if name in state.refused else ()
            return [Run(name, command, requires)]

        return SimpleNamespace(name=name, resources=resources)

    def make_roles(names, gate):
        state.calls.append(("roles", tuple(names), gate.profiles.usrx))
        return [role("gate", "stub-gate")]

    def save(edit):
        state.saved.append(edit.text)
        events.append("save")

    api = SimpleNamespace(
        Request=StubRequest,
        register=register,
        unregister=unregister,
        save=save,
        UnregisterRole=lambda login: role("unregister", f"stub-unregister {login}"),
    )
    monkeypatch.setattr(cli, "_register_api", lambda: api)
    monkeypatch.setattr(cli, "_make_roles", make_roles)
    return state


def _register(registry, *more):
    return cli.main(["register", str(registry.request), "--gate", str(registry.gate), *more])


def _unregister(registry, *more):
    return cli.main(["unregister", "dave", "--gate", str(registry.gate), *more])


def _hint(registry):
    return f"asys apply {registry.gate} --role gate"


def test_register_shows_saves_and_applies_the_role_gate(registry, capsys):
    assert _register(registry, "--yes") == 0
    captured = capsys.readouterr()
    for word in ("login dave, profile usrx", "SHA256:abc", "stub-gate", "adminSys-secrets"):
        assert word in captured.out
    assert "to finish" not in captured.err
    assert registry.calls == [
        ("register", registry.gate, "REQUEST", "usrx", ""),
        ("roles", ("gate",), ("carol", "dave")),  # the NEW declaration
    ]
    assert registry.saved == [NEW_GATE]
    assert registry.events == ["save", "stub-gate"]


def test_register_passes_profile_and_login(registry):
    assert _register(registry, "--profile", "devx", "--login", "eve", "--yes") == 0
    assert registry.calls[0] == ("register", registry.gate, "REQUEST", "devx", "eve")


def test_register_bad_profile_is_usage(registry, capsys):
    assert _register(registry, "--profile", "admin", "--yes") == 2
    assert "usrx" in capsys.readouterr().err
    assert registry.calls == []


def test_register_from_stdin(registry, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO("the request"))
    assert cli.main(["register", "-", "--gate", str(registry.gate)]) == 2
    assert "--yes" in capsys.readouterr().err and registry.calls == []
    assert cli.main(["register", "-", "--gate", str(registry.gate), "--yes"]) == 0
    assert registry.saved == [NEW_GATE]


def test_register_a_bad_request_saves_nothing(registry, capsys):
    registry.request.write_text("something else")
    assert _register(registry, "--yes") == 1
    assert "tw-connect" in capsys.readouterr().err
    assert registry.events == []


@pytest.mark.parametrize("answer", ["n", ""])
def test_register_not_confirmed_saves_nothing(registry, monkeypatch, capsys, answer):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": answer)
    assert _register(registry) == 3
    out = capsys.readouterr().out
    assert "SHA256:abc" in out and "stub-gate" in out  # both shown before the question
    assert registry.events == []


def test_register_asks_once(registry, monkeypatch):
    asked = []
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or "y")
    assert _register(registry) == 0
    assert len(asked) == 1 and registry.saved == [NEW_GATE]


def test_register_a_refused_plan_saves_nothing(registry, monkeypatch, capsys):
    registry.refused.add("gate")
    monkeypatch.setattr("builtins.input", lambda prompt="": pytest.fail("asked"))
    assert _register(registry) == 3
    assert "nothing was saved" in capsys.readouterr().err
    assert registry.events == []


def test_register_a_failed_apply_says_how_to_finish(registry, capsys):
    registry.runner.set_state("stub-gate", 1)
    assert _register(registry, "--yes") == 1
    assert _hint(registry) in capsys.readouterr().err
    assert registry.events == ["save", "stub-gate"]


def test_register_dry_run_prints_bash_and_writes_nothing(registry, capsys):
    registry.runner.root = False
    assert _register(registry, "--dry-run") == 0
    lines = capsys.readouterr().out.splitlines()
    assert [x for x in lines if not x.startswith("#")] == ["stub-gate"]
    assert registry.events == []


def test_register_dry_run_of_a_refused_plan_prints_no_command(registry, capsys):
    registry.refused.add("gate")
    assert _register(registry, "--dry-run") == 3
    out = capsys.readouterr().out
    assert "# refused:" in out and "stub-gate" not in out.splitlines()


def test_unregister_cuts_then_saves_then_applies_gate(registry, capsys):
    assert _unregister(registry, "--yes") == 0
    assert registry.calls[0] == ("unregister", registry.gate, "dave")
    assert registry.saved == [OLD_GATE]
    assert registry.events == ["stub-unregister dave", "save", "stub-gate"]
    captured = capsys.readouterr()
    assert "adminSys-secrets" in captured.out and "to finish" not in captured.err


def test_unregister_not_confirmed_does_nothing(registry, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    assert _unregister(registry) == 3
    assert registry.events == []


@pytest.mark.parametrize("how", ["refused", "failed"])
def test_unregister_that_cannot_cut_saves_nothing(registry, capsys, how):
    if how == "refused":
        registry.refused.add("unregister")
    else:
        registry.runner.set_state("stub-unregister dave", 1)
    assert _unregister(registry, "--yes") == (3 if how == "refused" else 1)
    assert registry.saved == [] and "stub-gate" not in registry.events
    assert "to finish" not in capsys.readouterr().err


@pytest.mark.parametrize("how", ["refused", "failed"])
def test_unregister_cuts_access_whatever_the_role_gate_does(registry, capsys, how):
    if how == "refused":
        registry.refused.add("gate")
    else:
        registry.runner.set_state("stub-gate", 1)
    assert _unregister(registry, "--yes") == (3 if how == "refused" else 1)
    assert registry.events[:2] == ["stub-unregister dave", "save"]
    assert _hint(registry) in capsys.readouterr().err


def test_unregister_says_how_to_finish_when_the_role_gate_raises(registry, monkeypatch, capsys):
    def broken(names, gate):
        raise ValueError("no such role")

    monkeypatch.setattr(cli, "_make_roles", broken)
    assert _unregister(registry, "--yes") == 1
    assert registry.events == ["stub-unregister dave", "save"]
    assert _hint(registry) in capsys.readouterr().err


def test_unregister_dry_run_prints_in_the_order_of_the_run(registry, capsys):
    registry.runner.root = False
    assert _unregister(registry, "--dry-run") == 0
    lines = capsys.readouterr().out.splitlines()
    assert [x for x in lines if not x.startswith("#")] == ["stub-unregister dave", "stub-gate"]
    save = lines.index(f"# save {registry.gate}")
    assert lines.index("stub-unregister dave") < save < lines.index("stub-gate")
    assert registry.events == []


@pytest.mark.parametrize("verb", [["register", "r.toml"], ["unregister", "dave"]])
def test_register_verbs_without_root_save_nothing(registry, capsys, verb):
    registry.runner.root = False
    assert cli.main([*verb, "--gate", str(registry.gate), "--yes"]) == 3
    assert "root" in capsys.readouterr().err
    assert registry.calls == [] and registry.events == []


@pytest.mark.parametrize("verb", [["register", "r.toml"], ["unregister", "dave"]])
def test_register_verbs_name_a_missing_declaration(registry, tmp_path, capsys, verb):
    missing = tmp_path / "nowhere.toml"
    assert cli.main([*verb, "--gate", str(missing), "--yes"]) == 2
    assert str(missing) in capsys.readouterr().err
    assert registry.calls == []


def test_the_default_declaration_is_the_copy_of_the_gate():
    for argv in (["register", "r"], ["unregister", "dave"]):
        assert cli.build_parser().parse_args(argv).gate == "/etc/adminsys/gate.toml"
