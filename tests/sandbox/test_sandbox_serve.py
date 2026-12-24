"""Serving on a real kernel: real runuser, sudo, modes, ACLs and git.

The first tests call serve() as root on a machine whose places are made here. The last one is
the whole way of AdditionalSpecs 8.17.11: apply, register, tw-connect. It skips, naming what is
missing, until the lanes it needs are merged. cgitsync, tw-keys and pixi are stand-ins.
"""

from __future__ import annotations

import importlib.util
import json
import shlex
import tomllib
from pathlib import Path

import pytest
from sandbox_harness import REPO

from conftest import APPLY, GATE_PATH, declaration
from test_answer import htbs_source
from test_serve import CGITSYNC, FILES

PYTHON = f"{REPO}/.pixi/envs/py/bin/python"
WORLD = "/var/standin"
CGITSYNC_PATH = "/usr/local/bin/standin-cgitsync"
KEYS_PATH = "/usr/local/bin/standin-tw-keys"
GITCONFIG = "/var/.cgs/.tempkeys/orx.gitconfig"
SERVE_TOML = f"""gate = "MOLO1"
prefix = "ht"
transfer = "gitlab:htas1"
branch = "HT-BETA"
fallback_branch = "main"
twins = ["synthcase"]
cgitsync = "{CGITSYNC_PATH}"
tw_keys = "{KEYS_PATH}"
"""
PIXI = '#!/bin/sh\nmkdir -p "$(dirname "$3")/.pixi"\n'
TW_KEYS = f"""#!/bin/sh
[ "$(id -un)" = as-orx ] || exit 5
printf '[user]\\nname = as-orx\\nemail = as-orx@sandbox\\n' > {GITCONFIG}
echo {GITCONFIG}
"""


def stand_ins(machine) -> None:
    """The three programs serving calls, and the state the stand-in cgitsync reads."""
    machine.write(CGITSYNC_PATH, CGITSYNC.replace("@PYTHON@", PYTHON).replace("@WORLD@", WORLD))
    machine.write(KEYS_PATH, TW_KEYS)
    machine.write("/usr/local/bin/pixi", PIXI)
    machine.run(f"chmod 755 {CGITSYNC_PATH} {KEYS_PATH} /usr/local/bin/pixi").check()
    machine.run(f"mkdir -p {WORLD} /var/log && chmod 755 /var/log").check()
    machine.write(f"{WORLD}/files", json.dumps(FILES))
    machine.write(f"{WORLD}/content", "first")
    machine.run(f"chown -R as-orx: {WORLD}").check()


@pytest.fixture
def places(machine):
    """Profiles and logins applied; the back end and serve.toml made here."""
    machine.run(APPLY).check()
    machine.run(
        "install -d -o as-orx -g as-orx -m 0700 /var/.cgs /var/.cgs/.tempkeys"
        " && install -d -m 0755 /etc/adminsys"
    ).check()
    machine.write("/etc/adminsys/serve.toml", SERVE_TOML)
    stand_ins(machine)
    return machine


def serve(machine, login: str, setup: str = ""):
    """serve() as root; (exit code, the answer on stdout)."""
    program = (
        "import sys\n"
        "from adminsys.gate import serve\n"
        "from adminsys.host import detect_host\n"
        f"{setup}\n"
        "try:\n"
        "    print(serve.serve('synthcase', sys.argv[1], detect_host()).answer, end='')\n"
        "except serve.ServeError as error:\n"
        "    print(error, file=sys.stderr)\n"
        "    sys.exit(error.code)\n"
    )
    return machine.run(f"{PYTHON} -c {shlex.quote(program)} {login} 2>/tmp/serve.err")


def answer(machine, login: str) -> dict:
    result = serve(machine, login)
    assert result.returncode == 0, machine.run("cat /tmp/serve.err /var/log/asys-serve-*").output
    return tomllib.loads(result.output)


def stat_of(machine, path: str) -> str:
    return machine.run(f"stat -c '%U:%G %a' {path}").check().output


def test_a_usrx_reads_the_front_and_nothing_behind_it(places):
    data = answer(places, "carol")
    assert data["i"] == 1 and data["role"] == "usrx"
    home = "/home/synthcase-1"
    assert stat_of(places, home) == "as-orx:as-usrx 2750"
    for user in ("carol", "bob", "alice"):
        assert places.as_user(user, f"cat {home}/data.txt").check().output == "tracked"
        assert places.as_user(user, f"ls -d {home}/.pixi").returncode == 0
        for write in (f"touch {home}/new", f"echo x >> {home}/data.txt", f"mkdir {home}/d"):
            assert places.as_user(user, write).returncode != 0, f"{user}: {write}"
    assert places.as_user("carol", "ls /var/.cgs").returncode != 0
    assert places.run("ls /data/synthcase-1").returncode != 0
    assert stat_of(places, "/var/log/asys-serve-ht-synthcase.log") == "root:root 600"
    assert stat_of(places, "/run/asys") == "root:root 700"
    places.run("useradd -m mallory").check()
    assert serve(places, "mallory").returncode == 3
    assert places.as_user("mallory", f"cat {home}/data.txt").returncode != 0


def push(machine, user: str, message: str) -> None:
    """Clone ~/htbs-<TS>/ht-synthcase as ssh would name it, commit and push."""
    machine.as_user(
        user,
        "cd $(getent passwd $(id -un) | cut -d: -f6)"
        " && export HOME=$PWD"
        f" && rm -rf work && git clone -q htbs-*/ht-synthcase work && cd work"
        f" && echo {message} > {message} && git add {message}"
        f" && git -c user.name={user} -c user.email={user}@x commit -qm {message}"
        " && git push -q origin HEAD:main",
    ).check()


def test_a_devx_clones_and_pushes_local_across_states(places):
    data = answer(places, "bob")
    answer(places, "alice")
    folder = "/data/synthcase-1"
    assert data["i"] == 1 and data["role"] == "devx"
    assert stat_of(places, folder) == "as-orx:as-devx 2770"
    assert stat_of(places, f"{folder}/pixi.toml") == "as-devx:as-devx 640"
    assert stat_of(places, f"{folder}/.local.git").startswith("as-devx:as-devx 2")
    places.as_user("bob", f"cat {folder}/pixi.toml && touch {folder}/result").check()
    for denied in (f"ls {folder}", f"cat {folder}/pixi.toml", f"ls {folder}/.local.git"):
        assert places.as_user("carol", denied).returncode != 0, denied
    assert places.as_user("bob", "ls /var/.cgs").returncode != 0

    push(places, "bob", "one")
    push(places, "alice", "two")
    places.write(f"{WORLD}/content", "second")
    assert answer(places, "bob")["i"] == 2
    push(places, "alice", "three")  # her link moved with bob's call
    local = "/data/synthcase-2/.local.git"
    log = places.as_user("bob", f"git --git-dir={local} log --format=%s main").check().output
    assert log.splitlines()[:3] == ["three", "two", "one"]
    assert places.run("ls /data/synthcase-1/.local.git /home/synthcase-1").returncode == 0


def test_a_new_root_only_gives_a_new_i(places):
    first, second = answer(places, "carol"), answer(places, "carol")
    assert first == second
    places.write(f"{WORLD}/content", "second")
    third = answer(places, "carol")
    assert third["i"] == 2 and third["merkle_root"] != first["merkle_root"]


def test_what_devx_plants_in_local_leads_nowhere_private(places):
    """With the second guard off: as-devx cannot read /var/.cgs, so the clone gets nothing."""
    answer(places, "bob")
    tree = places.run("echo /var/.cgs/htbs-*/ht-synthcase").check().output
    secret = places.run(f"git -c safe.directory='*' -C {tree} rev-parse HEAD").check().output
    old = "/data/synthcase-1/.local.git"
    places.as_user(
        "bob",
        f"echo {tree}/.git/objects > {old}/objects/info/alternates"
        f" && mkdir -p {old}/refs/heads && echo {secret} > {old}/refs/heads/leak",
    ).check()
    has = f"git -c safe.directory='*' --git-dir={old} cat-file -e {secret}"
    places.as_user("as-orx", has).check()  # as-orx would have copied it
    assert places.as_user("as-devx", has).returncode != 0
    places.write(f"{WORLD}/content", "second")
    assert serve(places, "bob", "serve._FOREIGN = 'true'").returncode == 1
    new = "/data/synthcase-2/.local.git"
    assert places.run(f"git -c safe.directory='*' --git-dir={new} cat-file -e {secret}").returncode


# -- the whole way ----------------------------------------------------------

SERVING = """[serve]
gate = "MOLO1"
prefix = "ht"
transfer = "gitlab:htas1"
branch = "HT-BETA"
fallback_branch = "main"
twins = ["synthcase"]
"""


def missing() -> list[str]:
    """What the end to end needs of the other lanes and does not find."""
    source = REPO / "src" / "adminsys"
    needed = {
        "gate/register.py (REG)": (source / "gate/register.py").is_file(),
        "ServeConfig in gate/schema.py (REG)": "class ServeConfig"
        in (source / "gate/schema.py").read_text(),
        "share/tw/tw-gate (WAY)": (REPO / "share/tw/tw-gate").is_file(),
        "roles/host_entry.py (HOST)": (source / "roles/host_entry.py").is_file(),
        "the verbs tw-connect and register in cli.py (CLI)": all(
            f'"{verb}"' in (source / "cli.py").read_text() for verb in ("tw-connect", "register")
        ),
    }
    return [name for name, there in needed.items() if not there]


def check_answer(text: str, role: str) -> dict:
    """The table of HTBS's docs/tw-connect.md section 7, then the client itself when it is here."""
    data = tomllib.loads(text)
    i, task = data["i"], {"usrx": "htas", "devx": "htas-dev"}[role]
    assert data["tw"] == "ht-synthcase" and type(i) is int and i >= 1
    assert data["twx"] == f"synthcase-{i}" and data["state"] == f"ht-synthcase-{i}.gts"
    assert data["branch"] in ("HT-BETA", "main")
    for key in ("pipeline", "local", "cgs"):
        provider, _, path = data[key].partition(":")
        assert provider and "/" in path, data[key]
    assert data["home"] == f"/home/synthcase-{i}"
    assert data["host_ts"].startswith("htbs-") and len(data["host_ts"]) == 19
    assert len(data["merkle_root"]) == 64
    assert tomllib.loads(data["gts"])["tree_integrity"]["merkle_root"] == data["merkle_root"]
    assert data["role"] == role
    assert list(tomllib.loads(data["pixi"])["tasks"]) == [task]
    source = htbs_source()
    if source and importlib.util.find_spec("tomllib"):
        import sys

        sys.path.insert(0, str(source))
        kept, sys.dont_write_bytecode = sys.dont_write_bytecode, True
        try:
            from HydrologicalTwinBetaSeries.connect import Answer
            from HydrologicalTwinBetaSeries.names import PipelineRecord, TwinName

            record = PipelineRecord.from_toml(Path(source).parent / ".config/pipeline.toml")
            Answer.parse(text, TwinName(record, "synthcase"))
        finally:
            sys.dont_write_bytecode = kept
            sys.path.remove(str(source))
    return data


def register(machine, login: str, profile: str) -> None:
    """The request htbs prints (docs/tw-connect.md section 6), given to asys register."""
    machine.run(f"ssh-keygen -q -t ed25519 -N '' -C {login}@laptop -f /root/{login}").check()
    key = machine.run(f"cat /root/{login}.pub").check().output
    machine.write(
        f"/root/{login}.toml",
        "# htbs tw-connect synthcase: registration request for the ORX of MOLO1.\n"
        "# Send this block as it is.\n"
        'kind = "tw-connect"\nname = "synthcase"\ngate = "MOLO1"\n'
        f'login = "{login}"\npublic_keys = [\n    {json.dumps(key)},\n]\n',
    )
    machine.run(f"asys register /root/{login}.toml --profile {profile} --yes").check()


def connect(machine, login: str, role: str) -> dict:
    result = machine.as_user(login, "tw-connect synthcase 2>/tmp/err-$(id -un)")
    log = machine.run(f"cat /tmp/err-{login} /var/log/asys-serve-*").output
    assert result.returncode == 0, log
    return check_answer(result.output + "\n", role)


def test_end_to_end(machine):
    if missing():
        pytest.skip("needs, until the merge: " + "; ".join(missing()))
    # sshd admits as-usrx only: the apply refuses unless an administrator has a key
    machine.run("ssh-keygen -q -t ed25519 -N '' -C alice@laptop -f /root/alice").check()
    admin = machine.run("cat /root/alice.pub").check().output
    keys = f"[keys]\nalice = [{json.dumps(admin)}]\n"
    machine.write(GATE_PATH, declaration() + keys + SERVING)
    machine.run(APPLY).check()
    machine.run(f"install -d -m 0755 /etc/adminsys && cp {GATE_PATH} /etc/adminsys/gate.toml")
    machine.run("chmod 600 /etc/adminsys/gate.toml").check()
    register(machine, "dave", "usrx")
    register(machine, "erin", "devx")
    machine.run("install -d -o as-orx -g as-orx -m 0700 /var/.cgs/.tempkeys").check()
    stand_ins(machine)
    # the apply rendered the real cgitsync and tw-keys: the stand-ins take their place
    machine.run(
        "sed -i -e 's|^cgitsync = .*|cgitsync = \"" + CGITSYNC_PATH + "\"|'"
        " -e 's|^tw_keys = .*|tw_keys = \"" + KEYS_PATH + "\"|' /etc/adminsys/serve.toml"
    ).check()

    first = connect(machine, "dave", "usrx")
    assert connect(machine, "dave", "usrx")["i"] == first["i"] == 1
    assert connect(machine, "erin", "devx")["i"] == 1
    assert stat_of(machine, "/home/synthcase-1") == "as-orx:as-usrx 2750"
    assert stat_of(machine, "/data/synthcase-1") == "as-orx:as-devx 2770"
    for denied in ("ls /data/synthcase-1", "ls /var/.cgs", "touch /home/synthcase-1/x"):
        assert machine.as_user("dave", denied).returncode != 0, denied
    push(machine, "erin", "kept")
    machine.write(f"{WORLD}/content", "second")
    second = connect(machine, "erin", "devx")
    assert second["i"] == 2 and second["merkle_root"] != first["merkle_root"]
    push(machine, "erin", "after")
    log = machine.as_user("erin", "git --git-dir=/data/synthcase-2/.local.git log --format=%s main")
    assert log.check().output.splitlines()[:2] == ["after", "kept"]
