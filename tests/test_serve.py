"""gate/serve.py with real bash, git and flock in a temporary folder.

`runuser` is dropped from each command (the user it named is recorded), the account questions
are answered from a table, and `chown`, `setfacl` and `stat` are recorded: who may do what is
the sandbox's test (tests/sandbox/test_sandbox_serve.py). cgitsync, tw-keys and pixi are
stand-ins.
"""

from __future__ import annotations

import fcntl
import os
import re
import shlex
import stat
import subprocess
import sys
import threading
import tomllib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from adminsys.core.fs import Fs
from adminsys.core.runner import Runner, RunResult
from adminsys.gate import serve as sv
from fakes import make_host

NOW = datetime(2026, 12, 24, 10, 15, 0, tzinfo=UTC)
HOST_TS = "htbs-20261224101500"

CGITSYNC = r"""#!@PYTHON@
import hashlib, json, pathlib, shutil, subprocess, sys
world = pathlib.Path("@WORLD@")
args = sys.argv[1:]
(world / "calls").open("a").write(" ".join(args) + "\n")


def flag(name):
    return (world / name).exists()


def record(tree):
    content = (world / "content").read_text()
    if flag("frozen-changes"):
        content += (world / "frozen-changes").read_text()
    root = hashlib.sha256(content.encode()).hexdigest()
    branch = (world / "branch").read_text() if flag("branch") else "HT-BETA"
    lgr = tree / ".cgitsync" / "lgr"
    lgr.mkdir(parents=True, exist_ok=True)
    seq = len(list(lgr.glob("*.toml"))) + 1
    text = (
        f'[document]\nseq = {seq}\n[tree_integrity]\nmerkle_root = "{root}"\n'
        f'[[repo_state]]\nname = "x"\nnode_type = "root"\nref = "branch:{branch}"\n'
    )
    digest = hashlib.sha256(text.encode()).hexdigest()
    (tree / ".cgitsync" / "state").mkdir(exist_ok=True)
    (tree / ".cgitsync" / "state" / f"{digest}.gts").write_text(text)
    (lgr / f"{seq:06d}.toml").write_text(f'[entry]\nstate_id = "state({digest})"\n')
    return digest


def link(tree, name, target):
    path = tree / name
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    elif path.exists():
        path.unlink()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(target)


def git(tree, *a):
    subprocess.run(["git", "-C", str(tree), "-c", "user.name=t", "-c", "user.email=t@t", *a],
                   check=True, capture_output=True)


if args[0] == "bootstrap":
    tree = pathlib.Path(args[args.index("--cgs-path") + 1]) / args[2]
    (world / "recipe").write_text(pathlib.Path(args[1]).read_text())
    if flag("fail-bootstrap"):
        tree.mkdir()
        sys.exit(1)
    tree.mkdir()
    subprocess.run(["git", "init", "-q", str(tree)], check=True)
    for name, text in json.loads((world / "files").read_text()).items():
        (tree / name).parent.mkdir(parents=True, exist_ok=True)
        (tree / name).write_text(text)
    (tree / ".pipeline").mkdir()
    (tree / ".pipeline" / "secret").write_text("private")
    (tree / ".gitignore").write_text(".pipeline/\n.cgitsync/\n")
    if flag("links"):
        for name, target in json.loads((world / "links").read_text()).items():
            link(tree, name, target)
    git(tree, "add", "-A")
    git(tree, "commit", "-qm", "one")
else:
    tree = pathlib.Path(args[args.index("--search-dir") + 1])
    releases = world / "releases"
    lines = releases.read_text().splitlines() if releases.exists() else []
    done = dict(x.split(" ") for x in lines)
    if args[0] == "pull":
        if flag("update"):
            for name, text in json.loads((world / "update").read_text()).items():
                if text.startswith("->"):
                    link(tree, name, text[2:])
                else:
                    (tree / name).write_text(text)
            (world / "update").unlink()
            git(tree, "add", "-A")
            git(tree, "commit", "-qm", "update")
        record(tree)
    elif args[:2] == ["release", "list"]:
        print("a log line")
        named = "" if flag("tag-only") else None
        rows = [{"tag": t, "state": h if named is None else named} for t, h in done.items()]
        print(json.dumps(rows, indent=2))
    elif args[:2] == ["release", "freeze"]:
        if flag("fail-freeze"):
            sys.exit(1)
        tag = f"{tree.name}-{args[args.index('--force-tag') + 1]}"
        if flag("frozen-next"):
            (world / "frozen-next").rename(world / "frozen-changes")
        done[tag] = record(tree)
        releases.write_text("".join(f"{t} {h}\n" for t, h in done.items()))
        if flag("fail-after-freeze"):
            sys.exit(1)
"""

FILES = {
    "pixi.toml": "[tasks]\nroot = 'x'\n",
    "data.txt": "tracked",
    ".config/htas.pixi.toml": '[tasks]\nhtas = "run"\n',
    ".config/htas-dev.pixi.toml": '[tasks]\nhtas-dev = "shell"\n',
}
GROUPS = {
    "alice": "alice as-orx as-devx as-usrx",
    "bob": "bob as-devx as-usrx",
    "dan": "dan as-devx as-usrx",
    "carol": "carol as-usrx",
    "mallory": "mallory",
    "root": "root",
}


class LocalRunner(Runner):
    def __init__(self, homes: Path) -> None:
        super().__init__()
        self.homes = homes
        self.root = True
        self.seen: list[tuple[str, str]] = []  # (user, command)

    def is_root(self) -> bool:
        return self.root

    def _exec(self, command: str, input: str | None) -> RunResult:
        found = re.match(r"cd / && runuser -u (\S+) -- (.*)$", command, re.S)
        if found:
            self.seen.append((found[1], found[2]))
            return super()._exec("cd / && " + found[2], input)
        self.seen.append(("root", command))
        words = shlex.split(command)

        def says(out: str, code: int = 0) -> RunResult:
            return RunResult(command, code, out, "")

        if words[0] == "id":
            name = words[-1]
            return says(GROUPS.get(name, ""), 0 if name in GROUPS else 1)
        if words[:2] == ["getent", "passwd"]:
            return says(f"{words[-1]}:x:1:1::{self.homes / words[-1]}:/bin/bash\n")
        if words[:2] == ["getent", "group"]:
            return says("as-devx:x:9:as-orx,alice,bob,dan\n")
        if words[0] in ("chown", "setfacl"):
            return says("")
        if words[0] == "stat":
            return says("as-orx\n")
        return super()._exec(command, input)


class World:
    def __init__(self, tmp: Path, monkeypatch) -> None:
        self.tmp = tmp
        self.cgs, self.front, self.data = tmp / "var/.cgs", tmp / "home", tmp / "data"
        self.homes, self.world = tmp / "logins", tmp / "world"
        for folder in (self.cgs, self.front, self.data, self.world, tmp / "run", tmp / "var/log"):
            folder.mkdir(parents=True, exist_ok=True)
        for login in GROUPS:
            (self.homes / login).mkdir(parents=True)
        self.files(FILES)
        self.put("content", "first")
        gitconfig = tmp / "orx.gitconfig"
        gitconfig.write_text("[user]\nname = as-orx\nemail = as-orx@here\n")
        cgitsync = self.script(
            "cgitsync",
            CGITSYNC.replace("@PYTHON@", sys.executable).replace("@WORLD@", str(self.world)),
        )
        tw_keys = self.script("tw-keys", f'#!/bin/sh\necho "{gitconfig}"\n')
        pixi = self.script(
            "pixi",
            '#!/bin/sh\nmkdir -p "$(dirname "$3")/.pixi"\n'
            f'echo "$* HOME=$HOME git=$GIT_CONFIG_GLOBAL" >> "{self.world}/pixi"\n',
        )
        for name, value in {
            "CGS_ROOT": str(self.cgs),
            "FRONT_ROOT": str(self.front),
            "DATA_PARENT": str(self.data),
            "SERVE_HOME": str(tmp / "orx-home"),
            "DEVX_HOME": str(tmp / "devx-home"),
            "PIXI": str(pixi),
        }.items():
            monkeypatch.setattr(sv, name, value)
        self.settings = sv.Settings(
            "MOLO1", "ht", "gitlab:htas1", "HT-BETA", "main", ("synthcase",),
            str(cgitsync), str(tw_keys),
        )  # fmt: skip
        self.host = make_host(fs_root=tmp)
        self.host.fs = Fs(tmp)
        self.runner = self.host.runner = LocalRunner(self.homes)
        self.space = self.cgs / HOST_TS
        self.state = self.space / ".state"

    def script(self, name: str, text: str) -> Path:
        path = self.tmp / name
        path.write_text(text)
        path.chmod(0o755)
        return path

    def put(self, name: str, text: str = "") -> None:
        (self.world / name).write_text(text)

    def files(self, files: dict[str, str]) -> None:
        import json

        self.put("files", json.dumps(files))

    def releases(self) -> list[str]:
        lines = (self.world / "releases").read_text().splitlines()
        return [line.split()[0] for line in lines]

    def update(self, content: str, files: dict[str, str]) -> None:
        """What the next pull brings: a new root and changed tracked files."""
        import json

        self.put("content", content)
        self.put("update", json.dumps(files))

    def calls(self, start: str) -> int:
        path = self.world / "calls"
        lines = path.read_text().splitlines() if path.exists() else []
        return sum(line.startswith(start) for line in lines)

    def serve(self, login: str = "carol", name: str = "synthcase"):
        return sv.serve(name, login, self.host, settings=self.settings, now=lambda: NOW)


@pytest.fixture
def world(tmp_path, monkeypatch) -> World:
    return World(tmp_path, monkeypatch)


def answered(served) -> dict:
    return tomllib.loads(served.answer)


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def test_a_usrx_is_served_the_first_state(world, capsys):
    served = world.serve()
    data = answered(served)
    assert capsys.readouterr().out == ""
    assert (served.role, served.twx, served.data) == ("usrx", "synthcase-1", "")
    assert data["i"] == 1 and data["state"] == "ht-synthcase-1.gts"
    assert data["branch"] == "HT-BETA" and data["host_ts"] == HOST_TS
    assert data["local"] == f"MOLO1:{HOST_TS}/ht-synthcase"
    assert data["cgs"] == "gitlab:htas1/ht-synthcase"
    assert data["pipeline"] == "gitlab:htas1/ht-synthcase-pipeline"
    assert data["role"] == "usrx" and data["pixi"] == FILES[".config/htas.pixi.toml"]
    saved = (world.state / "ht-synthcase-1.gts").read_text()
    assert data["gts"] == saved
    assert data["merkle_root"] == tomllib.loads(saved)["tree_integrity"]["merkle_root"]
    record = tomllib.loads((world.state / "ht-synthcase.toml").read_text())
    assert record == {"i": 1, "merkle_root": data["merkle_root"]}
    assert not (world.state / "ht-synthcase.pending").exists()
    assert list(world.data.iterdir()) == [] and list((world.homes / "carol").iterdir()) == []

    home = world.front / "synthcase-1"
    assert served.home == str(home) == data["home"]
    assert (home / "data.txt").read_text() == "tracked"
    assert (home / "pixi.toml").read_text() == FILES[".config/htas.pixi.toml"]
    assert not (home / ".git").exists() and not (home / ".pipeline").exists()
    assert not (home / ".cgitsync").exists() and (home / ".pixi").is_dir()
    for path in (home / "data.txt", home / "pixi.toml", home / ".config"):
        assert stat.S_IMODE(path.stat().st_mode) & 0o022 == 0, path
    assert "git=" + str(world.tmp / "orx.gitconfig") in (world.world / "pixi").read_text()
    assert ("root", f"chown -h as-orx:as-usrx -- {home}") in world.runner.seen
    assert ("root", f"chmod 2750 -- {home}") in world.runner.seen


def test_the_recipe_has_no_local(world):
    world.serve()
    recipe = tomllib.loads((world.world / "recipe").read_text())
    assert recipe["project"] == {"name": "ht-synthcase", "default_branch": "HT-BETA"}
    assert recipe["repos"] == [
        {"repository": "gitlab:htas1/ht-synthcase", "fallback_branch": "main"},
        {
            "repository": "gitlab:htas1/ht-synthcase-pipeline",
            "relative_path": ".pipeline",
            "fallback_branch": "main",
            "private": True,
            "writable": True,
        },
    ]


def test_root_opens_nothing_under_the_back_end(world):
    world.serve("bob")
    as_root = [c for user, c in world.runner.seen if user == "root"]
    assert as_root and not [c for c in as_root if str(world.cgs) in c]
    assert {user for user, c in world.runner.seen if str(world.cgs) in c} == {"as-orx"}


def test_an_unchanged_twin_keeps_its_i(world):
    first, second = world.serve(), world.serve()
    assert first.answer == second.answer
    assert world.calls("release freeze") == 1 and world.calls("bootstrap") == 1
    assert len((world.world / "pixi").read_text().splitlines()) == 1


def test_a_new_merkle_root_gives_the_next_i_and_keeps_the_old_folder(world):
    first = answered(world.serve())
    world.put("content", "second")
    second = answered(world.serve())
    assert second["i"] == 2 and second["twx"] == "synthcase-2"
    assert second["merkle_root"] != first["merkle_root"]
    assert (world.front / "synthcase-1").is_dir() and (world.front / "synthcase-2").is_dir()
    assert world.releases() == ["ht-synthcase-1", "ht-synthcase-2"]
    assert (world.state / "ht-synthcase-1.gts").read_text() == first["gts"]


def test_the_record_holds_the_root_read_after_the_freeze(world):
    world.put("frozen-next", "the freeze committed something")
    first = answered(world.serve())
    assert answered(world.serve())["i"] == 1
    assert tomllib.loads(first["gts"])["tree_integrity"]["merkle_root"] == first["merkle_root"]
    assert world.calls("release freeze") == 1


def test_a_failed_freeze_answers_nothing_and_keeps_i(world, capsys):
    world.serve()
    before = (world.state / "ht-synthcase.toml").read_bytes()
    world.put("content", "second")
    world.put("fail-freeze")
    with pytest.raises(sv.ServeError) as failed:
        world.serve()
    assert failed.value.code == 1 and capsys.readouterr().out == ""
    assert (world.state / "ht-synthcase.toml").read_bytes() == before
    (world.world / "fail-freeze").unlink()
    assert answered(world.serve())["i"] == 2


def delivered(world) -> list[str]:
    return sorted(p.name for p in (*world.front.iterdir(), *world.data.iterdir()))


def test_the_state_is_released_and_recorded_before_it_is_delivered(world):
    world.serve("bob")
    commands = [c for _, c in world.runner.seen]

    def first(text: str) -> int:
        return next(n for n, c in enumerate(commands) if text in c)

    record = first("ht-synthcase.toml 0600")
    assert first("release freeze") < record
    for delivery in (str(world.front / "synthcase-1"), str(world.data / "synthcase-1"), "ln -sfn"):
        assert record < first(delivery), delivery


def test_a_failed_freeze_delivers_nothing_so_no_front_goes_stale(world):
    world.put("fail-freeze")
    with pytest.raises(sv.ServeError):
        world.serve("bob")
    assert delivered(world) == []
    (world.world / "fail-freeze").unlink()
    world.update("second", {"data.txt": "newer"})
    data = answered(world.serve("bob"))
    assert data["i"] == 1
    assert (world.front / "synthcase-1/data.txt").read_text() == "newer"


def test_a_failed_delivery_keeps_i_and_is_finished_by_the_next_call(world, monkeypatch):
    broken = world.script("broken-pixi", "#!/bin/sh\nexit 1\n")
    with monkeypatch.context() as patch:
        patch.setattr(sv, "PIXI", str(broken))
        with pytest.raises(sv.ServeError, match="pixi install"):
            world.serve()
    record = tomllib.loads((world.state / "ht-synthcase.toml").read_text())
    assert record["i"] == 1 and not (world.state / "synthcase-1.front").exists()
    assert answered(world.serve())["i"] == 1
    assert world.calls("release freeze") == 1 and (world.state / "synthcase-1.front").exists()


def test_a_release_not_recorded_is_recorded_from_its_own_state(world):
    world.put("fail-after-freeze")
    with pytest.raises(sv.ServeError):
        world.serve()
    assert not (world.state / "ht-synthcase.toml").exists() and delivered(world) == []
    (world.world / "fail-after-freeze").unlink()
    tag, digest = (world.world / "releases").read_text().split()
    released = (world.space / "ht-synthcase/.cgitsync/state" / f"{digest}.gts").read_text()
    world.put("content", "second")  # the current State is another one now
    data = answered(world.serve())
    assert (world.state / "ht-synthcase-1.gts").read_text() == released
    assert data["i"] == 2 and data["gts"] != released
    assert world.releases() == ["ht-synthcase-1", "ht-synthcase-2"]
    assert not (world.state / "ht-synthcase.pending").exists()


def test_an_unrecorded_release_of_the_same_root_keeps_its_i(world):
    world.put("fail-after-freeze")
    with pytest.raises(sv.ServeError):
        world.serve()
    (world.world / "fail-after-freeze").unlink()
    assert answered(world.serve())["i"] == 1
    assert world.calls("release freeze") == 1


def test_a_release_that_names_no_state_is_not_taken_from_the_current_one(world):
    world.put("fail-after-freeze")
    with pytest.raises(sv.ServeError):
        world.serve()
    (world.world / "fail-after-freeze").unlink()
    world.put("tag-only")
    with pytest.raises(sv.ServeError, match="names no State"):
        world.serve()
    assert not (world.state / "ht-synthcase.toml").exists()


def test_two_calls_at_once_give_one_state(world):
    answers: list[str] = []
    threads = [
        threading.Thread(target=lambda: answers.append(world.serve().answer)) for _ in range(2)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert len(answers) == 2 and answers[0] == answers[1]
    assert world.calls("release freeze") == 1 and world.calls("bootstrap") == 1


def test_a_held_lock_is_busy(world, monkeypatch):
    monkeypatch.setattr(sv, "LOCK_WAIT", 0.3)
    (world.tmp / "run/asys").mkdir()
    with open(world.tmp / "run/asys/serve-ht-synthcase.lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        with pytest.raises(sv.ServeError) as busy:
            world.serve()
    assert busy.value.code == 6 and world.calls("") == 0


@pytest.mark.parametrize(
    ("name", "login", "code"),
    [
        ("Synthcase", "carol", 2),
        ("synth;id", "carol", 2),
        ("other", "carol", 5),
        ("synthcase", "mallory", 3),
        ("synthcase", "", 3),
        ("synthcase", "root", 3),
        ("synthcase", "nobody9", 3),
        ("synthcase", "a b", 3),
    ],
)
def test_refusals_change_nothing(world, name, login, code):
    with pytest.raises(sv.ServeError) as refused:
        world.serve(login, name)
    assert refused.value.code == code
    if code == 5:
        assert "other" in str(refused.value)
    assert list(world.cgs.iterdir()) == [] and world.calls("") == 0


def test_not_root_is_refused(world):
    world.runner.root = False
    with pytest.raises(sv.ServeError) as refused:
        world.serve()
    assert refused.value.code == 3 and list(world.cgs.iterdir()) == []


def test_a_failed_install_is_made_again(world):
    world.put("fail-bootstrap")
    with pytest.raises(sv.ServeError):
        world.serve()
    (world.world / "fail-bootstrap").unlink()
    assert answered(world.serve())["i"] == 1
    assert world.calls("bootstrap") == 2


def test_install_ahead_of_the_first_call(world):
    sv.install("synthcase", world.host, settings=world.settings, now=lambda: NOW)
    assert world.calls("bootstrap") == 1 and world.calls("pull") == 0
    assert list(world.front.iterdir()) == []
    world.serve()
    assert world.calls("bootstrap") == 1


def test_two_spaces_are_an_error(world):
    for ts in ("20260101000000", "20260101000001"):
        (world.cgs / f"htbs-{ts}").mkdir()
    with pytest.raises(sv.ServeError, match="several"):
        world.serve()


@pytest.mark.parametrize(
    ("change", "match"),
    [
        (lambda w: w.put("branch", "other"), "root is not on"),
        (
            lambda w: w.files(FILES | {".config/htas.pixi.toml": "[tasks]\nhtas='a'\nb='c'\n"}),
            "one task",
        ),
    ],
)
def test_what_the_client_would_refuse_is_refused_before_the_record(world, change, match):
    change(world)
    with pytest.raises(sv.ServeError, match=match) as failed:
        world.serve()
    assert failed.value.code == 1
    assert world.calls("release freeze") == 0
    assert not (world.state / "ht-synthcase.toml").exists()


def test_a_twin_without_its_pixi_file_answers_without_it(world, capsys):
    world.files({"pixi.toml": "[tasks]\n"})
    data = answered(world.serve())
    captured = capsys.readouterr()
    assert "pixi" not in data and captured.out == "" and "warning" in captured.err


def test_no_pixi_toml_at_all_fails(world):
    world.files({"data.txt": "x"})
    with pytest.raises(sv.ServeError, match="pixi.toml"):
        world.serve()
    assert world.calls("release freeze") == 0


@pytest.mark.parametrize("login", ["carol", "bob"])
@pytest.mark.parametrize("name", [".config", ".config/htas.pixi.toml", "pixi.toml"])
def test_the_front_refuses_a_committed_link(world, name, login):
    private = world.tmp / "private"
    private.mkdir()
    (private / "htas.pixi.toml").write_text('[tasks]\nhtas = "private"\n')
    (private / "htas-dev.pixi.toml").write_text('[tasks]\nhtas-dev = "private"\n')
    target = private if name == ".config" else private / "htas.pixi.toml"
    import json

    world.put("links", json.dumps({name: str(target)}))
    with pytest.raises(sv.ServeError, match="is a link"):
        world.serve(login)
    assert world.calls("release freeze") == 0 and delivered(world) == []


@pytest.mark.parametrize("login", ["carol", "bob"])
@pytest.mark.parametrize("name", ["pixi.lock", ".pixi"])
def test_the_front_refuses_a_link_pixi_would_write_through(world, name, login):
    import json

    beside_the_keys = world.cgs / ".tempkeys" / "planted"
    world.put("links", json.dumps({name: str(beside_the_keys)}))  # dangling, as a link may be
    with pytest.raises(sv.ServeError, match=f"{name} is a link"):
        world.serve(login)
    assert world.calls("release freeze") == 0 and delivered(world) == []
    assert not (world.world / "pixi").exists() and not beside_the_keys.exists()


def test_a_link_committed_after_a_served_state_is_refused_before_the_release(world):
    world.serve()
    world.update("second", {"pixi.toml": "->/etc/hostname"})
    with pytest.raises(sv.ServeError, match="is a link"):
        world.serve()
    assert world.releases() == ["ht-synthcase-1"]
    assert not (world.front / "synthcase-2").exists()


def test_data_is_touched_by_as_devx_only(world):
    world.serve("bob")
    world.put("content", "second")
    world.serve("bob")
    users: dict[str, set[str]] = {}
    for user, command in world.runner.seen:
        if f"{world.data}/" in command:
            users.setdefault(user, set()).add(shlex.split(command)[0])
    assert set(users) == {"as-devx", "root", "bob"}
    # root makes the folder; bob is only told the target of its links
    assert users["root"] <= {"test", "stat", "mkdir", "chown", "chmod", "setfacl"}
    for user, command in world.runner.seen:
        if user == "root":
            assert ".local.git" not in command and "pixi.toml" not in command, command
        if user == "bob":
            assert "ln -sfn" in command or "test -L" in command, command
        if user == "as-devx":
            assert "GIT_CONFIG_GLOBAL" not in command and str(world.cgs) not in command


def test_a_front_that_is_a_link_is_refused(world):
    (world.front / "synthcase-1").symlink_to(world.tmp / "world")
    with pytest.raises(sv.ServeError, match="is a link"):
        world.serve()
    assert (world.world / "content").exists()


def test_a_devx_gets_data_local_and_links(world, capsys):
    served = world.serve("bob")
    data = answered(served)
    folder = world.data / "synthcase-1"
    captured = capsys.readouterr()
    assert captured.out == "" and str(folder) in captured.err
    assert served.data == str(folder) and data["role"] == "devx"
    assert data["home"] == str(world.front / "synthcase-1")
    assert data["pixi"] == FILES[".config/htas-dev.pixi.toml"]
    assert (folder / "pixi.toml").read_text() == data["pixi"]
    assert stat.S_IMODE((folder / "pixi.toml").stat().st_mode) == 0o640
    local = folder / ".local.git"
    assert git(f"--git-dir={local}", "rev-list", "--count", "main").strip() == "1"
    assert git(f"--git-dir={local}", "config", "core.sharedRepository").strip() in ("1", "group")
    assert stat.S_IMODE((local / "objects").stat().st_mode) & 0o2070 == 0o2070
    home = world.homes / "bob"
    for link in ("ht-synthcase", "ht-synthcase.git"):
        assert os.readlink(home / HOST_TS / link) == str(local)
    assert str(local) in (home / ".gitconfig").read_text()
    assert stat.S_IMODE((home / HOST_TS).stat().st_mode) == 0o700
    acl = f"g:as-devx:rwx,u:as-orx:rwx -- {folder}"
    assert ("root", f"setfacl -d -m {acl}") in world.runner.seen
    assert ("root", f"chown -h as-orx:as-devx -- {folder}") in world.runner.seen
    links = [user for user, c in world.runner.seen if "ln -sfn" in c]
    assert links == ["bob"]


def test_local_is_carried_on_and_every_link_moves(world):
    world.serve("bob")
    world.serve("alice")
    old = world.data / "synthcase-1/.local.git"
    work = world.tmp / "work"
    git("clone", "-q", str(world.homes / "bob" / HOST_TS / "ht-synthcase"), str(work))
    (work / "mine").write_text("x")
    git("-C", str(work), "add", "mine")
    git("-C", str(work), "-c", "user.name=b", "-c", "user.email=b@b", "commit", "-qm", "mine")
    git("-C", str(work), "push", "-q", "origin", "main")
    world.put("content", "second")
    world.serve("bob")
    new = world.data / "synthcase-2/.local.git"
    assert git(f"--git-dir={new}", "log", "--format=%s", "main").splitlines()[0] == "mine"
    assert old.is_dir()
    for login in ("bob", "alice"):
        assert os.readlink(world.homes / login / HOST_TS / "ht-synthcase") == str(new)
    assert not (world.homes / "dan" / HOST_TS).exists()  # never had the link
    assert (world.homes / "alice/.gitconfig").read_text().count(str(new)) == 1


@pytest.mark.parametrize("plant", ["alternates", "commondir", "link"])
def test_a_local_that_leads_elsewhere_is_not_cloned(world, plant):
    world.serve("bob")
    old = world.data / "synthcase-1/.local.git"
    if plant == "link":
        (old / "extra").symlink_to(world.cgs)
    elif plant == "commondir":
        (old / "commondir").write_text(str(world.cgs))
    else:
        (old / "objects/info/alternates").write_text(str(world.cgs))
    world.put("content", "second")
    with pytest.raises(sv.ServeError):
        world.serve("bob")
    assert not (world.data / "synthcase-2/.local.git").exists()
    # the release was made before the delivery failed: i stays recorded
    assert tomllib.loads((world.state / "ht-synthcase.toml").read_text())["i"] == 2


def test_a_path_in_the_home_that_is_not_a_link_is_an_error(world):
    (world.homes / "bob" / HOST_TS / "ht-synthcase").mkdir(parents=True)
    with pytest.raises(sv.ServeError, match="not a link"):
        world.serve("bob")


def test_dry_run_is_bash_and_runs_nothing(world):
    script = sv.serve_script("synthcase", world.settings)
    done = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
    assert done.returncode == 0, done.stderr
    assert "release freeze" in script and "bootstrap" in script and "ht-synthcase" in script
    assert world.runner.seen == []
    with pytest.raises(sv.ServeError) as unknown:
        sv.serve_script("other", world.settings)
    assert unknown.value.code == 5


SERVE_TOML = """gate = "MOLO1"
prefix = "ht"
transfer = "gitlab:htas1"
branch = "HT-BETA"
fallback_branch = "main"
twins = ["synthcase"]
cgitsync = "/opt/adminSys/.pixi/envs/cgs/bin/cgitsync"
tw_keys = "/usr/local/lib/tw/tw-keys"
"""


def test_load_settings(fake_fs):
    fake_fs.put("/etc/adminsys/serve.toml", SERVE_TOML)
    settings = sv.load_settings(fake_fs)
    assert settings.twins == ("synthcase",) and settings.gate == "MOLO1"
    assert settings.tw_keys == "/usr/local/lib/tw/tw-keys"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not toml [",
        SERVE_TOML.replace('"MOLO1"', '"molo1"'),
        SERVE_TOML.replace('["synthcase"]', '["../x"]'),
        SERVE_TOML.replace('transfer = "gitlab:htas1"\n', ""),
    ],
)
def test_load_settings_refuses(fake_fs, text):
    fake_fs.put("/etc/adminsys/serve.toml", text)
    with pytest.raises(sv.ServeError):
        sv.load_settings(fake_fs)


def test_load_settings_without_the_file(fake_fs):
    with pytest.raises(sv.ServeError, match="serving GATE"):
        sv.load_settings(fake_fs)
