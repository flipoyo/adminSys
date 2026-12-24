"""Serve a twin: what ``asys tw-connect NAME`` does (AdditionalSpecs.md sections 8.17.1 to 8.17.5).

It runs as root. Root takes the locks, holds the log and makes the two places of a state; every
read and write under /var/.cgs, and everything written inside /home/<TWX>, is done as as-orx;
every command that reads or writes under /data as as-devx, which can read neither /var/.cgs nor
a person's home; and the links of a DEVX in its home as that login. Every command goes through
``runuser`` with an emptied environment; no input is ever part of a shell program.

A new state is released and recorded first, and delivered only then.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import shlex
import signal
import sys
import threading
import time
import tomllib
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from adminsys.core.errors import AdminSysError
from adminsys.core.fs import Fs
from adminsys.core.runner import RunResult
from adminsys.core.types import HostProtocol
from adminsys.gate.answer import Answer

SERVE_USER = "as-orx"
DEVX_GROUP = "as-devx"
USRX_GROUP = "as-usrx"
CGS_ROOT = "/var/.cgs"
TEMPKEYS_DIR = "/var/.cgs/.tempkeys"
FRONT_ROOT = "/home"
FRONT_MODE = "2750"
DATA_PARENT = "/data"
DATA_MODE = "2770"
SETTINGS_PATH = "/etc/adminsys/serve.toml"
LOCK_DIR = "/run/asys"
LOG_DIR = "/var/log"
PIXI = "/usr/local/bin/pixi"
SERVE_HOME = "/home/as-orx"
DEVX_HOME = "/home/as-devx"
SERVE_PATH = "/usr/local/bin:/usr/bin:/bin"
LOGIN_PATH = "/usr/bin:/bin"
LOCK_WAIT = 240.0  # seconds a call waits for another one on the same twin
KEY_NAME = "orx"

EXIT_FAILED = 1
EXIT_USAGE = 2
EXIT_REFUSED = 3
EXIT_UNKNOWN = 5
EXIT_BUSY = 6

_TASKS = {"usrx": ("htas", "htas.pixi.toml"), "devx": ("htas-dev", "htas-dev.pixi.toml")}
_NAME_RE = re.compile(r"[a-z][a-z0-9]*")
_LOGIN_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
# Committed as links, these would copy a private file to where a USRX reads it, or make
# pixi install write beside the files of as-orx.
_FRONT_NO_LINK = (".config", ".config/htas.pixi.toml", "pixi.toml", "pixi.lock", ".pixi")
_SPACE_RE = re.compile(r"htbs-\d{14}")
_ROOT_RE = re.compile(r"[0-9a-f]{64}")
_STATE_ID_RE = re.compile(r"(?:state\()?([0-9a-f]{64})\)?")
_SETTING_PATTERNS = {
    "gate": r"[A-Z][A-Z0-9_]*",
    "prefix": r"[a-z][a-z0-9]*",
    "transfer": r"(github|gitlab|codeberg):[A-Za-z0-9][A-Za-z0-9._-]*",
    "branch": r"[A-Za-z0-9][A-Za-z0-9._-]*",
    "fallback_branch": r"[A-Za-z0-9][A-Za-z0-9._-]*",
    "cgitsync": r"/\S+",
    "tw_keys": r"/\S+",
}

# Constant programs; what they act on comes as arguments.
_WRITE = 'set -e; t=$(mktemp -- "$1.XXXXXX"); cat >"$t"; chmod "$2" "$t"; mv -fT -- "$t" "$1"'
_EXPORT = (
    'umask 022; set -o pipefail; git -c tar.umask=022 -C "$1" archive HEAD'
    ' | tar -x --no-same-permissions -C "$2"'
)
_UMASK = 'umask 022; exec "$@"'
_LEDGER = 'ls -1 -- "$1"/lgr/*.toml "$1"/.memory/lgr/*.toml 2>/dev/null; true'
# A second guard on the .local DEVX can write; what protects is that as-devx clones it.
_FOREIGN = (
    'f=$(find "$1" \\( -type l -o -name alternates -o -name http-alternates -o -name commondir \\)'
    ' -print -quit) && test -z "$f"'
)
_EMPTY_COMMIT = (
    'set -e; tree=$(git --git-dir="$1" mktree </dev/null);'
    ' commit=$(git --git-dir="$1" -c user.name=as-devx -c user.email=as-devx@localhost'
    ' commit-tree "$tree" -m "first commit of .local");'
    ' git --git-dir="$1" update-ref "refs/heads/$2" "$commit"'
)
_LINKS = """set -e
dir="$HOME/$1"
mkdir -p -- "$dir"
chmod 0700 "$dir"
for link in "$dir/$2" "$dir/$2.git"; do
    if [ -e "$link" ] && [ ! -L "$link" ]; then echo "$link is not a link" >&2; exit 1; fi
done
ln -sfn -- "$3" "$dir/$2"
ln -sfn -- "$3" "$dir/$2.git"
git config --global --get-all safe.directory | grep -qxF -- "$3" ||
    git config --global --add safe.directory "$3\""""
_HAS_LINK = 'test -L "$HOME/$1/$2" || test -L "$HOME/$1/$2.git"'


class ServeError(AdminSysError):
    """Why a twin was not served; ``code`` is the exit code of the command."""

    def __init__(self, message: str, code: int = EXIT_FAILED) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Settings:
    """``/etc/adminsys/serve.toml``."""

    gate: str
    prefix: str
    transfer: str
    branch: str
    fallback_branch: str
    twins: tuple[str, ...]
    cgitsync: str
    tw_keys: str


@dataclass(frozen=True)
class Served:
    """What was served: the answer and where it put the twin. ``data`` is "" for a usrx."""

    answer: str
    role: str
    twx: str
    home: str
    data: str


@dataclass(frozen=True)
class _State:
    text: str
    merkle_root: str
    branch: str


def load_settings(fs: Fs, path: str = SETTINGS_PATH) -> Settings:
    """Read what the apply rendered for serving; ServeError when it is absent or wrong."""
    try:
        data = tomllib.loads(fs.read_text(path))
    except OSError as exc:
        raise ServeError(f"{path}: cannot be read: is this host a serving GATE? ({exc})") from exc
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ServeError(f"{path}: not TOML: {exc}") from exc
    values: dict[str, str] = {}
    for key, pattern in _SETTING_PATTERNS.items():
        value = data.get(key)
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise ServeError(f"{path}: {key} is absent or wrong")
        values[key] = value
    twins = data.get("twins")
    if not isinstance(twins, list) or not all(
        isinstance(t, str) and _NAME_RE.fullmatch(t) for t in twins
    ):
        raise ServeError(f"{path}: twins is absent or wrong")
    return Settings(twins=tuple(twins), **values)


def _check_name(name: str, settings: Settings) -> str:
    """The twin TW of NAME; exit 2 for a bad NAME, 5 for one this GATE does not serve."""
    if not _NAME_RE.fullmatch(name):
        raise ServeError(f"{name!r} is not a twin name ({_NAME_RE.pattern})", EXIT_USAGE)
    if name not in settings.twins:
        raise ServeError(f"{name}: this GATE serves no twin of that name", EXIT_UNKNOWN)
    return f"{settings.prefix}-{name}"


def _say(message: str) -> None:
    """A line for the caller, never on stdout; a closed ssh session does not stop the serve."""
    try:
        print(f"asys: {message}", file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass


def _ignore_hangup() -> None:
    """An install goes on when the caller's ssh session ends."""
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)


@contextmanager
def _lock(host: HostProtocol, name: str) -> Iterator[None]:
    """flock /run/asys/<name>, waiting at most LOCK_WAIT seconds; exit 6 after that."""
    folder = host.fs.path(LOCK_DIR)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder.chmod(0o700)
    fd = os.open(folder / name, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        deadline = time.monotonic() + LOCK_WAIT
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ServeError("another call is at work: run again", EXIT_BUSY) from None
                time.sleep(0.2)
        yield
    finally:
        os.close(fd)


def _recipe(s: Settings, tw: str) -> str:
    """The .cgs of the install: the project and its pipeline, no .local."""
    fallback = f'fallback_branch = "{s.fallback_branch}"'
    return (
        f'project = {{ name = "{tw}", default_branch = "{s.branch}" }}\n'
        "repos = [\n"
        f'    {{ repository = "{s.transfer}/{tw}", {fallback} }},\n'
        f'    {{ repository = "{s.transfer}/{tw}-pipeline", relative_path = ".pipeline", '
        f"{fallback}, private = true, writable = true }},\n"
        "]\n"
    )


class _Gate:
    """One twin being served: the commands, and who runs each."""

    def __init__(self, host: HostProtocol, settings: Settings, tw: str) -> None:
        self.host = host
        self.settings = settings
        self.tw = tw
        self.gitconfig = ""
        log = host.fs.path(f"{LOG_DIR}/asys-serve-{tw}.log")
        try:
            os.close(os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600))
        except OSError as exc:
            raise ServeError(f"{log}: cannot open the log: {exc.strerror}") from exc
        self.log = str(log)

    # -- commands -----------------------------------------------------------

    def _command(self, user: str, home: str, path: str, argv: tuple[str, ...]) -> str:
        env = [f"HOME={home}", f"PATH={path}"]
        if user == SERVE_USER and self.gitconfig:
            env.append(f"GIT_CONFIG_GLOBAL={self.gitconfig}")
        return "cd / && " + shlex.join(["runuser", "-u", user, "--", "env", "-i", *env, *argv])

    def _orx(self, argv: tuple[str, ...]) -> str:
        return self._command(SERVE_USER, SERVE_HOME, SERVE_PATH, argv)

    def _checked(self, command: str, what: str, input: str | None = None) -> RunResult:
        result = self.host.runner.run(command, check=False, input=input)
        if not result.ok():
            detail = result.stderr.strip() or f"see {self.log}"
            raise ServeError(f"{what} failed (exit {result.returncode}): {detail}")
        return result

    def _devx(self, argv: tuple[str, ...]) -> str:
        return self._command(DEVX_GROUP, DEVX_HOME, SERVE_PATH, argv)

    def orx(self, *argv: str, what: str = "", input: str | None = None) -> str:
        """Run as as-orx something that changes the host; its stdout."""
        return self._checked(self._orx(argv), what or argv[0], input).stdout

    def devx(self, *argv: str, what: str = "", input: str | None = None) -> str:
        """The same as as-devx: the only way anything under /data is touched."""
        return self._checked(self._devx(argv), what or argv[0], input).stdout

    def _logged(self, command: str, what: str) -> None:
        """Everything the command prints is kept in the log."""
        self._checked(f"{command} >>{shlex.quote(self.log)} 2>&1", what)

    def orx_logged(self, *argv: str, what: str) -> None:
        self._logged(self._orx(argv), what)

    def devx_logged(self, *argv: str, what: str) -> None:
        self._logged(self._devx(argv), what)

    def root(self, *argv: str) -> None:
        """Only to make the two places of a state."""
        self._checked(shlex.join(argv), argv[0])

    def test(self, flag: str, path: str) -> bool:
        return self.host.runner.query(self._orx(("test", flag, path))).ok()

    def devx_test(self, flag: str, path: str) -> bool:
        return self.host.runner.query(self._devx(("test", flag, path))).ok()

    def read(self, path: str) -> str:
        result = self.host.runner.query(self._orx(("cat", "--", path)))
        if not result.ok():
            raise ServeError(f"{path}: cannot be read: {result.stderr.strip()}")
        return result.stdout

    def toml(self, text: str, path: str) -> dict:
        try:
            return tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise ServeError(f"{path}: not TOML: {exc}") from exc

    def write(self, path: str, text: str, mode: str = "0600") -> None:
        """A temporary file of a new name, then a rename: a link at ``path`` is not followed."""
        self.orx("bash", "-c", _WRITE, "_", path, mode, what=f"writing {path}", input=text)

    def devx_write(self, path: str, text: str, mode: str) -> None:
        self.devx("bash", "-c", _WRITE, "_", path, mode, what=f"writing {path}", input=text)

    def account(self, login: str) -> str:
        """The home of a login, from passwd; "" when there is no such login."""
        result = self.host.runner.query(shlex.join(["getent", "passwd", login]))
        parts = result.stdout.strip().split(":")
        return parts[5] if result.ok() and len(parts) == 7 else ""

    # -- the space of the GATE ----------------------------------------------

    def space(self, now: Callable[[], datetime] | None) -> str:
        """/var/.cgs/htbs-<TS>, made by the first call."""
        with _lock(self.host, "serve.lock"):
            listed = self.host.runner.query(self._orx(("ls", "-1A", "--", CGS_ROOT)))
            if not listed.ok():
                raise ServeError(f"{CGS_ROOT}: cannot be read: apply the gate role first")
            spaces = [n for n in listed.stdout.splitlines() if _SPACE_RE.fullmatch(n)]
            if len(spaces) > 1:
                raise ServeError(f"{CGS_ROOT}: several spaces ({', '.join(spaces)}): keep one")
            if not spaces:
                moment = now() if now else datetime.now(UTC)
                spaces = [f"htbs-{moment.astimezone(UTC):%Y%m%d%H%M%S}"]
            space = f"{CGS_ROOT}/{spaces[0]}"
            self.orx("mkdir", "-p", "-m", "0700", "--", space, f"{space}/.config")
            self.orx("mkdir", "-p", "-m", "0700", "--", f"{space}/.state")
        return space

    # -- steps 1 to 3 -------------------------------------------------------

    def keys(self) -> None:
        line = self.orx(self.settings.tw_keys, KEY_NAME, what=f"tw-keys {KEY_NAME}").strip()
        if not line.startswith("/") or "\n" in line:
            raise ServeError(f"tw-keys {KEY_NAME}: did not print one path")
        self.gitconfig = line

    def install(self, space: str) -> None:
        marker = f"{space}/.state/{self.tw}.installed"
        if self.test("-e", marker):
            return
        name = self.tw.removeprefix(f"{self.settings.prefix}-")
        recipe = f"{space}/.config/{name}.cgs"
        self.orx("rm", "-rf", "--", f"{space}/{self.tw}")
        self.write(recipe, _recipe(self.settings, self.tw))
        self.orx_logged(
            self.settings.cgitsync, "bootstrap", recipe, self.tw, "--cgs-path", space,
            what="cgitsync bootstrap",
        )  # fmt: skip
        self.write(marker, "")

    def state(self, tree: str) -> _State:
        """The State of the highest ledger entry of the tree."""
        base = f"{tree}/.cgitsync"
        listed = self.host.runner.query(self._orx(("bash", "-c", _LEDGER, "_", base)))
        entries = {
            int(Path(p).stem): p for p in listed.stdout.splitlines() if Path(p).stem.isdigit()
        }
        if not entries:
            raise ServeError(f"{base}: no ledger entry")
        path = entries[max(entries)]
        entry = self.toml(self.read(path), path).get("entry", {})
        found = _STATE_ID_RE.fullmatch(str(entry.get("state_id", "")))
        if not found:
            raise ServeError(f"{path}: names no State")
        return self.state_of(tree, found[1])

    def state_of(self, tree: str, digest: str) -> _State:
        """The State of that name, pending or folded into the memory."""
        for folder in (f"{tree}/.cgitsync/state", f"{tree}/.cgitsync/.memory/state"):
            gts = f"{folder}/{digest}.gts"
            if self.test("-f", gts):
                return self.parse_state(self.read(gts), gts)
        raise ServeError(f"{tree}: the State {digest} is not on disk")

    def parse_state(self, text: str, path: str) -> _State:
        data = self.toml(text, path)
        root = data.get("tree_integrity", {}).get("merkle_root")
        if not isinstance(root, str) or not _ROOT_RE.fullmatch(root):
            raise ServeError(f"{path}: no [tree_integrity] merkle_root")
        branch = ""
        for repo in data.get("repo_state", []):
            if repo.get("node_type") == "root":
                kind, _, value = str(repo.get("current_ref") or repo.get("ref")).partition(":")
                branch = value if kind == "branch" else ""
        allowed = (self.settings.branch, self.settings.fallback_branch)
        if branch not in allowed:
            raise ServeError(f"{path}: the root is not on {' or '.join(allowed)} ({branch!r})")
        return _State(text, root, branch)

    def check_front(self, tree: str) -> None:
        """What the front would refuse, asked before any release and again before it is made."""
        for name in _FRONT_NO_LINK:
            if self.test("-L", f"{tree}/{name}"):
                raise ServeError(f"{self.tw}: {name} is a link: the front refuses it")
        if not any(self.test("-f", f"{tree}/{n}") for n in (".config/htas.pixi.toml", "pixi.toml")):
            raise ServeError(f"{self.tw}: no pixi.toml and no .config/htas.pixi.toml")

    def pixi_text(self, tree: str, role: str, warn: bool = True) -> str:
        """The pixi.toml of the profile: one task and no other; "" when the twin has none."""
        task, filename = _TASKS[role]
        path = f"{tree}/.config/{filename}"
        if not self.test("-e", path):
            if warn:
                _say(f"warning: {self.tw} has no .config/{filename}: the answer holds no pixi")
            return ""
        if self.test("-L", path):
            raise ServeError(f"{path}: a link is not read")
        text = self.read(path)
        tasks = self.toml(text, path).get("tasks")
        if not isinstance(tasks, dict) or list(tasks) != [task]:
            raise ServeError(f"{path}: [tasks] must hold the one task {task}")
        return text

    # -- step 5: deliver ----------------------------------------------------

    def place(self, path: str, group: str, mode: str) -> None:
        """Root makes the folder and writes nothing in it; /home and /data are root's."""
        query = self.host.runner.query
        link = query(shlex.join(["test", "-L", path])).ok()
        if link:
            raise ServeError(f"{path}: is a link")
        if query(shlex.join(["test", "-e", path])).ok():
            owner = query(shlex.join(["stat", "-c", "%U", "--", path])).stdout.strip()
            if not query(shlex.join(["test", "-d", path])).ok() or owner != SERVE_USER:
                raise ServeError(f"{path}: is not a folder of {SERVE_USER}")
        else:
            self.root("mkdir", "-m", "0700", "--", path)
        self.root("chown", "-h", f"{SERVE_USER}:{group}", "--", path)
        self.root("chmod", mode, "--", path)

    def front(self, space: str, twx: str) -> None:
        """/home/<TWX>: the tracked files of the root repository and its environment, once."""
        home = f"{FRONT_ROOT}/{twx}"
        tree = f"{space}/{self.tw}"
        marker = f"{space}/.state/{twx}.front"
        self.place(home, USRX_GROUP, FRONT_MODE)
        if self.test("-e", marker):
            return
        self.check_front(tree)
        self.orx("find", home, "-mindepth", "1", "-delete", what=f"emptying {home}")
        self.orx_logged("bash", "-c", _EXPORT, "_", tree, home, what="git archive")
        own = f"{home}/.config/htas.pixi.toml"  # the tracked one, as extracted
        if self.test("-f", own):
            self.orx(
                "bash", "-c", _UMASK, "_",
                "cp", "--remove-destination", "--", own, f"{home}/pixi.toml",
            )  # fmt: skip
        if not self.test("-f", f"{home}/pixi.toml"):
            raise ServeError(f"{self.tw}: no pixi.toml and no .config/htas.pixi.toml")
        self.orx_logged(
            "bash", "-c", _UMASK, "_",
            PIXI, "install", "--manifest-path", f"{home}/pixi.toml",
            what="pixi install",
        )  # fmt: skip
        self.write(marker, "")

    def local(self, space: str, name: str, i: int) -> str:
        """/data/<TWX>/.local.git, carried on from the previous state that has one."""
        twx = f"{name}-{i}"
        target = f"{DATA_PARENT}/{twx}/.local.git"
        marker = f"{space}/.state/{twx}.local"
        if self.test("-e", marker):
            return target
        self.devx("rm", "-rf", "--", target, what=f"removing a half-made {target}")
        previous = ""
        for j in range(i - 1, 0, -1):
            candidate = f"{DATA_PARENT}/{name}-{j}/.local.git"
            if self.devx_test("-d", candidate) and not self.devx_test("-L", candidate):
                previous = candidate
                break
        if previous:
            self.devx(
                "bash", "-c", _FOREIGN, "_", previous,
                what=f"{previous} holds a link, alternates or commondir: the check",
            )  # fmt: skip
            self.devx_logged(
                "git", "-c", f"safe.directory={previous}",
                "clone", "--bare", "--no-local", "--", previous, target,
                what="git clone of .local",
            )  # fmt: skip
        else:
            branch = self.settings.fallback_branch
            self.devx_logged(
                "git", "init", "--bare", "--shared=group", "-b", branch, "--", target,
                what="git init of .local",
            )  # fmt: skip
            self.devx("bash", "-c", _EMPTY_COMMIT, "_", target, branch, what="first commit")
        self.devx("git", f"--git-dir={target}", "config", "core.sharedRepository", "group")
        self.devx("find", target, "-type", "d", "-exec", "chmod", "g+rwxs", "{}", "+")
        self.write(marker, "")
        return target

    def data(self, space: str, name: str, i: int, pixi: str) -> str:
        """/data/<TWX>, a DEVX's: never as-usrx."""
        folder = f"{DATA_PARENT}/{name}-{i}"
        self.place(folder, DEVX_GROUP, DATA_MODE)
        acl = f"g:{DEVX_GROUP}:rwx,u:{SERVE_USER}:rwx"
        self.root("setfacl", "-m", acl, "--", folder)
        self.root("setfacl", "-d", "-m", acl, "--", folder)
        self.local(space, name, i)
        if pixi:
            self.devx_write(f"{folder}/pixi.toml", pixi, "0640")
        return folder

    def links(self, host_ts: str, target: str, login: str, home: str) -> None:
        """~/htbs-<TS>/<TW> of the caller, and of every as-devx login that already has it."""

        def command(who: str, at: str, program: str, *args: str) -> str:
            return self._command(who, at, LOGIN_PATH, ("bash", "-c", program, "_", *args))

        self._checked(command(login, home, _LINKS, host_ts, self.tw, target), "the .local links")
        group = self.host.runner.query(shlex.join(["getent", "group", DEVX_GROUP])).stdout
        members = group.strip().rpartition(":")[2].split(",")
        for other in members:
            if other in ("", login) or other.startswith("as-") or not _LOGIN_RE.fullmatch(other):
                continue
            at = self.account(other)
            if (
                not at
                or not self.host.runner.query(command(other, at, _HAS_LINK, host_ts, self.tw)).ok()
            ):
                continue
            result = self.host.runner.run(
                command(other, at, _LINKS, host_ts, self.tw, target), check=False
            )
            if not result.ok():
                _say(f"warning: the links of {other} still name an older state")

    # -- steps 4 and 6 ------------------------------------------------------

    def record(self, space: str) -> tuple[int, str]:
        """(i, merkle_root) of the last state served; (0, "") before the first."""
        path = f"{space}/.state/{self.tw}.toml"
        if not self.test("-e", path):
            return 0, ""
        data = self.toml(self.read(path), path)
        i, root = data.get("i"), data.get("merkle_root")
        if not isinstance(i, int) or i < 1 or not isinstance(root, str):
            raise ServeError(f"{path}: not a record of a state")
        return i, root

    def release(self, tree: str, tag: str) -> str | None:
        """The State ``release list`` names for that tag; None when there is no such release."""
        out = self.orx(
            self.settings.cgitsync, "release", "list", "--json", "--search-dir", tree,
            what="cgitsync release list",
        )  # fmt: skip
        found = re.search(r"^\[", out, re.MULTILINE)
        try:
            rows, _ = json.JSONDecoder().raw_decode(out, found.start() if found else 0)
            named = [str(row.get("state") or "") for row in rows if row.get("tag") == tag]
        except (ValueError, TypeError, AttributeError) as exc:
            raise ServeError(f"cgitsync release list: unreadable answer: {exc}") from exc
        return named[0] if named else None

    def keep(self, space: str, i: int, state: _State) -> None:
        """The record of state i: its .gts, then <TW>.toml."""
        self.write(f"{space}/.state/{self.tw}-{i}.gts", state.text)
        record = f'i = {i}\nmerkle_root = "{state.merkle_root}"\n'
        self.write(f"{space}/.state/{self.tw}.toml", record)

    def finish_record(self, space: str) -> None:
        """A release made by a call that did not record it is recorded now, from its own State."""
        pending = f"{space}/.state/{self.tw}.pending"
        if not self.test("-e", pending):
            return
        number = self.read(pending).strip()
        if not re.fullmatch(r"[1-9][0-9]*", number):
            raise ServeError(f"{pending}: not a state number")
        tree = f"{space}/{self.tw}"
        tag = f"{self.tw}-{number}"
        digest = self.release(tree, tag)
        if digest is None:
            return  # never released: this call may release that number
        if self.record(space)[0] != int(number):
            if not _STATE_ID_RE.fullmatch(digest):
                raise ServeError(f"the release {tag} names no State here: ORX removes that tag")
            self.keep(space, int(number), self.state_of(tree, _STATE_ID_RE.fullmatch(digest)[1]))
        self.orx("rm", "-f", "--", pending)

    def freeze(self, space: str, i: int) -> _State:
        """Release state i, then keep the State read after it."""
        tree = f"{space}/{self.tw}"
        pending = f"{space}/.state/{self.tw}.pending"
        self.write(pending, f"{i}\n")
        self.orx_logged(
            self.settings.cgitsync, "release", "freeze", f"state {i}",
            "--force-tag", str(i), "--search-dir", tree,
            what="cgitsync release freeze",
        )  # fmt: skip
        state = self.state(tree)
        self.keep(space, i, state)
        self.orx("rm", "-f", "--", pending)
        return state


def _role(host: HostProtocol, login: str) -> str:
    """The profile of the login, from its groups and from nothing else."""
    if not _LOGIN_RE.fullmatch(login) or login == "root":
        raise ServeError(f"no login to serve ({login!r}): run tw-connect as yourself", EXIT_REFUSED)
    result = host.runner.query(shlex.join(["id", "-nG", "--", login]))
    if not result.ok():
        raise ServeError(f"{login}: no such login", EXIT_REFUSED)
    groups = set(result.stdout.split())
    if groups & {SERVE_USER, DEVX_GROUP}:
        return "devx"
    if USRX_GROUP in groups:
        return "usrx"
    raise ServeError(f"{login}: in no profile, ask ORX to register you", EXIT_REFUSED)


def _require_root(host: HostProtocol) -> None:
    if not host.runner.is_root():
        raise ServeError("serving a twin needs root", EXIT_REFUSED)


def serve(
    name: str,
    login: str,
    host: HostProtocol,
    *,
    settings: Settings | None = None,
    now: Callable[[], datetime] | None = None,
) -> Served:
    """Serve the twin NAME to ``login``. Nothing goes to stdout; ServeError says why not."""
    settings = settings or load_settings(host.fs)
    tw = _check_name(name, settings)
    _require_root(host)
    role = _role(host, login)
    _ignore_hangup()
    with _lock(host, f"serve-{tw}.lock"):
        gate = _Gate(host, settings, tw)
        home = gate.account(login)
        if not home:
            raise ServeError(f"{login}: no home in passwd", EXIT_REFUSED)
        space = gate.space(now)
        host_ts = space.rpartition("/")[2]
        tree = f"{space}/{tw}"
        gate.keys()
        gate.install(space)
        gate.orx_logged(settings.cgitsync, "pull", "--search-dir", tree, what="cgitsync pull")
        current = gate.state(tree)
        gate.finish_record(space)
        # everything that can refuse comes before a release
        gate.check_front(tree)
        gate.pixi_text(tree, role, warn=False)
        i, recorded = gate.record(space)
        if current.merkle_root != recorded:
            i += 1
            state = gate.freeze(space, i)
        else:
            saved = f"{space}/.state/{tw}-{i}.gts"
            state = gate.parse_state(gate.read(saved), saved)
        # recorded: only now is the state delivered
        twx = f"{name}-{i}"
        gate.front(space, twx)
        pixi = gate.pixi_text(tree, role)
        data = ""
        if role == "devx":
            data = gate.data(space, name, i, pixi)
            gate.links(host_ts, f"{data}/.local.git", login, home)
        answer = Answer(
            tw=tw,
            twx=twx,
            i=i,
            branch=state.branch,
            pipeline=f"{settings.transfer}/{tw}-pipeline",
            local=f"{settings.gate}:{host_ts}/{tw}",
            cgs=f"{settings.transfer}/{tw}",
            home=f"{FRONT_ROOT}/{twx}",
            host_ts=host_ts,
            state=f"{tw}-{i}.gts",
            merkle_root=state.merkle_root,
            gts=state.text,
            role=role,
            pixi=pixi,
        )
    if data:
        _say(f"your results and .local are in {data}")
    return Served(answer.to_toml(), role, twx, answer.home, data)


def install(
    name: str,
    host: HostProtocol,
    *,
    settings: Settings | None = None,
    now: Callable[[], datetime] | None = None,
) -> None:
    """``asys twin install``: the keys and the install of serve(), ahead of the first call."""
    settings = settings or load_settings(host.fs)
    tw = _check_name(name, settings)
    _require_root(host)
    _ignore_hangup()
    with _lock(host, f"serve-{tw}.lock"):
        gate = _Gate(host, settings, tw)
        space = gate.space(now)
        gate.keys()
        gate.install(space)


def serve_script(name: str, settings: Settings) -> str:
    """The steps of serve() as plain bash (``--dry-run``): nothing is run or written here."""
    tw = _check_name(name, settings)
    s = settings
    q = shlex.quote
    recipe = _recipe(s, tw)  # the same text the install writes
    return f"""#!/usr/bin/env bash
# asys tw-connect {name} --dry-run: each step as plain bash; asys ran none of it. Run as root.
# Not shown: the locks in {LOCK_DIR}, the marker files that make each step happen once, and the
# checks. LOGIN is the caller; its profile comes from `id -nG LOGIN`.
set -euo pipefail
LOGIN=${{1:?login}}
orx() {{ (cd / && runuser -u {SERVE_USER} -- env -i HOME={SERVE_HOME} PATH={SERVE_PATH} \\
    ${{GITCONFIG:+GIT_CONFIG_GLOBAL=$GITCONFIG}} "$@"); }}
devx() {{ (cd / && runuser -u {DEVX_GROUP} -- env -i HOME={DEVX_HOME} PATH={SERVE_PATH} "$@"); }}
# the space of the GATE, made once
SPACE=$(orx find {CGS_ROOT} -mindepth 1 -maxdepth 1 -name 'htbs-*')
[ -n "$SPACE" ] || SPACE={CGS_ROOT}/htbs-$(date -u +%Y%m%d%H%M%S)
TREE=$SPACE/{tw}
orx mkdir -p -m 0700 "$SPACE" "$SPACE/.config" "$SPACE/.state"
# 1. keys
GITCONFIG=$(orx {q(s.tw_keys)} {KEY_NAME})
# 2. install, the first time
orx tee "$SPACE/.config/{name}.cgs" >/dev/null <<'RECIPE'
{recipe}RECIPE
orx {q(s.cgitsync)} bootstrap "$SPACE/.config/{name}.cgs" {tw} --cgs-path "$SPACE"
# 3. update; the current State is the one of the highest ledger entry
orx {q(s.cgitsync)} pull --search-dir "$TREE"
# 3. an unfinished record ($SPACE/.state/{tw}.pending holds n): when the list shows {tw}-n, keep
# the State its "state" field names as .state/{tw}-n.gts, write n and its merkle_root in {tw}.toml
if orx test -e "$SPACE/.state/{tw}.pending"; then
    orx {q(s.cgitsync)} release list --json --search-dir "$TREE"
fi
# 3. what the front refuses, before any release
for path in {" ".join(_FRONT_NO_LINK)}; do
    if orx test -L "$TREE/$path"; then echo "$path is a link" >&2; exit 1; fi
done
# 4. i: the recorded one when the Merkle root is the recorded one, else one more
RECORDED=$(orx sed -n 's/^i = //p' "$SPACE/.state/{tw}.toml" || true)
orx cat "$SPACE/.state/{tw}.toml" || true
I=${{2:?i, the state to deliver}}
TWX={name}-$I
# 5. record first, for a new i only
if [ "$I" != "$RECORDED" ]; then
    echo "$I" | orx tee "$SPACE/.state/{tw}.pending" >/dev/null
    orx {q(s.cgitsync)} release freeze "state $I" --force-tag "$I" --search-dir "$TREE"
    # then keep the State as .state/{tw}-$I.gts, and I and its merkle_root in {tw}.toml
    orx rm -f "$SPACE/.state/{tw}.pending"
fi
# 6. deliver: the front
install -d -o {SERVE_USER} -g {USRX_GROUP} -m {FRONT_MODE} {FRONT_ROOT}/$TWX
orx bash -c {q(_EXPORT)} _ "$TREE" {FRONT_ROOT}/$TWX
if orx test -f {FRONT_ROOT}/$TWX/.config/htas.pixi.toml; then
    orx cp --remove-destination {FRONT_ROOT}/$TWX/.config/htas.pixi.toml {FRONT_ROOT}/$TWX/pixi.toml
fi
orx {PIXI} install --manifest-path {FRONT_ROOT}/$TWX/pixi.toml
# 6. for a DEVX only: /data, everything in it as {DEVX_GROUP}, then the links
if id -nG "$LOGIN" | grep -qwE '{SERVE_USER}|{DEVX_GROUP}'; then
    install -d -o {SERVE_USER} -g {DEVX_GROUP} -m {DATA_MODE} {DATA_PARENT}/$TWX
    setfacl -m g:{DEVX_GROUP}:rwx,u:{SERVE_USER}:rwx {DATA_PARENT}/$TWX
    setfacl -d -m g:{DEVX_GROUP}:rwx,u:{SERVE_USER}:rwx {DATA_PARENT}/$TWX
    LOCAL={DATA_PARENT}/$TWX/.local.git
    PREVIOUS={DATA_PARENT}/{name}-$((I - 1))/.local.git
    if devx test -d "$PREVIOUS"; then
        devx git -c safe.directory="$PREVIOUS" clone --bare --no-local "$PREVIOUS" "$LOCAL"
    else
        devx git init --bare --shared=group -b {s.fallback_branch} "$LOCAL"
        devx bash -c {q(_EMPTY_COMMIT)} _ "$LOCAL" {s.fallback_branch}
    fi
    devx git --git-dir="$LOCAL" config core.sharedRepository group
    devx find "$LOCAL" -type d -exec chmod g+rwxs '{{}}' +
    orx cat "$TREE/.config/htas-dev.pixi.toml" | devx tee {DATA_PARENT}/$TWX/pixi.toml >/dev/null
    devx chmod 0640 {DATA_PARENT}/$TWX/pixi.toml
    runuser -u "$LOGIN" -- bash -c {q(_LINKS)} _ "${{SPACE##*/}}" {tw} "$LOCAL"
fi
# 7. the answer: one TOML document (AdditionalSpecs.md section 8.17.5)
"""
