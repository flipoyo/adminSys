"""Registration: the request htbs prints becomes a login of the declaration, and nothing
else in the file moves. The request comes from a person nobody has checked."""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import shutil
import struct
import subprocess
import threading
import tomllib
from types import SimpleNamespace

import pytest

from adminsys.gate import register as reg
from adminsys.gate.load import load_gate


def key(fill: int = 1, comment: str = "you@laptop", kind: str = "ssh-ed25519") -> str:
    def field(b: bytes) -> bytes:
        return struct.pack(">I", len(b)) + b

    blob = base64.b64encode(field(kind.encode()) + field(bytes([fill]) * 32)).decode()
    return f"{kind} {blob} {comment}".rstrip()


@pytest.fixture(autouse=True)
def accounts(monkeypatch):
    """The accounts of the machine, name -> uid: none, whatever the workstation holds."""
    known: dict[str, int] = {"daemon": 1}

    def getpwnam(name):
        return SimpleNamespace(pw_uid=known[name])

    monkeypatch.setattr(reg.pwd, "getpwnam", getpwnam)
    monkeypatch.delenv("SUDO_USER", raising=False)
    return known


DECLARATION = """\
# the GATE, hand written: keep this comment
[gate]
name = "fakegate1"   # and this one

[host]
orx = ["alice"]  # the operator
usrx = [
    "carol",  # first
]

[serve]
gate = "MOLO1"
prefix = "ht"
transfer = "gitlab:htas1"
branch = "HT-BETA"
fallback_branch = "main"
twins = ["synthcase"]

[[twin]]
cgs = "example:fake/Twin:fake.cgs"
account = "faketwin"
"""


def htbs_request(keys, login="dan", name="synthcase", gate="MOLO1") -> str:
    """The text of HTBS connect.RegistrationRequest.render."""
    lines = "".join(f"    {json.dumps(k)},\n" for k in keys)
    return (
        f"# htbs tw-connect {name}: registration request for the ORX of {gate}.\n"
        "# Send this block as it is. ORX runs asys register, and installs the repository of "
        f"ht-{name} on the GATE in its current state if it is not there yet; then run htbs "
        f"tw-connect {name} again.\n"
        f'kind = "tw-connect"\nname = {json.dumps(name)}\ngate = {json.dumps(gate)}\n'
        + (f"login = {json.dumps(login)}\n" if login else "")
        + f"public_keys = [\n{lines}]\n"
    )


@pytest.fixture
def decl(tmp_path):
    path = tmp_path / "gate.toml"
    path.write_text(DECLARATION)
    path.chmod(0o600)
    return path


def request(keys=None, login="dan") -> reg.Request:
    return reg.Request.from_toml(htbs_request(keys or (key(),), login))


def test_reads_the_request_htbs_prints():
    r = request((key(), key(2, 'é \\ "q"')))
    assert (r.name, r.gate, r.login) == ("synthcase", "MOLO1", "dan")
    assert r.public_keys == (key(), key(2, 'é \\ "q"'))
    assert reg.Request.from_toml(htbs_request([key()], login="")).login == ""
    assert reg.Request.from_toml(htbs_request([key()]) + "extra = 1\n").login == "dan"


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('kind = "tw-connect"', 'kind = "other"'),
        ('kind = "tw-connect"\n', ""),
        ('name = "synthcase"', 'name = "../x"'),
        ('name = "synthcase"', "name = 3"),
        ('gate = "MOLO1"', 'gate = "a b"'),
        ('login = "dan"', "login = 3"),
        ("public_keys = [", "public_keys = 3\nx = ["),
        ("public_keys = [", 'public_keys = ["a\\nb",'),
        ("public_keys = [", "public_keys = [1,"),
        ("public_keys = [", "public_keys = [[["),
    ],
)
def test_a_bad_request_is_refused(old, new):
    text = htbs_request([key()])
    assert old in text
    with pytest.raises(ValueError):
        reg.Request.from_toml(text.replace(old, new))


def test_register_adds_the_login_and_keeps_the_rest(decl):
    edit = reg.register(decl, request((key(), key(2))))
    assert decl.read_text() == DECLARATION, "register writes nothing"
    assert (edit.login, edit.profile, len(edit.fingerprints)) == ("dan", "usrx", 2)
    added = [line for line in edit.text.splitlines() if line not in DECLARATION.splitlines()]
    assert added == ['    "dan",', "[keys]", "dan = [", f'    "{key()}",', f'    "{key(2)}",']
    assert all(line in edit.text.splitlines() for line in DECLARATION.splitlines())
    reg.save(edit)
    gate = load_gate(decl)
    assert gate.profiles.usrx == ("alice", "carol", "dan")
    assert gate.keys == (("dan", (key(), key(2))),)
    assert decl.stat().st_mode & 0o777 == 0o600
    assert os.listdir(decl.parent) == ["gate.toml"], "no temporary file is left"


@pytest.mark.parametrize("profile", ["orx", "devx", "usrx"])
def test_each_profile(decl, profile):
    reg.save(reg.register(decl, request(), profile=profile))
    host = tomllib.loads(decl.read_text())["host"]
    assert host[profile][-1] == "dan"
    assert sum("dan" in v for v in host.values()) == 1


@pytest.mark.parametrize(
    "body",
    [
        "",
        "[host]\n",
        "[host]\nusrx = []\n",
        '[host]\nusrx = ["carol"]',
        '[host]\nusrx = ["carol",]\n[keys]\n',
        '[host]\nusrx = [\n  "carol" # c ]\n]\n',
        '[host]\nusrx = ["eve",\n  "carol"]\n',
        'host.usrx = ["carol"]\n',
        'host.orx = ["carol"]\n',
        '[ "host" ]\n"usrx" = ["carol"]\n',
        'keys.carol = []\n[host]\nusrx = ["carol"]\n',
        f'[host]\nusrx = ["carol"]\n[keys]\ncarol = [\n  "{key(9, "] # [")}",\n]\n',
        '[host]\r\nusrx = [\r\n  "carol",\r\n]\r\n',
    ],
)
def test_register_then_unregister_in_any_layout(tmp_path, body):
    path = tmp_path / "gate.toml"
    gate = '[gate]\nname = "g"\n'
    text = body + gate if body.startswith(("host.", "keys.")) else gate + body
    if body.startswith("keys."):
        text = body.split("\n", 1)[0] + "\n" + gate + body.split("\n", 1)[1]
    path.write_bytes(text.encode())
    before = tomllib.loads(text)
    reg.save(reg.register(path, request()))
    assert load_gate(path).keys[-1] == ("dan", (key(),))
    assert "dan" in load_gate(path).profiles.usrx
    reg.save(reg.unregister(path, "dan"))
    after = tomllib.loads(path.read_bytes().decode())
    assert after.get("keys", {}) == before.get("keys", {})
    assert after.get("host", {}).get("usrx", []) == before.get("host", {}).get("usrx", [])
    assert b"dan" not in path.read_bytes()


@pytest.mark.parametrize("who", ["alice", "carol", "eve"])
def test_unregister_keeps_the_others(tmp_path, who):
    path = tmp_path / "gate.toml"
    path.write_text(
        '[gate]\nname = "g"\n[host]\nusrx = ["alice", "carol", "eve"]  # c\n'
        f'[keys]\nalice = ["{key()}"]\ncarol = ["{key(2)}"]\neve = ["{key(3)}"]\n'
    )
    edit = reg.unregister(path, who)
    assert edit.profile == "usrx" and len(edit.fingerprints) == 1
    reg.save(edit)
    gate = load_gate(path)
    others = [n for n in ("alice", "carol", "eve") if n != who]
    assert list(gate.profiles.usrx) == others
    assert [k for k, _ in gate.keys] == others
    assert "# c" in path.read_text()


def test_unregister_refuses_the_undeclared(decl):
    with pytest.raises(ValueError, match="not declared"):
        reg.unregister(decl, "dan")


@pytest.mark.parametrize(
    "login",
    [
        "",
        "root",
        "nobody",
        "daemon",
        "as-orx",
        "devx-x",
        "usrx-x",
        "Dan",
        "dan\n",
        "a b",
        '"] # ',
        'x"]\norx = ["x',
        "a" * 33,
        "faketwin",
        "synthcase-1",
    ],
)
def test_a_login_that_is_refused(decl, login):
    with pytest.raises(ValueError):
        reg.register(decl, reg.Request("synthcase", "MOLO1", (key(),), login))
    assert decl.read_text() == DECLARATION


@pytest.mark.parametrize("who", ["alice", "carol"])
def test_a_declared_login_is_refused_naming_its_profile(decl, who):
    profile = {"alice": "orx", "carol": "usrx"}[who]
    with pytest.raises(ValueError, match=rf"already declared, in \[host\] {profile}"):
        reg.register(decl, request(login=who), profile="devx")


@pytest.mark.parametrize(
    "line",
    [
        'command="/bin/sh" ' + key(),
        'no-pty,from="*" ' + key(),
        "restrict " + key(),
        key() + '\ncommand="x" ' + key(2),
        key() + "\r" + key(2),
        key().replace(" ", "\x0c", 1),
        key() + "\u2028" + key(2),
        "ssh-ed25519 AAAA",
        "ssh-rsa " + key().split()[1],
        "-----BEGIN OPENSSH " + "PRIVATE KEY-----",
        "",
        "# " + key(),
    ],
)
def test_a_line_that_is_not_one_public_key_is_refused(decl, line):
    with pytest.raises(ValueError) as e:
        reg.register(decl, reg.Request("synthcase", "MOLO1", (line,), "dan"))
    assert "private key" not in str(e.value).lower()
    assert decl.read_text() == DECLARATION


def test_no_key_is_refused_and_so_is_an_unknown_profile(decl):
    with pytest.raises(ValueError, match="no key"):
        reg.register(decl, reg.Request("synthcase", "MOLO1", (), "dan"))
    with pytest.raises(ValueError, match="profile"):
        reg.register(decl, request(), profile="root")


def test_a_comment_cannot_write_into_the_declaration(decl):
    hostile = key(comment='"]\n'.strip() + ' \\" """ [host] orx = ["mallory"] #')
    reg.save(reg.register(decl, request((hostile,))))
    gate = load_gate(decl)
    assert gate.keys == (("dan", (hostile,)),)
    assert gate.profiles.orx == ("alice",)


def test_login_argument_wins_and_one_key_is_written_once(decl):
    edit = reg.register(decl, request((key(), key(comment="again"))), login="erin")
    assert edit.login == "erin" and len(edit.fingerprints) == 1


@pytest.mark.parametrize("text", ["nonsense = [", '[gate]\nname = "g"\nbad = 1\n'])
def test_an_invalid_declaration_is_refused(tmp_path, text):
    path = tmp_path / "gate.toml"
    path.write_text(text)
    with pytest.raises(ValueError, match="not valid"):
        reg.register(path, request())
    with pytest.raises(ValueError, match="cannot read"):
        reg.register(tmp_path / "none.toml", request())


def test_a_form_asys_cannot_edit_is_refused(tmp_path):
    path = tmp_path / "gate.toml"
    path.write_text('host = { orx = ["alice"] }\n[gate]\nname = "g"\n')
    with pytest.raises(ValueError, match="by hand"):
        reg.register(path, request())


def test_save_follows_a_link(decl, tmp_path):
    link = tmp_path / "link.toml"
    link.symlink_to(decl)
    reg.save(reg.register(link, request()))
    assert link.is_symlink() and "dan" in load_gate(decl).profiles.usrx


@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="ssh-keygen is not installed")
def test_fingerprint_is_that_of_ssh_keygen(tmp_path):
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "c", "-f", str(tmp_path / "k")],
        check=True,
    )
    pub = tmp_path / "k.pub"
    shown = subprocess.run(
        ["ssh-keygen", "-l", "-f", str(pub)], check=True, capture_output=True, text=True
    ).stdout.split()[1]
    assert reg.fingerprint(pub.read_text().strip()) == shown


def test_a_requested_login_binds_no_existing_account(decl, accounts):
    accounts["dan"] = 1000
    with pytest.raises(ValueError, match="account named 'dan' exists.*--login dan"):
        reg.register(decl, request())
    assert decl.read_text() == DECLARATION
    assert reg.register(decl, request(), login="dan").login == "dan"


def test_an_account_left_by_unregister_needs_login_again(decl, accounts):
    reg.save(reg.register(decl, request()))
    accounts["dan"] = 1001
    reg.save(reg.unregister(decl, "dan"))
    with pytest.raises(ValueError, match="--login"):
        reg.register(decl, request())


def test_a_system_account_is_refused_even_with_login(decl, accounts):
    with pytest.raises(ValueError, match="reserved"):
        reg.register(decl, request(), login="daemon")


def orx_decl(tmp_path, orx, keyed):
    path = tmp_path / "gate.toml"
    names = ", ".join(f'"{n}"' for n in orx)
    keys = "".join(f'{n} = ["{key(i + 1)}"]\n' for i, n in enumerate(keyed))
    path.write_text(f'[gate]\nname = "g"\n[host]\norx = [{names}]\n[keys]\n{keys}')
    return path


def test_unregister_refuses_the_caller(decl, monkeypatch):
    monkeypatch.setenv("SUDO_USER", "carol")
    with pytest.raises(ValueError, match="nobody removes themselves"):
        reg.unregister(decl, "carol")
    monkeypatch.setenv("SUDO_USER", "alice")
    assert reg.unregister(decl, "carol").login == "carol"


def test_unregister_refuses_the_last_orx(tmp_path):
    with pytest.raises(ValueError, match="last of \\[host\\] orx"):
        reg.unregister(orx_decl(tmp_path, ["alice"], []), "alice")


def test_unregister_refuses_the_only_keyed_orx(tmp_path):
    path = orx_decl(tmp_path, ["alice", "bob"], ["alice"])
    with pytest.raises(ValueError, match="only ORX login with"):
        reg.unregister(path, "alice")
    assert reg.unregister(path, "bob").profile == "orx"


@pytest.mark.parametrize("keyed", [["alice", "bob"], []])
def test_unregister_takes_an_orx_when_another_can_get_back_in(tmp_path, keyed):
    assert reg.unregister(orx_decl(tmp_path, ["alice", "bob"], keyed), "alice").login == "alice"


def test_edit_holds_the_digest_of_what_was_read(decl):
    digest = hashlib.sha256(decl.read_bytes()).hexdigest()
    assert reg.register(decl, request()).base == digest
    assert reg.unregister(decl, "carol").base == digest


def test_save_refuses_a_declaration_changed_since(decl):
    first = reg.register(decl, request())
    second = reg.register(decl, request((key(2),), login="erin"))
    reg.save(first)
    with pytest.raises(ValueError, match="run the command again"):
        reg.save(second)
    assert decl.read_text() == first.text
    assert os.listdir(decl.parent) == ["gate.toml"]


def test_save_waits_for_the_lock_of_the_folder(decl):
    edit = reg.register(decl, request())
    folder = os.open(decl.parent, os.O_RDONLY)
    writer = threading.Thread(target=reg.save, args=(edit,), daemon=True)
    try:
        fcntl.flock(folder, fcntl.LOCK_EX)
        writer.start()
        writer.join(0.5)
        assert writer.is_alive() and decl.read_text() == DECLARATION
    finally:
        os.close(folder)
    writer.join(10)
    assert not writer.is_alive() and decl.read_text() == edit.text


def test_a_twin_that_is_not_served_is_refused(decl):
    with pytest.raises(ValueError, match="'other' is not served"):
        reg.register(decl, reg.Request("other", "MOLO1", (key(),), "dan"))
    assert reg.register(decl, reg.Request("synthcase", "my-alias", (key(),), "dan"))


def test_without_serve_any_twin_name_is_taken(tmp_path):
    path = tmp_path / "gate.toml"
    path.write_text('[gate]\nname = "g"\n')
    assert reg.register(path, reg.Request("other", "MOLO1", (key(),), "dan")).login == "dan"


def test_unregister_role(fake_host):
    role = reg.UnregisterRole("dan")
    assert role.name == "unregister"
    lock, admin, keys = (r.command for r in role.resources(fake_host))
    assert "usermod -L -e 1 dan" in lock
    assert "gpasswd -d dan fakeadmin" in admin
    assert "runuser -u dan -- " in keys and "/home/dan/.ssh/authorized_keys" in keys
    for command in (lock, admin, keys):
        subprocess.run(["bash", "-n", "-c", command], check=True)


@pytest.mark.parametrize("login", ["root", "dan; reboot", "-x", ""])
def test_unregister_role_refuses(login):
    with pytest.raises(ValueError):
        reg.UnregisterRole(login)
