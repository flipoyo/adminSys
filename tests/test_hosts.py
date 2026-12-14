"""The host inventory (AdditionalSpecs.md 8.15). Fixtures use documentation addresses only."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from adminsys import cli, hosts
from adminsys.core.errors import AdminSysError

A1 = "192.0.2.10"
A2 = "198.51.100.7"
A3 = "2001:db8::5"
ADDRESSES = (A1, A2, A3)

GOOD = f"""
[MOLO1]
address = "{A2}"
login = "admin"
family = "debian"
port = 2222

[HTB1]
address = "{A1}"
login = "admin"
family = "rhel"

[HTB_V6]
address = "{A3}"
login = "root"
family = "rhel"
"""


def make(tmp_path: Path, text: str | bytes | None = GOOD) -> Path:
    d = tmp_path / "secrets"
    d.mkdir()
    if text is not None:
        f = d / "hosts.toml"
        f.write_bytes(text if isinstance(text, bytes) else text.encode())
    return d


def one(extra: str = "", **over: str) -> str:
    fields = {"address": f'"{A1}"', "login": '"admin"', "family": '"rhel"'}
    fields.update(over)
    body = "\n".join(f"{k} = {v}" for k, v in fields.items() if v is not None)
    return f"[HTB1]\n{body}\n{extra}\n"


def refused(tmp_path: Path, text: str | bytes, cls: type = hosts.InventoryInvalid) -> str:
    d = make(tmp_path, text)
    with pytest.raises(cls) as info:
        hosts.load_inventory(d)
    msg = str(info.value)
    assert hosts.DOC in msg
    for a in ADDRESSES:
        assert a not in msg
    return msg


def test_load_sorted_and_defaults(tmp_path):
    inv = hosts.load_inventory(make(tmp_path))
    assert list(inv) == ["HTB1", "HTB_V6", "MOLO1"]
    assert inv["HTB1"].port == 22
    assert inv["MOLO1"].port == 2222
    assert inv["HTB1"].address == A1
    assert inv["HTB1"].family == "rhel"


def test_repr_holds_no_address(tmp_path):
    inv = hosts.load_inventory(make(tmp_path))
    for host in inv.values():
        for a in ADDRESSES:
            assert a not in repr(host)
    assert "HTB1" in repr(inv["HTB1"])


def test_list_has_no_address(tmp_path):
    out = hosts.render_list(hosts.load_inventory(make(tmp_path)))
    assert out == "HTB1    rhel\nHTB_V6  rhel\nMOLO1   debian"
    assert hosts.render_list({}) == ""
    for a in ADDRESSES:
        assert a not in out
    assert "2222" not in out and "admin" not in out


def test_env_sorted_and_quoted():
    inv = {
        "B": hosts.Host("B", "a b", 22, "x", "rhel"),
        "A": hosts.Host("A", "192.0.2.1", 22, "x", "rhel"),
    }
    assert hosts.render_env(inv) == "export A=192.0.2.1\nexport B='a b'"


def test_write_env_file(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    inv = hosts.load_inventory(make(tmp_path))
    path = hosts.write_env_file(inv)
    assert path == home / ".config" / "adminsys" / "hosts.env" == hosts.env_file_path()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    text = path.read_text()
    lines = text.splitlines()
    assert lines[0].startswith("# written by asys hosts env --write")
    assert lines[1:] == hosts.render_env(inv).splitlines()
    assert text.endswith("\n")
    assert not (home / ".bashrc").exists()
    smaller = {k: v for k, v in inv.items() if k != "HTB1"}
    hosts.write_env_file(smaller)
    assert "HTB1" not in path.read_text()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert [p.name for p in path.parent.iterdir()] == ["hosts.env"]


def test_write_env_file_chmods_default_dir(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".config" / "adminsys").mkdir(parents=True)
    os.chmod(home / ".config" / "adminsys", 0o755)
    monkeypatch.setenv("HOME", str(home))
    hosts.write_env_file({})
    assert stat.S_IMODE((home / ".config" / "adminsys").stat().st_mode) == 0o700


def test_missing_dir(tmp_path):
    with pytest.raises(hosts.SecretsMissing) as info:
        hosts.load_inventory(tmp_path / "nope")
    assert hosts.DOC in str(info.value)


def test_empty_dir(tmp_path):
    d = tmp_path / "secrets"
    d.mkdir()
    with pytest.raises(hosts.SecretsMissing) as info:
        hosts.load_inventory(d)
    assert hosts.DOC in str(info.value)


def test_no_hosts_toml(tmp_path):
    d = make(tmp_path, None)
    (d / "README.md").write_text("x")
    with pytest.raises(hosts.SecretsMissing) as info:
        hosts.load_inventory(d)
    assert hosts.DOC in str(info.value)


def test_locked(tmp_path):
    d = make(tmp_path, hosts.LOCKED_MAGIC + b"\x01\x02 not toml [[[")
    assert hosts.is_locked(d / "hosts.toml")
    with pytest.raises(hosts.SecretsLocked) as info:
        hosts.load_inventory(d)
    assert hosts.DOC in str(info.value)
    assert "syntax" not in str(info.value) and "TOML" not in str(info.value)
    assert not hosts.is_locked(d / "absent")


def test_default_dir_env(tmp_path, monkeypatch):
    d = make(tmp_path)
    monkeypatch.setenv(hosts.ENV_DIR_VAR, str(d))
    assert hosts.default_secrets_dir() == d
    assert "HTB1" in hosts.load_inventory()
    monkeypatch.delenv(hosts.ENV_DIR_VAR)
    assert hosts.default_secrets_dir().name == "secrets"


def test_invalid_toml_reports_position_only(tmp_path):
    msg = refused(tmp_path, f'[HTB1]\naddress = "{A1}" oops\n')
    assert "line 2" in msg
    assert "oops" not in msg


def test_not_utf8(tmp_path):
    refused(tmp_path, b"[HTB1]\n\xff\xfe\n")


def test_empty_file(tmp_path):
    refused(tmp_path, "")


def test_top_level_not_table(tmp_path):
    refused(tmp_path, f'FOO = "{A1}"\n')


def test_unknown_key(tmp_path):
    msg = refused(tmp_path, one('secret_extra = "x"'))
    assert "HTB1" in msg and "secret_extra" not in msg


@pytest.mark.parametrize("key", ["address", "login", "family"])
def test_missing_key(tmp_path, key):
    msg = refused(tmp_path, one(**{key: None}))
    assert f"[HTB1] {key}" in msg


@pytest.mark.parametrize(
    "name",
    [
        "htb1",
        "Htb1",
        "1HTB",
        "HTB__1",
        "HTB_",
        "PATH",
        "HOME",
        "BASH_X",
        "LD_PRELOAD",
        "SSH_AUTH",
        "A" * 33,
    ],
)
def test_bad_name(tmp_path, name):
    refused(tmp_path, f'[{name}]\naddress = "{A1}"\nlogin = "a"\nfamily = "rhel"\n')


@pytest.mark.parametrize("port", ['"22"', "true", "false", "0", "70000", "-1", "22.0"])
def test_bad_port(tmp_path, port):
    msg = refused(tmp_path, one(port=port))
    assert "[HTB1] port" in msg


def test_good_port_bounds(tmp_path):
    for port in (1, 65535):
        d = tmp_path / f"d{port}"
        d.mkdir()
        (d / "hosts.toml").write_text(one(port=str(port)))
        assert hosts.load_inventory(d)["HTB1"].port == port


@pytest.mark.parametrize("family", ['"suse"', '"RHEL"', "1", '""'])
def test_bad_family(tmp_path, family):
    msg = refused(tmp_path, one(family=family))
    assert "[HTB1] family" in msg


@pytest.mark.parametrize(
    "address", ['"a b"', '"a;b"', '"a$b"', '"a`b"', '"a\'b"', '""', "1", '"' + "a" * 254 + '"']
)
def test_bad_address(tmp_path, address):
    msg = refused(tmp_path, one(address=address))
    assert "[HTB1] address" in msg


@pytest.mark.parametrize("login", ['"Admin"', '"1a"', '""', "3", '"' + "a" * 33 + '"'])
def test_bad_login(tmp_path, login):
    refused(tmp_path, one(login=login))


def test_declaration_path(tmp_path):
    d = make(tmp_path)
    (d / "hosts").mkdir()
    f = d / "hosts" / "HTB1.toml"
    f.write_text("x = 1\n")
    assert hosts.declaration_path("HTB1", d) == f
    with pytest.raises(hosts.SecretsMissing) as info:
        hosts.declaration_path("MOLO1", d)
    assert hosts.DOC in str(info.value)
    (d / "hosts" / "MOLO1.toml").write_bytes(hosts.LOCKED_MAGIC + b"zz")
    with pytest.raises(hosts.SecretsLocked) as info:
        hosts.declaration_path("MOLO1", d)
    assert hosts.DOC in str(info.value)
    for bad in ("htb1", "../x", ""):
        with pytest.raises(hosts.InventoryInvalid) as info:
            hosts.declaration_path(bad, d)
        assert hosts.DOC in str(info.value)


def test_errors_are_admin_errors():
    for cls in (hosts.SecretsMissing, hosts.SecretsLocked, hosts.InventoryInvalid):
        assert issubclass(cls, hosts.InventoryError)
    assert issubclass(hosts.InventoryError, AdminSysError)


# command line


def test_cli_list(tmp_path, capsys):
    d = make(tmp_path)
    assert cli.main(["hosts", "--secrets", str(d), "list"]) == 0
    out = capsys.readouterr()
    assert out.out == "HTB1    rhel\nHTB_V6  rhel\nMOLO1   debian\n"
    assert out.err == ""


def test_cli_env(tmp_path, capsys):
    d = make(tmp_path)
    assert cli.main(["hosts", "--secrets", str(d), "env"]) == 0
    out = capsys.readouterr()
    assert out.out == f"export HTB1={A1}\nexport HTB_V6={A3}\nexport MOLO1={A2}\n"
    assert out.err == ""


def test_cli_env_write(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    d = make(tmp_path)
    assert cli.main(["hosts", "--secrets", str(d), "env", "--write"]) == 0
    out = capsys.readouterr()
    target = home / ".config" / "adminsys" / "hosts.env"
    assert out.out == f"wrote {target}\n"
    assert (
        out.err.strip() == "[ -f ~/.config/adminsys/hosts.env ] && . ~/.config/adminsys/hosts.env"
    )
    for a in ADDRESSES:
        assert a not in out.out and a not in out.err
    assert A1 in target.read_text()
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


@pytest.mark.parametrize("kind", ["missing", "locked", "invalid"])
def test_cli_exit_1(tmp_path, capsys, kind):
    if kind == "missing":
        d = tmp_path / "none"
    elif kind == "locked":
        d = make(tmp_path, hosts.LOCKED_MAGIC + b"zz")
    else:
        d = make(tmp_path, one(port='"x"'))
    assert cli.main(["hosts", "--secrets", str(d), "list"]) == 1
    out = capsys.readouterr()
    assert out.out == ""
    assert out.err.startswith("asys: error: ")
    assert hosts.DOC in out.err
    assert "Traceback" not in out.err


def test_cli_usage_exit_2(capsys):
    assert cli.main(["hosts"]) == 2
    assert cli.main(["hosts", "bogus"]) == 2
    assert cli.main(["hosts", "list", "--secrets", "x"]) == 2
    capsys.readouterr()


def test_cli_help_lists_hosts(capsys):
    assert cli.main(["--help"]) == 0
    assert "hosts" in capsys.readouterr().out
