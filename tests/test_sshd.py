from __future__ import annotations

import subprocess

import pytest

from adminsys.core.errors import SafetyRefusal
from adminsys.resources.sshd import SshdSetting

DIR = "/etc/ssh/sshd_config.d"
DROPIN = f"{DIR}/01-adminsys-hardening.conf"


@pytest.fixture
def host(fake_host, fake_fs):
    fake_fs.put("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n")
    fake_fs.put(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"
        "alice:x:1000:1000::/home/alice:/bin/bash\n"
        "nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n",
    )
    return fake_host


def give_key(fake_fs, user: str = "alice") -> None:
    fake_fs.put(
        f"/home/{user}/.ssh/authorized_keys", "# a comment\nssh-ed25519 AAAA alice@x\n", mode=0o600
    )


def run_for_real(fake_fs, command: str, validate: str = "true", reload: str = "true") -> int:
    """Run a Change command in bash against the fake root, with the daemon calls replaced."""
    root = fake_fs.root.as_posix()
    cmd = command.replace("/etc/ssh", f"{root}/etc/ssh")
    cmd = cmd.replace("sshd -t", validate).replace("fake-svc-reload fakessh", reload)
    return subprocess.run(["bash", "-c", cmd], check=False).returncode


def test_label_and_defaults():
    s = SshdSetting("PasswordAuthentication", "no")
    assert s.describe() == "sshd PasswordAuthentication no"
    assert s.kind == "sshd"
    assert s.dropin == "01-adminsys-hardening.conf"
    assert s.guard is True


@pytest.mark.parametrize(
    "kw",
    [
        {"key": "Bad Key", "value": "x"},
        {"key": "A", "value": ""},
        {"key": "A", "value": "x\nPermitRootLogin yes"},
        {"key": "A", "value": "x", "dropin": "../evil.conf"},
        {"key": "A", "value": "x", "dropin": "noext"},
    ],
)
def test_invalid_arguments(kw):
    with pytest.raises(ValueError):
        SshdSetting(**kw)


def test_guard_refuses_account_without_key(host, fake_runner):
    with pytest.raises(SafetyRefusal, match="alice"):
        SshdSetting("PasswordAuthentication", "no").plan(host)
    with pytest.raises(SafetyRefusal):
        SshdSetting("PasswordAuthentication", "no").apply(host)
    assert fake_runner.calls == []


def test_guard_ignores_comment_only_key_file(host, fake_fs):
    fake_fs.put("/home/alice/.ssh/authorized_keys", "# nothing here\n\n")
    with pytest.raises(SafetyRefusal):
        SshdSetting("PermitRootLogin", "no").plan(host)


def test_guard_refuses_pubkey_off_even_with_keys(host, fake_fs):
    give_key(fake_fs)
    with pytest.raises(SafetyRefusal):
        SshdSetting("PubkeyAuthentication", "no").plan(host)


def test_guard_refuses_when_include_missing(host, fake_fs):
    give_key(fake_fs)
    fake_fs.put("/etc/ssh/sshd_config", "Port 22\n")
    with pytest.raises(SafetyRefusal, match="Include"):
        SshdSetting("PasswordAuthentication", "no").plan(host)


def test_guard_false_skips_the_check(host):
    (c,) = SshdSetting("PasswordAuthentication", "no", guard=False).plan(host)
    assert c.kind == "+"


def test_harmless_setting_needs_no_key(host):
    (c,) = SshdSetting("MaxAuthTries", "3").plan(host)
    assert c.kind == "+"


def test_plan_add_has_exact_command(host, fake_fs):
    give_key(fake_fs)
    (c,) = SshdSetting("PasswordAuthentication", "no").plan(host)
    assert c.kind == "+"
    assert c.label == "sshd PasswordAuthentication no"
    assert "01-adminsys-hardening.conf" in c.command
    assert "'PasswordAuthentication no'" in c.command
    assert "sshd -t" in c.command and "fake-svc-reload fakessh" in c.command
    assert "new terminal" in c.detail
    assert c.runs()


def test_plan_change_and_equal(host, fake_fs):
    give_key(fake_fs)
    fake_fs.put(DROPIN, "# managed\nPasswordAuthentication yes\n")
    (c,) = SshdSetting("passwordauthentication", "no").plan(host)
    assert c.kind == "~" and "was yes" in c.detail
    fake_fs.put(DROPIN, "PasswordAuthentication no\n")
    s = SshdSetting("PasswordAuthentication", "no")
    (c,) = s.plan(host)
    assert c.kind == "=" and c.command == "" and not c.runs()
    assert s.check(host).present
    assert s.check(host).current == {"value": "no"}


def test_equal_does_not_run_the_guard(host, fake_fs):
    fake_fs.put(DROPIN, "PasswordAuthentication no\n")  # alice has no key
    (c,) = SshdSetting("PasswordAuthentication", "no").plan(host)
    assert c.kind == "="


def test_check_absent(host):
    st = SshdSetting("PermitRootLogin", "no").check(host)
    assert not st.present and dict(st.current) == {}


def test_plan_and_check_never_run_or_write(host, fake_fs, fake_runner):
    give_key(fake_fs)
    s = SshdSetting("PasswordAuthentication", "no")
    s.check(host)
    s.plan(host)
    assert fake_runner.calls == []


def test_apply_runs_the_command_and_is_idempotent(host, fake_fs, fake_runner):
    give_key(fake_fs)
    s = SshdSetting("PasswordAuthentication", "no")
    done = s.apply(host)
    assert [c.kind for c in done] == ["+"] and fake_runner.calls == [done[0].command]
    assert run_for_real(fake_fs, done[0].command) == 0  # the machine now holds the line
    assert s.apply(host) == [] and len(fake_runner.calls) == 1


def test_command_edits_in_place_and_is_idempotent(host, fake_fs):
    give_key(fake_fs)
    fake_fs.put(DROPIN, "PermitRootLogin no\nPasswordAuthentication yes\n")
    (c,) = SshdSetting("PasswordAuthentication", "no").plan(host)
    assert run_for_real(fake_fs, c.command) == 0
    assert run_for_real(fake_fs, c.command) == 0  # twice: the same file
    path = fake_fs.path(DROPIN)
    assert path.read_text().splitlines() == ["PermitRootLogin no", "PasswordAuthentication no"]
    assert not list(path.parent.glob("*.adminsys-bak"))


def test_command_reverts_on_invalid_config(host, fake_fs):
    give_key(fake_fs)
    path = fake_fs.path(DROPIN)
    (c,) = SshdSetting("PasswordAuthentication", "no").plan(host)
    assert run_for_real(fake_fs, c.command, validate="false") == 1
    assert not path.exists() and not list(path.parent.glob("*bak"))  # new file removed
    fake_fs.put(DROPIN, "PasswordAuthentication yes\n")
    assert run_for_real(fake_fs, c.command, validate="false") == 1
    assert path.read_text() == "PasswordAuthentication yes\n"  # previous content restored


def test_command_reverts_when_reload_fails(host, fake_fs):
    fake_fs.put(DROPIN, "X 1\n")
    (c,) = SshdSetting("MaxAuthTries", "3").plan(host)
    assert run_for_real(fake_fs, c.command, reload="false") == 1
    assert fake_fs.path(DROPIN).read_text() == "X 1\n"


def test_command_quotes_value(host, fake_fs):
    (c,) = SshdSetting("AllowUsers", "alice bob$x 'q'", guard=False).plan(host)
    assert run_for_real(fake_fs, c.command) == 0
    assert fake_fs.path(DROPIN).read_text() == "AllowUsers alice bob$x 'q'\n"
