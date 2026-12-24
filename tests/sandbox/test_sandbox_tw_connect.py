"""tw-connect, tw-gate and tw-keys as installed, run by real people through real sudo.

The role "tw-connect" is applied for real, from a stand-in checkout at /opt/checkout: its
`python` says who runs it and with what, in place of `asys tw-connect` (lane CLI), and hands
every other call to the real one. genkey is a stand-in too. `[serve]` is a stand-in object,
so these tests need no other lane; the last one needs them all and says so when it skips.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
from sandbox_harness import REPO, Sandbox

from adminsys.gate.schema import Gate
from conftest import ACCOUNT, APPLY, GATE_PATH, PLAN, declaration, require_sandbox

CHECKOUT = "/opt/checkout"
CHECKOUT_PYTHON = f"{CHECKOUT}/.pixi/envs/py/bin/python"
TW_GATE = "/usr/local/lib/tw/tw-gate"
TW_KEYS = "/usr/local/lib/tw/tw-keys"
SUDOERS = "/etc/sudoers.d/tw-connect"
TEMPKEYS = "/tmp/tempkeys"
GENKEY = "/usr/local/bin/fake-genkey"
# The secure_path each family ships: the RHEL one has no /usr/local/bin.
SECURE_PATHS = {
    "debian": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "rhel": "/sbin:/bin:/usr/sbin:/usr/bin",
}

STAND_IN_PYTHON = f"""#!/bin/sh
case "$*" in
  *"-m adminsys"*)
    echo "ASYS user=$(id -un) sudo_user=$SUDO_USER probe=${{PROBE-unset}} args=$*"
    exit 0 ;;
esac
exec {REPO}/.pixi/envs/py/bin/python "$@"
"""

# What both scripts below need: the stand-in [serve] of a serving GATE.
PRELUDE = """
import sys
from types import SimpleNamespace

from adminsys.core.fs import Fs
from adminsys.core.runner import Runner
from adminsys.gate.load import load_gate
from adminsys.host import detect_host

gate = load_gate("/root/gate.toml")
serve = SimpleNamespace(gate="SANDBOX", prefix="ht", transfer="gitlab:htas1",
                        branch="HT-BETA", fallback_branch="main", twins=("demo",))
host = detect_host(fs=Fs(), runner=Runner())
"""
APPLY_ROLE = (
    PRELUDE
    + """
from adminsys.core.errors import SafetyRefusal
from adminsys.engine.apply import apply_plan
from adminsys.engine.plan import build_plan, render_plan
from adminsys.roles.tw_connect import TwConnectRole

try:
    plan = build_plan(host, [TwConnectRole(gate.twins, serve)])
except SafetyRefusal as exc:
    print("REFUSED", exc)
    sys.exit(3)
print(render_plan(plan))
if "--plan" not in sys.argv:
    result = apply_plan(plan)
    if result.failed is not None:
        sys.exit(f"{result.failed.label}: {result.error}")
"""
)
READY = (
    PRELUDE
    + """
from adminsys.readiness import render_readiness, twin_ready

serving = SimpleNamespace(name=gate.name, orx=gate.orx, twins=gate.twins,
                          profiles=gate.profiles, serve=serve, keys=())
print(render_readiness(twin_ready(host, serving)))
"""
)
ROLE_APPLY = f"ADMINSYS_ROOT={CHECKOUT} python /root/apply_role.py"
ROLE_PLAN = f"{ROLE_APPLY} --plan"
READINESS = f"ADMINSYS_ROOT={CHECKOUT} python /root/ready.py"


def make_checkout(machine) -> None:
    machine.run(
        f"mkdir -p {CHECKOUT}/share {CHECKOUT}/src {CHECKOUT}/.pixi/envs/py/bin"
        f" && cp -r {REPO}/share/. {CHECKOUT}/share && chmod -R go-w {CHECKOUT}"
    ).check()
    machine.write(CHECKOUT_PYTHON, STAND_IN_PYTHON)
    machine.run(f"chmod 755 {CHECKOUT_PYTHON}").check()
    machine.write("/root/apply_role.py", APPLY_ROLE)
    machine.write("/root/ready.py", READY)


def set_secure_path(machine, family: str) -> None:
    machine.run(
        f"sed -i 's|secure_path=.*|secure_path=\"{SECURE_PATHS[family]}\"|' /etc/sudoers"
    ).check()


@pytest.fixture(scope="module")
def served():
    """A GATE after `asys apply`, then the serving part of the role tw-connect."""
    require_sandbox()
    with Sandbox() as m:
        m.write(GATE_PATH, declaration())
        m.run(APPLY).check()
        make_checkout(m)
        m.run(ROLE_APPLY).check()
        m.run("useradd -m mallory").check()
        yield m


def test_a_second_apply_has_nothing_to_do(served):
    out = served.run(ROLE_PLAN).check().output
    assert "0 to add, 0 to change" in out, out


def test_what_is_installed(served):
    for path, mode in [
        ("/usr/local/bin/tw-connect", "755"),
        (TW_GATE, "755"),
        (TW_KEYS, "755"),
        ("/etc/adminsys/serve.toml", "644"),
        (SUDOERS, "440"),
    ]:
        assert served.run(f"stat -c '%U:%G %a' {path}").check().output == f"root:root {mode}"
    served.run(f"visudo -cf {SUDOERS}").check()
    assert served.run(f"cat {SUDOERS}").check().output.splitlines() == [
        "# Managed by adminSys (role tw-connect): do not edit.",
        f"Defaults!{TW_GATE} env_reset",
        f"%as-usrx ALL=(root) NOPASSWD: {TW_GATE} *",
    ]
    parsed = served.run(
        "python -c 'import json, tomllib;"
        ' print(json.dumps(tomllib.load(open("/etc/adminsys/serve.toml", "rb"))))\''
    ).check()
    assert json.loads(parsed.output) == {
        "gate": "SANDBOX",
        "prefix": "ht",
        "transfer": "gitlab:htas1",
        "branch": "HT-BETA",
        "fallback_branch": "main",
        "twins": ["demo"],
        "cgitsync": f"{CHECKOUT}/.pixi/envs/cgs/bin/cgitsync",
        "tw_keys": TW_KEYS,
    }


def served_line(user: str, probe: str = "unset") -> str:
    return f"ASYS user=root sudo_user={user} probe={probe} args=-I -B -m adminsys tw-connect demo"


@pytest.mark.parametrize("family", sorted(SECURE_PATHS))
@pytest.mark.parametrize("user", ["alice", "bob", "carol"])
def test_every_profile_is_served_as_root_with_its_own_name(served, family, user):
    set_secure_path(served, family)
    out = served.as_user(user, "tw-connect demo 2>/dev/null").check().output
    assert out == served_line(user)


def test_the_environment_of_the_caller_does_not_reach_root(served):
    out = served.as_user("carol", "PROBE=injected tw-connect demo").check().output
    assert out == served_line("carol")
    result = served.as_user("carol", f"sudo -n PROBE=injected {TW_GATE} demo")
    assert result.returncode != 0 and "ASYS" not in result.output, result.output


def test_a_login_without_profile_is_refused(served):
    result = served.as_user("mallory", "tw-connect demo")
    assert result.returncode == 3 and "ASYS" not in result.output, result.output
    bypass = served.as_user("mallory", f"sudo -n {TW_GATE} demo")
    assert bypass.returncode != 0 and "ASYS" not in bypass.output, bypass.output
    assert "sudo" in bypass.output


@pytest.mark.parametrize(
    "command",
    [
        "sudo -n id",
        "sudo -n -u as-orx id",
        "sudo -n -u as-devx id",
        f"sudo -n -u as-orx {TW_GATE} demo",
        f"sudo -n {TW_KEYS} orx",
        f"sudo -n {CHECKOUT_PYTHON} -m adminsys tw-connect demo",
        f"sudo -n /usr/bin/bash {TW_GATE} demo",
    ],
)
def test_sudo_gives_usrx_nothing_else(served, command):
    result = served.as_user("carol", command)
    assert result.returncode != 0 and "sudo" in result.output, result.output
    assert "ASYS" not in result.output


@pytest.mark.parametrize(
    "arguments", ["", "Demo", "'demo;id'", "../demo", "1demo", "demo x", "-h", "'demo x'", "''"]
)
def test_bad_arguments_stop_before_asys(served, arguments):
    """tw-connect refuses, and so does tw-gate when tw-connect is bypassed (sudo's `*`)."""
    for command in (f"tw-connect {arguments}", f"sudo -n {TW_GATE} {arguments}"):
        result = served.as_user("carol", command)
        if arguments == "" and command.startswith("sudo"):
            # sudo itself wants an argument where the rule has "*"
            assert result.returncode != 0 and "ASYS" not in result.output, result.output
        else:
            assert result.returncode == 2 and "ASYS" not in result.output, result.output


KEYS = [
    {"name": "orx", "repo": "htas1/ht-demo", "provider": "gitlab", "state": "live"},
    {"name": "orx", "repo": "htas1/ht-demo-pipeline", "provider": "gitlab", "state": "live"},
    {"name": "orx", "repo": "htas1/ht-old", "provider": "gitlab", "state": "expired"},
]


def make_genkey(machine) -> None:
    rows = json.dumps([{**k, "kind": "ssh"} for k in KEYS], indent=2)
    machine.write(
        GENKEY,
        "#!/bin/sh\n"
        'echo "$(id -un) $*" >> /tmp/genkey.log\n'
        f"case \"$2\" in list) cat <<'ROWS'\n{rows}\nROWS\n;;\n"
        "agent) echo 'agent of orx: started' ;; esac\n",
    )
    machine.run(f"chmod 755 {GENKEY} && install -d -o as-orx -g as-orx -m 700 {TEMPKEYS}").check()


def keys_command(arguments: str) -> str:
    return (
        f"env -i HOME=/home/as-orx PATH=/usr/local/bin:/usr/bin:/bin TW_KEYS_DIR={TEMPKEYS}"
        f" TW_GENKEY={GENKEY} {TW_KEYS} {arguments}"
    )


def test_tw_keys_as_orx_prints_the_git_configuration_git_obeys(served):
    make_genkey(served)
    config = served.as_user("as-orx", keys_command("orx") + " 2>/dev/null").check().output
    assert config == f"{TEMPKEYS}/orx.gitconfig"
    assert served.run(f"stat -c '%U %a' {config}").check().output == "as-orx 600"
    for repo in ("ht-demo", "ht-demo-pipeline"):
        url = served.as_user(
            "as-orx",
            f"cd /tmp && GIT_CONFIG_GLOBAL={config} git ls-remote --get-url"
            f" git@gitlab.com:htas1/{repo}.git",
        ).check()
        assert url.output == f"gitlab-orx-htas1-{repo}:htas1/{repo}.git"
    ssh = served.run(f"git config -f {config} core.sshCommand").check().output
    assert ssh == f"ssh -F {TEMPKEYS}/orx.ssh_config"
    assert "ht-old" not in served.run(f"cat {config}").check().output
    log = served.run("cat /tmp/genkey.log").check().output
    assert f"as-orx temp agent --name orx --dir {TEMPKEYS} --ssh-config" in log


def test_tw_keys_is_for_as_orx_and_needs_a_live_key(served):
    make_genkey(served)
    assert served.as_user("carol", keys_command("orx")).returncode == 5
    assert served.run(keys_command("orx")).returncode == 5  # nor root
    assert served.as_user("as-orx", keys_command("usrx")).returncode == 3
    assert served.as_user("as-orx", keys_command("Orx")).returncode == 2


def test_tw_keys_dry_run_prints_bash_and_runs_nothing(served):
    make_genkey(served)
    served.run("rm -f /tmp/genkey.log").check()
    out = served.run(keys_command("--dry-run orx") + " > /tmp/dry.sh").check()
    served.run("bash -n /tmp/dry.sh").check()
    assert GENKEY in served.run("cat /tmp/dry.sh").output, out.output
    assert served.run("test -e /tmp/genkey.log").returncode != 0
    # The printed bash is what runs: as as-orx it does the same.
    done = served.as_user("as-orx", "bash /tmp/dry.sh 2>/dev/null").check()
    assert done.output == f"{TEMPKEYS}/orx.gitconfig"


def gate_usr(machine) -> str:
    out = machine.run(READINESS).check().output
    (line,) = [line for line in out.splitlines() if "gate-usr" in line]
    return line.split()[1]


def test_twin_ready_reads_the_rule_from_real_sudo(machine):
    machine.run(APPLY).check()
    make_checkout(machine)
    assert gate_usr(machine) == "FAIL"  # not installed yet
    machine.run(ROLE_APPLY).check()
    assert gate_usr(machine) == "ok"
    # sudo -l names tw-gate for its Defaults line too: that line alone gives nothing.
    machine.run(f"sed -i '/^%as-usrx/d' {SUDOERS}").check()
    assert gate_usr(machine) == "FAIL"


def checks_of_the_host(machine) -> dict[str, str]:
    out = machine.run(READINESS).check().output.split("twin (serve)\n")[1]
    return {line.split()[2]: line for line in out.splitlines() if not line.startswith("ready")}


def test_twin_ready_names_what_installs_a_missing_environment(machine):
    """What `apply` does not install: cgitsync, and genkey's environment."""
    machine.run(APPLY).check()
    make_checkout(machine)
    machine.run(ROLE_APPLY).check()
    cgitsync = f"{CHECKOUT}/.pixi/envs/cgs/bin/cgitsync"
    genkey = f"{CHECKOUT}/sshKeyGen/.pixi/envs/default/bin/python"
    got = checks_of_the_host(machine)
    assert got["cgs-env"].split()[1] == "FAIL" and "pixi install -e cgs" in got["cgs-env"], got
    assert got["genkey-env"].split()[1] == "FAIL" and "is absent" in got["genkey-env"], got

    machine.run(
        f"mkdir -p $(dirname {cgitsync}) $(dirname {genkey})"
        f" && printf '#!/bin/sh\\n' > {cgitsync} && chmod 755 {cgitsync}"
    ).check()
    # An environment whose python lacks the package: a real python says so.
    machine.write(genkey, f'#!/bin/sh\nexec {REPO}/.pixi/envs/py/bin/python "$@"\n')
    machine.run(f"chmod 755 {genkey}").check()
    got = checks_of_the_host(machine)
    assert got["cgs-env"].split()[1] == "ok", got
    assert got["genkey-env"].split()[1] == "FAIL" and "cannot import" in got["genkey-env"], got

    machine.write(genkey, "#!/bin/sh\nexit 0\n")  # stands for a python that has it
    assert checks_of_the_host(machine)["genkey-env"].split()[1] == "ok"
    machine.run(f"chmod 700 {cgitsync}").check()  # there, and as-orx cannot run it
    assert checks_of_the_host(machine)["cgs-env"].split()[1] == "FAIL"


CLASSIC_SUDO = "/usr/bin/sudo.ws"  # Ubuntu's sudo is sudo-rs; this is the other one, when there


def test_the_rule_holds_under_classic_sudo_too(machine):
    """Debian and the RHEL family run the classic sudo, which reads and lists rules its way."""
    if not Path(CLASSIC_SUDO).exists():
        pytest.skip(f"no {CLASSIC_SUDO}: the machine's sudo is the only one tested")
    machine.run(f"cp {CLASSIC_SUDO} /usr/local/bin/sudo && chmod 4755 /usr/local/bin/sudo").check()
    assert "sudo-rs" not in machine.run("sudo --version").check().output
    machine.run(APPLY).check()
    make_checkout(machine)
    machine.run(ROLE_APPLY).check()
    out = machine.as_user("carol", "PROBE=injected tw-connect demo 2>/dev/null").check().output
    assert out == served_line("carol")
    for command in (
        "sudo -n id",
        f"sudo -n PROBE=injected {TW_GATE} demo",
        f"sudo -n {TW_KEYS} orx",
        f"sudo -n -u as-orx {TW_GATE} demo",
    ):
        result = machine.as_user("carol", command)
        assert result.returncode != 0 and "ASYS" not in result.output, result.output
    assert machine.as_user("carol", f"sudo -n {TW_GATE} 'demo x'").returncode == 2
    assert gate_usr(machine) == "ok"


def test_apply_restores_a_script_changed_by_hand(machine):
    machine.run(APPLY).check()
    make_checkout(machine)
    machine.run(ROLE_APPLY).check()
    machine.run(f"echo 'echo tampered' >> {TW_GATE}").check()
    machine.run(ROLE_APPLY).check()
    assert "tampered" not in machine.run(f"cat {TW_GATE}").check().output


DEEP_SOURCE = f"{CHECKOUT}/src/adminsys/gate/serve.py"
SITE = f"{CHECKOUT}/.pixi/envs/py/lib/python3/site-packages/dep.py"
CGS_TOOL = f"{CHECKOUT}/.pixi/envs/cgs/bin/cgitsync"
GENKEY_SOURCE = f"{CHECKOUT}/sshKeyGen/src/cli.py"


def full_checkout(machine) -> None:
    """A checkout with something deep in every folder serving runs code from."""
    make_checkout(machine)
    for path in (DEEP_SOURCE, SITE, CGS_TOOL, GENKEY_SOURCE):
        machine.run(f"mkdir -p $(dirname {path}) && echo x > {path}").check()
    machine.run(f"chmod -R go-w {CHECKOUT}").check()


@pytest.mark.parametrize(
    "harm",
    [
        f"chmod o+w {CHECKOUT}",
        f"chgrp as-devx {CHECKOUT} && chmod g+w {CHECKOUT}",
        f"chown alice {CHECKOUT}",
        "chmod o+w /opt",
        "chown alice /opt",
        "chmod o+w /",
        f"chmod o+w {CHECKOUT}/.pixi",
        f"chmod o+w {CHECKOUT}/.pixi/envs",
        f"chown alice {CHECKOUT}/src",
        f"chmod o+w {DEEP_SOURCE}",
        f"chmod +t,o+w $(dirname {DEEP_SOURCE})",  # sticky lets anyone add a file there
        f"chown alice {SITE}",
        f"chgrp as-devx {SITE} && chmod g+w {SITE}",
        f"chmod o+w $(dirname {CGS_TOOL})",
        f"chown alice {GENKEY_SOURCE}",
        f"ln -s /tmp {CHECKOUT}/src/link && chown -h alice {CHECKOUT}/src/link",
    ],
)
def test_no_rule_for_a_checkout_others_can_change(machine, harm):
    machine.run(APPLY).check()
    full_checkout(machine)
    machine.run(harm).check()
    result = machine.run(ROLE_APPLY)
    assert result.returncode == 3 and "REFUSED" in result.output, result.output
    assert "others than root can change" in result.output, result.output
    assert machine.run(f"test -e {SUDOERS} -o -e {TW_GATE}").returncode != 0


@pytest.mark.parametrize(
    "harmless",
    [
        "true",
        "chmod 1777 /opt",  # sticky: nobody renames root's checkout there
        f"chmod g+w {CHECKOUT} {DEEP_SOURCE}",  # the group is root's
        f"ln -s /tmp {CHECKOUT}/src/link",  # not followed
        f"rm -r {CHECKOUT}/.pixi/envs/cgs {CHECKOUT}/sshKeyGen",
    ],
)
def test_a_checkout_only_root_can_change_is_served(machine, harmless):
    machine.run(APPLY).check()
    full_checkout(machine)
    machine.run(harmless).check()
    machine.run(ROLE_APPLY).check()
    machine.run(f"test -e {SUDOERS}").check()


def test_a_checkout_reached_by_a_link_is_judged_where_it_is(machine):
    machine.run(APPLY).check()
    make_checkout(machine)
    machine.run(
        f"mkdir /srv/open && mv {CHECKOUT} /srv/open/c && ln -s /srv/open/c {CHECKOUT}"
    ).check()
    machine.run("chmod o+w /srv/open").check()
    result = machine.run(ROLE_APPLY)
    assert result.returncode == 3 and "change /srv/open" in result.output, result.output


def test_a_serving_gate_without_a_twin_is_not_ready_by_default(machine):
    machine.write(GATE_PATH, declaration(accounts=()))
    machine.run(APPLY).check()
    make_checkout(machine)
    out = machine.run(READINESS).check().output
    assert "twin (serve)" in out and gate_usr(machine) == "FAIL", out
    assert out.splitlines()[-1] == "ready: 0 of 1 twin(s)"
    machine.run(ROLE_APPLY).check()
    assert gate_usr(machine) == "ok"


@pytest.mark.parametrize("family", sorted(SECURE_PATHS))
@pytest.mark.parametrize(
    ("dev", "recipe", "group"),
    [("", "demo-1", "usrx"), ("--dev bob", "demo-1-dev-bob", "devx")],
)
def test_rebuild_twin_runs_the_recipe_as_the_account(machine, family, dev, recipe, group):
    machine.run(APPLY).check()
    set_secure_path(machine, family)
    machine.write(
        "/usr/local/bin/pixi",
        '#!/bin/sh\necho "$* user=$(id -un) group=$(id -gn) cwd=$PWD" > /tmp/pixi.log\n',
    )
    machine.run("chmod 755 /usr/local/bin/pixi").check()
    command = f"asys rebuild twin {ACCOUNT} {GATE_PATH} {dev} --yes"
    missing = machine.run(command)
    assert missing.returncode == 3 and f"{recipe}.cgs" in missing.output, missing.output
    home = f"/home/{ACCOUNT}"
    machine.as_user(ACCOUNT, f"mkdir -p {home}/.config").check()
    machine.as_user("bob", f"echo recipe > {home}/.config/{recipe}.cgs").check()
    machine.run(command).check()
    assert machine.run("cat /tmp/pixi.log").check().output == (
        f"run cgitsync bootstrap .config/{recipe}.cgs {recipe} user={ACCOUNT} "
        f"group={group}-{ACCOUNT} cwd={home}"
    )


def test_asys_apply_of_a_serving_declaration_installs_the_way_in(machine):
    """The whole declaration: needs [serve] (lane REG) and the gate role (lane HOST)."""
    if "serve" not in Gate.__dataclass_fields__:
        pytest.skip("needs lane REG: [serve] in the declaration")
    if importlib.util.find_spec("adminsys.roles.host_entry") is None:
        pytest.skip("needs lane HOST: the gate role that serves")
    machine.run("ssh-keygen -q -t ed25519 -N '' -C sandbox -f /tmp/id").check()
    public = machine.run("cat /tmp/id.pub").check().output
    machine.write(
        GATE_PATH,
        declaration()
        + f'[keys]\nalice = ["{public}"]\n'
        + '[serve]\ngate = "SANDBOX"\nprefix = "ht"\ntransfer = "gitlab:htas1"\n'
        + 'branch = "HT-BETA"\nfallback_branch = "main"\ntwins = ["demo"]\n',
    )
    machine.run(APPLY).check()
    assert f"{REPO}/.pixi/envs/py/bin/python" in machine.run(f"cat {TW_GATE}").check().output
    machine.run(f"visudo -cf {SUDOERS}").check()
    assert "0 to add, 0 to change" in machine.run(PLAN).check().output
    # The host's own report: every role plan-empty plans has converged, and sudo gives tw-gate.
    report = machine.run(f"asys twin-ready {GATE_PATH}").output.split("twin (serve)\n")[1]
    assert [line.split()[:3] for line in report.splitlines()[:2]] == [
        ["ORX", "ok", "plan-empty"],
        ["USRX", "ok", "gate-usr"],
    ], report
