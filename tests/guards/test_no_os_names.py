"""Guard: only os/rhel.py and os/debian.py name a package manager, firewall or service."""

from guardlib import SRC, os_name_violations


def test_no_os_names_outside_family_files():
    assert os_name_violations(SRC) == []


def test_empty_and_missing_tree_pass(tmp_path):
    assert os_name_violations(tmp_path) == []
    assert os_name_violations(tmp_path / "absent") == []


def test_family_files_are_exempt(tmp_path):
    (tmp_path / "os").mkdir()
    (tmp_path / "os" / "rhel.py").write_text('CMD = ["dnf", "install"]\n')
    (tmp_path / "os" / "debian.py").write_text('CMD = ["apt-get", "install"]\nS = "ssh.service"\n')
    assert os_name_violations(tmp_path) == []


def test_seeded_violations_fail(tmp_path):
    seeds = {
        "resources/package.py": 'run(["dnf", "install", "git"])\n',
        "resources/firewall.py": 'FW = "firewall-cmd"\n',
        "resources/service.py": 'UNIT = "sshd.service"\n',
        "os/base.py": "# uses systemctl\n",
        "engine/apply.py": 'x = "apt-get"\n',
        "roles/base.py": 'cmd = "ufw allow 22"\n',
    }
    for rel, body in seeds.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    found = os_name_violations(tmp_path)
    for rel in seeds:
        assert any(f.startswith(rel + ":") for f in found), rel


def test_innocent_words_pass(tmp_path):
    (tmp_path / "ok.py").write_text(
        'class Service: ...\nname = "aptitude_score"\nx = "adapter"\nSERVICES = []\n'
    )
    assert os_name_violations(tmp_path) == []
