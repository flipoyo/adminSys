"""Guard: no import or file access towards a private key, a UniversalKey or a token."""

import pytest
from guardlib import SRC, secret_violations

# Built at runtime so no source line holds a literal private-key armor line.
_ARMOR_OPEN = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"


def test_no_secret_access_in_package():
    assert secret_violations(SRC) == []


def test_empty_and_missing_tree_pass(tmp_path):
    assert secret_violations(tmp_path) == []
    assert secret_violations(tmp_path / "absent") == []


@pytest.mark.parametrize(
    "body",
    [
        "import sshkeygen\n",
        "from atcgs import gate\n",
        "from sshkeygen.universalkey import load\n",
        "import paramiko\n",
        'open("/root/.ssh/id_ed25519")\n',
        'p = "~/.ssh/id_rsa"\n',
        'k = Path("alice.ukey").read_bytes()\n',
        f'key = "{_ARMOR_OPEN}"\n',
        'tok = os.environ["GITHUB_TOKEN"]\n',
        "def read_private_key(): ...\n",
        "x = universal_key\n",
        "y = cfg.ukey\n",
    ],
)
def test_seeded_violation_fails(tmp_path, body):
    (tmp_path / "bad.py").write_text(body)
    assert secret_violations(tmp_path) != []


def test_public_keys_pass(tmp_path):
    (tmp_path / "ok.py").write_text(
        'import json\nfrom pathlib import Path\nP = Path("~/.ssh/id_ed25519.pub")\n'
        'A = "authorized_keys"\n'
    )
    assert secret_violations(tmp_path) == []


def test_unparsable_file_is_reported(tmp_path):
    (tmp_path / "broken.py").write_text("def (:\n")
    assert secret_violations(tmp_path) != []


def test_docstrings_are_skipped_but_comments_and_strings_are_not(tmp_path):
    (tmp_path / "ok.py").write_text(
        '"""Never reads a private key."""\n\n\nclass A:\n    """A private key is refused."""\n\n'
        '    def f(self):\n        """Refuses a private key."""\n'
    )
    assert secret_violations(tmp_path) == []
    (tmp_path / "bad.py").write_text('def f():\n    """doc"""\n    return "private key"\n')
    assert secret_violations(tmp_path) != []


MARKER_BODY = (
    'MARKERS = ("PRIVATE KEY", "-----BEGIN", "PUTTY-USER-KEY-FILE")\n'
    "def refuse(text):\n    return any(m in text for m in MARKERS)\n"
)


@pytest.mark.parametrize("rel", ["resources/omniscience.py", "resources/authorized_key.py"])
def test_markers_pass_in_the_two_refusing_files(tmp_path, rel):
    p = tmp_path / rel
    p.parent.mkdir(parents=True)
    p.write_text(MARKER_BODY)
    assert secret_violations(tmp_path) == []


@pytest.mark.parametrize("rel", ["resources/account.py", "roles/base.py", "bad.py"])
def test_markers_fail_elsewhere(tmp_path, rel):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(MARKER_BODY)
    assert secret_violations(tmp_path) != []


def test_other_secrets_still_fail_in_the_refusing_files(tmp_path):
    p = tmp_path / "resources" / "omniscience.py"
    p.parent.mkdir(parents=True)
    p.write_text('open("/root/.ssh/id_ed25519")\n')
    assert secret_violations(tmp_path) != []


MESSAGE_BODY = (
    'MSG1 = "a private key is refused"\nMSG2 = "private-key material"\n'
    'MSG3 = "a UniversalKey is refused"\n'
)


@pytest.mark.parametrize("rel", ["resources/omniscience.py", "resources/authorized_key.py"])
def test_refusal_messages_pass_in_the_two_refusing_files(tmp_path, rel):
    p = tmp_path / rel
    p.parent.mkdir(parents=True)
    p.write_text(MESSAGE_BODY)
    assert secret_violations(tmp_path) == []


@pytest.mark.parametrize("rel", ["resources/account.py", "bad.py"])
def test_refusal_messages_fail_elsewhere(tmp_path, rel):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(MESSAGE_BODY)
    assert secret_violations(tmp_path) != []


@pytest.mark.parametrize("rel", ["resources/omniscience.py", "resources/authorized_key.py"])
@pytest.mark.parametrize(
    "body",
    [
        'open("/root/.ssh/id_ed25519")\n',
        f'K = "{_ARMOR_OPEN}\\nabc\\n-----END OPENSSH PRIVATE KEY-----"\n',
        "import sshkeygen\n",
        "from atcgs import gate\n",
        "tokens = []\n",
    ],
)
def test_real_secrets_still_fail_in_the_refusing_files(tmp_path, rel, body):
    p = tmp_path / rel
    p.parent.mkdir(parents=True)
    p.write_text(body)
    assert secret_violations(tmp_path) != []


def test_ukey_directory_name_passes_in_twin_host_only(tmp_path):
    p = tmp_path / "roles" / "twin_host.py"
    p.parent.mkdir(parents=True)
    p.write_text('HIDDEN_DIR = ".ukey"\n')
    assert secret_violations(tmp_path) == []


@pytest.mark.parametrize("rel", ["roles/gate.py", "resources/account.py", "bad.py"])
def test_ukey_directory_name_fails_elsewhere(tmp_path, rel):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text('HIDDEN_DIR = ".ukey"\n')
    assert secret_violations(tmp_path) != []


@pytest.mark.parametrize(
    "body",
    [
        'K = "alice.ukey"\n',
        'K = "/home/x/.ukey/key"\n',
        'K = "/home/x/.ukey"\n',
        'K = ".ukey "\n',
        'K = ".ukey.bak"\n',
        'K = f"/home/{u}/.ukey"\n',
        'D = ".ukey"\nK = "alice.ukey"\n',
        'D = ".ukey"\nopen(D)\nuk = 1\nukey = 2\n',
    ],
)
def test_other_ukey_strings_fail_in_twin_host(tmp_path, body):
    p = tmp_path / "roles" / "twin_host.py"
    p.parent.mkdir(parents=True)
    p.write_text(body)
    assert secret_violations(tmp_path) != []
