from __future__ import annotations

import base64
import struct
from pathlib import Path

import pytest

from adminsys.core.errors import SafetyRefusal
from adminsys.resources.omniscience import PublicKey, parse_public_key, read_public_keys


def fake_key(ktype: str = "ssh-ed25519", seed: str = "A") -> str:
    """An obviously fake but well-formed public key line body (no real key)."""
    name = ktype.encode()
    raw = struct.pack(">I", len(name)) + name + seed.encode() * 16
    return f"{ktype} {base64.b64encode(raw).decode()}"


def test_reads_pub_files_only(tmp_path: Path) -> None:
    (tmp_path / "alice").mkdir()
    (tmp_path / "alice" / "id.pub").write_text(fake_key() + " alice@test\n")
    (tmp_path / "alice" / "id").write_text("not read, not a pub file\n")
    (tmp_path / "bob.pub").write_text("# c\n\n" + fake_key("ssh-rsa", "B") + "\n")
    keys = read_public_keys(tmp_path)
    assert keys == [
        PublicKey("alice", fake_key(), "alice@test"),
        PublicKey("bob", fake_key("ssh-rsa", "B"), ""),
    ]


def test_filter_by_identity(tmp_path: Path) -> None:
    (tmp_path / "alice").mkdir()
    (tmp_path / "alice" / "a.pub").write_text(fake_key() + "\n")
    (tmp_path / "bob.pub").write_text(fake_key(seed="B") + "\n")
    assert [k.identity for k in read_public_keys(tmp_path, "bob")] == ["bob"]
    assert read_public_keys(tmp_path, "nobody") == []


def test_missing_dir_and_hidden_and_symlink(tmp_path: Path) -> None:
    assert read_public_keys(tmp_path / "absent") == []
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "x.pub").write_text(fake_key() + "\n")
    real = tmp_path / "real.txt"
    real.write_text(fake_key() + "\n")
    (tmp_path / "link.pub").symlink_to(real)
    assert read_public_keys(tmp_path) == []


def test_private_material_in_pub_is_refused(tmp_path: Path) -> None:
    (tmp_path / "x.pub").write_text("-----BEGIN " + "OPENSSH PRIVATE KEY-----\nzzz\n")
    with pytest.raises(SafetyRefusal):
        read_public_keys(tmp_path)


def test_garbage_lines_ignored(tmp_path: Path) -> None:
    (tmp_path / "x.pub").write_text("hello world\nssh-ed25519 !!!\n" + fake_key() + "\n")
    assert len(read_public_keys(tmp_path)) == 1


def test_parse_rejects_type_mismatch() -> None:
    body = fake_key("ssh-rsa").split()[1]
    with pytest.raises(ValueError):
        parse_public_key(f"ssh-ed25519 {body}")
