"""Public keys published in an .omniscience ledger (lane L3c).

Reads ``*.pub`` files only and keeps only public-key lines. A private key, a UniversalKey or a
token is never opened on purpose: a ``.pub`` file that holds private material is refused.
"""

from __future__ import annotations

import base64
import binascii
import struct
from dataclasses import dataclass
from pathlib import Path

from adminsys.core.errors import SafetyRefusal

KEY_TYPES = (
    "ssh-ed25519",
    "ssh-rsa",
    "ssh-dss",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
)
MAX_PUB_BYTES = 16 * 1024


@dataclass(frozen=True)
class PublicKey:
    identity: str
    key: str  # "<type> <base64>", the comment is kept apart
    comment: str = ""


def looks_private(text: str) -> bool:
    """True when text carries private-key material (PEM/OpenSSH armor, PuTTY)."""
    upper = text.upper()
    return "PRIVATE KEY" in upper or "-----BEGIN" in upper or "PUTTY-USER-KEY-FILE" in upper


def parse_public_key(line: str) -> tuple[str, str, str]:
    """Return (type, base64 blob, comment) of one public-key line; ValueError if it is not one."""
    if "\n" in line or "\r" in line:
        raise ValueError("a public key is one line")
    parts = line.strip().split(None, 2)
    if len(parts) < 2 or parts[0] not in KEY_TYPES:
        raise ValueError("not a public key line")
    ktype, blob = parts[0], parts[1]
    try:
        raw = base64.b64decode(blob, validate=True)
        (n,) = struct.unpack(">I", raw[:4])
        inner = raw[4 : 4 + n].decode("ascii")
    except (binascii.Error, struct.error, UnicodeDecodeError, ValueError) as exc:
        raise ValueError("malformed public key blob") from exc
    if inner != ktype:
        raise ValueError("key type does not match its blob")
    return ktype, blob, parts[2] if len(parts) > 2 else ""


def _identity_of(root: Path, path: Path) -> str:
    rel = path.relative_to(root)
    return rel.parts[0] if len(rel.parts) > 1 else path.stem


def read_public_keys(omniscience_dir: Path, identity: str | None = None) -> list[PublicKey]:
    """Public keys of the published ``*.pub`` files under omniscience_dir.

    The identity is the first folder under omniscience_dir, or the file stem for a file placed
    directly in it. Hidden folders (.git), symlinks and oversized files are skipped. Lines that
    are not public keys are ignored; a file holding private-key material raises SafetyRefusal.

    ASSUMPTION, to verify against atCGS and sshKeyGen (a mismatch becomes a dependency
    ticket): the published identities are ``*.pub`` files in the .omniscience tree, and the
    identity is the first folder under the root, or the file stem for a file directly in it.
    """
    root = Path(omniscience_dir)
    found: list[PublicKey] = []
    if not root.is_dir():
        return found
    for path in sorted(root.rglob("*.pub")):
        rel = path.relative_to(root)
        if any(p.startswith(".") for p in rel.parts[:-1]) or path.is_symlink():
            continue
        if not path.is_file() or path.stat().st_size > MAX_PUB_BYTES:
            continue
        who = _identity_of(root, path)
        if identity is not None and who != identity:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if looks_private(text):
            raise SafetyRefusal(f"{rel} holds private key material; refused")
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                ktype, blob, comment = parse_public_key(line)
            except ValueError:
                continue
            found.append(PublicKey(identity=who, key=f"{ktype} {blob}", comment=comment))
    return found
