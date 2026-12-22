"""Static scanners for the AsPackage guard tests (standard library only).

Two rules, both applied to the files of src/adminsys/ and tolerant of an empty or
partial tree:

* only os/rhel.py and os/debian.py may name a package manager, a firewall or a
  service unit (AdditionalSpecs.md section 3);
* no code may import, name or open a private key, a UniversalKey (*.ukey) or a
  token (AdditionalSpecs.md section 5).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src" / "adminsys"

# Files allowed to know which distribution runs (posix path relative to the package).
OS_FAMILY_FILES = frozenset({"os/rhel.py", "os/debian.py"})

# Package managers, firewalls, service managers and unit names.
OS_NAMES = (
    "dnf",
    "yum",
    "rpm",
    "apt",
    "apt-get",
    "apt-cache",
    "apt-key",
    "dpkg",
    "zypper",
    "pacman",
    "apk",
    "firewall-cmd",
    "firewalld",
    "ufw",
    "iptables",
    "nftables",
    "systemctl",
    "journalctl",
    "chkconfig",
    "update-rc.d",
    "rc-service",
)
OS_NAME_RE = re.compile(
    r"(?<![\w.-])(?:" + "|".join(re.escape(n) for n in OS_NAMES) + r")(?![\w-])"
    r"|(?<![\w-])[\w@-]+\.(?:service|socket|target|timer)\b",
    re.IGNORECASE,
)

# The module path of resources/service.py is not a unit name (`x.service`).
SERVICE_MODULE_RE = re.compile(r"(?<![\w-])(?:adminsys\.)?resources\.service(?![\w-])")

# The one string constant allowed to say ".ukey": the name of an empty 0700 directory
# in the home of a TWIN account, never opened or read.
UKEY_DIR_FILE = "roles/twin_host.py"
UKEY_DIR_NAME = ".ukey"
# AdditionalSpecs 8.16.8: the exact string ".gnupg" too, in the same file only (HOME_ACL_EXCLUDE).
GNUPG_DIR_NAME = ".gnupg"

# Imports that lead to private material or to the tools that own it.
SECRET_IMPORT_RE = re.compile(
    r"sshkeygen|atcgs|universalkey|ukey|gitidentit|private_?key|privkey|token|keyring|"
    r"paramiko|gnupg|cryptography|nacl",
    re.IGNORECASE,
)
# String constants that denote a private key, a UniversalKey or a token.
SECRET_STR_RE = re.compile(
    r"\.ukey\b|\bid_(?:rsa|ed25519|ecdsa|dsa)(?!\.pub)|\.pem\b|private[_ -]?key|"
    r"BEGIN [A-Z ]*PRIVATE KEY|token|\.gnupg|\.git-credentials|\.netrc",
    re.IGNORECASE,
)
# Refusal markers: allowed only in the two files that refuse such material, where they
# are compared against, never read from a file.
MARKER_RE = re.compile(r"PRIVATE KEY|-----BEGIN|PUTTY-USER-KEY-FILE")
# In those two files a refusal message may also say "private key" or "UniversalKey".
MESSAGE_RE = re.compile(r"private[_ -]?key|universal[_ -]?key", re.IGNORECASE)
# A whole key block is material, never a marker.
KEY_BLOCK_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END", re.DOTALL)
MARKER_FILES = frozenset({"resources/omniscience.py", "resources/authorized_key.py"})

# Identifiers that denote the same.
SECRET_NAME_RE = re.compile(r"ukey|universal_?key|private_?key|privkey|token", re.IGNORECASE)


def py_files(root: Path = SRC) -> list[Path]:
    """Every .py file under root; an absent root is an empty tree."""
    if not root.is_dir():
        return []
    return sorted(p for p in root.rglob("*.py") if "__pycache__" not in p.parts)


def os_name_violations(root: Path = SRC) -> list[str]:
    """`file:line: name` for each OS-specific name outside the two family files."""
    found = []
    for path in py_files(root):
        rel = path.relative_to(root).as_posix()
        if rel in OS_FAMILY_FILES:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for n, line in enumerate(text.splitlines(), 1):
            m = OS_NAME_RE.search(SERVICE_MODULE_RE.sub("", line))
            if m:
                found.append(f"{rel}:{n}: {m.group(0)}")
    return found


def _identifier(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.arg):
        return node.arg
    if isinstance(node, ast.Attribute):
        return node.attr
    return getattr(node, "name", "")


def _docstrings(tree: ast.AST) -> set[int]:
    """The ids of the string Constant nodes that are module, class or function docstrings."""
    ids = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                ids.add(id(body[0].value))
    return ids


def secret_violations(root: Path = SRC) -> list[str]:
    """`file:line: reason` for each import, name or string reaching private material."""
    found = []
    for path in py_files(root):
        rel = path.relative_to(root).as_posix()
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError as exc:
            found.append(f"{rel}:{exc.lineno}: unparsable ({exc.msg})")
            continue
        docs = _docstrings(tree)
        for node in ast.walk(tree):
            line = getattr(node, "lineno", 0)
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""] + [a.name for a in node.names]
            else:
                names = []
            for name in names:
                if SECRET_IMPORT_RE.search(name):
                    found.append(f"{rel}:{line}: import {name}")
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                value = node.value
                if id(node) in docs:
                    continue
                if rel == UKEY_DIR_FILE and value in (UKEY_DIR_NAME, GNUPG_DIR_NAME):
                    continue
                if rel in MARKER_FILES:
                    if KEY_BLOCK_RE.search(value):
                        found.append(f"{rel}:{line}: key block")
                    value = MESSAGE_RE.sub("", MARKER_RE.sub("", value))
                if SECRET_STR_RE.search(value):
                    found.append(f"{rel}:{line}: string {node.value[:40]!r}")
            elif isinstance(
                node,
                (
                    ast.Name,
                    ast.arg,
                    ast.Attribute,
                    ast.FunctionDef,
                    ast.AsyncFunctionDef,
                    ast.ClassDef,
                ),
            ):
                ident = _identifier(node)
                if SECRET_NAME_RE.search(ident):
                    found.append(f"{rel}:{line}: name {ident}")
    return found
