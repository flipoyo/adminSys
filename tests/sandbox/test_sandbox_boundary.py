"""The sandbox must not reach the host: its root is the calling user out there."""

from __future__ import annotations

import os
import tempfile
import uuid
from pathlib import Path

from sandbox_harness import REPO

ESCAPE = """
import os
os.makedirs("/tmp/x", exist_ok=True)
os.chroot("/tmp/x")
for _ in range(64):
    os.chdir("..")
os.chroot(".")
"""


def test_a_host_file_is_nowhere_to_be_found(machine):
    name = f"adminsys-marker-{uuid.uuid4().hex}"
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / name).write_text("host")
        assert machine.run(f"find / -name {name} -not -path '/proc/*' 2>/dev/null").output == ""


def test_the_old_root_is_detached(machine):
    mounts = machine.run("cat /proc/self/mountinfo").check().output
    assert "/.old" not in mounts and " /mnt" not in mounts, mounts


def test_neither_chroot_nor_mount_is_possible(machine):
    machine.write("/tmp/escape.py", ESCAPE)
    result = machine.run("python /tmp/escape.py")
    assert result.returncode != 0 and "Operation not permitted" in result.output, result.output
    assert machine.run("mount -t tmpfs t /srv").returncode != 0
    assert machine.run(f"mount -o remount,bind,rw {REPO}/src").returncode != 0
    assert machine.run(f"touch {REPO}/src/escaped").returncode != 0


def test_dev_shm_is_private(machine):
    name = f"/dev/shm/adminsys-{uuid.uuid4().hex}"
    machine.run(f"touch {name}").check()
    assert not os.path.exists(name)
