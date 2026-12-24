#!/usr/bin/env bash
# Build a throwaway machine and run a shell in it. Started by sandbox_harness.py, in new user,
# mount, pid, net, uts and ipc namespaces, as
#   unshare ... bash boot.sh REPO
# The machine is the host's /usr (its files belong to an unmapped uid: unwritable), a
# synthetic /etc, and empty /home, /var, /data, /run, /tmp and /usr/local on a tmpfs. The
# parts of the repository it needs are mounted read-only. It disappears with the process.
# The root of the namespace is the calling user on the host, so a chroot is no boundary: the
# machine is entered with pivot_root, the host's tree is detached, and the capabilities that
# mount or chroot are dropped before the shell starts.
set -euo pipefail
repo="$1"
[ "$(id -u)" = 0 ] || { echo "boot.sh: needs a user namespace" >&2; exit 2; }
# Refuse to run as the real root: every line below assumes a disposable namespace.
[ "$(awk 'NR==1{print $2}' /proc/self/uid_map)" != 0 ] || { echo "boot.sh: not in a user namespace" >&2; exit 2; }

base=/mnt
mount -t tmpfs -o mode=0755 sandbox "$base"
r="$base/root"
mkdir -p "$r"
mount --bind "$r" "$r"                        # pivot_root needs a mount point
mkdir -p "$r"/{usr,etc,home,var,run,tmp,proc,dev,opt,root,srv}
chmod 1777 "$r/tmp"
mount --rbind /usr "$r/usr"
mount -t tmpfs -o mode=0755 local "$r/usr/local"
mkdir -p "$r"/usr/local/{bin,sbin,lib}
for l in bin sbin lib lib64; do [ -L "/$l" ] && ln -s "usr/$l" "$r/$l"; done
# A /dev of its own: only the harmless nodes of the host, and a private shm.
mount -t tmpfs -o mode=0755 dev "$r/dev"
for n in null zero full random urandom tty; do
  : > "$r/dev/$n"
  mount --bind "/dev/$n" "$r/dev/$n"
done
mkdir "$r/dev/shm"
mount -t tmpfs -o mode=1777 shm "$r/dev/shm"
ln -s /proc/self/fd "$r/dev/fd"
ln -s fd/0 "$r/dev/stdin"
ln -s fd/1 "$r/dev/stdout"
ln -s fd/2 "$r/dev/stderr"
mount -t proc proc "$r/proc"

e="$r/etc"
for f in ld.so.cache ld.so.conf nsswitch.conf login.defs; do cp "/etc/$f" "$e/"; done
cp -r /etc/pam.d "$e/"; mkdir -p "$e/security"; for f in /etc/security/*.conf; do [ ! -r "$f" ] || cp "$f" "$e/security/"; done
mkdir -p "$e/alternatives" "$e/sudoers.d" "$e/default" "$e/skel" "$e/ssh"
cp -a /etc/alternatives/. "$e/alternatives/"
printf 'ID=debian\nPRETTY_NAME="Debian sandbox"\n' > "$e/os-release"
printf 'root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n' > "$e/passwd"
printf 'root:x:0:\nshadow:x:42:\nnogroup:x:65534:\n' > "$e/group"
printf 'root:*:20000:0:99999:7:::\nnobody:*:20000:0:99999:7:::\n' > "$e/shadow"
printf 'root:*::\nshadow:*::\nnogroup:*::\n' > "$e/gshadow"
chmod 640 "$e/shadow" "$e/gshadow"
printf 'sandbox\n' > "$e/hostname"
printf '127.0.0.1 localhost sandbox\n' > "$e/hosts"
printf 'Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"\nroot ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n' > "$e/sudoers"
chmod 440 "$e/sudoers"

# sudo and visudo must be setuid root of this namespace: copy the host's.
cp "$(readlink -f /usr/bin/sudo)" "$r/usr/local/bin/sudo"
chmod 4755 "$r/usr/local/bin/sudo"

# sshd and the service manager are stand-ins: they log their call in /run/sandbox/calls and
# fail while /run/sandbox/<name>-refuses exists. No daemon runs in the sandbox.
mkdir -p "$r/run/sandbox" "$e/ssh/sshd_config.d"
printf 'Include /etc/ssh/sshd_config.d/*.conf\n' > "$e/ssh/sshd_config"
for n in sshd systemctl; do
  printf '#!/bin/sh\necho "%s $*" >> /run/sandbox/calls\n[ ! -e /run/sandbox/%s-refuses ]\n' \
    "$n" "$n" > "$r/usr/local/sbin/$n"
  chmod 755 "$r/usr/local/sbin/$n"
done

for d in src share bin lib common os tests .pixi/envs/py; do
  [ -d "$repo/$d" ] || continue
  mkdir -p "$r$repo/$d"
  mount --bind "$repo/$d" "$r$repo/$d"
  mount -o remount,bind,ro "$r$repo/$d"
done

cd "$r"
mkdir .old
pivot_root . .old
cd /
umount -l /.old                              # the host's tree is gone from this namespace
rmdir /.old

exec /usr/bin/env -i \
  PATH=/usr/local/sbin:/usr/local/bin:"$repo/.pixi/envs/py/bin":/usr/sbin:/usr/bin \
  HOME=/root LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 ADMINSYS_ROOT="$repo" \
  /usr/bin/setpriv --bounding-set=-sys_admin,-sys_chroot,-sys_rawio,-mknod \
  /bin/bash --noprofile --norc
