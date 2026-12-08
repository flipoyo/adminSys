"""PixiInstall: the pixi binary installed once for all users (was common/pixi-install.sh)."""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from typing import ClassVar

from adminsys.core.change import Change
from adminsys.core.resource import Resource, ResourceState
from adminsys.core.types import HostProtocol

PROFILE = "/etc/profile.d/pixi.sh"
RELEASE_URL = "https://github.com/prefix-dev/pixi/releases/latest/download"


@dataclass(frozen=True)
class PixiInstall(Resource):
    """The static pixi binary in `prefix`, plus its profile.d snippet."""

    prefix: str = "/usr/local/bin"
    kind: ClassVar[str] = "pixi"

    @property
    def binary(self) -> str:
        return self.prefix.rstrip("/") + "/pixi"

    def describe(self) -> str:
        return f"pixi {self.prefix}"

    def check(self, host: HostProtocol) -> ResourceState:
        binary = shlex.quote(self.binary)
        has_binary = host.runner.query(f"test -x {binary}").ok()
        has_profile = host.fs.exists(PROFILE)
        current: dict[str, str] = {}
        if has_binary:
            res = host.runner.query(f"{binary} --version")
            if res.ok():
                current["version"] = res.stdout.strip()
        return ResourceState(present=has_binary and has_profile, current=current)

    def plan(self, host: HostProtocol) -> list[Change]:
        label = self.describe()
        state = self.check(host)
        if state.present:
            return [Change("=", label, "", state.current.get("version", ""))]
        return [Change("+", label, self._install_command(), f"{self.binary} and {PROFILE}")]

    def _install_command(self) -> str:
        binary = shlex.quote(self.binary)
        prefix = shlex.quote(self.prefix)
        profile_lines = (
            "# pixi: tools installed with `pixi global` land in ~/.pixi/bin",
            'export PATH="$HOME/.pixi/bin:$PATH"',
            'if [ -n "${BASH_VERSION:-}" ] && command -v pixi >/dev/null 2>&1; then',
            '  eval "$(pixi completion --shell bash)"',
            "fi",
        )
        printf_args = " ".join(shlex.quote(line) for line in profile_lines)
        parts = [
            "set -euo pipefail",
            "command -v curl >/dev/null || { echo 'curl is needed' >&2; exit 1; }",
            (
                'case "$(uname -m)" in x86_64) ARCH=x86_64 ;; aarch64|arm64) ARCH=aarch64 ;; '
                '*) echo "unsupported CPU: $(uname -m)" >&2; exit 1 ;; esac'
            ),
            'NAME="pixi-${ARCH}-unknown-linux-musl.tar.gz"',
            f'URL="{RELEASE_URL}/${{NAME}}"',
            'TMP="$(mktemp -d)"',
            "trap 'rm -rf \"$TMP\"' EXIT",
            'curl -fsSL "$URL" -o "$TMP/$NAME"',
            (
                'if curl -fsSL "${URL}.sha256" -o "$TMP/$NAME.sha256" 2>/dev/null; then '
                'expected="$(awk \'{print $1}\' "$TMP/$NAME.sha256")"; '
                'actual="$(sha256sum "$TMP/$NAME" | awk \'{print $1}\')"; '
                '[ "$expected" = "$actual" ] || { echo "checksum mismatch" >&2; exit 1; }; '
                "else echo 'no .sha256 published: binary not verified' >&2; fi"
            ),
            'tar -xzf "$TMP/$NAME" -C "$TMP"',
            f"install -d {prefix}",
            f'install -m 0755 "$TMP/pixi" {binary}',
            "install -d /etc/profile.d",
            f"printf '%s\\n' {printf_args} > {PROFILE}",
        ]
        return " ; ".join(parts)
