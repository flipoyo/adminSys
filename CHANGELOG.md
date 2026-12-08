# Changelog

Versions follow [Semantic Versioning](https://semver.org). The version is written in
`pixi.toml`, `pyproject.toml` and `lib/common.sh`.

## 0.3.0

Second wave of the Python package `adminsys` (ticket `AsPackage`): the roles. **Everything
here was tested on fake machines only.** No container engine exists on the development
workstation, so nothing ran on a container or on a real server; Debian has only run on
fakes; the root-owned `/opt/adminSys` path of `bin/sys` has never run as root.

- New roles for `asys plan` and `asys apply`: `base` (the packages of the default groups of
  `packages.ini`, pixi, the firewall with the ssh opening, time sync, the intrusion guard and
  automatic security updates), `build` (the compilers), `ssh-harden` (key-only sshd and no
  root login, under a lockout check that covers every login account, stricter than
  `sys ssh-harden`), `gate` (the groups and directories of the GATE level, plus the TWIN
  places) and `twin-host` (the TWIN places alone). `--role base` and the roles named in a
  GATE file now work.
- TWIN layout, for each `[[twin]]` of a GATE file, where `<account>` is the TWIN name:
  a Unix account; its private data in `/var/twin/<account>` (the key `area` of the file is
  now optional and means this private area; owner `<account>`, mode 0750); its public data,
  input and output, in `/data/twin/<account>`, derived and never written in the file (owner
  `<account>`, group `as-dev`, mode 2770, under `/data/twin` set to `root:as-dev` 2775); and
  an empty `/home/<account>/.ukey`, mode 0700, the only place prepared for a UniversalKey.
  Nothing is created in `/run` and nothing in a user's home. A private area at or below
  `/data/twin` is refused.
- **Not reproduced from `bin/sys`:** the system upgrade, the package index refresh, the extra
  repositories (EPEL), the intrusion-guard jail file, skipping a missing package (the role
  fails the apply on one), `ssh-harden --undo` and its confirmation question. **Parity with
  `bin/sys base` is not proven on any family**, so no `bin/sys` command is retired; `sys plan`
  and `sys apply` still only front `asys`.
- The tests guard that only the two OS family files name a package manager, a firewall or a
  service unit, and that no code reaches a key or a token. The parity test with `bin/sys base`
  is a skeleton that skips: the container harness does not yet install the package inside
  the container.
- Correction: the 0.2.0 commit carried test fixtures that held whole private-key armor lines
  (fake text, no real key), which `bin/sys check-public` refuses; the check had been run
  before those files were tracked, so it did not see them. They are rebuilt from pieces in
  0.3.0. Do not publish 0.2.0 alone.
- `README.md` and `TUTOS/Install-a-GATE.md` describe the roles and the layout, and say what
  is not verified.

## 0.2.0

The Python package `adminsys` and its command line `asys` exist (ticket `AsPackage`, first of
two waves). `bin/sys` is unchanged for every existing command.

- New command line `asys`: `asys detect` prints what `bin/sys detect` prints, `asys plan`
  shows every change a machine would need with the exact shell command of each, and
  `asys apply` runs that same list as root. `plan` changes nothing and needs no root; a
  change that would lock an account out of ssh is shown as refused, and then nothing runs.
- New resources, each able to say what it would change: packages, services, firewall
  openings, sshd settings (with the keep-a-session-open check), the pixi install, Unix
  users and groups, directories (owner, mode, ACL, group quota) and public keys in
  `authorized_keys`. The distribution-dependent part stays in two files, one for the RHEL
  family and one for Debian (untested on a live Debian), and tests enforce it.
- New levels ORX, DEV and USR (the file systems and Unix groups of each) and a GATE
  declaration read from a TOML file, for a private repository of GATEs.
- `bin/sys plan` and `bin/sys apply` run `asys`. As root they run only the copy under
  `/opt/adminSys`, and only when no other account can write its path.
- New pixi environment `py` (Python, pytest, ruff) with the tasks `asys`, `test`, `lint-py`
  and `fmt-check`; the default environment still has no Python, so `bin/sys` still runs on a
  server with only bash and git. `pyproject.toml` carries the package version, written by
  `bump-version` with the others.
- New drafts: [TUTOS/Install-a-GATE.md](TUTOS/Install-a-GATE.md) and a section of the README.
- Not yet: the roles `base`, `build`, `ssh-harden`, `gate` and `twin-host` (so `asys` cannot
  yet replace `sys base` or `sys ssh-harden`), the install under `/opt/adminSys` has not been
  tried as root, and nothing has run on a container or a real machine; the tests use fakes.
  These come with 0.3.0.
- `.config/as.cgs` and `.config/as-dev-beta.cgs` are named `.config/asys.cgs` and
  `.config/asys-dev-beta.cgs` in the comments of `pixi.toml`, `.gitignore` and the
  development install.

## 0.1.7

- New task `pixi run agentic {--help,--check}`: lists the owner commands an agent obeys
  and fails when that list and the orders in `CLAUDE.md` differ. The script is private (the
  development Operating Space) and runs in the `cgs` environment.

## 0.1.6

- `.gitignore`: key material is now `*.ukey` (sshKeyGen's UniversalKey), instead of
  `*.glyph`.
- `.config/as-dev-beta.cgs`: the planned command line is `asys`, and sshKeyGen is mounted
  read-only at `.genkey`, on `main`.

## 0.1.5

- The development Operating Space is set up: its agentic mounts are adapted to adminSys
  (checklist `as-dev`, versioning, tickets, specs), and `CLAUDE.md`/`AGENT.md` at the root
  point into them.
- New task `pixi run bump-version {major,minor,patch}`: writes the version to `pixi.toml`,
  `lib/common.sh` and the README title, all or none. It needs the development Operating
  Space (the script is private).

## 0.1.4

- New [.config/as-dev-beta.cgs](.config/as-dev-beta.cgs): the development Operating Space of
  adminSys on `HT-BETA`, with ComplexGitSync's agentic layout (as HTAS). The server install
  stays [.config/as.cgs](.config/as.cgs), on `main`. sshKeyGen is developed in its own
  Operating Space, not in this one.
- `.gitignore`: the agentic mounts of that Operating Space.

## 0.1.3

- Installation mode for a server of the HydrologicalTwin infrastructure: an Operating Space
  of adminSys made by ComplexGitSync, installed from an external VS Code (Remote-SSH).
  New tutorial [TUTOS/Config-server-Infra-DigitalTwin.md](TUTOS/Config-server-Infra-DigitalTwin.md).
- `pixi.toml`: a `cgs` environment with ComplexGitSync on its HT-BETA line (as cawaqs and
  HTAS); `pixi run cgitsync <command>` selects it, the default environment keeps no python.
- New [.config/as.cgs](.config/as.cgs): adminSys (ssh, private) with sshKeyGen nested in
  `sshKeyGen/` (https, public).
- `.gitignore`: ComplexGitSync's own state (`.cgitsync/`, `adminSys.lgr`), next to
  `sshKeyGen/`.

## 0.1.2

- adminSys is now a private repository. README bootstrap: `git` and `curl`, then pixi for
  the user, then [sshKeyGen](https://github.com/flipoyo/sshKeyGen) makes the GitHub key
  (`--deploy-key flipoyo/adminSys`, sshKeyGen 0.4.2: a read-only deploy key with its own
  `github-adminsys` alias), then `git clone` through that alias.
- New [docs/05](docs/05-git-access-from-a-server.md): account key or deploy key on a server,
  how to check which one a server uses, and the protocol to replace an account key.

## 0.1.1

- README: the order is now install the OS ([01](docs/01-os-and-partitioning.md)), create the
  accounts and access ([02](docs/02-accounts-and-access.md)), then use `bin/sys`. A fresh
  server has no `git`: install it first, clone the real URL, and `cd adminSys` before
  running `bin/sys`; what to check when `bin/sys: No such file or directory`.

## 0.1.0

First release, extracted from the administration notes and scripts of an AlmaLinux 10 server.

- `bin/sys`: one entry point (`detect`, `base`, `update`, `pixi`, `ssh-agent`, `ssh-harden`,
  `crypt-init`, `check-public`).
- Portable scripts in `common/`; every system-dependent line isolated in `os/<family>/`
  (`rhel` for AlmaLinux/Rocky/RHEL/Fedora, `debian` for Debian/Ubuntu).
- `pixi.toml` with git, git-crypt, gnupg, openssh and shellcheck.
- git-crypt for `secrets/`, plus `check-public` to scan the repository before publishing.
- `os/debian` is untested on a live system.
- Licensed under Apache License 2.0.
