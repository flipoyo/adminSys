# Changelog

Versions follow [Semantic Versioning](https://semver.org). The version is written in
`pixi.toml` and `lib/common.sh`.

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
