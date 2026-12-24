# adminSys v0.8.0

*Created: 2026-11-27*

What you need to administer a Linux-like server, with one rule: **what depends on the
system lives in `os/`, and nothing else is allowed to know which distribution it runs on.**
Everything else is portable.

```mermaid
flowchart LR
    U["sys &lt;command&gt;<br/>bin/sys"] --> C["common/<br/>portable scripts"]
    C -->|os_* functions| O["os/&lt;family&gt;/<br/>os.sh + packages.ini"]
    O --- R["rhel<br/>AlmaLinux, Rocky, RHEL, Fedora"]
    O --- D["debian<br/>Debian, Ubuntu"]
    P["pixi.toml<br/>git, git-crypt, gnupg, openssh"] -.-> U
    S["secrets/<br/>git-crypt"] -.-> U
```

## Deploying a GATE: four commands

A GATE is a server that hosts twins. Its declaration is one `GATE.toml`; ORX brings the host to
it with four commands. `$TW` is the twin's name (the project name), `$i` its generation; no `$i`
means the latest generation.

1. `asys users GATE.toml`: user management; the profiles, logins, groups, ACLs and answer places. ORX runs it.
2. `asys system GATE.toml`: system administration; the system roles (base, build, ssh-harden). ORX runs it.
3. `asys rebuild host --ref REF`, and `asys rebuild twin ACCOUNT GATE.toml`: environment rebuild; the host checkout at `REF`, or the environment of one twin. ORX runs it.
4. `asys twin-ready GATE.toml [ACCOUNT]`: twin readiness; a read-only check of the declared twins. ORX runs it.

Run each command on the host, as root, with the root-owned install: `sudo
/opt/adminSys/.pixi/envs/py/bin/asys <command>`, written `asys <command>` in this page. `bin/sys
plan` and `bin/sys apply` are the same as `asys plan` and `asys apply`; `bin/sys` does not forward
the four verbs.

| Who | Runs | Gets |
|---|---|---|
| ORX | the four commands above, on the host, as root | the host, its profiles and its twins, as declared |
| DEVX | `ssh GATE tw-connect NAME`, sent by `htbs`, on a serving GATE | the twin in `/home/NAME-i` (read-only), and `/data/NAME-i` for results and `.local` |
| USRX | the same | the twin in `/home/NAME-i` (read-only), never `/data` |

The declaration and the first install are in [TUTOS/Install-a-GATE.md](TUTOS/Install-a-GATE.md);
the profiles in [TUTOS/Groups-logins-ACL.md](TUTOS/Groups-logins-ACL.md), and serving
`tw-connect` (registration, keys, known limits) in [TUTOS/Serve-a-twin.md](TUTOS/Serve-a-twin.md).

## 1. Install the system

Before any script: a machine with a sensible OS and disk layout.
Read [docs/01-os-and-partitioning.md](docs/01-os-and-partitioning.md) (choose the
distribution, partition the disks, avoid the provider installer's pitfalls), then install.

## 2. Create the accounts and the access

Still before any script: **who may log in, and how.** Read
[docs/02-accounts-and-access.md](docs/02-accounts-and-access.md). In short:

1. Log in once with the account the provider gave you.
2. Create your own admin account (member of `wheel` on rhel, `sudo` on debian) and give it an
   ssh key.
3. Create one account per person, each with their own key.
4. Only then, protect the access (`bin/sys ssh-harden`, step 3.4 below).

From here on, work as **your admin account, not root**, and run the commands below on the
server (`ssh you@<server-ip>`).

## 3. Use adminSys on the server

adminSys is a **private** repository: the server needs an ssh key that GitHub accepts before
it can clone it. The bootstrap is git-native: `git`, then `pixi`, then
[sshKeyGen](https://github.com/flipoyo/sshKeyGen) (public) makes that key, then adminSys.

```bash
# 3.1  git and curl (fresh servers do not have them). sudo is needed for this step only.
sudo dnf install -y git curl         # rhel: AlmaLinux, Rocky, RHEL, Fedora
sudo apt install -y git curl         # debian: Debian, Ubuntu   (run apt update first if it fails)

# 3.2  pixi, for your user (no sudo), then reload the shell so `pixi` is found
curl -fsSL https://pixi.sh/install.sh | bash
source ~/.bashrc
pixi --version

# 3.3  a read-only deploy key for adminSys, made by sshKeyGen (0.4.2 or later)
git clone https://github.com/flipoyo/sshKeyGen.git ~/sshKeyGen
cd ~/sshKeyGen
pixi run genkey --email you@example.org --git-provider github --deploy-key flipoyo/adminSys --host <server-name>
```

genkey writes the key and a `Host github-adminsys` alias in `~/.ssh/config`, then prints the
public key and the page where it goes: adminSys → Settings → Deploy keys, **read-only**.
Never in your account keys: a key stored on a server must open this one repository, not all
of yours ([05](docs/05-git-access-from-a-server.md) explains why, and how to fix a server
that already has an account key). Then check: `ssh -T git@github-adminsys` must greet
`flipoyo/adminSys`.

```bash
# 3.4  get adminSys over ssh, and ENTER the directory: all commands below run from inside it
git clone git@github-adminsys:flipoyo/adminSys.git ~/adminSys   # the alias, not github.com
cd ~/adminSys

# 3.5  check what the machine is
bin/sys detect                       # which os/ layer applies to this machine
```

`bin/sys detect` must print a `family` line (`rhel` or `debian`). If it says
`No such file or directory`, you are not inside `adminSys/`: the `clone` failed (read its
error: `Permission denied (publickey)` means the deploy key is not registered, or the URL
uses `github.com` instead of the alias) or the
`cd` did not run. Run `pwd` and `ls bin/`.

```bash
# 3.6  set the machine up (run in this order)
sudo bin/sys base                    # base tooling, firewall, fail2ban, automatic security updates
sudo bin/sys base --with build       # optional, only for a project built outside pixi (a twin builds in its own pixi environment): + gcc, gfortran, flex, bison, make
sudo bin/sys update --all            # the equivalent of apt update && apt upgrade, on any family
bin/sys ssh-agent                    # one ssh-agent per user (passphrase asked once)
sudo bin/sys ssh-harden              # key-only SSH, no root login: ONLY once every user has a key
bin/sys crypt-init                   # git-crypt for secrets/ (optional)
```

**To run, not ran:** `--with build` (and the role `build` on MOLO1, see [Install a GATE](TUTOS/Install-a-GATE.md)) has not been run on a host for this purpose; the owner runs it.

`ssh-harden` locks out anyone without a key: keep your session open and test a second login
before closing it ([02, section 5](docs/02-accounts-and-access.md)).

`bin/sys` is plain bash: it needs nothing but `git` to fetch it. pixi from 3.2 is in your
home only; `sudo bin/sys pixi` installs it in `/usr/local/bin` for every user. In
`~/adminSys`, `pixi install` gives you the same admin shell everywhere (git, git-crypt, gnupg, openssh, shellcheck) and `pixi run sys <command>`
does the same as `bin/sys <command>`. Commands that change the machine (`base`, `update`,
`ssh-harden`) need root: run them as `sudo bin/sys ...`.

### A server of the HydrologicalTwin infrastructure

Such a server is not installed from a plain `~/adminSys` clone but from an **Operating
Space** that ComplexGitSync builds from [.config/asys.cgs](.config/asys.cgs) (adminSys with
sshKeyGen nested), worked on from an external VS Code. Follow
[TUTOS/Config-server-Infra-DigitalTwin.md](TUTOS/Config-server-Infra-DigitalTwin.md).

### Getting ready for host installation

`asys apply` runs as root, so a host gets its own copy of adminSys in **`/opt/adminSys`**, owned
by root and writable by root only. It needs no key and no private repository: the public
repository over https, and pixi as one root-owned file. Run these on the host, as a login with
sudo (on MOLO1, the ORX login):

```bash
# 1. pixi for root: one file, pinned to the version the developer install uses
sudo curl -fsSL -o /usr/local/bin/pixi \
  https://github.com/prefix-dev/pixi/releases/download/v0.65.0/pixi-x86_64-unknown-linux-musl
sudo chmod 755 /usr/local/bin/pixi
pixi --version                                    # pixi 0.65.0

# 2. adminSys, public, over https, on the branch to run (HT-BETA until it is merged into main)
sudo git clone --branch HT-BETA https://github.com/flipoyo/adminSys.git /opt/adminSys
sudo git -C /opt/adminSys log -1 --format=%h      # the commit you meant to run

# 3. the Python environment of asys, then root-only rights on the whole tree
cd /opt/adminSys
sudo pixi install -e py                           # builds .pixi/envs/py/bin/asys
sudo chown -R root:root /opt/adminSys
sudo chmod -R go-w /opt/adminSys

# 4. check: bin/sys refuses a path that is not root-owned or is writable by group or others
sudo bin/sys detect
```

The declaration of the host (`secrets/hosts/<NAME>.toml`) stays in the secrets repository on
the admin's own machine. Copy it to the host for the run (`scp`), and remove the copy after.
To move `/opt/adminSys` to a newer commit: `sudo git -C /opt/adminSys pull`, then steps 3 and 4
again.

### asys, the declared install of a GATE

`asys` is the command line of the `adminsys` Python package. It compares the machine with a
declaration and shows the shell command of every change before running it. `bin/sys plan
GATE.toml` and `sudo bin/sys apply GATE.toml` are the front of its `plan` and `apply`, and stay the
bash bootstrap. The four commands at the top of this page are its daily use; `asys --help` lists
them. The declaration
keys, the profiles, the three data places of a twin, the status of each role and what has not
run are in [TUTOS/Install-a-GATE.md](TUTOS/Install-a-GATE.md), who may do what in
[TUTOS/Groups-logins-ACL.md](TUTOS/Groups-logins-ACL.md), and the hardening of the host in
[TUTOS/Host-security-levels.md](TUTOS/Host-security-levels.md).

## 4. What is portable and what is not

See [CLASSIFICATION.md](CLASSIFICATION.md). In short:

| Portable (`lib/`, `common/`, `docs/`) | System-dependent (`os/<family>/`) |
|---|---|
| the list of tool *groups*, the install flow | package names (`gcc-gfortran` vs `gfortran`), the package manager |
| pixi, ssh-agent, sshd hardening, git-crypt | firewall (`firewalld` vs `ufw`), SELinux vs AppArmor |
| accounts, `authorized_keys`, ACLs, partitioning rules | sudo group (`wheel` vs `sudo`), ssh service name (`sshd` vs `ssh`) |

Adding a family (SUSE, Arch…) means writing one `os/<family>/os.sh` and one
`packages.ini`; no other file changes.

## 5. Documentation

| File | Content |
|---|---|
| [docs/01-os-and-partitioning.md](docs/01-os-and-partitioning.md) | choosing a distribution, partition layout, provider installer pitfalls |
| [docs/02-accounts-and-access.md](docs/02-accounts-and-access.md) | first level of the install: declare admins and users, keys, sudo, groups and ACLs, quotas, departures, audit, locked-out recovery |
| [docs/03-ssh-authorized-keys.md](docs/03-ssh-authorized-keys.md) | declaring a public key for a user |
| [docs/04-secrets-git-crypt.md](docs/04-secrets-git-crypt.md) | the secrets repository: host inventory, `asys hosts`, git-crypt |
| [docs/05-git-access-from-a-server.md](docs/05-git-access-from-a-server.md) | how a server reads a private repository (deploy key), and moving a server key out of your account |
| [TUTOS/Config-server-Infra-DigitalTwin.md](TUTOS/Config-server-Infra-DigitalTwin.md) | installing a HydrologicalTwin server: Operating Space from `.config/asys.cgs`, external VS Code |
| [TUTOS/Install-a-GATE.md](TUTOS/Install-a-GATE.md) | declaring a GATE in a TOML file and planning and applying it with `asys` |
| [TUTOS/Groups-logins-ACL.md](TUTOS/Groups-logins-ACL.md) | the profiles `as-orx`, `as-devx`, `as-usrx`, logins, groups, ACLs and `tw-connect` |
| [TUTOS/Serve-a-twin.md](TUTOS/Serve-a-twin.md) | a GATE that answers `tw-connect NAME`: keys, registration, daily care |
| [TUTOS/Host-security-levels.md](TUTOS/Host-security-levels.md) | the security levels of a host, and the hardening that is proposed, not applied |

## 6. Status

| Layer | State |
|---|---|
| `os/rhel` | written for AlmaLinux 10, from a real server install |
| `os/debian` | **untested**: same interface, written as the counterpart |
| `pixi.toml` | `pixi.lock` committed |
| `asys` profile model (`as-orx`, `as-devx`, `as-usrx`) | has run by hand on MOLO1 since 2026-12-21, **not through `asys`** |
| `tw-connect NAME` on a serving GATE | tested on fakes and in a sandbox; has **not run** on a host |
| `htbs` with a serving GATE | **does not work end to end yet**: a USRX bootstrap fails on the `.local` it cannot read, and cgitsync refuses the provider name `MOLO1` |
| AlmaLinux, RHEL (`asys`) | nothing has run |

## Authorship

- AUTH: Nicolas Flipo

## LLM assistance

Parts of this project were written with the help of large language models, used as a paid
service under the author's direction. They are acknowledged here rather than credited as
co-authors on commits, merges or pull requests.

Main assistance:
- **Claude** (Anthropic)

Responsibility for everything in this repository rests under the license terms.

## License

Distributed under the [Apache License 2.0](LICENSE): free to use, modify and redistribute,
provided as is, without warranty or liability.
