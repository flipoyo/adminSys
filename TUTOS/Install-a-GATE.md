# Install a GATE

*Created: 2026-12-08*

> **Status of this page.** Checked against the code of adminSys 0.3.0 (the commands, the
> keys of the GATE TOML, the five roles, the exit codes, the install steps). **Everything
> here is tested on fake machines only.** No container engine exists on the development
> workstation, so nothing has run on a container or on a real machine; the root-owned
> `/opt/adminSys` path of `bin/sys` has never run as root; Debian has only run on fakes.
> The places marked **Not yet verified** are the ones to check on the first GATE.

## Abstract — read this first

**What this document is.** How to install a **GATE**: a server of the DigitalTwin
infrastructure that hosts TWINs (Operating Spaces with an atCGS gate), from its declaration in
a TOML file to a machine that matches it.

**Why it exists.** The shell commands of `bin/sys` act but say nothing of the state they
reach. `asys` compares the machine with a declaration, shows the shell command of every
change, and applies it; run twice, the second run changes nothing.

**What you will find.** The shape of a GATE, its declaration, the plan and apply steps, where
adminSys lives on the GATE, and who installs a TWIN.

**Who it is for.** The admin of a new GATE, who has read the
[README](../README.md) and the [server install](Config-server-Infra-DigitalTwin.md).

**What you need to do with it.** Follow the steps in order, once per GATE.

```mermaid
graph LR
    A["Config-server-Infra-DigitalTwin<br/>the server and adminSys"] --> B["Install-a-GATE<br/>YOU ARE HERE"]
    G["private repository of GATEs<br/>one TOML per GATE"] --> B
    B -->|"asys plan, asys apply<br/>on the GATE, as root"| H["the GATE: accounts,<br/>areas, levels"]
    H -->|"atCGS, as the TWIN account"| T["TWINs"]
```

---

## What a GATE is

adminSys owns the **hardware level**: OS, packages, firewall, sshd, Unix accounts, groups and
the file-system layout. The TWINs are Operating Spaces and belong to atCGS and ComplexGitSync;
keys and identities belong to sshKeyGen and atCGS. adminSys never reads a secret and never
writes a private key; it only prepares the place where they will sit.

## Step 1. The server

As for any adminSys server: the OS ([docs/01](../docs/01-os-and-partitioning.md)), your admin
account with an ssh key ([docs/02](../docs/02-accounts-and-access.md)), then the install of
[Config-server-Infra-DigitalTwin](Config-server-Infra-DigitalTwin.md). `bin/sys` stays the
bash bootstrap: it needs nothing but git, and installs what the next steps need.

## Step 2. adminSys in a root-owned place

`asys apply` runs as root, so it must not run code the admin's own account can write. The GATE
install puts adminSys in **`/opt/adminSys`**, owned by root, from
[`.config/asys.cgs`](../.config/asys.cgs). The steps, as the header of that file gives them:

```bash
# as root, with the CGS home at /opt, so adminSys lands in /opt/adminSys
sudo cgitsync bootstrap .config/asys.cgs <name>
sudo chown -R root:root /opt/adminSys          # sshKeyGen is inside it
sudo chmod -R go-w /opt/adminSys
cd /opt/adminSys && sudo pixi install -e py    # builds .pixi/envs/py/bin/asys
```

The developer's file, `.config/asys-dev-beta.cgs`, is not for a GATE. The admin's own clone is
for `plan` and for development, never for `apply`.

Root's `PATH` does not find `asys`, so on the GATE use the thin front `bin/sys`. As root it
runs only `/opt/adminSys/.pixi/envs/py/bin/asys` (or the folder named by
`ADMINSYS_ASYS_ROOT`), and refuses it if any part of its path is not root-owned or is writable
by group or others. This holds for `plan` as well as for `apply`:

```bash
cd /opt/adminSys
sudo bin/sys apply gate-example.toml
```

**Not yet verified:** the sequence above has not been run on a machine; in particular that
`pixi install -e py` run as root leaves a tree that the check of `bin/sys` accepts.

## Step 3. Declare the GATE

One TOML file per GATE, kept in a **private repository of GATEs**, never in adminSys (it
names servers and addresses). Example, with invented names:

```toml
[gate]
name = "gate-example"
level = "ORX"                      # ORX, DEV or USR
roles = ["base", "ssh-harden", "gate"]

[[twin]]
cgs = "github:example-org/ExampleTwin:example.cgs"
account = "exampletwin"            # the Unix account that holds the Operating Space
# area = "/var/twin/exampletwin"   # optional: the PRIVATE area; this is the default
```

The levels mirror the atCGS profiles:

| Level | File systems | Unix group |
|---|---|---|
| ORX | `/var`, `/dat`, `/home` | `as-orx` |
| DEV | `/data`, `/home` | `as-dev` |
| USR | `/home` | `as-usr` |

The level comes from the GATE TOML only, spelled ORX, DEV or USR; adminSys never reads it
from elsewhere.

The keys, as `asys` reads them (`src/adminsys/gate/schema.py`). Any other key is an error that
names it.

| Key | Required | Rule |
|---|---|---|
| `[gate] name` | yes | letters, digits, `.`, `_`, `-`; starts with a letter or digit |
| `[gate] level` | yes | `ORX`, `DEV` or `USR` |
| `[gate] roles` | no | list of role names, no duplicate; default none |
| `[[twin]] cgs` | yes | non-empty text, the TWIN's Operating Space declaration |
| `[[twin]] account` | yes | a valid Unix account name; unique in the file; it is the TWIN's name |
| `[[twin]] area` | no | the **private** area: an absolute path below `/`, no `..`; unique; default `/var/twin/<account>` |

The public area of a TWIN, `/data/twin/<account>`, is derived and never written in the file;
a private `area` equal to the public area of any TWIN is an error.

The directories of each level (owner, group, mode) are written in `src/adminsys/levels.py`:
`/dat` (ORX) and `/data` (DEV) are `2770`, group `as-orx` or `as-dev`; `/var` and `/home` are
`0755`, root. The level's groups are created, and on ORX the server's administrative group
(`wheel` or `sudo`) is added.

**Roles.** `roles` names what is applied after the level; `--role` adds more. A role name that
does not exist is a usage error (exit 2). The five roles, as the code does them:

| Role | Does |
|---|---|
| `base` | the packages of the default groups of `packages.ini` (and `with_groups`), `pixi`, then the firewall service, the rule opening ssh, time sync, the intrusion guard and automatic security updates. It never touches the ssh service. |
| `build` | the compiler packages (group `build`, and `autotools` on request). Packages only. |
| `ssh-harden` | four sshd settings in a first-read drop-in: no password, no keyboard-interactive, no root login, public keys on. Under the lockout guard, which checks every login account (stricter than the bash command, which checks only the invoking user). |
| `gate` | the level's groups and directories, **plus** the TWIN places: it includes `twin-host`. |
| `twin-host` | for each `[[twin]]` the places below. Usable alone. |
| | `gate` and `twin-host` need a GATE file; given with `--role` alone they are a usage error. |

So `roles = ["base", "ssh-harden", "gate"]` creates the accounts, the areas and the key place
of the TWINs, because `gate` includes `twin-host`. A resource listed twice is planned once.

**What the roles do not reproduce of `bin/sys base`, `build` and `ssh-harden`:**

- the system upgrade, the refresh of the package index and the extra repositories. A fresh
  Debian container needs an index refresh first; AlmaLinux needs EPEL for some packages
  (for instance git-crypt and fail2ban);
- the intrusion-guard jail file;
- skipping a missing package: the bash command reports it and goes on, the role **fails** the
  apply on a package that cannot be installed;
- `--undo`, and the interactive confirmation of `ssh-harden`: the plan is the confirmation.

**Parity with `bin/sys base` is not proven on any family.** That is why no `bin/sys` command
is retired and `bin/sys` stays the bootstrap.

### Where a TWIN lives

`<account>` is the TWIN's account name. For each `[[twin]]`, the role `twin-host` makes the
account and these places:

| Place | Holds | Owner, group, mode |
|---|---|---|
| `/var/twin/<account>` (or the `area` of the file) | the **private** data, held by ORX | `<account>:<account>`, `0750` |
| `/data/twin/<account>` | the **public** data: input and output of the TWIN | `<account>:as-dev`, `2770` |
| `/data/twin` | parent of the public areas; the group `as-dev` is made by the role | `root:as-dev`, `2775` |
| `/home/<account>/.ukey` | the private place of the UniversalKey: an **empty** directory | `<account>:<account>`, `0700` |

The parent of a private area elsewhere than `/var/twin` is made as well (one level, `root`,
`0755`), unless a level already owns it. Nothing is created in `/run`. adminSys only prepares
the places; sshKeyGen and atCGS fill `.ukey`, and no key is ever created, read or written by
`asys`.

Users (USR and DEV) keep their own `/home/<login>` and only send requests to a TWIN, which
answers into their own space. adminSys creates nothing in users' homes: it does not know their
logins. The delivery of answers is atCGS's job.

## Step 4. Plan, on the GATE

Clone the private repository of GATEs on the GATE itself. Planning changes nothing and needs
no root as a plain user (the lockout guard reads files only root can read, so plan as root
to see its verdict):

```bash
bin/sys plan gate-example.toml       # the front of: asys plan gate-example.toml
```

The output opens with the host, its family and its level, then one line per change:
`+` to add, `~` to change, `=` already as wanted, followed by the exact shell command that
apply would run (extra information, when there is one, comes after the command as a shell
comment, so a line can be pasted). The last line gives the totals. A machine already set up
shows only `=` lines. A step the safety guard refuses is shown as `! <what>   refused:
<why>`; then `plan` exits 3. `--role NAME` (repeatable) adds roles to those of the file; with
no file at least one `--role` is required.

## Step 5. Apply, on the GATE

```bash
sudo bin/sys apply gate-example.toml     # from /opt/adminSys
```

It prints the same plan, asks `Apply this plan? [y/N]` on a terminal (`--yes` skips the
question), then runs the listed commands in order, exactly as shown, and stops at the first
one that fails. It ends with `applied <n> change(s)`. Run it twice: the second run changes
nothing. Nothing runs when the plan holds a refusal.

`asys detect` prints what `bin/sys detect` prints; `asys --help` and `asys --version` do as
named. `--root PATH` points the reads at another root directory and exists for tests.

**Not yet verified:** no `apply` has run on a machine or a container, and so no second run has
been seen to change nothing on a real system. Read the plan, apply on
a spare machine first, and keep a second ssh session open.

## Step 6. The TWINs

`asys apply` makes the Unix accounts, the areas and the empty places for keys. It does **not**
install a TWIN. Each TWIN is installed by atCGS **as the TWIN's own account**, never by root:

```bash
sudo -iu exampletwin
# then the TWIN's own install, with cgitsync bootstrap (see the TWIN's documentation)
```

The TWIN is installed by atCGS **as the TWIN's account**, never by root and never by `asys`.
`asys` has made the account, its private and public areas and the empty `.ukey` place; nothing
more. The `cgitsync` command that installs it belongs to the TWIN's own documentation and is
not given here.

## When something fails

`asys` prints one line on the error stream and no traceback. The exit code says which kind:

| Exit | Meaning | Line starts with | What to do |
|---|---|---|---|
| 0 | done (`plan` shown, or `apply` finished) | | |
| 1 | error: bad GATE file, unreadable file, a command that failed, an unsupported OS family | `asys: error:` | read the message; it names the key or the command |
| 2 | usage: no GATE file and no `--role`, a role that does not exist, a role that needs a GATE file | `asys: ` | fix the command line; `asys --help` |
| 3 | refused: not root on `apply`, a safety refusal, or no terminal and no `--yes` | `asys: refused:` | not an error of the tool: the machine is safe, change what it says |

Typical cases:

- **`gate.level: 'orx' must be one of ORX, DEV, USR`**: the level is spelled in capitals; the
  message of every GATE file fault starts with the file name and names the key.
- **`unknown key(s) ...`**: a key the file may not hold; it is never ignored.
- **`refused: ... would lock out <account>: no key in authorized_keys`**: the lockout guard.
  An sshd change that turns off passwords is refused while a login account has no key, while
  no login account can be found, or when `sshd_config` does not include its drop-in folder.
  Add the key first ([docs/02](../docs/02-accounts-and-access.md),
  [docs/03](../docs/03-ssh-authorized-keys.md)), then plan again. The guard does not read a
  custom `AuthorizedKeysFile`, `AllowUsers` or `AllowGroups`: check those by hand, and keep
  a session open.
- **`refused: ... not root`**: `apply` needs root; use `sudo bin/sys apply`.
- **`refused: no terminal to confirm on: pass --yes`**: `apply` from a script or a pipe.
- **`failed: <what>: <error>`**, exit 1: a command stopped the run. The earlier changes stay
  applied; fix the cause and run again, the finished ones then show `=`.
- **`sys: asys is not installed (or not trusted)`**, from `bin/sys`, exit 1: as root the
  install of `/opt/adminSys` is missing or one of its folders is writable by another account
  (Step 2); as a user run `pixi install -e py` in the clone.
- **`unknown command`**, exit 2, from `bin/sys`: a typo; `bin/sys help`.

**Not yet verified:** the wording of the messages comes from the code and its tests with fake
machines, not from a run on a server. A missing package fails the apply of `base` or `build`
(see Step 3): refresh the index, enable the extra repositories, then run again.
