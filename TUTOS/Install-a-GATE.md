# Install a GATE

*Created: 2026-12-08*

> **Status of this page.** Checked against the code of adminSys 0.6.5 (the commands, the keys of
> the GATE TOML, the roles, the exit codes, the install steps). **What has run on a real machine:**
> one Debian 13 host (MOLO1), three `asys apply` runs on three versions (0.6.2 made 56 changes;
> 0.6.3 and 0.6.5 changed nothing), installed as Step 2 says, with a login by key after
> `ssh-harden`. **What has not run:** AlmaLinux and RHEL (dnf, firewalld, the extra repositories
> for fail2ban and git-crypt, SELinux, sshd), a container, and the refusal of `bin/sys` for a
> group-writable `/opt/adminSys` on a host (tested on fakes only). The places marked **Not yet
> verified** are the ones still to check on the first AlmaLinux GATE. **The profile model** (Step 3,
> `[host] orx`, `devx`, `usrx`, and the verbs `asys users`, `system`, `rebuild`, `twin-ready`) is
> written against adminSys 0.7.0 and tested on fakes: MOLO1 has run the same model by hand since
> 2026-12-21, but **nothing of it has run through `asys` on a host yet.** Serving
> `tw-connect NAME` (0.8.0) is tested on fakes and in a sandbox only, and `htbs` does not yet work
> end to end ([known limits](Serve-a-twin.md#known-limits)).

## Abstract — read this first

**What this document is.** How to install a **GATE**: a server of the DigitalTwin
infrastructure that hosts TWINs (Operating Spaces with an atCGS gate), from its declaration in
a TOML file to a machine that matches it.

**Why it exists.** The shell commands of `bin/sys` act but say nothing of the state they
reach. `asys` compares the machine with a declaration, shows the shell command of every
change, and applies it; run twice, the second run changes nothing.

**What you will find.** The shape of a GATE, its declaration (profiles, twins, roles), the plan
and apply steps and the four verbs `users`, `system`, `rebuild` and `twin-ready`, where adminSys
lives on the GATE, and who installs a TWIN. A GATE that answers `tw-connect` needs more:
[Serve-a-twin.md](Serve-a-twin.md). The model of groups and ACLs is explained in
[Groups-logins-ACL.md](Groups-logins-ACL.md) and the levels in
[Host-security-levels.md](Host-security-levels.md).

**Who it is for.** The admin of a new GATE, who has read the
[README](../README.md) and the [server install](Config-server-Infra-DigitalTwin.md).

**What you need to do with it.** Follow the steps in order, once per GATE.

```mermaid
graph LR
    A["Config-server-Infra-DigitalTwin<br/>the server and adminSys"] --> B["Install-a-GATE<br/>YOU ARE HERE"]
    G["private repository of GATEs<br/>one TOML per GATE"] --> B
    B -->|"asys plan, apply, users, system,<br/>rebuild, twin-ready; on the GATE, as root"| H["the GATE: accounts,<br/>areas, levels"]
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
install puts adminSys in **`/opt/adminSys`**, owned by root. The one authoritative recipe, proven
on MOLO1, is the README section
[*Getting ready for host installation*](../README.md#getting-ready-for-host-installation): a pinned
root `pixi` binary, a plain `git clone` of the public repository over https, `pixi install -e py`,
`chown -R root:root` and `chmod -R go-w`, then `sudo bin/sys detect`. The host has no `cgitsync`,
so no `cgitsync bootstrap` runs there. The developer's file `.config/asys-dev-beta.cgs` is for
development, never for `apply`.

Root's `PATH` does not find `asys`, so on the GATE use the thin front `bin/sys`. As root it
runs only `/opt/adminSys/.pixi/envs/py/bin/asys` (or the folder named by
`ADMINSYS_ASYS_ROOT`), and refuses it if any part of its path is not root-owned or is writable
by group or others. This holds for `plan` as well as for `apply`:

```bash
cd /opt/adminSys
sudo bin/sys apply gate-example.toml
```

**Ran on MOLO1 (Debian 13):** the install of the README section, then `sudo bin/sys apply` three
times. **Not yet verified:** the same install on AlmaLinux, and the refusal of a group-writable
path of `/opt/adminSys` on a host.

## Step 3. Declare the GATE

One TOML file per GATE, kept in a **private repository of GATEs**, never in adminSys (it
names servers and addresses). Example, with invented names:

```toml
[gate]
name = "gate-example"
roles = ["base", "ssh-harden", "gate"]

[host]                             # profiles, held for the whole host; each login written once
orx  = ["alice"]                   # runs the whole host
devx = ["bob"]                     # develops every twin of the host
usrx = ["carol"]                   # uses every twin of the host

[[twin]]
cgs = "github:example-org/ExampleTwin:example.cgs"
account = "ht-exampletwin"         # the Unix account that holds the Operating Space
# area = "/var/twin/ht-exampletwin"   # optional: the PRIVATE area; this is the default
```

A profile is held **for the whole host**, not for one twin: a login in `devx` is DEVX on every
twin of that host. The profiles mirror the atCGS roles and include each other as a cascade
([Groups-logins-ACL.md](Groups-logins-ACL.md) explains it):

| Profile | Written in | Unix group | What it can do |
|---|---|---|---|
| ORX | `[host] orx` | `as-orx`, and the server's administrative group (`wheel` or `sudo`) | runs the host; the twin's pipeline runs as the twin's account, called by an ORX login |
| DEVX | `[host] devx` | `as-devx`, and `devx-<account>` of every twin | develops the twins: reads and writes `/data/twin/<account>` |
| USRX | `[host] usrx` | `as-usrx`, and `usrx-<account>` of every twin | uses the twins: asks with `tw-connect` on a serving GATE, receives the answer in `/home/<login>/twin/<account>`; never reads `/data` |

A login is written once, in its highest profile; ORX also holds DEVX and USRX. The profiles come
from the GATE TOML only; adminSys never reads them from elsewhere. The old one-level-per-host
key `[gate] level` is **refused**, as is every `[[person]]` line (see *Profiles and logins*
below).

The keys, as `asys` reads them (`src/adminsys/gate/schema.py`). Any other key is an error that
names it.

| Key | Required | Rule |
|---|---|---|
| `[gate] name` | yes | letters, digits, `.`, `_`, `-`; starts with a letter or digit |
| `[gate] level` | no | **refused**: a level is no longer one per host |
| `[gate] roles` | no | list of role names, no duplicate; default none |
| `[host] orx`, `devx`, `usrx` | no | each a list of distinct logins (`^[a-z_][a-z0-9_-]{0,31}$`); default none; a login in two lists is an error; never the account of a twin; never `root` or `nobody`; no name starting with `as-`, `devx-` or `usrx-` |
| `[[twin]] cgs` | yes | non-empty text, the TWIN's Operating Space declaration |
| `[[twin]] account` | yes | a Unix account name of 1 to **27** characters; unique in the file; may not start with `as-`, `devx-` or `usrx-` |
| `[[twin]] area` | no | the **private** area: an absolute path below `/`, no `..`; unique; default `/var/twin/<account>` |
| `[[person]]` | no | **refused**, whatever its keys: write each login in `[host]` |
| `[keys] <login>` | no | a list of public ssh key lines, one per key, for a login of `[host]`; `apply` installs them |
| `[serve]` | no | present: this host is a **serving GATE**. All of `gate`, `prefix`, `transfer`, `branch`, `fallback_branch`, `twins` are required; see [Serve-a-twin.md](Serve-a-twin.md) |

The limit of 27 characters on an account is the 32 characters of a Unix group name minus the 5
of `devx-`. A login is written once in the whole file.

The public area of a TWIN, `/data/twin/<account>`, is derived and never written in the file;
a private `area` equal to the public area of any TWIN is an error.

The ORX level makes the directories `/var` and `/home` (`root:root`, `0755`) and the server's
administrative group (`wheel` or `sudo`). The three profile groups, the profile users, the
logins and the groups of each twin (`devx-<account>`, `usrx-<account>`) are made by the role
`twin-host`.

**Roles.** `roles` names what is applied after the level; `--role` adds more. A role name that
does not exist is a usage error (exit 2). The six roles, as the code does them:

| Role | Does |
|---|---|
| `base` | the packages of the default groups of `packages.ini`, except `containers`, which is opt-in for `asys` (and `with_groups`), `pixi`, then the firewall service, the rule opening ssh, time sync, the intrusion guard (on Debian with `nftables`, which fail2ban bans through) and automatic security updates. It never touches the ssh service. |
| `build` | the compiler packages (group `build`, and `autotools` on request). Packages only. For a project installed outside pixi: a twin builds its compiled code in the pixi environment of the project that declares it, never with the host's compilers, and a GATE host needs only what `base` installs. Until the twin builds through cawaqs's pixi on both hosts, `build` is also the safety net of MOLO1 and HTB1 (declared on both) and is then dropped from both declarations after GD (2027-01-06); the packages stay installed, because `asys` removes nothing (AdditionalSpecs section 8.13.5). |
| `ssh-harden` | four sshd settings in a first-read drop-in: no password, no keyboard-interactive, no root login, public keys on. Under the lockout guard, which checks every login account (stricter than the bash command, which checks only the invoking user). |
| `gate` | the ORX groups and directories, **plus** the TWIN places and `tw-connect`: it includes `twin-host` and `tw-connect`, and `host-entry` when `[serve]` or `[keys]` is declared. |
| `twin-host` | the profiles, the logins and, for each `[[twin]]`, the places below. Usable alone. |
| `tw-connect` | `/var/lib/twin-keys/<account>` for each twin; on a serving GATE also `tw-connect`, `tw-gate`, `tw-keys`, `/etc/adminsys/serve.toml` and the generated `/etc/sudoers.d/tw-connect` (checked with `visudo`). It refuses when anyone but root can change the checkout. |
| `host-entry` | the public keys of `[keys]`; on a serving GATE also `asys-profile` and the sshd line `AllowGroups as-usrx <sudo group>`, refused if it would lock out the administrator. |

`gate`, `twin-host`, `tw-connect` and `host-entry` need a GATE file; given with `--role` alone
they are a usage error.

So `roles = ["base", "ssh-harden", "gate"]` creates the profiles, the logins, the accounts, the
areas and the key place of the TWINs, because `gate` includes `twin-host` and `tw-connect`. A
resource listed twice is planned once.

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

### Where a TWIN lives, and its three data places

`<account>` is the TWIN's account name. For each `[[twin]]`, the role `twin-host` makes the
account, the groups `devx-<account>` and `usrx-<account>`, and these places (the ACLs on them
are in [Groups-logins-ACL.md](Groups-logins-ACL.md), the levels in
[Host-security-levels.md](Host-security-levels.md)):

| Place | Holds | Owner, group, mode | Who |
|---|---|---|---|
| `/var/twin/<account>` (or the `area` of the file) | the **sensitive** data | `<account>:<account>`, `0750` + ACL | the account; ORX reads; never DEVX or USRX |
| `/data/twin/<account>` | the **development** data and the outputs the pipeline publishes | `<account>:devx-<account>`, `2770` + ACL | the account, DEVX and ORX; **no USRX access** |
| `/home/<account>` | the twin's home, with its recipes in `.config` (the account makes that folder) | `<account>:<account>`, `0750` + ACL | the account; DEVX writes the content, USRX reads |
| `/home/<login>/twin/<account>` | the twin's **answer** to that person | `<login>:<account>`, `2770` | the person; the account writes |
| `/data`, `/data/twin` | parents only | `root:root`, `0755` | traverse only |
| `/home/<account>/.cgs` | the account's own `.cgs` folder | `<account>:<account>`, no ACL, no group or other bit | the account |
| `/home/<account>/.cgs/.ukey` | the private place of the UniversalKey: an **empty** directory | `<account>:<account>`, `0700` | the account |

For **every login of the host** (every profile member), `/home/<login>` and `/home/<login>/twin`
are `<login>:<login>`, `0710`, with an ACL giving each twin's account execute only
(`u:<account>:--x`), so the account can reach the answer folder and nothing else; and
`/home/<login>/twin/<account>` exists for **every twin** of the host. Nothing else is made in a
login's home. The three profiles are users too (locked, `nologin`), with a home `0700`.

The rule a TWIN's own `.cgs` follows: sensitive data, and anything that must never reach a DEVX
or a USRX, mounts at `/var/twin/<account>`; development data and published outputs at
`/data/twin/<account>`; the answer to a user at `/home/<login>/twin/<account>`.

The parent of a private area elsewhere than `/var/twin` is made as well (one level, `root`,
`0755`), unless a level already owns it. Nothing is created in `/run`. adminSys only prepares
the places; sshKeyGen and atCGS fill `~/.cgs/.ukey`, and no key is ever created, read or written by
`asys`.

### Profiles and logins

- **A login's account is made locked**: no password, no sudo. Its public key comes from
  `[keys]`, or is put by hand ([docs/03](../docs/03-ssh-authorized-keys.md)). adminSys never
  makes or stores a password, a private key or a secret. A login in `[host] orx` is also given
  the server's administrative group. On a serving GATE, people are added and removed with `asys
  register` and `asys unregister` ([Serve-a-twin.md](Serve-a-twin.md#register-a-person)).
- **The profiles `as-orx`, `as-devx` and `as-usrx` are locked users and groups** of the same
  name, made by `twin-host`; nobody logs in as one. Members are a cascade: an ORX login is in all
  three, a DEVX login in `as-devx` and `as-usrx`.
- **`as-` names are reserved**: a login or an account starting with `as-` is refused (`devx-` and
  `usrx-` stay reserved, being per-twin groups).
- **`[[person]]` is refused**: a profile is held for the whole host, not per twin. The message
  says so. Write each login once in `[host] orx`, `devx` or `usrx`, in its highest profile.
- **Removing a login** from the declaration drops it from the profile and twin groups (a `~`
  line in the plan) and keeps the account and its home.
- **Removing a login from `[host] orx`** does not remove it from the administrative group: the
  plan only adds there. Remove it by hand.
- **A host applied with an earlier version** keeps its old groups, directories and modes:
  adminSys removes nothing. Per-twin DEVX and USRX members of 0.6.7 and before become host-wide
  profile members once they are written in `[host]`; remove the old groups and directories by
  hand once nothing uses them.

The delivery of an answer into `/home/<login>/twin/<account>` is the pipeline's job, run by atCGS
as the twin's account. On a serving GATE, a person asks for a twin with `tw-connect NAME`; see
[Serve-a-twin.md](Serve-a-twin.md).

## Step 4. Plan, on the GATE

Clone the private repository of GATEs on the GATE itself. Planning changes nothing and needs
no root as a plain user (the lockout guard reads files only root can read, so plan as root
to see its verdict):

```bash
bin/sys plan gate-example.toml       # the front of: asys plan gate-example.toml
```

The output opens with the host and its family, then one line per change:
`+` to add, `~` to change, `=` already as wanted, followed by the exact shell command that
apply would run (extra information, when there is one, comes after the command as a shell
comment, so a line can be pasted). The last line gives the totals. A machine already set up
shows only `=` lines. A step the safety guard refuses is shown as `! <what>   refused:
<why>`; then `plan` exits 3. `--role NAME` (repeatable) adds roles to those of the file; with
no file at least one `--role` is required.

`plan` and `apply` run every role of the file. Four more verbs run part of it, each showing its
plan, asking `[y/N]` (or `--yes`) and applying it as `apply` does. `bin/sys` forwards `plan` and
`apply` only; as root run the others as the root-owned `asys` of Step 2
(`/opt/adminSys/.pixi/envs/py/bin/asys`):

| Verb | Does |
|---|---|
| `asys users GATE.toml` | the profiles, logins, groups, members, ACLs and answer places (role `twin-host`) |
| `asys system GATE.toml` | the system roles the file declares among `base`, `build`, `ssh-harden`; none declared is a usage error |
| `asys rebuild host --ref REF [--dir PATH]` | `/opt/adminSys` at `REF`, `pixi install -e py`, root-only rights; no GATE file |
| `asys rebuild twin ACCOUNT GATE.toml [--dev STR]` | the account's environment: `cgitsync bootstrap` of its `.config` recipe, run as the account |
| `asys twin-ready GATE.toml [ACCOUNT] [--deep]` | read-only: whether each declared twin lets ORX, DEVX and USRX do what they should |

A serving GATE adds `asys tw-connect NAME`, `asys twin install NAME`, `asys register` and
`asys unregister` ([Serve-a-twin.md](Serve-a-twin.md)). `rebuild host` renews the `py`
environment only. On a serving GATE, renew the two others, then apply the `gate` role again:

```bash
# only if genkey should move to a newer version:
sudo git -C /opt/adminSys/sshKeyGen pull --ff-only
cd /opt/adminSys && sudo pixi install -e cgs
cd /opt/adminSys/sshKeyGen && sudo pixi install
sudo chown -R root:root /opt/adminSys
sudo chmod -R go-w /opt/adminSys
```

## Step 5. Apply, on the GATE

```bash
sudo bin/sys apply gate-example.toml     # from /opt/adminSys; everything the file declares
sudo /opt/adminSys/.pixi/envs/py/bin/asys users gate-example.toml    # only the profiles and places
sudo /opt/adminSys/.pixi/envs/py/bin/asys twin-ready gate-example.toml   # then check, read-only
```

It prints the same plan, asks `Apply this plan? [y/N]` on a terminal (`--yes` skips the
question), then runs the listed commands in order, exactly as shown, and stops at the first
one that fails. It ends with `applied <n> change(s)`. Run it twice: the second run changes
nothing. Nothing runs when the plan holds a refusal. `twin-ready` ends `ready: <n> of <m> twin(s)` and
exits 4 when a twin is not ready.

`asys detect` prints what `bin/sys detect` prints; `asys --help` and `asys --version` do as
named. `--root PATH` points the reads at another root directory and exists for tests.

**Ran on MOLO1 (Debian 13):** the first `apply` made 56 changes with no failure, a new ssh session
by key logged in after `ssh-harden`, and the second and third applies (0.6.3, 0.6.5) ended
`applied 0 change(s)`, one of them after a package installed by hand became declared. **Not yet
verified:** any `apply` on AlmaLinux or RHEL, and any run of `asys users`, `system`, `rebuild`
or `twin-ready` on a host: MOLO1 has run the profile model by hand since 2026-12-21, not through
`asys`. Read the plan, keep a second ssh session open, and
apply on a spare machine first.

## A host that ran adminSys 0.7.0

`tw-serve` is gone, and `asys` removes nothing from a host. No host is known to have had it
installed by `asys`. If yours did, remove by hand:

```bash
sudo rm -f /usr/local/lib/tw/tw-serve
# only on a host that is NOT a serving GATE (a serving GATE rewrites these two):
sudo rm -f /etc/sudoers.d/tw-connect /usr/local/bin/tw-connect
```

## Step 6. The TWINs

`asys apply` makes the Unix accounts, the areas and the empty places for keys. It does **not**
install a TWIN. Each TWIN is installed by atCGS **as the TWIN's own account**, never by root:

```bash
sudo -iu ht-exampletwin
# then the TWIN's own install, with cgitsync bootstrap (see the TWIN's documentation)
```

The TWIN is installed by atCGS **as the TWIN's account**, never by root and never by `asys`.
`asys` has made the account, its private and public areas and the empty `.cgs/.ukey` place; nothing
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
| 4 | `twin-ready` only: a declared twin is not ready | `ready: <n> of <m> twin(s)` | read the `FAIL` lines of the report; run `asys users` if they name a missing place |

Typical cases:

- **`gate.level: no longer accepted ...`**: remove the key and write each login in
  `[host] orx`, `devx` or `usrx`. The message of every GATE file fault names the key.
- **`person: [[person]] is no longer accepted: a profile is held for the whole host, not per
  twin ...`**: replace each `[[person]]` by a login in `[host] orx`, `devx` or `usrx`, in its
  highest profile.
- A login in two lists of `[host]`, or a login or account starting with `as-`, `devx-` or
  `usrx-`: the message names the keys and says why; rename or write the login once.
- **`twin[0].account: '...' is not a valid Unix account name of 1 to 27 characters (the group
  devx-<account> is limited to 32)`**: shorten the account.
- **`unknown key(s) ...`**: a key the file may not hold; it is never ignored.
- **`refused: ... would lock out <account>: no key in authorized_keys`**: the lockout guard.
  An sshd change that turns off passwords is refused while a login account has no key, while
  no login account can be found, or when `sshd_config` does not include its drop-in folder.
  Add the key first ([docs/02](../docs/02-accounts-and-access.md),
  [docs/03](../docs/03-ssh-authorized-keys.md)), then plan again. The guard does not read a
  custom `AuthorizedKeysFile`, `AllowUsers` or `AllowGroups`: check those by hand, and keep
  a session open.
- **`refused: sshd AllowGroups ...`**: no ORX login and no administrator has a key, or you would
  lock yourself out. Declare your key in `[keys]`.
- **`refused: tw-connect: serving would run code from ...`**: someone else than root can change
  the path named. `sudo chown -R root:root /opt/adminSys` and `sudo chmod -R go-w
  /opt/adminSys`.
- **`refused: ... not root`**: `apply` needs root; use `sudo bin/sys apply`.
- **`refused: no terminal to confirm on: pass --yes`**: `apply` from a script or a pipe.
- **`failed: <what>: <error>`**, exit 1: a command stopped the run. The earlier changes stay
  applied; fix the cause and run again, the finished ones then show `=`.
- **`sys: asys is not installed (or not trusted)`**, from `bin/sys`, exit 1: as root the
  install of `/opt/adminSys` is missing or one of its folders is writable by another account
  (Step 2); as a user run `pixi install -e py` in the clone.
- **`unknown command`**, exit 2, from `bin/sys`: a typo; `bin/sys help`.

**To run, not ran (safety net of MOLO1, section 8.13.5):** the owner runs these on MOLO1; nothing
below has been run. In the owner's secrets repository, add `"build"` to the `roles` list of
MOLO1's declaration (`roles = ["base", "ssh-harden", "gate", "build"]`; the declaration is the
owner's, this guide only states the edit). Then `asys plan` (only `+ package` or `= package`
lines of group `build` are expected), `asys apply`, and `asys apply` again, which must end
`0 to add, 0 to change`. Then, as the twin's account `ht-synthcase-1`: `gcc --version`,
`gfortran --version`, `make --version`, `bison --version`, `flex --version`; those five
versions are the evidence.

**Partly verified:** the wording of the messages comes from the code and its tests with fake
machines, and the run on MOLO1 (Debian 13) showed none of them; those of an AlmaLinux host are
unseen. A missing package fails the apply of `base` or `build`
(see Step 3): refresh the index, enable the extra repositories, then run again.
