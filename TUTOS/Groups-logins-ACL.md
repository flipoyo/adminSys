# Groups, logins and ACLs of the twins on a GATE

*Created: 2026-12-22*

## Abstract — read this first

**What this document is.** A tutorial on how people reach a twin on a GATE host: the three
access profiles, the groups of a twin, the ACLs (access control lists) that open its folders,
and how a person asks a GATE for a twin, `tw-connect`.

**Why it exists.** Linux groups cannot nest, and an ACL is easy to get wrong in a way that
locks ssh out or exposes a key. This page explains the model once, in words, so that the admin
can read a plan of `asys` and know why each line is there. The exact names and promises are
frozen in [AdditionalSpecs.md](../.agent/.local/.localSpec/AdditionalSpecs.md) section 8.16;
this page cites it and repeats none of its interfaces.

**What you will find.** The model, ACLs in short, the ACLs of a twin, three rules, asking for
a twin with `tw-connect`, and how to apply and check it with `asys users`, `asys twin-ready` and
`asys rebuild`. Only roles appear here (ORX, DEVX, USRX): no login, address, key or host secret.

**Who it is for.** The admin of a GATE who has read [Install a GATE](Install-a-GATE.md).

**What you need to do with it.** Read sections 1 to 4 once. Use section 5 each time the
declaration of the host changes.

```mermaid
graph LR
    H["YOU ARE HERE"] -.-> P
    D["GATE.toml<br/>[host] orx, devx, usrx"] -->|"asys users"| P["profiles as-orx, as-devx, as-usrx<br/>and the groups of each twin"]
    P -->|"ACLs"| F["folders of the twin<br/>levels N1 to N6"]
    P -->|"sudo, tw-gate only"| T["tw-connect<br/>(section 4)"]
    R["asys twin-ready"] -->|"reads, changes nothing"| F
```

---

## Naming

`$TW` is the name of a twin: its project name. `$i` is its generation, a whole number from 1.
A twin is written `$TW-$i`. With no `$i`, the twin is its latest generation, the main branch of
the project.

| You write | Unix account | Recipe (an Operating Space file) |
|---|---|---|
| `$TW $i` | `ht-$TW-$i` | `/home/ht-$TW-$i/.config/$TW-$i.cgs` |
| `$TW` | `ht-$TW` | `/home/ht-$TW/.config/$TW.cgs` |

Below, the account is written `ht-$TW-$i`; read `ht-$TW` when there is no `$i`.

## 1. Model

A login never joins a twin's groups by hand. Each login is written once in the declaration of
the host, in its highest profile, and the profile carries the rights.

| Profile | Includes | Roles |
|---|---|---|
| `as-orx` | as-devx, as-usrx | ORX |
| `as-devx` | as-usrx | DEVX |
| `as-usrx` | none | USRX |

Linux cannot nest groups, so the inclusion is a **cascade of memberships**: an ORX login is a
member of as-orx, as-devx and as-usrx. The declaration states it once:

```toml
[host]
orx  = ["alice"]    # alice is ORX
devx = ["bob"]      # bob is DEVX, so also USRX
usrx = ["carol"]    # carol is USRX
```

A profile holds for the **whole host**: a login in `devx` is DEVX on every twin of that host.

Each profile is also a **user** of the same name:

- its password is locked and its shell is `nologin`, so nobody logs in as a profile;
- its primary group is the profile group;
- the user as-orx is a member of as-devx and as-usrx, and the user as-devx is a member of
  as-usrx.

Each twin has three groups:

| Group | Members | Gives |
|---|---|---|
| `ht-$TW-$i` | the account itself; **no human login, ever** | `/var/twin/ht-$TW-$i`, the sensitive data |
| `devx-ht-$TW-$i` | the account, and the members of as-devx | `/data/twin/ht-$TW-$i`; the group of `asys rebuild twin --dev` |
| `usrx-ht-$TW-$i` | the members of as-usrx | the group of `asys rebuild twin` |

## 2. ACLs in short

Classic Unix rights give a file one owner and **one** group. An ACL gives rights to more named
groups as well. That is how one twin directory is opened to as-devx and as-orx at once, with
different rights.

```bash
getfacl <dir>                                  # read
setfacl -m g:as-devx:rwX <dir>                 # add a group (X: enter directories only)
setfacl -R -m g:as-devx:rwX <dir>              # the same, for everything inside
setfacl -R -d -m g:as-devx:rwX <dir>           # default ACL, inherited by new files
setfacl -x g:as-devx <dir>                     # remove one entry
setfacl -R -b <dir>                            # remove every ACL
```

A `+` at the end of the mode in `ls -l` (`drwxr-x---+`) shows that an ACL is set.

**Mask.** The group bits shown by `ls -l` are the ACL *mask*: the most any ACL entry can give.
Running `chmod 700` on a file therefore cancels its ACLs. That is intended for private keys.

You rarely type these commands: `asys users` plans them (section 5). Read them to understand
the plan.

## 3. ACLs of a twin

| Directory | as-orx | as-devx | as-usrx |
|---|---|---|---|
| `/var/twin/ht-$TW-$i` | rX | none | none |
| `/data/twin/ht-$TW-$i` | rwX | rwX | none |
| `/home/ht-$TW-$i` (the directory itself) | via sudo | rX | rX |
| `/home/ht-$TW-$i/*` and `.config` | via sudo | rwX | rX |
| `/home/ht-$TW-$i/.ssh`, `.gnupg`, `.cgs` | via sudo | none | none |

`/home/ht-$TW-$i/.config` holds the recipes (`.cgs` files) that `asys rebuild twin` uses. `asys`
does not make it: the account does (ORX, `sudo -u ht-$TW-$i mkdir ~ht-$TW-$i/.config`), since
as-devx cannot create anything in the home itself. The
home's own folder is never open to group write; its content is, for as-devx. The ACLs reach
the first level of the home; `asys twin-ready --deep` walks the whole tree. The shell history
files of the account (`.bash_history`, `.lesshst`, `.viminfo`) are left without an ACL too. The levels these
rows belong to are in [Host-security-levels.md](Host-security-levels.md).

Every login also has an **answer place**, `/home/<login>/twin/ht-$TW-$i`, for every twin of the
host; the twin's account can reach it and nothing else of that home.

### The three rules

- **Never give group write on a home directory itself.** sshd (StrictModes) refuses key logins
  when a home is group-writable, and the ACL mask counts as group bits.
- **Never put an ACL on `.ssh`, `.gnupg` or `.cgs`.** ssh refuses a private key that others can
  read, and `.cgs/.ukey` unlocks the secrets. A plan that finds an ACL there removes it.
- **Set ACLs before removing anyone from a group**, so that nobody loses access in between.
  `asys users` orders its plan that way.

The frozen form of these rules is
[AdditionalSpecs.md section 8.16.1](../.agent/.local/.localSpec/AdditionalSpecs.md).

## 4. Asking for a twin: `tw-connect`

A **serving GATE** is a host whose declaration has a `[serve]` table. There, a registered person
(in any profile) asks for a twin. `htbs` sends it over ssh:

```bash
ssh GATE tw-connect NAME
```

`tw-connect` takes that one name and no other argument. It runs `tw-gate` through sudo, the only
command the rule `/etc/sudoers.d/tw-connect` gives to `as-usrx`, and `tw-gate` runs `asys
tw-connect NAME` as root. No profile gets a shell as another user. The profile is read from the
caller's groups, never from an argument. **`asys` generates the sudoers file; never edit it by
hand.** ORX keeps full sudo.

The twin is then delivered in two places, besides the ones above:

| Directory | Owner, group, mode | as-orx | as-devx | as-usrx |
|---|---|---|---|---|
| `/var/.cgs` (installs, states, temporary keys) | `as-orx:as-orx`, `0700` | rwx | none | none |
| `/home/NAME-i` (tracked files and environment) | `as-orx:as-usrx`, `2750` | rwx | rx | rx |
| `/data/NAME-i` (results, `.local.git`) | `as-orx:as-devx`, `2770` + ACL | rwx | rwx | none |

On a serving GATE, sshd admits only `as-usrx` and the administrative group (`AllowGroups`), and
`asys-profile` prints a login's profile. Registering people, keys and limits are in
[Serve-a-twin.md](Serve-a-twin.md). The frozen text is in
[AdditionalSpecs.md sections 8.16.6 and 8.17](../.agent/.local/.localSpec/AdditionalSpecs.md).

## 5. Apply and check

Everything above is applied from the declaration, by `asys`, as root on the GATE. `bin/sys` forwards only `plan` and `apply`, so the four verbs
run `asys` itself, the root-owned one of `/opt/adminSys` (Step 2 of
[Install a GATE](Install-a-GATE.md)); below, `ASYS` stands for it. Each verb shows its plan,
asks `[y/N]` (or take `--yes`), then runs it. Run twice, the second run changes nothing.

```bash
ASYS=/opt/adminSys/.pixi/envs/py/bin/asys
sudo $ASYS users gate-example.toml          # profiles, logins, groups, members, ACLs, answer places
sudo $ASYS twin-ready gate-example.toml     # read-only: can each side do what it should?
sudo $ASYS twin-ready gate-example.toml ht-exampletwin --deep   # one twin, whole home tree
sudo $ASYS rebuild host --ref main          # /opt/adminSys at a ref, py environment, rights
sudo $ASYS rebuild twin ht-exampletwin gate-example.toml        # the twin's environment, as its account
```

`twin-ready` prints, per twin, one line per check on each side (ORX, DEVX, USRX): for example
that DEVX writes `/data/twin/...` and is refused the home's `.ssh`, and that USRX is refused
`/data`. On a serving GATE, when no account is named, it adds a report `twin (serve)`: the plan is
empty, as-usrx may run `tw-gate`, as-orx can run `cgitsync` (`cgs-env`) and can use genkey
(`genkey-env`). It does not check the temporary keys. It ends `ready: <n> of <m> twin(s)` and
exits 0 when everything is ready, 4 when not.
A change of the declaration is shown as `+` or `~` lines by `users` before anything runs. Quick
checks by hand:

```bash
getent group | grep -E '^(as-|devx-|usrx-|ht-)'
for u in as-orx as-devx as-usrx; do id "$u"; done
getfacl -p /var/twin/ht-$TW-$i /data/twin/ht-$TW-$i /home/ht-$TW-$i | grep -E 'as-'
```

People must log out and back in to see new groups. A login removed from the declaration leaves
its profile groups at the next apply; its account and home stay. On a serving GATE, use `asys
register` and `asys unregister` ([Serve-a-twin.md](Serve-a-twin.md)).

**What ran, and what did not.** MOLO1 has run this model by hand since 2026-12-21. Nothing of it
has run through `asys users`, `asys twin-ready` or `asys rebuild` on a host yet; the verbs are
tested on fake machines only. `tw-connect NAME` has not run on a host either, and `htbs` does not
yet work end to end ([known limits](Serve-a-twin.md#known-limits)). Plan first, and keep a second ssh session open.
