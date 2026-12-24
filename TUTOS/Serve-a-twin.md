# Serve a twin from a GATE

*Created: 2026-12-24*

## Abstract — read this first

**What this document is.** The whole path that makes a GATE host answer `tw-connect NAME`: the
install, the declaration, the keys, the registration of people, and the daily care.

**Why it exists.** A person's `htbs` program asks the GATE for a twin over ssh. `asys` does most
of the work, but several steps are yours (ORX, the person who runs the host). `asys twin-ready`
checks only some of them: not the keys, the provider's host keys or the pipeline branch.

**What you will find.** The known limits, six setup steps in order, registering and removing
people, what a call does, the bash behind the commands, and what to do when a call fails.

**Who it is for.** The admin of a GATE (ORX), who has read [Install a GATE](Install-a-GATE.md).

**What you need to do with it.** Read the known limits. Then follow steps 1 to 6 once per host.

```mermaid
graph LR
    I["Install a GATE"] --> S["Serve a twin<br/>YOU ARE HERE"]
    S -->|"asys apply"| G["the GATE"]
    R["a person's request"] -->|"asys register"| G
    H["htbs: ssh GATE tw-connect NAME"] --> G
    G --> A["one TOML answer"]
```

---

## Known limits

- **`htbs` does not yet work end to end.** Its `cgitsync bootstrap` fails in two places. For a
  USRX it fails because the twin's `.local` repository cannot be read. For everyone, cgitsync
  9.6.0 refuses the GATE's name (for example `MOLO1`) as a git provider name in `.local`.
- **Nothing on this page has run on a real host.** It is tested on fake machines and in a
  sandbox, where `cgitsync` and `pixi` are stand-ins.

## Words used

| Word | Meaning |
|---|---|
| `NAME` | the short name of a served twin, for example `exampletwin` |
| `TW` | the repository name: `prefix-NAME`, for example `ht-exampletwin` |
| `i` | the number of the twin's state; it grows when the twin changes |
| `ASYS` | `/opt/adminSys/.pixi/envs/py/bin/asys`, run as root |

All names below are invented. Real addresses and keys stay in the secrets repository.

```bash
ASYS=/opt/adminSys/.pixi/envs/py/bin/asys
```

## Step 1. Install what serving runs

First make `/opt/adminSys` as in the README,
[*Getting ready for host installation*](../README.md#getting-ready-for-host-installation)
(it puts `pixi` in `/usr/local/bin`, which serving also uses). A serving GATE needs two more
things. **`asys` does not install them.** `asys twin-ready` checks them on a serving GATE, as the
checks `cgs-env` and `genkey-env` of the report `twin (serve)`.

```bash
cd /opt/adminSys
sudo pixi install -e cgs                      # cgitsync, run at each call
sudo git clone https://github.com/flipoyo/sshKeyGen.git /opt/adminSys/sshKeyGen
cd /opt/adminSys/sshKeyGen
sudo pixi install                             # genkey 2.7.0 or later, for the temporary keys
sudo chown -R root:root /opt/adminSys         # again, after the installs
sudo chmod -R go-w /opt/adminSys
```

**The checkout must be changeable by root only.** The `gate` role refuses to install
`tw-connect` when the folder, a folder above it, its `src`, `.pixi/envs` or `sshKeyGen` can be
written by anyone else. The message names the path.

## Step 2. Declare the serving GATE

Edit the host's declaration in the secrets repository (`secrets/hosts/<NAME>.toml`). Add your
own key, and the two new tables:

```toml
[gate]
name = "gate-example"
roles = ["base", "ssh-harden", "gate"]

[host]
orx  = ["alice"]

[keys]                                    # public keys only, of logins in [host]
alice = ["ssh-ed25519 AAAA... alice@laptop"]

[serve]
gate = "EXAMPLEGATE"                      # the ssh alias of this GATE, upper case
prefix = "ht"
transfer = "gitlab:example-org"           # provider:owner of the twins
branch = "HT-BETA"
fallback_branch = "main"
twins = ["exampletwin"]                   # the NAMEs served
```

All six keys of `[serve]` are required. No login or account may look like a served place
(`exampletwin-1`). No `[[twin]]` table is needed to serve.

The GATE keeps **its own copy**, `/etc/adminsys/gate.toml`. It is the reference for logins and
keys on that host. Put it there once:

```bash
# on your machine
scp secrets/hosts/GATE.toml GATE:gate.toml
# on the GATE
sudo install -d -m 0755 /etc/adminsys
sudo install -m 0600 -o root -g root ~/gate.toml /etc/adminsys/gate.toml
rm ~/gate.toml
cd /opt/adminSys
sudo bin/sys plan /etc/adminsys/gate.toml      # read it
sudo bin/sys apply /etc/adminsys/gate.toml
```

**Keep a second ssh session open.** On a serving GATE, `apply` writes the sshd line
`AllowGroups as-usrx <sudo group>`: from then on, only registered people and administrators can
log in. The plan refuses when no administrator has a key.

## Step 3. Make the keys of the GATE

The user `as-orx` reads and writes the twin's two repositories with temporary keys. You make
them; `asys` never makes or reads a private key. Use one `--repo` for each repository of each
served twin.

```bash
cd /
sudo -u as-orx -H /opt/adminSys/sshKeyGen/.pixi/envs/default/bin/python -I -m sshKeyGen \
  temp create --name orx --provider gitlab --lifetime 30d \
  --repo example-org/ht-exampletwin --repo example-org/ht-exampletwin-pipeline \
  --dir /var/.cgs/.tempkeys
```

Register each public key printed at the provider, as a deploy key of its repository, **with
write access, on both repositories**.

**The keys end, and nothing warns you before they do.** Without `--lifetime` they last 12 hours;
30 days is the most. Note the end date, and before it, run `temp revoke --name orx --dir /var/.cgs/.tempkeys` (same way of running genkey), create
them again, register the new public keys and delete the old ones at the provider. `temp list
--dir /var/.cgs/.tempkeys` shows the end dates.

## Step 4. Tell `as-orx` the provider's host keys

`ssh` refuses an unknown server, and `asys` does not write this file. Fill it by hand:

```bash
f=$(mktemp)
ssh-keyscan gitlab.com > "$f"
ssh-keygen -lf "$f"       # compare EVERY line with the fingerprints the provider publishes
sudo install -d -o as-orx -g as-orx -m 0700 /home/as-orx/.ssh
sudo -u as-orx tee -a /home/as-orx/.ssh/known_hosts < "$f" > /dev/null
rm "$f"
```

Stop if a fingerprint differs. Then check keys and host keys together:

```bash
cd /
sudo -u as-orx -H /usr/local/lib/tw/tw-keys orx          # prints one path, a .gitconfig
sudo -u as-orx -H env GIT_CONFIG_GLOBAL=/var/.cgs/.tempkeys/orx.gitconfig \
  git ls-remote git@gitlab.com:example-org/ht-exampletwin.git
```

## Step 5. Prepare the twin's repositories

**Create the branch `<TW>_<branch>` on `<TW>-pipeline`, once per twin, before the first
`tw-connect`.** `asys` creates no branch, and the first state cannot be recorded without it.
From your own machine, with your own access:

```bash
git clone git@gitlab.com:example-org/ht-exampletwin-pipeline.git
cd ht-exampletwin-pipeline
git push origin origin/main:refs/heads/ht-exampletwin_HT-BETA
```

The twin's own repository must also hold:

| File | Rule |
|---|---|
| `pixi.toml` or `.config/htas.pixi.toml` | at least one; the second replaces the first in the delivered folder |
| `.config/htas.pixi.toml`, `.config/htas-dev.pixi.toml` | sent in the answer; each has a `[tasks]` table with the one task `htas` or `htas-dev` |
| `.config`, `pixi.toml`, `pixi.lock`, `.pixi` | never symbolic links |

`pixi install` runs the install code of the twin's packages as `as-orx`, which holds the keys.
Serve only twins you trust.

## Step 6. Install the twin and check

`htbs` waits 300 seconds. Install ahead so that the first call is short:

```bash
sudo $ASYS twin install exampletwin
sudo $ASYS twin-ready /etc/adminsys/gate.toml      # the report "twin (serve)" must be ok
```

## Register a person

`htbs` prints a request. It looks like this:

```toml
kind = "tw-connect"
name = "exampletwin"
gate = "EXAMPLEGATE"
login = "carol"                                   # optional
public_keys = ["ssh-ed25519 AAAA... carol@laptop"]
```

1. **Check who sent it.** The request is only their word.
2. Save it on the GATE as `request.toml`.
3. Look first, then register:

```bash
sudo $ASYS register request.toml --dry-run          # writes nothing
sudo $ASYS register request.toml                    # USRX
sudo $ASYS register request.toml --profile devx     # or orx
```

`asys` shows the login and each key's fingerprint. Ask the person to read you theirs
(`ssh-keygen -lf KEY.pub`) by another way, then answer `y`. It saves the declaration and applies
the whole `gate` role.

| `asys` refuses | What to do |
|---|---|
| no login in the request | give `--login L` |
| the account named in the request already exists | check it is the same person, then give `--login L` |
| login already declared, reserved name, unknown twin, no public key | correct the request or the declaration |

To remove a person:

```bash
sudo $ASYS unregister carol --dry-run
sudo $ASYS unregister carol
```

It locks and expires the account, takes it out of the administrators and the profiles, and
removes its whole `authorized_keys`. The account and its home stay. **An open session is not
cut.** You cannot remove yourself, the last ORX login, or the only ORX login with keys.

### Copy the declaration back — after every change

`register` and `unregister` change the GATE's copy only. Copy it back to the secrets repository,
or the next copy you send to the GATE will undo the registrations.

```bash
# on the GATE
sudo install -m 0600 -o "$(id -un)" /etc/adminsys/gate.toml ~/gate.toml
# on your machine (secrets unlocked), then commit in the secrets repository
scp GATE:gate.toml secrets/hosts/GATE.toml
ssh GATE rm gate.toml
```

## What a call does

A registered person's `htbs` runs `ssh GATE tw-connect NAME`. A login can check its profile with
`asys-profile` (`orx`, `devx`, `usrx` or `unregistered`).

| Place on the GATE | Holds | Who |
|---|---|---|
| `/var/.cgs` | the installed twins, their states, the temporary keys | `as-orx` only |
| `/home/NAME-i` | the project's tracked files and its installed environment, read-only | every registered person; a USRX works here with `pixi run htas` |
| `/data/NAME-i` | a DEVX's results, `.local.git`, `pixi.toml` | DEVX and ORX, **never USRX** |

A DEVX or ORX login also gets links `~/htbs-<date>/TW` to the current `.local.git`. Every state
is kept: **nothing is removed**, so watch the disk space.

## The same, in bash

To see or do a step by hand, ask for the bash. These run nothing:

```bash
$ASYS tw-connect exampletwin --dry-run               # the steps of one call
sudo $ASYS register request.toml --dry-run           # the commands of a registration
/usr/local/lib/tw/tw-keys --dry-run orx              # serving the keys to git
```

## When a call fails

Nothing is printed on standard output; the reason is on the error stream. The full log is
`/var/log/asys-serve-<TW>.log` (root only).

| Exit | Meaning | What to do |
|---|---|---|
| 1 | a step failed | read the message and the log; run again |
| 2 | bad `NAME` or wrong arguments | fix the command |
| 3 | not registered, or no profile | register the person |
| 5 | this GATE does not serve that twin | check `[serve] twins` |
| 6 | another call is at work | run again |

- **The first ssh fails:** step 4 (`known_hosts`) or step 3 (keys ended or not registered).
- **The freeze fails on the pipeline:** the branch of step 5 is missing.
- **A state number is "taken":** an earlier freeze stopped half way. Remove that tag by hand;
  `asys` never deletes one.
- **The call was cut after 300 seconds:** call again; the install goes on or is finished.
