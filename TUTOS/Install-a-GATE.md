# Install a GATE

*Created: 2026-12-08*

> **DRAFT.** Written from ticket `AsPackage` (wave A, lane L9) before the `asys` code is
> merged. It lists only the commands frozen in the specification (`asys detect`,
> `asys plan`, `asys apply`, `--role`, `--root`, `--yes`, `--help`, `--version`). Wave B
> (lane J3) finishes it on the merged commands; anything marked *to confirm* may change.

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
install puts adminSys in **`/opt/adminSys`**, owned by root, from `.config/asys.cgs`
(bootstrap as root with the CGS home at `/opt`, make the tree root-owned and not group- or
world-writable, then `cd /opt/adminSys && pixi install -e py` as root; the header of
`.config/asys.cgs` holds the exact commands). `apply` runs only from there. *To confirm in
wave B: the final wording of these commands.*

Root's `PATH` does not find `asys`, so on the GATE use the thin front `bin/sys`, which as
root runs only `/opt/adminSys/.pixi/envs/py/bin/asys` and refuses it if any part of its path
is writable by another account:

```bash
cd /opt/adminSys
sudo bin/sys apply ...        # or the full path: sudo /opt/adminSys/.pixi/envs/py/bin/asys apply ...
```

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
area = "/dat/twins/exampletwin"
```

The levels mirror the atCGS profiles:

| Level | File systems | Unix group |
|---|---|---|
| ORX | `/var`, `/dat`, `/home` | `as-orx` |
| DEV | `/data`, `/home` | `as-dev` |
| USR | `/home` | `as-usr` |

The level comes from the GATE TOML only, spelled ORX, DEV or USR; adminSys never reads it
from elsewhere. *To confirm in wave B: the exact keys of the TOML.*

## Step 4. Plan, on the GATE

Clone the private repository of GATEs on the GATE itself. Planning changes nothing and needs
no root:

```bash
bin/sys plan gate-example.toml       # the front of: asys plan gate-example.toml
```

Each line shows what would change and the exact shell command it runs; the last line gives
the totals. A machine already set up reports no change. The option `--role NAME` (repeatable) adds
roles to those of the file; the system roles (`base`, `gate`, ...) arrive in wave B and are
**not yet available**.

## Step 5. Apply, on the GATE

```bash
sudo bin/sys apply gate-example.toml     # from /opt/adminSys
```

It prints the same plan, asks `[y/N]` on a terminal (`--yes` skips the question; with no
terminal and no `--yes` it refuses), then runs the commands. Run it twice: the second run
changes nothing. Exit codes: 0 done, 1 error, 2 usage, 3 refused (not root, or a safety
refusal such as an sshd change that would lock an account out).

`asys detect` prints what `bin/sys detect` prints; `asys --help` and `asys --version` do as
named.

## Step 6. The TWINs

`asys apply` makes the Unix accounts, the areas and the places for keys. It does **not**
install a TWIN. Each TWIN is installed by atCGS **as the TWIN's own account**, never by root:

```bash
sudo -iu exampletwin
# then the TWIN's own install, with cgitsync bootstrap (see the TWIN's documentation)
```

*To confirm in wave B: the exact hand-over to atCGS.*

## When something fails

*To be written in wave B, from the real messages of the merged commands.*
