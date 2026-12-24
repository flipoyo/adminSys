# 06 — Data on a host

*Created: 2026-12-16 — generic (no real host, no login, no address): safe for a public repository*

**What this document is.** The data plan of a GATE host: where each kind of data lives, who may
touch it, whether it is saved, and how it moves to another host. **Why it exists.** Each place has
exactly one owner and one set of readers, and an admin must not have to guess them. **Who it is
for.** Admins of a GATE host and the DEVX of its twins. **What to do with it.** Check a host's
places against section 2; read section 3 before trusting a host with data that exists nowhere else.

A GATE host keeps several kinds of data, and each kind has one place, one set of people who
may touch it, and one way of moving. This page says where, who, how it is saved (it is not,
in step 1) and how it travels. Hosts are written `$MOLO1` and `$HTB1`; real addresses live
only in the secrets repository ([04](04-secrets-git-crypt.md)). The example twin account is
`ht-synthcase-1`.

```mermaid
graph TD
    VAR["/var/twin/ACCOUNT<br/>sensitive, account only"] --> RUN["pipeline<br/>runs as the twin account"]
    DATA["/data/twin/ACCOUNT<br/>development data + dvc-store/ + .dvc-cache/<br/>account + DEVX"] --> RUN
    RUN -->|"outputs (.bin)"| DATA
    RUN -->|"the answer"| HOME["/home/LOGIN/twin/ACCOUNT<br/>the person who asked"]
    KEY["/home/ACCOUNT/.cgs/.ukey<br/>0700, account only"] -.->|"unlocks"| VAR
    DEVX["DEVX of this twin"] --> DATA
    USRX["USRX of this twin"] --> HOME
```

## 1. The levels, in one paragraph

A login holds **ORX** (runs the whole host), **DEVX** (develops the twins) or **USRX** (uses
the twins), and the level is **host-wide**: the profiles `as-orx`, `as-devx` and `as-usrx`, declared
as logins in `[host]`. Each twin has its own Unix account and two groups, `devx-<account>` and
`usrx-<account>` (example: `devx-ht-synthcase-1`); their members are derived from the profiles.
What a DEVX or a USRX may touch is set by the ACLs of the twin's places, not by a level per twin.
How logins are declared is in [02](02-accounts-and-access.md), the model in
[Groups-logins-ACL](../TUTOS/Groups-logins-ACL.md).

## 2. Where each kind of data lives

One column per host. HTB1 is added when its takeover is done.

| Kind of data | $MOLO1 | Who reads and writes | How it moves |
|---|---|---|---|
| Sensitive data of a twin | `/var/twin/<account>`, owner `<account>`, mode `0750` | the account only; **never DEVX or USRX** | a git-crypt repository of the twin, checked out here, unlocked by the account with `genkey crypt-unlock`; pushed encrypted to its private remote |
| Development data and published outputs (`.bin`) | `/data/twin/<account>`, owner `<account>`, group `devx-<account>`, mode `2770` | the account and the DEVX profile; **USRX has no access** | DVC (below), Git for the code |
| DVC remote store and cache | `/data/twin/<account>/dvc-store/` and `/data/twin/<account>/.dvc-cache/` | the account and the DEVX profile | `dvc push` and `dvc pull` against the store; **one store and one cache per twin, none shared between twins** |
| The answer to a person | `/home/<login>/twin/<account>`, owner `<login>`, group `<account>`, mode `2770` | the login reads; the twin's account writes | the pipeline writes it when that person asks |
| The account's `.cgs` folder, parent of the key place | `/home/<account>/.cgs`, owner `<account>`, no ACL, no group or other bit | the account | it also holds the Operating Spaces the account installs |
| The place of the UniversalKey | `/home/<account>/.cgs/.ukey`, mode `0700`, empty until a session | the account only | genkey copies the sealed key files in for a session |
| `.cgitsync/.memory` and `.omniscience` of the twin's Operating Space | inside the Operating Space, under the place its `.cgs` gives | the account; the DEVX profile through Git | `pixi run cgitsync push --private` to its private remotes; recomposed elsewhere from there |
| Host inventory and declarations | not on the host: the secrets repository on the admin's machine | the admin | its private remote, encrypted |

A login's `/home/<login>` and `/home/<login>/twin` are only paths to cross (mode `0710`, one
ACL entry per twin so the account can reach its leaf). Every login gets
`/home/<login>/twin/<account>` for every twin of the host. Nothing else is made in a home.

## 3. Backup

**Step 1 has no backup of `/var/twin/<account>`.** This is a decision, not an oversight, and
it carries a risk: if the disk or the host is lost, the sensitive data that exists only on
that host is lost with it. What is in Git (code, the encrypted repository of the twin) can
be cloned again; what was never pushed cannot. For the proof of concept the owner accepts
this. Push often.

A later backup class is planned: an encrypted copy of the twin's data kept on a RAID 1
volume. Until it exists, do not treat the host as the only home of data you cannot rebuild.

## 4. Keys and the risks accepted for the proof of concept

- The `.memory` of an Operating Space is encrypted, but the risk that atCGS's note describes
  is **accepted for the proof of concept**.
- To unlock a twin's git-crypt repository, genkey copies two sealed files, `<uid>.ukey` and
  `<uid>.crypt.ukey`, into `/home/<account>/.cgs/.ukey`. `genkey crypt-lock` locks the
  repository again, but **the two sealed files stay on the host until someone removes them
  by hand.** Remove them when the session is over.
- A **symmetric key passes through the host** during an unlock. This is the proof-of-concept
  mode. The GPG mode, where no key file crosses the host, comes in 2027.
- Private twins are a later idea. Step 1 serves public twins only.

## 5. Evidence on $MOLO1

Read on `$MOLO1` (Debian 13) after three `asys apply` runs of the per-twin model of 0.6.x, the
second (0.6.3) and the third (0.6.5) ending `0 to add, 0 to change`. The twin account is
`ht-synthcase-1`. The checks ran with `sudo -u` from the ORX session.

**Superseded.** The per-twin levels and the `[[person]]` declaration behind that run are replaced by the host-wide profiles of [section 1](#1-the-levels-in-one-paragraph).
The profile model has run by hand on $MOLO1 since 2026-12-21, but **not through `asys`**: no
`asys users` run on a real host is recorded here yet. What follows shows that the places, their
owners and their refusals held; the group names of the table are those of 0.6.x.

**Check on the closure run.** `asys` sets the home of a twin to `0750` with its ACL: that `0750` is
the ACL mask (`r-x`) and is what `ls -l` shows (`drwxr-x---+`), never a group write bit. The
tutorial and the security map call it `0700` plus ACL. If a `chmod 700` on $MOLO1 reset the mask
after the ACLs were set, the first `asys users` shows one `~` on `/home/<account>`, which is
expected. In the same way a login now declared in a profile gets `/home/<login>` at `0710` with
its ACL, where it may be `0700` today. Read these `~` lines before the apply; the closure row
holds when the next plan ends `0 to add, 0 to change`.

| Place | Owner:group | Mode and ACL |
|---|---|---|
| `/var/twin/ht-synthcase-1` | `ht-synthcase-1:ht-synthcase-1` | `0750` |
| `/data/twin/ht-synthcase-1` | `ht-synthcase-1:devx-ht-synthcase-1` | `2770`, ACL user, group and other only: no `usrx` entry |
| `/home/ht-synthcase-1/.cgs` | `ht-synthcase-1:ht-synthcase-1` | `0755`, left as found (D7) |
| `/home/ht-synthcase-1/.cgs/.ukey` | `ht-synthcase-1:ht-synthcase-1` | `0700`, empty; no `/home/ht-synthcase-1/.ukey` |
| `/home/<login>` and `/home/<login>/twin` of a declared login | the login | `0710`, ACL `u:ht-synthcase-1:--x` |
| `/home/<login>/twin/ht-synthcase-1` | `<login>:ht-synthcase-1` | `2770` |

The homes of the two real persons of the host, not declared, stayed `0700`.

The table is what that run showed. Since 2026-12-24 `asys` closes `.cgs` to everybody but the
account (no ACL, no group or other bit), so a new apply shows one `~` on it.

| Check | Result |
|---|---|
| a DEVX writes in `/data/twin/ht-synthcase-1` | succeeded |
| a DEVX reads `/var/twin/ht-synthcase-1` | refused (exit 2) |
| a USRX reads `/data/twin/ht-synthcase-1` | refused (exit 2) |
| The twin's account writes the answer in a USRX's `twin/ht-synthcase-1` | succeeded; the file is `0664`, owner and group `ht-synthcase-1` |

Services `ufw`, `chrony`, `fail2ban`, `ssh` and `unattended-upgrades` were enabled and active. The
`ssh-harden` drop-in held `PasswordAuthentication no`, `KbdInteractiveAuthentication no`,
`PermitRootLogin no` and `PubkeyAuthentication yes`.
