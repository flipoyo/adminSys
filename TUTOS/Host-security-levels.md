# Host security levels of a GATE

*Created: 2026-12-22*

## Abstract — read this first

**What this document is.** The map of a GATE host: its partitions, its eight security levels
N0 to N7, who reaches which level, and the hardening that is proposed but not applied.

**Why it exists.** An admin who opens a folder to a group must know which level it belongs to
and who may already reach it. One table per question replaces the guess.

**What you will find.** The partitions, the levels, who reaches which, and the hardening
marked PROPOSED, NOT APPLIED. The ACL promises that `asys` makes for each level are frozen in
[AdditionalSpecs.md section 8.16](../.agent/.local/.localSpec/AdditionalSpecs.md) (the levels in
8.16.2); this page cites them and repeats none of them.

**Who it is for.** The admin of a GATE, and the owner who decides which hardening becomes a
ticket.

**What you need to do with it.** Read it with [Groups-logins-ACL.md](Groups-logins-ACL.md).
Treat the last section as a list of ideas, not as the state of any host.

```mermaid
graph TD
    N0["N0 system<br/>root"] --> N1["N1 twin secrets<br/>the account only"]
    N1 --> N2["N2 sensitive data<br/>account, ORX reads"]
    N2 --> N3["N3 twin keys<br/>account, ORX reads"]
    N3 --> N4["N4 development data<br/>account, DEVX, ORX"]
    N4 --> N5["N5 twin home<br/>DEVX writes, USRX reads"]
    N5 --> N6["N6 logins and profiles<br/>the owner only"]
    N6 --> N7["N7 public<br/>all"]
```

---

The map names roles and profiles only. A twin's account is `ht-$TW-$i` (or `ht-$TW` for its
latest generation); `$TW` is the twin's name and `$i` its generation.

## Partitions

The two disks are mirrored (RAID1, mdadm) and every partition is XFS, without quotas. The sizes
are those of the MOLO1 host the map was drawn from.

| Mount point | Size | Holds | Options today |
|---|---|---|---|
| `/` | 147 G | the system, `/etc`, `/usr/local` | rw, relatime |
| `/boot`, `/boot/efi` | 5 G, 0.5 G | boot; vfat for the EFI | rw |
| `/var` | 782 G | `/var/twin` (sensitive), `/var/lib/twin-keys`, `/var/.cgs` (serving GATE), logs | rw, relatime |
| `/home` | 781 G | the homes of logins, profiles and twins; the delivered `/home/NAME-i` | rw, relatime |
| `/data` | 2.0 T | `/data/twin` (development); the delivered `/data/NAME-i` | rw, relatime |
| `/tmp` | 16 G (tmpfs) | temporary files | nosuid, nodev |

## Levels

N0 is the most protected. The table says who can write, then who can also read.

| Level | Zone | Partition | Write | Also read | Mechanism |
|---|---|---|---|---|---|
| **N0 system** | `/etc`, `/etc/sudoers.d`, `/usr/local/bin`, `/usr/local/lib/tw`, `/boot` | `/`, `/boot` | root (ORX by sudo) | all, except `sudoers.d` (root) | Unix rights |
| **N1 twin secrets** | `/home/ht-$TW-$i/.ssh`, `.gnupg`, `.cgs` | `/home` | the account | nobody | 0700, never an ACL |
| **N2 sensitive data** | `/var/twin/ht-$TW-$i` | `/var` | the account | as-orx | 0750 + ACL |
| **N3 twin keys** | `/var/lib/twin-keys/ht-$TW-$i` | `/var` | the account | as-orx | 2750, group as-orx |
| **N4 development data** | `/data/twin/ht-$TW-$i` | `/data` | the account, devx-ht-$TW-$i, as-devx, as-orx | none | 2770 + ACL; never as-usrx |
| **N5 twin home** | `/home/ht-$TW-$i`, with `.config/*.cgs` | `/home` | the account; as-devx (the content, not the folder itself) | as-usrx | 0750 + ACL |
| **N6 logins and profiles** | `/home/<login>`, `/home/as-*` | `/home` | its owner | nobody | 0700 in effect |
| **N7 public** | `/tmp` | tmpfs | all | all | 1777; not made by asys |

The model only touches N1 to N6. The frozen modes and ACLs are
[section 8.16.2](../.agent/.local/.localSpec/AdditionalSpecs.md) of AdditionalSpecs; where this
table and that section differ, the section wins.

## Who reaches which level

| Profile | N0 | N1 | N2 | N3 | N4 | N5 | N6 |
|---|---|---|---|---|---|---|---|
| ORX (as-orx and sudo) | write (sudo) | sudo | read | read | write | sudo | its own |
| as-devx (DEVX) | read | none | none | none | write | write the content | its own |
| as-usrx (USRX) | read | none | none | none | none | read | its own |
| the twin's account | read | write | write | write | write | write | none |

No profile gets a shell as a twin's account or any other user. The one thing sudo gives as-usrx
is `tw-gate`, behind `tw-connect` (see section 4 of
[Groups-logins-ACL.md](Groups-logins-ACL.md)).

## What a serving GATE adds

These places come with `[serve]` ([Serve-a-twin.md](Serve-a-twin.md)); the frozen text is in
[section 8.17.3](../.agent/.local/.localSpec/AdditionalSpecs.md) of AdditionalSpecs.

| Place | Write | Also read |
|---|---|---|
| `/etc/adminsys/gate.toml` (logins and public keys), `0600` | root | nobody |
| `/etc/adminsys/serve.toml` (no login, key or address), `0644` | root | all |
| `/var/.cgs`, with the temporary keys of `as-orx` | as-orx | nobody |
| `/home/NAME-i` | as-orx | as-usrx, so every profile |
| `/data/NAME-i` | as-orx, as-devx | none; never as-usrx |
| `/var/log/asys-serve-<TW>.log`, `0600` | root | nobody |

Login is also restricted: sshd admits only `as-usrx` and the administrative group.

## Hardening — PROPOSED, NOT APPLIED

Nothing in this section is made by `asys` or run on any host. Each item says what a short ticket
would do; the owner decides which become one.

| Proposal | What a short ticket would do | State |
|---|---|---|
| `nosuid,nodev` on `/home` and `/data` | add the two mount options in `/etc/fstab` and remount, so that no setuid file or device node works there | **PROPOSED, NOT APPLIED** |
| `noexec` on `/data` | evaluate first: `/data` receives development code, and `noexec` may stop a twin's own tools; decide, then add the option | **PROPOSED, NOT APPLIED** |
| `/var/twin` isolated | move it to a partition of its own, or an encrypted volume (LUKS), if the sensitive data requires it | **PROPOSED, NOT APPLIED** |
| XFS quotas per twin on `/data` and `/home` (today `noquota`) | mount with project quotas and give each twin a limit, so one twin cannot fill the shared partition | **PROPOSED, NOT APPLIED** |
| Off-host backup of N1, N2 and N5 | RAID1 protects against a failed disk, not against a mistake or an erasure; a backup outside the host would | **PROPOSED, NOT APPLIED** |
