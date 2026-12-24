# Changelog

Versions follow [Semantic Versioning](https://semver.org). The version is written in
`pixi.toml`, `pyproject.toml` and `lib/common.sh`.

## 0.8.0

A GATE can now serve `tw-connect NAME`, the request `htbs` sends over ssh.

- **Serving.** A `[serve]` table in the declaration makes a host a serving GATE. `asys tw-connect
  NAME` installs the twin on the first call, updates it, records a new state (`release freeze`)
  only when its content changed, delivers it in `/home/NAME-i` and, for a DEVX, in `/data/NAME-i`
  with a `.local` repository, and answers with one TOML document. `asys twin install NAME` does
  the install ahead of the first call.
- **Registration.** `asys register` adds the person an `htbs` request names, with their public
  keys (`[keys]`), and applies; `asys unregister LOGIN` cuts the access first, then applies. A
  login written in a request never takes over an account that exists: only `--login` does.
  `unregister` refuses the caller and the last ORX login that can get in.
- **Who may enter.** A serving GATE admits `as-usrx` and the administrative group only
  (`sshd AllowGroups`), refused when no administrator would keep a key. It also installs
  `asys-profile`. Public keys are now written as their user, never as root.
- **Changed: `tw-connect`.** The command is `tw-connect NAME`. `tw-serve`, its per-account sudo
  lines and the `dev` forms are removed: one sudo rule, for `as-usrx`, runs `tw-gate`. It is
  installed on a serving GATE only, and only from a checkout that root alone can change.
  `asys rebuild twin` now bootstraps the twin recipe as its account.
- **Changed: `asys twin-ready`.** The `serve-*` checks are replaced by one host report of a
  serving GATE, `twin (serve)`: the plan is empty, `as-usrx` may run `tw-gate`, and `as-orx` can
  use the `cgs` environment and `sshKeyGen`.
- **By hand, on a serving GATE.** A checkout owned by root with its `cgs` environment and
  `sshKeyGen` installed, the temporary keys (`genkey temp create`), the `known_hosts` of
  `as-orx`, and the branch `<TW>_<branch>` on `<TW>-pipeline`, once per twin. The temporary keys
  live 30 days at most: serving stops unless ORX makes and registers new ones.
- **Documents.** New `TUTOS/Serve-a-twin.md`; `README.md`, `docs/02-accounts-and-access.md`
  and the three other host tutorials follow.
- **A host that ran 0.7.0** keeps `/usr/local/lib/tw/tw-serve` and, unless it serves, the old
  `tw-connect` and `/etc/sudoers.d/tw-connect`: `asys` removes nothing.
- **Not yet working with `htbs`.** A USRX bootstrap still stops on the `.local` it may not read,
  and ComplexGitSync 9.6.0 does not accept the `MOLO1:` address the answer gives.
- Ran on: an Ubuntu workstation only, on fakes and in the sandbox (1110 passed, 7 skipped for
  lack of podman), and `cgitsync` 9.6.0 by hand against local stand-in remotes. **Not run** on
  AlmaLinux, on any real host, with a real provider or with the `htbs` client.

## 0.7.1

Fixes of 0.7.0 found by the new sandbox tests, and the end of AccessProfiles.

- **A twin `.cgs` folder is now closed to everybody but the account.** The default ACL of the home
  was handed down to it, so the DEVX profile could write it and the USRX profile could read it.
  It now has no ACL and no group or other bit; an apply closes one found open and shows one
  change for it.
- **`asys twin-ready` sees ACLs on Ubuntu.** It probed with the external `test`, which in uutils
  reads the mode bits only; it now uses the bash builtin.
- **`tw-serve` finds `pixi` on the RHEL family**, whose `secure_path` leaves out `/usr/local/bin`.
- **Sandbox tests.** `tests/sandbox/` runs the real `asys apply`, `setfacl`, `sudo`, `tw-connect`
  and `tw-serve` on a throwaway machine made of user namespaces, with no root and no container
  engine, and judges what each person is then allowed. It skips, saying why, where the machine
  cannot build it, and `pixi run test` now prints every skip reason.
- **Documents.** `TUTOS/Groups-logins-ACL.md` and `TUTOS/Install-a-GATE.md` say who makes the
  `.config` folder of a twin and how `.cgs` is closed; `docs/06` says what a new apply shows.
- **AccessProfiles is dropped.** The closure on MOLO1 was never run and will not be: MOLO1 keeps
  its hand-made setup, and the access model runs for real the first time on HTB1.
- Ran on: an Ubuntu workstation only, on fakes and in the sandbox (722 passed, 7 skipped for lack
  of podman). The RHEL cases of the sandbox are detection and commands on an Ubuntu kernel.
  **Not run** on AlmaLinux or on any real host.

## 0.7.0

AccessProfiles, waves F0, A and B: the host-wide profiles `as-orx`, `as-devx` and `as-usrx`, the
twins' ACLs, `tw-connect` and `tw-serve` installed by `asys`, and four new verbs. **Breaking:** a
declaration with `[[person]]` is refused. The documents follow in the same version (see the
*Documents* bullet).

- **Declaration.** `[host]` reads `orx`, `devx` and `usrx`, three lists of logins; a login is
  written once, in its highest profile, and the cascade is derived (an ORX login is in all three
  profiles, a DEVX login in two). `[[person]]` is refused with its reason, as `[gate] level` is.
  A login or an account starting with `as-` (and `devx-`, `usrx-`) is reserved and refused.
- **Profiles.** `asys users` makes the three profiles as locked users with their own group and a
  `0700` home, the logins, the members of every group, and the per-twin groups `devx-<account>`
  (the account and DEVX) and `usrx-<account>` (USRX). The twin's own group never holds a human
  login. ACLs are set before any member is removed. Every login gets
  `/home/<login>/twin/<account>` for every twin.
- **ACLs.** New resource `TreeAcl` (the ACL of a directory's content to a depth, secret folders
  excluded, symbolic links never followed) and new resource `File` (a file written only after a
  check command, `visudo -cf` for the sudoers rule). A twin's home, `/var/twin`, `/data/twin` and
  `/var/lib/twin-keys` get the ACLs and modes of AdditionalSpecs 8.16; USRX never reads `/data`.
- **tw-connect.** `share/tw/tw-connect` and `share/tw/tw-serve` and
  `/etc/sudoers.d/tw-connect` are installed by the new role `tw-connect`, which `gate` lists after
  `twin-host`. `tw-connect <TW> [<i>] [dev <str>]` reaches the account `ht-<TW>-<i>`, or `ht-<TW>`
  with no generation; a profile runs only `tw-serve`, through sudo.
- **Verbs.** `asys users`, `asys system`, `asys rebuild host` and `rebuild twin`, each printing its
  plan, asking, then applying; `asys twin-ready` is read-only and reports the ORX, DEVX and USRX
  sides of each twin, with exit code 4 when a twin is not ready. `bin/sys` still forwards only
  `plan` and `apply`.
- **Lint.** `pixi run lint` now reaches `share/tw`.
- Private spec tree: AdditionalSpecs 8.16 is new, 8.2, 8.6 and 8.13 are amended (8.13.7 D1, D5
  and D6 are marked superseded), and the digest holds one line per new rule.
- **Documents (wave B).** The README opens with the four commands and a table of what ORX, DEVX
  and USRX each run and get, and says once how to run them (the root-owned `asys`, since `bin/sys`
  forwards only `plan` and `apply`). New `TUTOS/Groups-logins-ACL.md` (profiles, groups, ACLs,
  `tw-connect`) and `TUTOS/Host-security-levels.md` (the levels of a host; the hardening is
  proposed, not applied). `TUTOS/Install-a-GATE.md`, `TUTOS/Config-server-Infra-DigitalTwin.md`,
  `docs/02` and `docs/06` follow the profiles; the throwaway test logins are gone.
- Ran on: the workstation only, on fakes (650 passed, 7 skipped; lint-py and fmt-check clean).
  **Not run on any host:** no apply on MOLO1, no `getfacl`, no `visudo`, no `sudo -l`, no
  `tw-connect` or `twin-ready` on a real machine. The closure row (a fresh plan on MOLO1 ends
  `0 to add, 0 to change`) and the recipe renaming it needs are the owner's.

## 0.6.8

CawaqsToolchain, wave 0 and lanes T and M: the rule that a twin builds with its own pixi
toolchain, and the `build` role kept as the safety net of MOLO1 and HTB1 until then. Spec, two
documents and one test; no script and no code changed.

- Private spec tree, `AdditionalSpecs.md` 8.13.2 and 8.13.5, and `digest.md` (two lines): a twin
  builds its compiled code in the pixi environment of the project that declares it
  (`pixi run -m <path> <task>`, conda-forge toolchain, never the host's compilers); a GATE host
  needs only what `base` installs; `build` is for a project installed outside pixi and, until the
  twin builds through cawaqs's pixi on both hosts, the safety net of MOLO1 and HTB1. It is then
  dropped from both declarations after GD, and the packages stay installed (`asys` removes
  nothing).
- `TUTOS/Install-a-GATE.md`: the `build` row of the roles table says when it is needed; a block
  *To run, not ran* gives the owner the edit of MOLO1's declaration and the commands.
- `README.md`: the `--with build` line says it is only for a project built outside pixi.
- `tests/test_role_build.py`: on each family, the group `build` installs gcc, gfortran, make,
  bison and flex, and the test fails if one package is dropped (Debian: gcc, gfortran, make,
  bison, flex; RHEL: gcc, gcc-gfortran, make, bison, flex).
- Ran on: the workstation only (533 passed, 7 skipped; lint-py clean). **Not run on any host:**
  rows 3 and 4 of the ticket (`build` declared on MOLO1, `plan`, two `apply`, and the five
  `--version` as the twin's account) are the owner's to run; no family was exercised on a
  machine.

## 0.6.7

Tickets and roadmap only, no script or document of the admin changed: the roadmap TowardsHTBS is
readable again (plan RoadmapReadability, archived).

- Private spec tree, `Roadmap/TowardsHTBS_Roadmap.md`: section 3 is one short table per Operating
  Space (ht-synthcase-1, adminSys, HTBS, HTAS, cawaqsviz, cawaqs, sshKeyGen, atCGS,
  ComplexGitSync), each row with its kind (`plan`, `short`, `request`, `own`, `check`), a status
  of `done`, `ready` or `waiting`, and one name per ticket. 7,756 words became 3,791; no table cell
  is over 160 characters; section numbers 1 to 7 and the open-point numbers are unchanged.
- New `Roadmap/TowardsHTBS_Log.md`: the history, the settled points, the done tickets and every
  removed passage in its old words, with the line-by-line check of the move in its section 5.
- `DevTickets/README.md`: the five kinds, the one-name rule after a transfer, the Log.
- Roadmap: a short section at the top, *Next up*, one line per role (ORX, DEV1 to DEV4): what to do
  now, what comes then, what is not yet, the state of 2026-12-20 read from sections 3, 4 and 7.
- Ran on: the workstation only (a script comparing the 454 lines of the old roadmap with the new
  roadmap and the Log; five replaced headings). No host touched.

## 0.6.6

Documentation only: what MOLO1 settled, so the next hosts do not stall on it.

- `TUTOS/Install-a-GATE.md`: the status block and the three *Not yet verified* blocks now say what
  ran on MOLO1 (Debian 13, three applies, the second and third changing nothing) and what has not
  (AlmaLinux and RHEL, the group-writable refusal on a host). Step 2 points to the README section
  *Getting ready for host installation* as the one recipe (pinned pixi, public https clone, no
  cgitsync bootstrap on the host).
- `README.md` status paragraph: the third apply (0.6.5, 0 changes) and that nothing has run on
  AlmaLinux yet.
- Private spec tree: Htb1Takeover has a *Proved on MOLO1* section (recipe, findings, what is not
  proven, the acceptance that remains).
- Ran on: MOLO1 Debian 13 by the owner for the third apply (0.6.5: `= package nftables`, applied 0
  changes); the workstation for the gates. No code changed.

## 0.6.5

The closing release of Molo1Takeover (with 0.6.4's closing): the fail2ban finding is fixed.

- `os/debian/packages.ini`, group `security`: `nftables` is installed, before `fail2ban`. Debian 13
  makes fail2ban ban through nftables (`jail.d/defaults-debian.conf`), and without the package the
  jail ran and counted bans but nothing blocked. New test
  `test_debian_security_installs_what_fail2ban_bans_with`. RHEL was read, not run: its `security`
  group has `firewalld`, which pulls nftables, so it needs no change (not run on a real AlmaLinux
  host).
- `TUTOS/Install-a-GATE.md`, `base` row: says the intrusion guard needs nftables on Debian.
- MOLO1 got `nftables` by hand first (owner, 2026-12-16): before it, no `nft`, no `f2b` chain; after
  it and a restart of fail2ban, a test ban of a documentation address appeared in the ruleset and
  its unban removed it. The next `asys apply` on MOLO1 shows `= package nftables`. A host applied
  with 0.6.4 or earlier has nftables only if someone installed it: one `git pull` in `/opt/adminSys`
  and `asys apply` installs it.
- The short ticket `fail2ban-nftables` is closed. The `/bin/sh` shell of the test logins is
  accepted (locked accounts, checked with `sudo -u`).
- Ran on: MOLO1 Debian 13 by the owner for the confirmation by hand; the workstation for the tests
  (531 passed) and `lint-py`.

## 0.6.4

Molo1Takeover closed (Gate B); G4 was reached on 2026-12-16 with 0.6.3. Specs and tickets only.

- ht-synthcase-1 leaves the plan: `synthcase-readiness` is a new roadmap task to allocate (short
  ticket), and the dependency ticket synthcase-molo1-cgs stays in `dependencies/` until it is done.
  Lane C1, row 9 and the `genkey where` check go with it.
- The four spec lines that named `AsPackageFinal` (CLAUDE.md, `.localSpec/AGENT.md`, AdditionalSpecs
  section 1, `audit.md` row 3) now cite Molo1Takeover (archived).
- Molo1Takeover archived with its deep copy; the roadmap TowardsHTBS updated (G4 date, Htb1Takeover
  ready, open points 7 and 18); Htb1Takeover starts with the read-only plan of HTB1 (lane H0).
- Open, accepted by the owner: `fail2ban-nftables` and the `/bin/sh` shell of the test logins.
- Ran on: nothing new (MOLO1 Debian 13, owner-run, as in 0.6.3); the workstation for the gates.

## 0.6.3

Molo1Takeover, Gate A: MOLO1 is administered (the ticket stays open; wave B remains).

- First real run of `os/debian`: a Debian 13 host, installed from `/opt/adminSys` (a root
  `git clone`, pinned pixi), planned, applied (56 changes, no failure) and applied again (`0 to
  add, 0 to change, 87 unchanged`); a new login by key after `ssh-harden`. Evidence in
  `docs/06` section 5 (places, modes, the level checks with two test logins).
- `README.md` status paragraph: the roles have run once on a real Debian host; nothing yet on a
  container or AlmaLinux, and the group-writable refusal is not shown on a host. `audit.md` row 2
  updated.
- Findings 9 to 12 recorded for Htb1Takeover; short ticket `fail2ban-nftables`.
- Ran on: MOLO1 Debian 13 (owner-run root steps: survey, plan, two applies, test logins); the
  workstation for `pixi run test` (530 passed) and `lint-py`. Fakes are no longer the only evidence.

## 0.6.2

Molo1Takeover, lane M1 started (the ticket stays open).

- Containers are opt-in: the `containers` group is out of the default package groups
  (`src/adminsys/os/packages.py`), because apptainer has no Debian 13 candidate and a missing
  package stops the apply before pixi, the firewall, sshd and the gate. The group still exists.
- `README.md`: new section *Getting ready for host installation* (pinned pixi binary, `git clone`,
  `pixi install -e py`, ownership and modes, `bin/sys detect`, the declaration copied by `scp` and
  removed after).
- Tickets (private spec tree): the findings of the first root plan on MOLO1 are recorded for
  Htb1Takeover, row 2 of the acceptance rewritten, short tickets `pixi-pin` and
  `group-members-same-run`.
- Ran on: MOLO1 (Debian 13) for the read-only survey and one root `asys plan`, run by the owner; no
  apply yet. `pixi run test` (530 passed) and `lint-py` on the workstation.

## 0.6.1

- The pixi task `genkey` is an ad-hoc command (`pixi run --manifest-path .genkey/pixi.toml python
  -m sshKeyGen`) that keeps the caller directory. As a nested task it ran inside `.genkey/`, so a
  relative repository such as `secrets` pointed into `.genkey/` and genkey refused it.
- Tickets and roadmap only (private spec tree): a dependency request for sshKeyGen
  (`genkey-secret-handling`, rank 1-4), a priority request outside the roadmap
  (`host-memory-clean-up`), step-2 points on profiles pro and perso in three requests, the short
  ticket `identity-profiles`, and the roadmap TowardsHTBS updated to match.
- Ran on: the workstation only (task checked up to genkey's password prompt); no host, `$MOLO1`
  and `$HTB1` untouched.

## 0.6.0

Molo1Takeover, first steps (the ticket stays open; the MOLO1 run, the conformity check and the
read-only plan of HTB1 are still to do). **Tested on fakes only**: no real host was touched.

- The twin-host role makes `/home/<account>/.cgs` (owner `<account>`, mode left as found) and
  `/home/<account>/.cgs/.ukey` (`0700`, empty), genkey's place; `/home/<account>/.ukey` is no
  longer made. No host was applied with the old place, so nothing migrates. A `Directory` with
  `mode=""` leaves the mode as found (not set, not checked).
- Documents say `pixi run genkey crypt-add`, `crypt-unlock`, `crypt-lock` for the secrets
  repository (`git-crypt unlock` with a key file only as the way back) and `pixi run genkey create
  --server molo1 --hosts-file secrets/hosts.toml` then `ssh molo1`; new pixi task `genkey`.
- New `docs/06-data-on-a-host.md` (the places of a host, DVC store and cache per twin, no backup
  in step 1 with its risk, keys and accepted risks; its evidence section waits for the MOLO1 run)
  and `docs/02` section 11 (levels per twin).
- Frozen in AdditionalSpecs 8.6, 8.13.2, 8.13.5, 8.15.1 and 8.15.5: the places above, and a
  declaration of a PUBLIC twin lives in `secrets/hosts/<NAME>.toml`.
- Ran on: fakes only (`pixi run test`, `lint-py`, `lint`, `sys detect` on the workstation); no
  real host, `$MOLO1` and `$HTB1` untouched.

## 0.5.0

The host inventory (ticket `HostInventory`). **Tested on fakes only**: the secrets repository
does not exist yet, so `asys hosts` has never run on a real inventory, and `$HTB1` and `$MOLO1`
reaching their hosts is not proven; HostTakeover and the owner prove it at the first unlock.

- New command `asys hosts list` (names and families, never an address), `asys hosts env` (one
  `export NAME=address` line per host) and `asys hosts env --write` (writes
  `~/.config/adminsys/hosts.env`, mode `0600` in a `0700` directory, to be sourced by
  `~/.bashrc`; asys never edits it). `--secrets PATH` points elsewhere. They read
  `secrets/hosts.toml`, one table per host (name in upper case, address, port, login, family
  `rhel` or `debian`), and refuse in one line naming `docs/04-secrets-git-crypt.md` when
  `secrets/` is missing, empty, or still encrypted by git-crypt. Frozen in AdditionalSpecs 8.15.
- The inventory lives in a repository of its own, `adminSys-secrets`, encrypted by git-crypt and
  mounted at `secrets/` by `.config/asys-dev-beta.cgs` as a private/local mount; `secrets/` is
  ignored by adminSys and `secrets/README.md` is gone from this repository. An unlocked clone
  lives on the admin's own machine only, never on a host. adminSys writes no SSH `Host` block:
  sshKeyGen reads the same `hosts.toml`.
- `docs/04-secrets-git-crypt.md` is rewritten for the secrets repository;
  `docs/secrets-repository-template/` holds its first content, with documentation-range
  placeholders only.
- **The owner creates it, once:** the private repository `adminSys-secrets` on `github:flipoyo`
  (the forge URL is **derived** from the other mounts of the file, not confirmed) with a `main`
  seed, `git-crypt init`, a copy of `docs/secrets-repository-template/` with the `.example`
  suffixes dropped, and the first push only after `git-crypt status -e` lists every file but
  `README.md` and `.gitattributes`. Until it exists, a bootstrap cannot clone that mount.
- **Planned for the next release:** the `secrets/**` rule of `.gitattributes` (kept this release
  as a guard) and `bin/sys crypt-init`, with its mentions on README lines 16 and 90, go.

## 0.4.0

Host levels and data places (ticket `HostLevels`). **Everything here was tested on fake
machines only.** Nothing ran on a container or a real server: HostTakeover proves it on HTB1
and MOLO1. **The spelling of a GATE file breaks**, hence a minor version.

- The machine levels are now **ORX, DEVX and USRX**. A level is given **per twin**, by hand:
  `[[person]]` with `login`, `twin` and `level` (DEVX or USRX), one line per login and twin;
  ORX is given only by `[host] orx = [logins]`, for the whole host. `[gate] level` is gone and
  a file that still has it is refused with the reason; `DEV` and `USR` are refused and name
  the new spelling.
- Each twin has its own groups, `devx-<account>` and `usrx-<account>`; an account is at most
  27 characters, a login at most 32. DEVX on one twin gives nothing on another.
- Three data places: `/var/twin/<account>` for sensitive data (unchanged); `/data/twin/<account>`
  for development data and published outputs, `<account>:devx-<account>` `2770`, **no USRX
  access**; `/home/<login>/twin/<account>` for the twin's answer to a person,
  `<login>:<account>` `2770`. `/data` and `/data/twin` are now `root:root` `0755`. `/dat` was
  a typo and is gone.
- `asys` makes the account of a listed person when it is missing: **locked**, with no
  password, no key and no sudo (ORX logins also get `as-orx` and the administrative group).
  Put the public key by hand. adminSys never makes or stores a password, key or secret.
- A person removed from the file is removed from the twin's groups by a `~` change (new
  resource `GroupMembers`); the account is kept.
- Each person's `/home/<login>` and `/home/<login>/twin` become `<login>:<login>` `0710`, with
  an ACL giving the twin's account execute only, so the account can reach its answer folder.
  This also applies to an account that already exists: check its primary group is named after
  the login before the first apply.
- **Migration from 0.3.0.** A host applied with 0.3.0 keeps its `as-dev` and `as-usr` groups,
  `/dat` and the old modes: adminSys removes nothing. `GroupMembers` removes only from the
  twin groups; a login dropped from `[host] orx` stays in `as-orx` until removed by hand.
- `asys plan` prints no level in its header, since a host has no single level.
- Documents: the TUTOS, the README section on `asys`, and AdditionalSpecs 8.13 follow.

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
