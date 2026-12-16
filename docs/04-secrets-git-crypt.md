# 04 — The secrets repository (git-crypt)

*Created: 2026-11-27*

adminSys is a public repository. What is specific to your servers is not: real addresses,
who reaches what. It lives in a repository of its own, `adminSys-secrets`, private and
encrypted by [git-crypt](https://github.com/AGWA/git-crypt), mounted at `secrets/` by
`.config/asys-dev-beta.cgs`. adminSys tracks nothing under `secrets/`.

```mermaid
graph TD
    O["owner: create, git-crypt init, push"] --> R["adminSys-secrets<br/>encrypted"]
    R -->|"mounted at secrets/"| A["adminSys tree"]
    A -->|"unlock by hand"| H["secrets/hosts.toml<br/>secrets/hosts/NAME.toml"]
    H -->|"asys hosts env --write"| E["~/.config/adminsys/hosts.env"]
    E -->|"sourced by ~/.bashrc"| S["$HTB1, $MOLO1 in a shell"]
    H -.->|"read, never written"| G["genkey (sshKeyGen)"]
```

## 1. What it protects

The host inventory `secrets/hosts.toml` (name, address, port, login, family of each host)
and the declaration of each host, `secrets/hosts/NAME.toml`. A document of adminSys writes
`$HTB1` or `$MOLO1`, never an address.

## 2. Create it (the owner, once)

Nobody but the owner creates or pushes this repository.

1. Create the new private repository `adminSys-secrets`, with a `main` branch, on the same
   forge and account as the others.
2. Clone it, then `git-crypt init` **before the first file**, and export the key
   **outside** the repository: `git-crypt export-key ~/safe/adminsys-secrets.key`. Back it up
   somewhere independent.
3. Copy the content of [secrets-repository-template/](secrets-repository-template/) to the
   root, drop the `.example` suffix and put the real addresses.
4. `git-crypt status -e` lists every file but `README.md` and `.gitattributes` as encrypted.
5. Only then the first commit and push.

## 3. Mount and unlock

`pixi run cgitsync bootstrap .config/asys-dev-beta.cgs adminSys` clones it at `secrets/`
(the repository must exist, with `main`, before). It arrives locked. sshKeyGen's `genkey`
holds the key and does the rest. Once, on your own machine, register the repository's key:

```bash
pixi run genkey crypt-add secrets
```

`pixi run genkey` is a task of this tree that runs sshKeyGen's CLI from its mount at `.genkey/`.
It asks for `--email <your login>`, and `--name OWNER/NAME` when the clone has no `origin`
remote; each command takes `--help`.

Then, each time you work with it:

```bash
pixi run genkey crypt-unlock secrets
# ... work ...
pixi run genkey crypt-lock
```

Plain `git-crypt unlock /path/to/keyfile` (run inside `secrets/`) stays only as the way back,
if `genkey` is not available. The key place of the account is `~/.cgs/.ukey`. `cgitsync status`
shows the mount as locked or unlocked. Before unlocking, the files are opaque binary blobs.

## 4. Use it

```bash
asys hosts list                 # names and families, never an address
asys hosts env                  # export NAME=address lines on stdout
asys hosts env --write          # writes ~/.config/adminsys/hosts.env (0600, directory 0700)
```

Add this one line to `~/.bashrc` by hand (asys never edits it):

```bash
[ -f ~/.config/adminsys/hosts.env ] && . ~/.config/adminsys/hosts.env
```

A shell then knows `$HTB1` and `$MOLO1` without `asys` and without the repository unlocked.
Run `asys hosts env --write` again after the inventory changed. genkey reads the same
`hosts.toml` and writes the SSH `Host` blocks: **adminSys writes none**. To reach a host by
name, ask genkey for its block, then connect:

```bash
pixi run genkey create --server molo1 --hosts-file secrets/hosts.toml
ssh molo1
```

`$MOLO1` stays the bare address; the login and the port come from the `Host` block.

If `secrets/` is missing, or empty, or `hosts.toml` is absent, or still ciphertext, the
command refuses in one line and names this document:

- `host inventory missing: <path> is not there or is empty; mount the secrets repository at secrets/ (see docs/04-secrets-git-crypt.md)`
- `host inventory locked: <path> is still encrypted by git-crypt; unlock the secrets repository on this machine (see docs/04-secrets-git-crypt.md)`

## 5. What git-crypt does *not* hide

| Visible to everyone with access to the repository | Why |
|---|---|
| file **names** and folder layout | only contents are encrypted: use neutral names |
| commit messages, dates, authors | git metadata is not encrypted: no secret in a message |
| file **sizes**, and that a file changed | ciphertext length follows the plaintext |
| `README.md` and `.gitattributes` | left readable on purpose |

## 6. Rules

1. **Initialise before the first secret.** A file committed in clear text, even once, stays
   in history; deleting it later does not help.
2. **The key is the secret.** Lose it and the content is gone; if it leaks, change the real
   addresses and logins, not just the key. Keep two copies.
3. **An unlocked clone lives on the admin's own machine only, never on a host.** A host
   gets its own declaration from the run, not the addresses of the other hosts.
4. **No private SSH key in any repository.**
5. Run `git-crypt status -e` before every push, and `bin/sys check-public` before
   publishing adminSys.

## 7. Legacy path

`bin/sys crypt-init` enabled git-crypt under `secrets/` of adminSys itself, and the
`secrets/**` rule of `.gitattributes` stays for one more release as a guard. Both go in the
release after the host inventory: use the repository above.
