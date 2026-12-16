# adminSys-secrets

*Created: 2026-12-14*

This repository holds what is specific to your servers and must not be readable by
everyone: the host inventory (`hosts.toml`) and the declaration of each host
(`hosts/NAME.toml`). Everything in it **except this file and `.gitattributes`** is encrypted
by git-crypt. It is mounted at `secrets/` by adminSys's `.config/asys-dev-beta.cgs`.

```mermaid
graph TD
    T["template<br/>docs/secrets-repository-template/"] -->|"copy"| R["adminSys-secrets"]
    R -->|"git-crypt init, then real addresses"| H["hosts.toml, hosts/NAME.toml<br/>encrypted"]
    H -->|"asys hosts env --write"| E["~/.config/adminsys/hosts.env"]
```

## This is the first content

This folder is the template of the repository's first content, kept in adminSys. **The
owner performs the init and the push**; no agent creates or pushes this repository.

1. Create the new private repository `adminSys-secrets`, with a `main` branch, and clone it.
2. `git-crypt init` first, then export the key **outside** the repository.
3. Copy the content of this template folder to the root of the clone, then drop the
   `.example` suffix (`hosts.toml.example` to `hosts.toml`, `hosts/NAME.toml.example` to
   `hosts/HTB1.toml`, and so on, and `gitattributes.example` to `.gitattributes`) and put the
   real addresses. The `.gitattributes` is renamed here too, so that it is not live inside
   adminSys.
4. `git-crypt status -e`: every file but `README.md` and `.gitattributes` must be listed as
   encrypted. Repeat it before every push.
5. Only then the first commit and push.

The order matters: a file committed in clear text, even once, stays in history.

## Rules

- The key is the secret: lose it and the content is gone.
- Register the key once with `pixi run genkey crypt-add secrets`, then `pixi run genkey crypt-unlock secrets` to
  work and `pixi run genkey crypt-lock` when done. `git-crypt unlock <keyfile>` is only the way back.
  The key place is `~/.cgs/.ukey`.
- Reach a host with `ssh molo1`, using the `Host` block that genkey writes.
- An unlocked clone lives on the admin's own machine only, never on a host.
- Neutral file names and commit messages: git-crypt hides contents, not names.
- No private SSH key in this repository.

Details: `docs/04-secrets-git-crypt.md` in adminSys.
