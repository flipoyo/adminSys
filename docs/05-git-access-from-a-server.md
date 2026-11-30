# 05 — Git access from a server: deploy keys

*Created: 2026-11-30 — generic (no host, no login): safe for a public repository*

A server that clones a **private** repository (adminSys itself, for instance) needs a key
GitHub accepts. That key should be a **deploy key** of the repository, not a key of your
account. Your laptops keep their account keys: nothing changes for them.

## 1. Account key or deploy key

| | Account key (github.com/settings/keys) | Deploy key (repository → Settings → Deploy keys) |
|---|---|---|
| Acts as | you | nobody: it belongs to the repository |
| Opens | **every** repository you can open | **one** repository |
| Rights | read and write (push, delete branches) | read-only by default |
| If the server is broken into | the attacker can write to all your repositories | the attacker can read one repository |
| Where it belongs | your own computers | servers |

The workflow that goes with it: **edit and push from your laptop, `git pull` on the server.**
The server never pushes. If it really must, tick *Allow write access* on that one deploy key:
still limited to one repository.

GitHub accepts a public key **once** (one account, or one repository). A server that reads
two private repositories needs two deploy keys, each behind its own `Host` alias in
`~/.ssh/config`. [sshKeyGen](https://github.com/flipoyo/sshKeyGen) 0.4.2 does this with
`--deploy-key OWNER/REPO` (its tutorial 04).

## 2. Which one does my server use?

From your laptop (needs the `gh` CLI, logged in):

```bash
gh api user/keys --jq '.[] | "\(.id)  \(.title)  \(.created_at)"'      # your ACCOUNT keys
gh api repos/<owner>/<repo>/keys --jq '.[] | "\(.id)  \(.title)  read_only=\(.read_only)"'  # DEPLOY keys
```

On the server:

```bash
ssh -T git@github.com                       # "Hi <your-login>!"        -> an ACCOUNT key answers
ssh -T git@github-<repo>                    # "Hi <owner>/<repo>!"      -> a DEPLOY key answers
git -C ~/<repo> remote -v                   # which URL (github.com or the alias) git uses
ls ~/.ssh/; grep -n -A4 '^Host' ~/.ssh/config
ssh-keygen -lf ~/.ssh/<key>.pub             # fingerprint, to match with GitHub's key page
```

An account key whose title names a server (or whose fingerprint matches a key found **on**
the server) is the case to fix. Also check your laptop's `~/.ssh/config` for
`ForwardAgent yes`: with agent forwarding, the server borrows your laptop's account key
while you are logged in, which root on the server can use too.

## 3. Protocol: replace a server's account key by a deploy key

Do it in this order: the new access works **before** the old one goes, so `git pull` never
breaks. Steps 1–4 on the server, 5 on GitHub, 6 on the server.

```bash
# 1. sshKeyGen 0.4.2 or later on the server
cd ~/sshKeyGen && git pull

# 2. the deploy key and its alias (writes Host github-<repo> in ~/.ssh/config)
pixi run genkey --email you@example.org --git-provider github --deploy-key <owner>/<repo> --host <server-name>
```

3. Paste the printed public line at `https://github.com/<owner>/<repo>/settings/keys`
   (*Add deploy key*), title = the server's name, **Allow write access unchecked**.

```bash
# 4. switch the clone to the alias, and prove it works
ssh -T git@github-<repo>                                   # must name <owner>/<repo>
git -C ~/<repo> remote set-url origin git@github-<repo>:<owner>/<repo>.git
git -C ~/<repo> pull                                       # must work
```

5. On GitHub, **delete the old account key** of the server: github.com/settings/keys, or
   `gh api -X DELETE user/keys/<id>` with the id from section 2. Deleting it is what removes
   the risk; the steps above only make it painless.

```bash
# 6. on the server, remove the old key so ssh stops offering it
#    (find it with ssh-keygen -lf: the fingerprint of the key you deleted in 5)
rm ~/.ssh/<old-key> ~/.ssh/<old-key>.pub
#    and delete its "Host github.com" block from ~/.ssh/config (edit the file)
ssh -T git@github.com                                      # now: Permission denied (publickey)
git -C ~/<repo> pull                                       # still works, through the alias
```

`Permission denied` on `github.com` is the expected result: the server no longer acts as you.

## 4. Every admin, every departure

- Each admin who needs the repository on the server makes **their own** deploy key there
  (a repository accepts several); the title names the person and the server.
- When someone leaves ([02, section 8](02-accounts-and-access.md)), delete their deploy keys
  along with their account on the server.
- Audit ([02, section 9](02-accounts-and-access.md)): the deploy-key list of each private
  repository is part of "who has access today".
