# Config server — Infrastructure HydrologicalTwin

*Created: 2026-12-01*

## Abstract — read this first

**What this document is.** How to install a server that joins the HydrologicalTwin
infrastructure: an **Operating Space** of adminSys, made by ComplexGitSync from
[`.config/asys.cgs`](../.config/asys.cgs), holding adminSys and sshKeyGen, opened in an
**external VS Code** (Remote-SSH from your workstation), from which the system is installed.

**Why it exists.** The plain install of the [README](../README.md) gives one `~/adminSys`
clone. A HydrologicalTwin server is instead a ComplexGitSync tree, like HTAS and cawaqs: the
same tool (`cgitsync`, line HT-BETA) can then report, pull and freeze it with the rest of
the infrastructure.

**Who it is for.** The admin of a new HydrologicalTwin server. You have a VS Code with the
**Remote - SSH** extension on your workstation, and a GitHub account that can open
`flipoyo/adminSys` (to register the server's deploy key).

**What you need to do with it.** Follow the steps in order, once per server.

```mermaid
graph LR
    W["your workstation<br/>VS Code + Remote-SSH"] -->|ssh| S
    subgraph S["the server"]
        B["~/adminSys<br/>seed clone: bootstrap only"] -->|cgitsync bootstrap .config/asys.cgs| O
        subgraph O["Operating Space (CGSHOME)"]
            A["adminSys/<br/>bin/sys, os/, secrets/"] --- K["adminSys/sshKeyGen/"]
        end
    end
    G["GitHub<br/>flipoyo/adminSys (private, deploy key)<br/>flipoyo/sshKeyGen (public, https)"] --> O
```

---

## Step 1. The machine and your account

Before anything here, as for any adminSys server:

1. Install the OS: [docs/01](../docs/01-os-and-partitioning.md).
2. Create your own admin account with an ssh key: [docs/02](../docs/02-accounts-and-access.md).

On your workstation, give the server a name in `~/.ssh/config`, so VS Code finds it:

```
Host htb1
    HostName <server-ip>
    User <your-admin-account>
```

## Step 2. Open the server in VS Code

In VS Code: `F1` → **Remote-SSH: Connect to Host...** → `htb1`. Open a terminal
(`` Ctrl+` ``): every command below runs **on the server**, in that terminal.

## Step 3. git, curl and pixi

```bash
sudo dnf install -y git curl         # rhel: AlmaLinux, Rocky, RHEL, Fedora
sudo apt install -y git curl         # debian: Debian, Ubuntu
curl -fsSL https://pixi.sh/install.sh | bash
source ~/.bashrc
pixi --version
```

## Step 4. The deploy key of adminSys

adminSys is private: the server needs a **deploy key**, read-only, for this one repository
(sshKeyGen's [Tutorial 4](https://github.com/flipoyo/sshKeyGen/blob/main/TUTOS/04_deploy_key_on_a_server.md)
explains why not an account key).

```bash
git clone https://github.com/flipoyo/sshKeyGen.git ~/sshKeyGen
cd ~/sshKeyGen
pixi run genkey --email you@example.org --git-provider github --deploy-key flipoyo/adminSys --host htb1
```

Paste the public key it prints in adminSys → Settings → Deploy keys, **Allow write access
unchecked**. Then:

```bash
ssh -T git@github-adminsys           # must greet "flipoyo/adminSys"
```

`~/sshKeyGen` was only needed to make the key: the Operating Space brings its own copy
(Step 7). You can delete it at the end.

## Step 5. Send ComplexGitSync through the alias

genkey's key answers only to the alias `github-adminsys`. ComplexGitSync clones adminSys as
`git@github.com:flipoyo/adminSys.git`, the URL [`asys.cgs`](../.config/asys.cgs) implies. One
git rule rewrites that URL, and only that one, to the alias:

```bash
git config --global url."git@github-adminsys:flipoyo/adminSys.git".insteadOf "git@github.com:flipoyo/adminSys.git"
git ls-remote git@github.com:flipoyo/adminSys.git HEAD     # must print a commit, no password
```

Without it, the bootstrap fails on adminSys with `Permission denied (publickey)`.

## Step 6. The seed clone

The bootstrap runs from a ComplexGitSync **outside** the project. adminSys's own pixi
environment brings one (`cgitsync`, HT-BETA), so a first clone of adminSys is the launcher:

```bash
git clone git@github-adminsys:flipoyo/adminSys.git ~/adminSys
cd ~/adminSys
pixi run cgitsync --version          # installs the cgs environment the first time
```

## Step 7. Bootstrap the Operating Space

```bash
pixi run cgitsync bootstrap .config/asys.cgs
```

It clones adminSys (ssh, through Step 5's rule) and sshKeyGen (https, no key needed) into a
new `~/.cgs/adminSys-<timestamp>/adminSys`, and ends with:

```
READY ready=true complete=true ...
  export CGSHOME=/home/<you>/.cgs/adminSys-<timestamp>/adminSys
```

That path is the **Operating Space**. `--cgs-path <dir>` puts it in `<dir>/adminSys` instead.

It also prints this, which is **expected**:

```
info: branch main is new here: 1 repository has no branch of their own yet ...
  project: sshKeyGen (wait for 'adminSys', cloned on 'main')
to create it, run:
  cgitsync branch create main && cgitsync checkout main
```

Do **not** run the suggested commands: a server only reads sshKeyGen, and its `main` is the
right branch. `cgitsync status` repeats it as a `tree is split across branches` warning.

## Step 8. Open the Operating Space in VS Code

`File` → **Open Folder...** → the CGSHOME path from Step 7. From now on, work there: the
seed `~/adminSys` is no longer used and can be deleted, with `~/sshKeyGen`.

```bash
pixi run cgitsync status             # cgshome=... (from current directory), 2 repositories, READY
bin/sys detect                       # must print a family line: rhel or debian
```

## Step 9. Install the system

The same commands as [README section 3.6](../README.md#3-use-adminsys-on-the-server), from
the Operating Space:

```bash
sudo bin/sys base                    # base tooling, firewall, fail2ban, automatic security updates
sudo bin/sys base --with build       # optional: + gcc, gfortran, flex, bison, make
sudo bin/sys update --all
bin/sys ssh-agent
sudo bin/sys ssh-harden              # ONLY once every user has a key; keep this session open
```

`ssh-harden` locks out anyone without a key: open a **second** VS Code window on `htb1` and
check that it connects before you close the first one
([docs/02, section 5](../docs/02-accounts-and-access.md)).

## Declaring the server as a GATE

Steps 1 to 9 install the server with `bin/sys`, which stays the bash bootstrap. A server
that hosts TWINs is a **GATE**: it is also declared in a TOML file kept in a private
repository of GATEs, planned with `bin/sys plan` and applied with `sudo bin/sys apply` **on the
GATE itself** (the front of `asys`), from a root-owned `/opt/adminSys` rather than from this
Operating Space; its TWINs are then installed by atCGS as each TWIN's account. The levels
ORX, DEVX and USRX are held for the whole host, as the profiles `as-orx`, `as-devx` and
`as-usrx`, and come from `[host]` in that TOML. The four commands that bring the host to it
(`asys users`, `asys system`, `asys rebuild`, `asys twin-ready`), and what to do when a step
fails, are in [Install-a-GATE.md](Install-a-GATE.md); the profiles in
[Groups-logins-ACL.md](Groups-logins-ACL.md). That path has not yet been run as root on a real
server.

## Keeping the server up to date

From the Operating Space:

```bash
pixi run cgitsync status             # what changed, repository by repository
pixi run cgitsync pull               # adminSys and sshKeyGen to their branch tips
```

## When something fails

| Symptom | Cause | Fix |
| --- | --- | --- |
| bootstrap: `Permission denied (publickey)` on adminSys | no Step 5 rule, or the deploy key is not registered | `git ls-remote git@github.com:flipoyo/adminSys.git HEAD` must work; redo Step 4 or 5 |
| bootstrap refuses to run | started from inside a ComplexGitSync tree | run it from the seed `~/adminSys` (Step 6) |
| `pixi run cgitsync`: task not found | an adminSys older than 0.1.3 | `git pull` in the seed clone |
| `tree is split across branches` | sshKeyGen is on `main`, as intended | nothing to do (Step 7) |
