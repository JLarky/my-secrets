# Setting it up from scratch

This guide recreates the whole setup:

- **The approval server**: this app, on Vercel.
- **One machine**: a headless Linux VPS whose Secret Service keyring is unlocked only after you approve it on your phone.

It was written against Ubuntu 26.04 (arm64), Node 24 and 26, Python 3.14 and secretsd commit `1ed5d6e`. A second VPS was set up from this guide alone to check it.

How it fits together: [README.md](README.md). Wire format: [PROTOCOL.md](PROTOCOL.md).

## Before you start

**What you're protecting.** The VPS's keyring (for example the one `cf` stores its credentials in) is encrypted with a key that **never lives on the VPS**. The Vercel app derives that **keyring key** from a **root key** (`KEYRING_ROOT_KEY`) that exists only on Vercel. It releases the key only when all three of these hold:

1. The request comes from the machine's listed IP.
2. The request is signed with the machine's private key.
3. You signed in and approved the request after matching an 8-character code.

**The one rule that makes it work: the VPS must not be able to deploy the server.** Anything that can deploy the app can read the root key. That means a Vercel token, write access to the Git repo Vercel builds from, or a Cloudflare/other token for wherever you host it. So:

- Don't install the Vercel CLI or a Vercel token on the VPS.
- Don't give the VPS push access to the deploying repo. Alternatively, turn off automatic builds and deploy by hand after reading the diff (see [step 1.5](#15-harden-the-project)).

**What you need:**

- A GitHub account and a Vercel account (the Hobby plan is fine).
- A Linux VPS with a **static public IPv4** and a user with a systemd user session.
- A phone or laptop to approve from.

---

## Part 1: The approval server (Vercel)

### 1.1 Get the code into your own repo

Fork or copy this repository. Vercel deploys from your copy, and the VPS clones from it read-only.

### 1.2 Create the Vercel project

In Vercel, go to **Add New → Project** and import your repo. Then set:

| Setting | Value |
|---|---|
| Root Directory | `keyring-approver` |
| Framework Preset | Hono (auto-detected) |
| Build / Output settings | defaults |
| Node.js version | 24.x (from `package.json` `engines`) |

Deploy it once **without any environment variables**. This is safe:

- `/login` answers 503 ("not configured").
- The unlock API answers 503.
- `/hash` already works, and you'll use it in the next step.

### 1.3 Generate the secrets on a trusted device

Open `https://<your-app>.vercel.app/hash` on your phone or laptop. Everything on that page runs in the browser, and nothing you type is sent anywhere.

- **Admin password hash:** choose a long, random admin password and keep it in your password manager. Then enter it twice and copy the `$argon2id$…` string.
- **Random secret:** click Generate **twice**. The first value is for `SESSION_SECRET` and the second for `KEYRING_ROOT_KEY`.

Offline alternative from a checkout of this repo: run `npm install` in this folder, then `npm run -s hash-password`. Type the password and press Ctrl-D.

Keep `KEYRING_ROOT_KEY` **only** in Vercel, with no copy anywhere else: every copy is another place it can leak from. You never need it back. If it's lost, [rotate it](#rotation-and-recovery) and re-create the keyrings.

### 1.4 Add the environment variables

Go to **Project → Settings → Environment Variables**. Set each one for **Production only**, and tick **Sensitive** for the secrets:

| Name | Value | Sensitive |
|---|---|---|
| `ADMIN_PASSWORD_HASH` | the `$argon2id$…` string | yes |
| `SESSION_SECRET` | random secret #1 (32+ characters) | yes |
| `KEYRING_ROOT_KEY` | random secret #2 (32+ characters) | yes |
| `MACHINES` | added in [step 2.6](#26-register-the-machine-on-the-server) | no (public keys and IPs) |

Environment variables only apply to **new** deployments, so redeploy afterwards: **Deployments → latest → Redeploy**.

### 1.5 Harden the project

- **Previews:** either disable preview builds, or keep them behind **Deployment Protection** (Vercel Authentication). Because the variables above are Production-only, previews don't get the secrets anyway.
- **Git fork protection:** leave it on (Settings → Git), so pull requests from forks can't trigger builds.
- **Deploy by hand (recommended if anything else can push to the repo):** go to Settings → Git → **Ignored Build Step** and choose "Don't build anything", or the custom command `exit 0`. After that, pushes don't build at all. To deploy, read the new commits on GitHub, then deploy that commit from the Vercel dashboard.
  - A build runs the repo's code (including `package.json` scripts) **with the production environment variables available**. Approving a deploy therefore means trusting its code.
  - Before relying on this, check with a harmless commit that your hand-started deploys still go through.

### 1.6 Check that it works

- Go to `https://<your-app>.vercel.app/login`. A wrong password should show "Wrong password.", and the right one should open an empty **Unlock requests** dashboard.
- The session lasts 2 hours. Failed sign-ins are limited to 5 per IP per 15 minutes and 50 overall per hour. After that, `/login` answers 429 until the window ends.

---

## Part 2: The machine (VPS)

All commands run as the user who will own the keyring. Do **not** run them as root.

### 2.1 Install packages

```sh
sudo apt install git dbus-user-session dbus-bin libsecret-tools \
  python3-dbus python3-gi python3-cryptography python3-platformdirs python3-prctl
```

You also need **Node ≥ 22.18**, because the client is TypeScript run directly through Node's type stripping and uses WebCrypto Ed25519/X25519. Any install method works; the reference VPS has Node in `~/.local/node`. The client needs **no** `npm install`.

### 2.2 Make sure there's a session bus and a user manager without a desktop

```sh
sudo loginctl enable-linger "$USER"   # your systemd user manager and /run/user/$UID/bus run from boot, not just while logged in
echo "$DBUS_SESSION_BUS_ADDRESS"      # expect unix:path=/run/user/<uid>/bus (log in again if empty)
systemctl --user is-system-running    # expect running (degraded is fine)
```

`kra unlock` starts secretsd as a systemd **user unit**. Lingering is what keeps that unit alive after you log out, until reboot.

### 2.3 Get the client and secretsd

```sh
git clone https://github.com/<you>/my-secrets ~/my-secrets   # read-only clone is enough

# secretsd (Secret Service daemon) pinned to the commit this guide was tested with.
git clone https://github.com/grawity/secretsd ~/.local/share/kra/secretsd
git -C ~/.local/share/kra/secretsd checkout 1ed5d6e7029dee4f15dcd6ec5beb69281e984bbf
```

secretsd will hold your secrets. It's a small Python program, so read it before you trust it. The pin means you get exactly the code this guide was tested with, not that anyone vouches for it. If an agent sets this up for you, it should tell you whether it reviewed secretsd, not skip the review silently. If you pin a newer commit, review what changed.

`kra` expects secretsd at `~/.local/share/kra/secretsd`. Override it with `KRA_DATA_DIR`, which holds both `secretsd/` and the keyring databases.

### 2.4 Put `kra` and the `secret-tool` wrapper on PATH

```sh
NODE=/usr/bin/node   # a stable path to Node >= 22.18; check with: "$NODE" --version
mkdir -p ~/.local/bin
cat > ~/.local/bin/kra <<EOF
#!/bin/sh
exec "$NODE" "$HOME/my-secrets/keyring-approver/client/kra.ts" "\$@"
EOF
chmod +x ~/.local/bin/kra
ln -s ~/my-secrets/keyring-approver/client/secret-tool ~/.local/bin/secret-tool
```

Set `NODE` to a real Node binary, not a version-manager shim (nvm, fnm, volta, vite-plus…) that may move or change version. `command -v node` often returns such a shim. Your keyring then stops unlocking once the shim breaks.

`~/.local/bin` must come **before** `/usr/bin` on PATH. Ubuntu's `~/.profile` adds it when the directory exists, so log in again, then check:

```sh
command -v secret-tool   # must print ~/.local/bin/secret-tool, not /usr/bin/secret-tool
```

**Why the wrapper matters.** Stock `secret-tool` exits 1 both for "item not found" and for "no keyring running". `cf` treats exit 1 as "no key yet": it generates a new one and **overwrites its saved credentials**. The wrapper exits 1 only when the daemon is up and the item is genuinely missing, and exits 2 for everything else.

### 2.5 Create the machine identity

```sh
kra init vps --server https://<your-app>.vercel.app --ip <public IPv4>
```

- The machine name must match `[a-z0-9][a-z0-9._-]{0,63}`. `vps` is just an example.
- This writes `~/.config/kra/machine.json` with mode 600. It holds the Ed25519 signing key and the X25519 decryption key. Never copy it anywhere or commit it.
- It prints the public half, ready to paste:
  `{"vps":{"sig":"…","enc":"…","ips":["203.0.113.7"]}}`

To find the IP, use your cloud provider's console or `curl -4 https://ifconfig.me`. If you leave out `--ip`, `"ips"` is empty and you must fill it in. Otherwise every request gets a 403. If the IP is wrong, the first unlock fails with a 403, and that response contains the IP the server actually sees.

### 2.6 Register the machine on the server

In Vercel, set `MACHINES` to that JSON with the real IP filled in. Production only, not sensitive. For several machines, merge them into one object: `{"vps":{…},"build-box":{…}}`. Then redeploy (or deploy by hand if you followed [step 1.5](#15-harden-the-project)).

### 2.7 First unlock (also creates the keyring)

```sh
kra unlock
```

It prints something like this and waits for up to 2 minutes:

```
kra: unlock keyring "login" on vps
     code: ABCD-1234
     approve at: https://<your-app>.vercel.app/requests/…
     (expires in 120 s)
```

After you approve, the first unlock finishes with:

```
kra: approved (root key 1a2b3c4d, keyring key 5e6f7a8b)
kra: creating keyring database /home/<you>/.local/share/kra/keyring-login.db
created /home/<you>/.local/share/kra/keyring-login.db (version …) with the keyring key as its master key
kra: keyring "login" unlocked until reboot or `kra lock`
```

Later unlocks skip the two "creat…" lines.

- The **root key id** is the same on every machine and changes only when `KEYRING_ROOT_KEY` is rotated.
- The **keyring key id** differs per machine and keyring name, and stays the same across unlocks. If it ever changes for the same machine, the keyring won't open.

1. Open the link on your phone and sign in.
2. Check that **the code on the page matches the terminal**, then press **Approve**. If you didn't start the request, or the codes differ, press **Deny**.

`kra` then:

- Verifies the result, decrypts the 32-byte secret, and hands it to secretsd through a private FIFO in `$XDG_RUNTIME_DIR/kra`. The secret never goes to disk or onto a command line.
- On first use, creates `~/.local/share/kra/keyring-login.db` (mode 600) with the keyring key as its master key. This happens under the same single approval.
- Starts secretsd as the systemd user unit `kra-secretsd-login`, which logs to `~/.local/share/kra/secretsd.log`. Because it's a unit and not a child process, it keeps running when the shell, SSH session or agent that ran `kra unlock` ends. A plain background process would be killed along with that session's scope.
- With `--minutes N`, the unit gets `RuntimeMaxSec`, so systemd stops it (locks the keyring) when the window ends.

**Without a terminal (agents, scripts).** `kra unlock` blocks while it waits for approval, so whoever runs it has to read the code out while it's still waiting. Run it detached and read the code from a log:

```sh
setsid nohup kra unlock > ~/kra-unlock.log 2>&1 < /dev/null &
sleep 3; cat ~/kra-unlock.log   # pass on the code + URL now; the request expires in 120 s
# … after approval:
cat ~/kra-unlock.log; kra status; rm ~/kra-unlock.log
```

Delete the log afterwards. It contains nothing secret, but there's no reason to keep request URLs around.

### 2.8 Smoke test

```sh
kra status                                               # keyring "login" unlocked until reboot or `kra lock`
echo test | secret-tool store --label=kra-test app kra-test
secret-tool lookup app kra-test                          # prints: test
secret-tool clear app kra-test
secret-tool lookup app kra-test; echo "exit $?"          # exit 1 (not found, daemon up)
stat -c %a ~/.local/share/kra/keyring-login.db ~/.local/share/kra/secretsd.log   # 600 600
kra lock
systemctl --user is-active kra-secretsd-login             # inactive
secret-tool lookup app kra-test; echo "exit $?"          # exit 2 (locked) — NOT 1
kra unlock                                               # approve again
```

If the locked lookup returns `exit 1`, the wrapper isn't the `secret-tool` being run. Go back to [step 2.4](#24-put-kra-and-the-secret-tool-wrapper-on-path).

### 2.9 Point `cf` at the keyring

`cf` stores its credentials encrypted with a key it keeps in the keyring under `service=cloudflare account=default`. Some environments (for example Void) force keyring mode. Elsewhere, turn it on yourself:

```sh
export CLOUDFLARE_AUTH_USE_KEYRING=true   # e.g. in ~/.profile
kra unlock                                 # keyring must be unlocked BEFORE cf runs
cf auth login
```

While the keyring is locked, `cf` commands fail with a keyring error and leave `~/.config/cloudflare` untouched. Unlock and try again.

**Back up first if you are moving an existing cf login.** Keep the backup only until the migration works, then delete it. A plaintext copy defeats the point.

---

## Daily use

| Command | What it does |
|---|---|
| `kra status` | locked / unlocked, and until when |
| `kra unlock` | one approval → unlocked **until `kra lock` or reboot** |
| `kra unlock --minutes 60` | same, but locks itself after 60 minutes |
| `kra lock` | stops secretsd; the keyring is locked again |
| `--name <keyring>` | works with all of the above (default `login`); each name has its own database and keyring key |

- **After a reboot the keyring is locked** and nothing unlocks it automatically. Run `kra unlock` and approve.
- **Unlocked means unlocked.** While secretsd runs, any process running as your user can read every item. The approval guards *unlocking*, not individual reads.

## Rotation and recovery

| Situation | What to do |
|---|---|
| Forgot the admin password | Make a new hash at `/hash`, replace `ADMIN_PASSWORD_HASH`, redeploy. |
| Sign out all sessions | Replace `SESSION_SECRET`, redeploy. |
| Machine compromised / retired | Remove it from `MACHINES` and redeploy. Its pending requests then fail with a 403. Also rotate the credentials stored in its keyring (e.g. `cf auth logout` from elsewhere, revoke tokens). |
| Machine keys lost (`~/.config/kra`) | Move the old folder aside, run `kra init` again with the **same machine name**, update `MACHINES`, redeploy. The keyring still opens, because its keyring key depends on the machine *name*, not its keys. |
| Machine IP changed | Update `ips` in `MACHINES`, redeploy. |
| Rotate `KEYRING_ROOT_KEY` | **Every keyring becomes unopenable.** There's no re-key tool: secretsd refuses to start with the new key. Plan it: copy out what you need while unlocked, `kra lock`, delete `~/.local/share/kra/keyring-<name>.db`, rotate, redeploy, `kra unlock` (creates a fresh DB), then log `cf` in again. |

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `unlock request refused (403 not authorized); server sees this machine as X` | Wrong IP in `MACHINES` (use X), unknown machine name, or the keys don't match `MACHINES`. Did you redeploy after editing? |
| `401 timestamp outside allowed skew` | The VPS clock is off by more than 60 s. Check `timedatectl`. |
| `401 nonce already used` | The same signed request reached the server twice: a replay, or a proxy retrying it. `kra` uses a fresh nonce for every request, so just run it again. If it keeps happening, find out who else is sending the request. |
| `503 … not configured` | `KEYRING_ROOT_KEY` (or the login variables) are missing or shorter than 32 characters, or you didn't redeploy. |
| `unlock expired` / request not found on the dashboard | No approval within 120 s, or Vercel's Runtime Cache evicted it. Run `kra unlock` again. |
| `secretsd exited before reading the key` | See `~/.local/share/kra/secretsd.log`. Usually a missing Python package, or the database was made with a different key (rotated `KEYRING_ROOT_KEY`, or a different machine name). Compare the keyring key id printed by `kra unlock` with earlier runs. |
| `already unlocked (by another secret service)` | gnome-keyring or similar owns `org.freedesktop.secrets`. Stop or remove it; only one Secret Service can run. |
| Keyring locks by itself without a reboot | Something stopped `kra-secretsd-login`. Check `journalctl --user -u kra-secretsd-login` and the log file. Make sure lingering is on (step 2.2); without it, the user manager and every unit stop when your last session ends. |
| `could not start secretsd as a systemd user unit` | `systemctl --user` can't reach your user manager. Check step 2.2 and that `XDG_RUNTIME_DIR` is `/run/user/<uid>`. |
| `secret-tool` says the daemon isn't running, but `kra status` says unlocked | The command isn't using your session bus (e.g. under `sudo`, or `DBUS_SESSION_BUS_ADDRESS` is unset). Run it as the keyring's user in a normal login shell. |

## Never commit

This repo is public. Never commit:

- `.env*`, `.vercel/`, or the values of any environment variable above
- `~/.config/kra/machine.json`, keyring databases, `secretsd.log`
- anything from `~/.config/cloudflare`

`.gitignore` covers the in-repo ones.
