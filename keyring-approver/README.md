# keyring-approver

An off-box approval server for scoped secrets. The VPS asks for its keyring secret, you approve on your phone after matching a code, and the server returns the secret sealed to the VPS key. The first scope is `keyring`, the master key of a local secretsd keyring that `cf` uses.
It's a small Hono app on Vercel, out of reach of the VPS's Cloudflare token. The protocol is described in [PROTOCOL.md](PROTOCOL.md).

## Routes
- `/hash`: generates `ADMIN_PASSWORD_HASH` (argon2id) and random secrets **in the browser**. Nothing is sent to the server.
- `/login`, `/logout`: one admin password and a signed `__Host-session` cookie that lasts 2 hours.
- `/dashboard`, `/requests/:id`: pending unlock requests with the code to match, plus Approve and Deny.
- `/api/v1/unlock`, `/api/v1/unlock/:id/result`: the machine API, signed with each machine's Ed25519 key.

## Vercel project settings
- Git: `JLarky/my-secrets`, Root Directory `keyring-approver`, production branch `main` (auto-deploy).
- Preview deployments: disable them, or keep them behind Deployment Protection. Env vars are scoped to Production only.
- Env vars (Production):
  - `ADMIN_PASSWORD_HASH` (**Sensitive**): the PHC string from `/hash`.
  - `SESSION_SECRET` (**Sensitive**): 32+ characters. Rotating it signs everyone out.
  - `KEYRING_SECRET` (**Sensitive**): 32+ characters (a random secret from `/hash`). Rotating it resets every machine's keyring.
  - `MACHINES`: public keys and IPs, as printed by `kra init` (not secret).
- Login is disabled (503) until the first two are set, and unlocks fail (503) until `KEYRING_SECRET` is set.

## VPS setup (keyring scope)
```sh
node client/kra.ts init <machine> --server https://<app>.vercel.app   # keys -> ~/.config/kra; prints the MACHINES entry
python3 -I client/secretsd-init-db.py <secretsd-src> <db> "exec:$PWD/client/kra-key.sh"   # once; needs one approval
python3 -m secretsd -d <db> -k "exec:$PWD/client/kra-key.sh"   # unlock = start (needs approval); lock = stop
PATH="$PWD/client:$PATH" CLOUDFLARE_AUTH_USE_KEYRING=true cf …   # cf must use the secret-tool wrapper
```

## Known trade-offs
- Sessions are stateless signed cookies, so one session can't be revoked on its own (rotate `SESSION_SECRET` instead).
- There's no failed-login lockout. The argon2id cost (~0.3 s per attempt) is the only thing slowing guessing, so use a long random password.
- Pending requests live in Vercel's Runtime Cache, which is ephemeral. "Collect once" is best effort (see PROTOCOL.md).

## Development
```sh
npm install
npm run typecheck
npm run build:client   # after editing src/client/ or src/password.ts; commit public/hash.js
ADMIN_PASSWORD_HASH='…' SESSION_SECRET='…' KEYRING_SECRET='…' MACHINES='…' npm run dev   # http://localhost:5181
```
Never commit `.env*`, `.vercel/`, hashes, tokens, machine private keys or account IDs. This repo is public.
