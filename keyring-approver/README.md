# keyring-approver

An off-box approval server for scoped secrets. The VPS asks for its keyring key, you approve on your phone after matching a code, and the server returns that key sealed to the VPS. The first scope is `keyring`: the key becomes the master key of a local secretsd keyring that `cf` uses.

**Keys and names:**
- The **root key** (`KEYRING_ROOT_KEY`) lives only on Vercel. Its fingerprint, the **root key id**, is the same for every machine.
- A **keyring key** is derived from the root key, the machine name and the keyring name, so each machine gets a different one. It becomes secretsd's master key. Its fingerprint is the **keyring key id**.
- `kra` prints both ids after an approval.
It's a small Hono app on Vercel, out of reach of the VPS's Cloudflare token. The protocol is described in [PROTOCOL.md](PROTOCOL.md).

## Routes
- `/hash`: generates `ADMIN_PASSWORD_HASH` (argon2id) and random secrets **in the browser**. Nothing is sent to the server.
- `/login`, `/logout`: one admin password and a signed `__Host-session` cookie that lasts 2 hours.
- `/dashboard`, `/requests/:id`: pending unlock requests with the code to match, plus Approve and Deny.
- `/api/v1/unlock`, `/api/v1/unlock/:id/result`: the machine API, signed with each machine's Ed25519 key.

## Setup
[SETUP.md](SETUP.md) walks through the whole thing from scratch: the Vercel project, its environment variables and hardening, then the VPS (packages, secretsd, the `secret-tool` wrapper, `kra init`, first unlock, pointing `cf` at it), plus rotation and troubleshooting.

Quick reference:
- Vercel: Root Directory `keyring-approver`, Production-only env vars `ADMIN_PASSWORD_HASH`, `SESSION_SECRET`, `KEYRING_ROOT_KEY` (all **Sensitive**) and `MACHINES` (public keys + IPs from `kra init`).
- VPS: `kra init <machine> --server https://<app>.vercel.app --ip <public IPv4>` once, then `kra unlock` (approve on your phone), `kra status`, `kra lock`.
- The VPS must not be able to deploy this app (no Vercel token, no push access to the deploying repo, or deploys done by hand).

## Known trade-offs
- Sessions are stateless signed cookies, so one session can't be revoked on its own (rotate `SESSION_SECRET` instead).
- Failed sign-ins are limited to 5 per IP per 15 min and 50 overall per hour (then 429). The overall cap means someone hammering the login can lock you out of *new* sign-ins for up to an hour; existing sessions keep working. Counts live in the Runtime Cache, so they're best effort. Still use a long random password.
- Pending requests live in Vercel's Runtime Cache, which is ephemeral. "Collect once" is best effort (see PROTOCOL.md).

## Development
```sh
npm install
npm run typecheck
npm run build:client   # after editing src/client/ or src/password.ts; commit public/hash.js
ADMIN_PASSWORD_HASH='…' SESSION_SECRET='…' KEYRING_ROOT_KEY='…' MACHINES='…' npm run dev   # http://localhost:5181
```
Never commit `.env*`, `.vercel/`, hashes, tokens, machine private keys or account IDs. This repo is public.
