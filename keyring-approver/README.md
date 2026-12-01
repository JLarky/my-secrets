# keyring-approver

Tracer bullet for the off-box approval server: login page and placeholder dashboard. There's no keyring or secrets logic yet.
Small Hono app deployed on Vercel, which is out of reach of the VPS's Cloudflare token.

## Routes
- `/hash`: generates `ADMIN_PASSWORD_HASH` (argon2id) and a random `SESSION_SECRET` **in the browser**. Nothing is sent to the server. The page's code is `public/hash.js`, built from `src/client/hash.ts`.
- `/login`, `/dashboard`, `/logout`: one admin password and a signed `__Host-session` cookie that lasts 2 hours.

## Vercel project settings
- Git: `JLarky/my-secrets`, Root Directory `keyring-approver`, production branch `main` (auto-deploy).
- Preview deployments: disable them, or keep them behind Deployment Protection. Production env vars are scoped to Production only.
- Env vars (Production, **Sensitive**):
  - `ADMIN_PASSWORD_HASH`: the PHC string from `/hash` (or `npm run -s hash-password < file`).
  - `SESSION_SECRET`: 32+ characters (the random secret from `/hash`). Rotating it signs everyone out.
- Until both are set, login is disabled (503).

## Known trade-offs
- Sessions are stateless signed cookies, so one session can't be revoked on its own (rotate `SESSION_SECRET` instead).
- No failed-login lockout yet. That needs storage, for example Upstash Redis. Until then, the argon2id cost (~0.3 s per attempt) is the only thing slowing guessing, so use a long random password.

## Development
```sh
npm install
npm run build:client   # after editing src/client/ or src/password.ts; commit public/hash.js
ADMIN_PASSWORD_HASH='…' SESSION_SECRET='…' npm run dev   # http://localhost:5181
```
Never commit `.env*`, `.vercel/`, hashes, tokens or account IDs. This repo is public.
