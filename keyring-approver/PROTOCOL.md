# Wire protocol v1 (`kra-v1`)

The VPS asks for a scoped secret. A human approves on the dashboard. The server then derives the secret and returns it sealed to the machine's key.
Reference implementation: [`src/protocol.ts`](src/protocol.ts) (shared), [`src/api.ts`](src/api.ts) (server), [`client/kra.ts`](client/kra.ts) (VPS).

## Machine identity
- Each machine has an **Ed25519** key that signs requests and an **X25519** key that receives results. Both are created by `kra init`, and the private halves stay in `~/.config/kra/machine.json` (mode 600).
- The server learns the public halves and allowed source IPs from the `MACHINES` env var:
  `{"vps": {"sig": "<b64url raw Ed25519 pub>", "enc": "<b64url raw X25519 pub>", "ips": ["<public IP>"]}}`.

## Signed requests
- `POST`, JSON body, header `X-KRA-Signature: b64url(Ed25519(signingInput))`.
- `signingInput = "kra-v1\n" + METHOD + "\n" + path + "\n" + hex(SHA-256(exact body bytes))`.
- Every body has `v: 1`, `machine`, `ts` (ms) and `nonce` (16 random bytes, b64url).
- The server rejects a request when:
  - the machine is unknown, the source IP (`x-real-ip`) isn't listed, or the signature is bad: **403**, `{error, clientIp}`
  - `|now − ts| > 60 s`, or the nonce was already used by this machine: **401**
  - the nonce isn't 16–64 b64url characters: **400**
- After a valid signature, the server remembers `(machine, nonce)` for 3 min, which is longer than the 2 min a signed request can stay within the skew window, and rejects any repeat. This is best-effort: the cache has no atomic set-if-absent, so two copies arriving at the same instant could both pass (see Storage). Even then a replayed `unlock` still needs approval, and a replayed `result` only yields data sealed to the machine.

## Flow
1. **`POST /api/v1/unlock`** `{v, machine, ts, nonce, scope: "keyring", name}`
   - The response is **202** `{id, code, approveUrl, expiresAt, clientIp}`. The request is pending for 120 s.
   - `code = Crockford-ish base32(SHA-256("kra-v1\n" + id\nmachine\nscope\nname\nnonce))[0..8]`, shown as `XXXX-XXXX`.
   - The client recomputes the code from its own nonce and aborts if the two differ. It shows the code and the URL to the human.
2. **Approval.** `/requests/:id` (admin session) shows the code, machine, IP, scope and keyring name. Approve or Deny there; Approve only when the code matches the machine's screen.
3. **`POST /api/v1/unlock/:id/result`** `{v, machine, ts, nonce, id}`, polled every 2 s:
   - **202** pending · **403** denied · **410** expired or already collected · **404** unknown, or another machine's request
   - **200** `{status: "approved", epk, iv, ct}`, given once (best-effort; see Storage)

## Key derivation (server)
- **Root key:** `KEYRING_ROOT_KEY`, a Vercel env var. It never leaves the server.
- **Keyring key:** `HKDF-SHA256(ikm = root key, salt = "kra/keyring/v1", info = machine ‖ 0x00 ‖ name)`, 32 bytes. It is stable, stored nowhere, and different for each machine and keyring name. Rotating the root key changes every keyring key, which is the "reset access" switch.
- **Root key id:** `hex(SHA-256("kra-kid\n" + root key))[0..8]`. It is the same for every machine and lets a client notice a rotation.
- **Keyring key id:** `hex(SHA-256("kra-keyring-key-id\n" ‖ keyring key))[0..8]`. The client computes it from the key it received; it differs per machine and keyring name.
- The keyring key depends on the machine *name*, not its keys. A machine re-registered under the same name (for example after losing `machine.json`) gets the same keyring key.

## Sealing (server → machine)
1. Generate an ephemeral X25519 key `e`.
2. `shared = X25519(e, machine.enc)`.
3. `key = HKDF-SHA256(ikm = shared, salt = id, info = "kra-v1 keyring <machine> <name>\n" ‖ epk ‖ machine.enc)`.
4. `ct = AES-256-GCM(key, iv (12 random bytes), aad = id)`.

The plaintext is JSON `{v, id, machine, scope, name, rootKeyId, keyringKey (b64url), unlockUntil}`. The client checks `id`, `machine`, `scope` and `name` against its own request.

## Storage
Pending requests live in Vercel's Runtime Cache: regional, shared by all instances, with a TTL of about 10 min. Entries can be evicted, so the client should simply retry.
The cache holds metadata and used nonces only, never secrets. It has no atomic set-if-absent, so "collect once" and the nonce check are best effort. Two racing polls can both succeed, but the result is useless to anyone without the machine's key.

## VPS side (`keyring` scope)
- **secretsd** is the Secret Service daemon, and its master key **is** the keyring key. Running means unlocked; stopped means locked.
- `kra unlock` makes one request and hands the keyring key to secretsd through a mode-600 FIFO (`-k file:<fifo>`). `client/kra-key.sh` is the alternative `-k exec:` source, for secretsd started by something else.
- `client/secretsd-init-db.py` creates its database once with the keyring key as master key (run by `kra unlock` on first use), because secretsd would otherwise generate a random key of its own.
- `client/secret-tool` is a wrapper that `cf` must use. Stock `secret-tool` exits 1 even when the daemon is down, and `cf` reads exit 1 as "no key, create one", which overwrites its credentials. The wrapper exits 2 for every failure except a genuinely missing item.
