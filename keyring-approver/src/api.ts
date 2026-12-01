import { type Context, Hono } from 'hono';
import { appEnv, clientIp, machines } from './env.js';
import {
  MAX_CLOCK_SKEW_MS, NAME_RE, REQUEST_TTL_MS, UNLOCK_WINDOW_MS,
  deriveKeyringKey, rootKeyId, randomB64u, requestCode, seal, signingInput, verifySignature, b64u,
  type ResultBody, type ResultPlaintext, type UnlockAccepted, type UnlockBody,
} from './protocol.js';
import { addRecent, claimCollection, claimNonce, getRequest, putRequest } from './store.js';

// Machine-facing API. Every request is signed by the machine's Ed25519 key (see PROTOCOL.md).
export const api = new Hono();

const noStore = { 'Cache-Control': 'no-store' };
const fail = (status: number, error: string, extra: Record<string, unknown> = {}) =>
  Response.json({ error, ...extra }, { status, headers: noStore });

type Verified<T> = { body: T; machine: string; ip: string } | { error: Response };

// A signed request is accepted while |now - ts| <= skew, i.e. for at most 2 x skew after it is first
// seen (ts may be up to `skew` in the future). Remember nonces a bit longer than that.
const NONCE_TTL_S = Math.ceil((2 * MAX_CLOCK_SKEW_MS) / 1000) + 60;
const NONCE_RE = /^[A-Za-z0-9_-]{16,64}$/;

/** Checks machine, source IP, clock skew, signature, then that the nonce is fresh (best-effort, see store.ts). */
async function verify<T extends { v: number; machine: string; ts: number; nonce: string }>(c: Context): Promise<Verified<T>> {
  const raw = await c.req.text();
  if (raw.length > 4096) return { error: fail(413, 'body too large') };
  let body: T;
  try {
    body = JSON.parse(raw) as T;
  } catch {
    return { error: fail(400, 'invalid JSON') };
  }
  if (body?.v !== 1 || typeof body.machine !== 'string' || typeof body.ts !== 'number' || typeof body.nonce !== 'string') {
    return { error: fail(400, 'missing v/machine/ts/nonce') };
  }
  if (!NONCE_RE.test(body.nonce)) return { error: fail(400, 'invalid nonce') };
  const m = machines(c)[body.machine];
  const ip = clientIp(c);
  // Same error for unknown machine, wrong IP and bad signature, but tell the caller its IP (it's theirs anyway).
  const denied = () => ({ error: fail(403, 'not authorized', { clientIp: ip }) });
  if (!m) return denied();
  if (!m.ips?.includes(ip)) return denied();
  if (Math.abs(Date.now() - body.ts) > MAX_CLOCK_SKEW_MS) return { error: fail(401, 'timestamp outside allowed skew') };
  const sig = c.req.header('x-kra-signature') ?? '';
  const ok = await verifySignature(m.sig, sig, await signingInput(c.req.method, new URL(c.req.url).pathname, raw));
  if (!ok) return denied();
  // Only after the signature check, so unauthenticated callers can't fill the cache.
  if (!(await claimNonce(body.machine, body.nonce, NONCE_TTL_S))) return { error: fail(401, 'nonce already used') };
  return { body, machine: body.machine, ip };
}

api.post('/unlock', async (c) => {
  const v = await verify<UnlockBody>(c);
  if ('error' in v) return v.error;
  const { body } = v;
  if (body.scope !== 'keyring') return fail(400, 'unknown scope');
  if (typeof body.name !== 'string' || !NAME_RE.test(body.name)) return fail(400, 'invalid keyring name');

  const id = randomB64u(16);
  const now = Date.now();
  const code = await requestCode({ id, machine: v.machine, scope: body.scope, name: body.name, nonce: body.nonce });
  await putRequest({
    id, machine: v.machine, scope: 'keyring', name: body.name, code, ip: v.ip,
    createdAt: now, expiresAt: now + REQUEST_TTL_MS, status: 'pending',
  });
  await addRecent(id);
  const accepted: UnlockAccepted = {
    id, code, approveUrl: `${new URL(c.req.url).origin}/requests/${id}`, expiresAt: now + REQUEST_TTL_MS, clientIp: v.ip,
  };
  return Response.json(accepted, { status: 202, headers: noStore });
});

api.post('/unlock/:id/result', async (c) => {
  const env = appEnv(c);
  const v = await verify<ResultBody>(c);
  if ('error' in v) return v.error;
  const id = c.req.param('id');
  if (v.body.id !== id) return fail(400, 'id mismatch');

  const r = await getRequest(id);
  // Only the machine that made the request may poll it.
  if (!r || r.machine !== v.machine) return fail(404, 'unknown request');
  if (r.status === 'denied') return fail(403, 'denied');
  if (r.status === 'pending') {
    return Date.now() > r.expiresAt ? fail(410, 'expired') : Response.json({ status: 'pending' }, { status: 202, headers: noStore });
  }
  // approved
  if (!env.KEYRING_ROOT_KEY || env.KEYRING_ROOT_KEY.length < 32) return fail(503, 'keyring scope not configured');
  if (!(await claimCollection(id))) return fail(410, 'already collected');

  const keyringKey = await deriveKeyringKey(env.KEYRING_ROOT_KEY, r.machine, r.name);
  const plaintext: ResultPlaintext = {
    v: 1, id, machine: r.machine, scope: 'keyring', name: r.name, rootKeyId: await rootKeyId(env.KEYRING_ROOT_KEY),
    keyringKey: b64u(keyringKey), unlockUntil: Date.now() + UNLOCK_WINDOW_MS,
  };
  keyringKey.fill(0);
  const sealed = await seal(machines(c)[r.machine].enc, { id, machine: r.machine, name: r.name }, JSON.stringify(plaintext));
  return Response.json({ status: 'approved', ...sealed }, { headers: noStore });
});
