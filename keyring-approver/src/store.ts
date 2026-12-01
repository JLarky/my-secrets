import { getCache } from '@vercel/functions';

// Pending unlock requests, kept in Vercel's Runtime Cache: a regional key-value cache shared by
// all function instances, with TTLs. It is ephemeral (entries can be evicted), which suits
// requests that only live a couple of minutes. Off Vercel it falls back to an in-memory cache.
// Holds request metadata only, never secrets: the keyring key is derived at collection
// time and sent sealed to the machine's key.

export type RequestStatus = 'pending' | 'approved' | 'denied';
export type UnlockRequest = {
  id: string; machine: string; scope: 'keyring'; name: string; code: string;
  ip: string; createdAt: number; expiresAt: number; status: RequestStatus; decidedAt?: number;
};

const RETAIN_S = 600;
const RECENT_MAX = 20;
const cache = () => getCache({ namespace: 'kra-v1' });
const reqKey = (id: string) => `req:${id}`;

export async function putRequest(r: UnlockRequest) {
  await cache().set(reqKey(r.id), r, { ttl: RETAIN_S });
}

export async function addRecent(id: string) {
  // Read-modify-write: fine for a single admin; a lost update only hides a row from the dashboard.
  const ids = ((await cache().get('recent')) as string[] | null) ?? [];
  await cache().set('recent', [id, ...ids.filter((x) => x !== id)].slice(0, RECENT_MAX), { ttl: RETAIN_S });
}

export async function getRequest(id: string) {
  return ((await cache().get(reqKey(id))) as UnlockRequest | null) ?? null;
}

export async function recentRequests() {
  const ids = ((await cache().get('recent')) as string[] | null) ?? [];
  const reqs = await Promise.all(ids.map(getRequest));
  return reqs.filter((r): r is UnlockRequest => !!r);
}

// Failed admin logins, counted in fixed windows: per client IP, and across all IPs to cap
// guessing spread over many addresses. Same best-effort caveat (read-modify-write, no atomic
// increment): concurrent failures can undercount slightly.
export const LOGIN_LIMITS = {
  perIp: { max: 5, windowS: 15 * 60 },
  global: { max: 50, windowS: 60 * 60 },
} as const;
const windowKey = (scope: string, windowS: number) => `login-fail:${scope}:${Math.floor(Date.now() / 1000 / windowS)}`;

/** Seconds until login is allowed again, or 0 if it's allowed now. */
export async function loginBlockedFor(ip: string) {
  const now = Date.now() / 1000;
  for (const [scope, { max, windowS }] of [[`ip:${ip}`, LOGIN_LIMITS.perIp], ['all', LOGIN_LIMITS.global]] as const) {
    const n = ((await cache().get(windowKey(scope, windowS))) as number | null) ?? 0;
    if (n >= max) return Math.ceil(windowS - (now % windowS));
  }
  return 0;
}

export async function recordLoginFailure(ip: string) {
  for (const [scope, { windowS }] of [[`ip:${ip}`, LOGIN_LIMITS.perIp], ['all', LOGIN_LIMITS.global]] as const) {
    const key = windowKey(scope, windowS);
    const n = ((await cache().get(key)) as number | null) ?? 0;
    await cache().set(key, n + 1, { ttl: windowS });
  }
}

/**
 * Replay protection: remembers each (machine, nonce) for ttlS seconds. Returns false if it was
 * already seen. Same best-effort caveat as below: no atomic set-if-absent, so two copies racing
 * in the same instant could both pass; any later replay is rejected.
 */
export async function claimNonce(machine: string, nonce: string, ttlS: number) {
  const key = `nonce:${machine}:${nonce}`;
  if (await cache().get(key)) return false;
  await cache().set(key, 1, { ttl: ttlS });
  return true;
}

/**
 * Best-effort "collect once": the cache has no atomic set-if-absent, so two simultaneous polls
 * could both succeed. Acceptable: the result is sealed to the machine's key and useless to others.
 */
export async function claimCollection(id: string) {
  const key = `collected:${id}`;
  if (await cache().get(key)) return false;
  await cache().set(key, 1, { ttl: RETAIN_S });
  return true;
}
