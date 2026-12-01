import type { Context, Next } from 'hono';
import { deleteCookie, getSignedCookie, setSignedCookie } from 'hono/cookie';
import { appEnv } from './env.js';

// Stateless sessions: the cookie holds "<expiresAtMs>.<random>" signed with HMAC-SHA256(SESSION_SECRET).
// No storage needed, but a session can't be revoked on its own. Rotating SESSION_SECRET logs out everyone.

export const SESSION_TTL_MS = 2 * 60 * 60 * 1000;
const COOKIE = 'session'; // sent as __Host-session (Secure, Path=/, no Domain)

export function sessionSecret(c: Context): string | null {
  const s = appEnv(c).SESSION_SECRET;
  return s && s.length >= 32 ? s : null;
}

export async function startSession(c: Context) {
  const secret = sessionSecret(c);
  if (!secret) throw new Error('SESSION_SECRET is missing or shorter than 32 characters');
  const expiresAt = Date.now() + SESSION_TTL_MS;
  const nonce = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16)))).replace(/[+/=]/g, '');
  await setSignedCookie(c, COOKIE, `${expiresAt}.${nonce}`, secret, {
    prefix: 'host', httpOnly: true, secure: true, sameSite: 'Strict', path: '/', maxAge: SESSION_TTL_MS / 1000,
  });
}

export async function currentSession(c: Context): Promise<{ expiresAt: number } | null> {
  const secret = sessionSecret(c);
  if (!secret) return null;
  const value = await getSignedCookie(c, secret, COOKIE, 'host');
  if (!value) return null; // missing, or signature invalid (false)
  const expiresAt = Number(value.split('.')[0]);
  return Number.isFinite(expiresAt) && expiresAt > Date.now() ? { expiresAt } : null;
}

export function endSession(c: Context) {
  deleteCookie(c, COOKIE, { prefix: 'host', secure: true, path: '/' });
}

/** Rejects cross-site form posts. SameSite=Strict already withholds the cookie; this is a second check. */
export async function sameOrigin(c: Context, next: Next) {
  const origin = c.req.header('Origin');
  const site = c.req.header('Sec-Fetch-Site');
  if ((origin && origin !== new URL(c.req.url).origin) || (!origin && site && site !== 'same-origin')) {
    return c.text('Cross-origin request refused', 403);
  }
  await next();
}
