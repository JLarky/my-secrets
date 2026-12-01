import type { Context } from 'hono';
import { env } from 'hono/adapter';

// Runtime-agnostic env access (process.env on Node/Vercel), so app code needs no Node type definitions.
export type AppEnv = {
  ADMIN_PASSWORD_HASH?: string;
  SESSION_SECRET?: string;
  /** Root key of the `keyring` scope (Sensitive). Every keyring key is derived from it; rotating it changes them all. */
  KEYRING_ROOT_KEY?: string;
  /** JSON: {"<machine>": {"sig": "<Ed25519 pub>", "enc": "<X25519 pub>", "ips": ["<ip>"]}} (public keys only). */
  MACHINES?: string;
};

export const appEnv = (c: Context) => env<AppEnv>(c);

export type Machine = { sig: string; enc: string; ips: string[] };

export function machines(c: Context): Record<string, Machine> {
  try {
    const parsed = JSON.parse(appEnv(c).MACHINES ?? '{}') as Record<string, Machine>;
    return typeof parsed === 'object' && parsed ? parsed : {};
  } catch {
    return {};
  }
}

/** Vercel sets x-real-ip at its edge. Locally (no proxy) there is no header. */
export const clientIp = (c: Context) => c.req.header('x-real-ip') ?? '127.0.0.1';
