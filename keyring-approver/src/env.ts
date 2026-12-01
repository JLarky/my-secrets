import type { Context } from 'hono';
import { env } from 'hono/adapter';

// Runtime-agnostic env access (process.env on Node/Vercel), so app code needs no Node type definitions.
type AppEnv = { ADMIN_PASSWORD_HASH?: string; SESSION_SECRET?: string };

export const appEnv = (c: Context) => env<AppEnv>(c);
