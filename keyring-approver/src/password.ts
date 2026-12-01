import { argon2id } from '@noble/hashes/argon2.js';

// Pure-JS argon2id (no native addon or WASM), so it runs on any Node or edge runtime.
// The hash is a standard PHC string, so hashes made elsewhere (e.g. the argon2 CLI) also verify.

const b64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/=+$/, '');
const unb64 = (s: string) => Uint8Array.from(atob(s.padEnd(Math.ceil(s.length / 4) * 4, '=')), (c) => c.charCodeAt(0));

export const DEFAULT_PARAMS = { m: 19456, t: 2, p: 1 }; // OWASP minimum for argon2id

export function hashPassword(password: string, salt: Uint8Array, params = DEFAULT_PARAMS): string {
  const out = argon2id(password, salt, { ...params, dkLen: 32 });
  return `$argon2id$v=19$m=${params.m},t=${params.t},p=${params.p}$${b64(salt)}$${b64(out)}`;
}

export function verifyPassword(password: string, phc: string): boolean {
  const m = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/.exec(phc.trim());
  if (!m) throw new Error('ADMIN_PASSWORD_HASH is not an argon2id PHC string');
  const expected = unb64(m[5]);
  const actual = argon2id(password, unb64(m[4]), { m: +m[1], t: +m[2], p: +m[3], dkLen: expected.length });
  let diff = actual.length ^ expected.length;
  for (let i = 0; i < expected.length; i++) diff |= actual[i] ^ expected[i];
  return diff === 0;
}
