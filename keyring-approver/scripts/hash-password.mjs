// Reads a password from stdin and prints its argon2id PHC hash (for ADMIN_PASSWORD_HASH).
// Usage: npm run -s hash-password < password-file   (or type it, then Ctrl-D)
import { argon2id } from '@noble/hashes/argon2.js';
import { randomBytes } from 'node:crypto';

const chunks = [];
for await (const c of process.stdin) chunks.push(c);
const password = Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
if (password.length < 12) {
  console.error('Password must be at least 12 characters.');
  process.exit(1);
}
const params = { m: 19456, t: 2, p: 1 };
const salt = randomBytes(16);
const out = argon2id(password, salt, { ...params, dkLen: 32 });
const b64 = (b) => Buffer.from(b).toString('base64').replace(/=+$/, '');
process.stdout.write(`$argon2id$v=19$m=${params.m},t=${params.t},p=${params.p}$${b64(salt)}$${b64(out)}\n`);
